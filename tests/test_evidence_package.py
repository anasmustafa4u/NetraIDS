from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4
from zipfile import ZipFile

import httpx

import api
from src.analysis_job_store import CASEBOOK_FILENAME
from src.analysis_jobs import AnalysisJobManager
from src.casebook import Casebook
from src.evidence_package import EvidencePackageError, verify_evidence_package
from tests.capture_test_support import analyze_capture, issue_job_session
from tests.test_replay_api import CAPTURE, ReplayDetector


MODEL_SHA256 = sha256(b"recorded model artifact").hexdigest()
SCHEMA_SHA256 = sha256(b"recorded feature schema").hexdigest()
MODEL_FILENAME = "private-model-filename.joblib"
CAPTURE_FILENAME = "private-capture-filename.csv"
RAW_FLOW_ID = "raw-identifier-with-api-key-value"
PRIVATE_CAPTURE = CAPTURE.replace(b"tie-first", RAW_FLOW_ID.encode())


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


@unittest.skipUnless(os.name == "posix", "Casebook uses durable analysis storage.")
class EvidencePackageTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.now = 1_800_000_000.0
        self.detector = ReplayDetector()
        self.detector.model_fingerprints = {
            "random_forest": {
                "filename": MODEL_FILENAME, "sha256": MODEL_SHA256,
                "feature_count": 1, "feature_schema_sha256": SCHEMA_SHA256,
            },
        }
        for name, value in {
            "detector": self.detector, "capture_comparison": None, "job_manager": None,
            "casebook": None, "serving_registry": None,
        }.items():
            override = patch.object(api, name, value)
            override.start()
            self.addCleanup(override.stop)
        self.open_storage()
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=api.app), base_url="http://test")
        self.addAsyncCleanup(self.client.aclose)
        self.owner = await issue_job_session(self, self.client)

    def open_storage(self):
        jobs = self.root / "jobs"
        api.job_manager = AnalysisJobManager(jobs, api._process_analysis_job, durable=True, clock=lambda: self.now)
        self.addCleanup(api.job_manager.close)
        api.casebook = Casebook(jobs / "durable-v1" / CASEBOOK_FILENAME, clock=lambda: self.now)

    async def send(self, method, path, *, headers=None, body=None, status=200):
        response = await self.client.request(method, path, headers=self.owner if headers is None else headers, json=body)
        self.assertEqual(response.status_code, status, response.text if response.is_error else "")
        return response

    async def create_case(self):
        analysis = await analyze_capture(self, self.client, self.owner, PRIVATE_CAPTURE, filename=CAPTURE_FILENAME)
        source = analysis["evidence_base"]
        window = (await self.send("GET", source + "/replay/windows/0")).json()
        incident_id = window["incidents"]["incidents"][0]["incident_id"]
        case = (await self.send("POST", "/cases", status=201, body={
            "job_id": analysis["job_id"],
            "title": "private-case-title-value",
            "explanation": "private-analyst-explanation-value",
            "decision": "open",
            "pins": {"flows": [2], "incidents": [incident_id], "windows": [0]},
            "reason": "private-case-revision-reason-value",
        })).json()
        return analysis, case

    def read_package(self, response):
        self.assertEqual(response.headers["content-type"], "application/zip")
        self.assertEqual(response.headers["cache-control"], "no-store")
        digest = response.headers["x-evidence-sha256"]
        self.assertRegex(digest, r"^[0-9a-f]{64}$")
        with ZipFile(BytesIO(response.content)) as archive:
            self.assertCountEqual(archive.namelist(), ["manifest.json", "evidence.json", "report.txt"])
            return {name: archive.read(name) for name in archive.namelist()}, digest

    def write_package(self, filename, files):
        path = self.root / filename
        with ZipFile(path, "w") as archive:
            for name, contents in files.items():
                archive.writestr(name, contents)
        return path

    async def test_historical_package_matches_saved_findings_and_removes_private_values(self):
        analysis, case = await self.create_case()
        base = f"/cases/{case['id']}"
        path = base + "/revisions/1/evidence-package"
        source = analysis["evidence_base"]
        incident_id = case["pins"]["incidents"][0]
        first = await self.send("GET", path)

        note = "private-incident-feedback-value"
        await self.send("POST", f"{source}/incidents/{incident_id}/feedback", body={
            "disposition": "confirmed", "note": note, "submission_id": str(uuid4()),
        })
        reviewer_label = "private-reviewer-label-value"
        invitation = (await self.send("POST", base + "/invites", status=201, body={"label": reviewer_label})).json()
        self.now += 60
        saved = (await self.send("PATCH", base, body={
            "expected_revision": 1, "title": case["title"], "explanation": case["explanation"],
            "decision": "resolved", "pins": {**case["pins"], "flows": [4]}, "reason": "Close the case.",
        })).json()
        self.detector.model_fingerprints["random_forest"]["sha256"] = "f" * 64
        api.job_manager.close()
        self.open_storage()

        repeat = await self.send("GET", path)
        files, digest = self.read_package(repeat)
        self.assertEqual(first.content, repeat.content)
        self.assertEqual(first.headers["x-evidence-sha256"], digest)
        self.assertEqual(repeat.headers["content-disposition"], f'attachment; filename="netra-case-{case["id"]}-r1.zip"')
        self.assertEqual(sha256(files["manifest.json"]).hexdigest(), digest)
        manifest = json.loads(files["manifest.json"])
        self.assertEqual(canonical_json(manifest), files["manifest.json"])
        self.assertEqual(manifest, {
            "schema_version": 1, "redaction_profile": "shareable-v1",
            "files": {name: {"sha256": sha256(files[name]).hexdigest(), "size": len(files[name])}
                      for name in ("evidence.json", "report.txt")},
        })

        package = self.root / "case.zip"
        package.write_bytes(repeat.content)
        evidence = verify_evidence_package(package, digest)
        self.assertEqual(canonical_json(evidence), files["evidence.json"])
        self.assertEqual(evidence, {
            "schema_version": 1,
            "redaction_profile": "shareable-v1",
            "case": {"id": case["id"], "revision": 1, "decision": "open",
                     "changed_at": case["updated_at"].replace("+00:00", "Z")},
            "capture": {"sha256": sha256(PRIVATE_CAPTURE).hexdigest(), "format": "csv", "total_flows": 6},
            "policy": analysis["analysis_manifest"]["policy"],
            "models": {"random_forest": {"sha256": MODEL_SHA256, "feature_schema_sha256": SCHEMA_SHA256}},
            "findings": [
                {"id": "flow-1", "kind": "flow", "flow_number": 2, "signals": ["known", "source"]},
                {"id": "incident-1", "kind": "incident", "incident_kind": "behavioral", "flow_count": 3,
                 "grouping_reason": "Flows share the source address and UTC minute of a behavioral event.",
                 "signals": {"known": 1, "source": 3}, "window_start": "2020-01-01T00:00:00Z"},
                {"id": "window-1", "kind": "replay_window", "index": 0, "start": "2020-01-01T00:00:00Z",
                 "end": "2020-01-01T00:01:00Z", "flow_count": 3, "flagged_flow_count": 3,
                 "event_count": 1, "incident_count": 1},
            ],
        })
        report = files["report.txt"].decode()
        self.assertEqual(re.findall(r"^\[([\w-]+)\]", report, flags=re.MULTILINE),
                         [finding["id"] for finding in evidence["findings"]])
        for value in (evidence["findings"][1]["grouping_reason"], evidence["policy"]["version"], MODEL_SHA256,
                      evidence["capture"]["sha256"], manifest["files"]["evidence.json"]["sha256"], "shareable-v1"):
            self.assertIn(value, report)

        for forbidden in (
            "192.0.2.", "198.51.100.", RAW_FLOW_ID, "Source IP", "Destination Port", CAPTURE_FILENAME,
            MODEL_FILENAME, case["title"], case["explanation"], "private-case-revision-reason-value", note,
            reviewer_label, invitation["token"], self.owner["Authorization"].removeprefix("Bearer "),
            analysis["job_id"], incident_id,
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden.encode(), repeat.content)

        latest = await self.send("GET", base + f"/revisions/{saved['revision']}/evidence-package")
        latest_files, latest_digest = self.read_package(latest)
        self.assertNotEqual(digest, latest_digest)
        latest_evidence = json.loads(latest_files["evidence.json"])
        self.assertEqual(latest_evidence["case"]["decision"], "resolved")
        self.assertEqual(latest_evidence["findings"][0]["flow_number"], 4)
        self.assertEqual(latest_evidence["models"], evidence["models"])

    async def test_offline_verifier_rejects_tampered_files_and_rehashed_manifest(self):
        _, case = await self.create_case()
        exported = await self.send("GET", f"/cases/{case['id']}/revisions/1/evidence-package")
        files, digest = self.read_package(exported)
        package = self.root / "case.zip"
        package.write_bytes(exported.content)
        cli = [sys.executable, "-S", "-m", "src.evidence_package"]
        success = subprocess.run([*cli, str(package), "--expected-sha256", digest], capture_output=True, text=True)
        self.assertEqual(success.returncode, 0, success.stderr)
        self.assertIn(f"Verified manifest SHA-256 {digest}", success.stdout)

        evidence = json.loads(files["evidence.json"])
        evidence["case"]["decision"] = "confirmed"
        modified_evidence = canonical_json(evidence)
        manifest = json.loads(files["manifest.json"])
        manifest["files"]["evidence.json"] = {"sha256": sha256(modified_evidence).hexdigest(), "size": len(modified_evidence)}
        modified_manifest = canonical_json(manifest)
        for name, altered, error in (
            ("evidence", {"evidence.json": modified_evidence}, "evidence.json does not match"),
            ("report", {"report.txt": files["report.txt"] + b"Changed finding\n"}, "report.txt does not match"),
            ("manifest", {"manifest.json": modified_manifest}, "manifest SHA-256 does not match"),
            ("rehash", {"evidence.json": modified_evidence, "manifest.json": modified_manifest}, "manifest SHA-256 does not match"),
            ("extra", {"raw-capture.csv": PRIVATE_CAPTURE}, "exactly manifest.json"),
        ):
            with self.subTest(name=name):
                tampered = self.write_package(f"{name}.zip", {**files, **altered})
                with self.assertRaisesRegex(EvidencePackageError, error):
                    verify_evidence_package(tampered, digest)
        appended = self.root / "appended.zip"
        appended.write_bytes(exported.content + b"private bytes outside the manifest")
        with self.assertRaisesRegex(EvidencePackageError, "noncanonical metadata or extra bytes"):
            verify_evidence_package(appended, digest)
        result = subprocess.run([*cli, str(package), "--expected-sha256", "0" * 64], capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("Verification failed:", result.stderr)

    async def test_case_package_enforces_owner_access_and_source_retention(self):
        analysis, case = await self.create_case()
        base = f"/cases/{case['id']}"
        path = base + "/revisions/1/evidence-package"
        reviewer = await issue_job_session(self, self.client)
        stranger = await issue_job_session(self, self.client)
        for headers, status in (({}, 401), (stranger, 404), (reviewer, 404)):
            response = await self.send("GET", path, headers=headers, status=status)
            self.assertNotIn("x-evidence-sha256", response.headers)
        invitation = (await self.send("POST", base + "/invites", status=201, body={"label": "Reviewer"})).json()
        await self.send("POST", "/cases/invitations/accept", headers=reviewer, body={"token": invitation["token"]})
        await self.send("GET", path, headers=reviewer, status=403)
        members = (await self.send("GET", base + "/members")).json()["members"]
        reviewer_id = next(member["id"] for member in members if member["role"] == "reviewer")
        await self.send("DELETE", base + f"/members/{reviewer_id}", status=204)
        await self.send("GET", path, headers=reviewer, status=404)

        await self.send("GET", base + "/revisions/0/evidence-package", status=422)
        await self.send("GET", base + "/revisions/2/evidence-package", status=404)
        exported = await self.send("GET", path)
        package = self.root / "case.zip"
        package.write_bytes(exported.content)
        await self.send("DELETE", analysis["evidence_base"] + "/result", status=204)
        await self.send("GET", path, status=410)
        self.assertEqual(verify_evidence_package(package, exported.headers["x-evidence-sha256"])["case"]["id"], case["id"])
