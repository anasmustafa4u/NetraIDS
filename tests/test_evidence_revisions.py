import asyncio
from contextlib import closing
import csv
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

import httpx

import api
from scripts.phase37_fixture import FIXTURE
from src.analysis_jobs import AnalysisJobManager
from src.evidence_revisions import RevisionDataError, verify_revision
from tests.capture_test_support import issue_job_session


def resegment_fixture():
    settings = json.loads(FIXTURE.with_suffix(".json").read_bytes())
    with FIXTURE.with_suffix(".csv").open(newline="") as file:
        reader = csv.DictReader(file)
        fields = reader.fieldnames
        rows = list(reader)
    segments = []
    for include in ((0, 2), (1, 3, 4, 5)):
        output = StringIO(newline="")
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows[index] for index in include)
        segments.append(output.getvalue().encode())
    return settings, segments


def manifest(as_of, segments, *, source_id="tap-demo", parent=None, coverage=()):
    return {
        "submission_id": str(uuid4()), "filename": "recorded.csv", "as_of": as_of,
        "parent_job_id": parent, "coverage": list(coverage),
        "segments": [{"source_id": source_id, "sha256": sha256(data).hexdigest(), "size": len(data)} for data in segments],
    }


class EvidenceRevisionTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.feed = self.root / "feed"
        self.feed.mkdir()
        for name, value in {"job_manager": None, "casebook": None, "FLOW_FEED_DIR": self.feed,
                            "INTEGRATION_TOKEN": "fixture-operator-token"}.items():
            patcher = patch.object(api, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.restart()
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=api.app), base_url="http://test")
        self.addAsyncCleanup(self.client.aclose)
        self.headers = await issue_job_session(self, self.client)
        self.other = await issue_job_session(self, self.client)

    def restart(self):
        if api.job_manager is not None:
            api.job_manager.close()
        manager = AnalysisJobManager(self.root / "jobs", api._process_analysis_job, durable=True, max_workers=2)
        self.addCleanup(manager.close)
        api.job_manager = manager
        api.casebook = api.Casebook(self.root / "jobs/durable-v1/casebook.sqlite3")

    async def send(self, method, path, status=200, *, body=None, content=None, headers=None):
        response = await self.client.request(method, path, json=body, content=content,
                                             headers=self.headers if headers is None else headers)
        self.assertEqual(response.status_code, status, response.text)
        return response.json() if response.headers.get("Content-Type") == "application/json" else response.content

    async def reserve(self, request):
        reply = await self.send("POST", "/jobs/revisions", 202, body=request)
        return f"/jobs/{reply['id']}"

    async def completed(self, base, expected="completed"):
        for _ in range(100):
            status = await self.send("GET", base)
            if status["state"] in {"completed", "failed", "canceled"}:
                self.assertEqual(status["state"], expected, status)
                return status
            await asyncio.sleep(0.02)
        self.fail("Revision did not reach a terminal state.")

    def database(self, base):
        job_id = base.rsplit("/", 1)[1]
        return self.root / "jobs/durable-v1" / job_id / f"{job_id}.sqlite3"

    async def test_segment_retry_and_restart_before_commit(self):
        settings, segments = resegment_fixture()
        request = manifest(settings["complete_capture"], segments)
        base = await self.reserve(request)
        await self.send("POST", base + "/commit", 409)
        await self.send("GET", base + "/flows", 404)
        await self.send("PUT", base + "/segments/0", 404, content=segments[0], headers=self.other)
        await self.send("PUT", base + "/segments/0", 422, content=b"x" * len(segments[0]))
        first = await self.send("PUT", base + "/segments/0", content=segments[0])
        self.assertEqual(first["ingest"]["received_segments"], [0])
        self.restart()
        self.assertEqual(await self.reserve(request), base)
        self.assertEqual((await self.send("GET", base))["upload_bytes_received"], len(segments[0]))
        await self.send("POST", "/jobs/revisions", 409, body={**request, "as_of": "2025-01-01T12:04:01Z"})
        await self.send("PUT", base + "/segments/0", 422, content=b"changed")
        self.assertEqual((await self.send("PUT", base + "/segments/0", content=segments[0]))["ingest"], first["ingest"])
        await self.send("PUT", base + "/segments/1", content=segments[1])
        await self.send("POST", base + "/commit", 202)
        await self.send("POST", base + "/commit", 202)
        status = await self.completed(base)
        self.assertEqual(status["ingest"]["segments_indexed"], 2)
        self.assertEqual(status["result"]["total_flows"], 6)
        self.assertEqual(await self.reserve(request), base)
        self.assertTrue((await self.send("GET", base + "/download")).startswith(b"flow_number,flow_ref"))

    async def test_fixture_revisions_keep_old_case_and_record_late_provenance(self):
        spec, (original, later) = resegment_fixture()
        first = await self.reserve(manifest(spec["as_known_then"], [original], coverage=spec["coverage"][:1]))
        await self.send("PUT", first + "/segments/0", content=original)
        await self.send("POST", first + "/commit", 202)
        root = (await self.completed(first))["result"]
        parent_ref = root["revision"]["snapshot_ref"]
        page = await self.send("GET", first + "/flows?paging=cursor&limit=1")
        self.assertEqual(page["snapshot_ref"], parent_ref)
        self.assertEqual(verify_revision(self.database(first), parent_ref), 2)
        case = await self.send("POST", "/cases", 201, body={
            "job_id": root["job_id"], "title": "Synthetic observation", "reason": "Keep the recorded flow.",
            "pins": {"flows": [1], "windows": [0]},
        })
        case_path = f"/cases/{case['id']}/revisions/1/evidence-package"
        package = await self.send("GET", case_path)

        request = manifest(spec["complete_capture"], [later], parent=root["job_id"], coverage=spec["coverage"][1:])
        await self.send("POST", "/jobs/revisions", 404, body=request, headers=self.other)
        child = await self.reserve(request)
        await self.send("PUT", child + "/segments/0", content=later)
        await self.send("POST", child + "/commit", 202)
        complete = (await self.completed(child))["result"]
        self.assertEqual(complete["revision"]["parent_snapshot_ref"], parent_ref)
        self.assertEqual(complete["revision"]["late_flows"], 1)
        self.assertEqual(verify_revision(self.database(child), complete["revision"]["snapshot_ref"]), 6)
        observation = (await self.send("GET", child + "/flows?q=demo-2"))["rows"][0]
        self.assertEqual(observation["source_id"], "tap-demo")
        self.assertEqual(observation["segment_sha256"], sha256(later).hexdigest())
        self.assertEqual(observation["availability_time"], "2025-01-01T12:02:17Z")
        self.assertTrue(observation["late"])
        self.assertEqual((await self.send("GET", child + "/replay/windows/0"))["revision_context"], {
            "coverage": spec["coverage"][:1], "late_flows_by_source": {"tap-demo": 1},
        })
        self.assertEqual(complete["analysis_manifest"]["evidence_revision"]["coverage"], spec["coverage"])

        self.restart()
        self.assertEqual(await self.send("GET", case_path), package)
        self.assertEqual(await self.send("GET", first + "/flows?paging=cursor&limit=1"), page)
        self.assertEqual(verify_revision(self.database(first), parent_ref), 2)
        with closing(sqlite3.connect(self.database(child))) as db, db:
            db.execute("UPDATE flows SET evidence='{}' WHERE flow_number=3")
        with self.assertRaises(RevisionDataError):
            verify_revision(self.database(child), complete["revision"]["snapshot_ref"])

    async def test_operator_feed_is_scoped_and_bad_rows_never_publish(self):
        spec, (original, later) = resegment_fixture()
        (self.feed / "normalized.csv").write_bytes(original)
        operator = {**self.headers, "X-Netra-Integration-Token": api.INTEGRATION_TOKEN}
        feed = await self.send("GET", "/integrations/feeds", headers=operator)
        base = await self.reserve(manifest(spec["as_known_then"], [original]))
        route = base + "/segments/0/feed/" + feed["snapshots"][0]["id"]
        await self.send("POST", route, 403)
        await self.send("POST", route, headers=operator)
        await self.send("POST", base + "/commit", 202)
        self.assertEqual((await self.completed(base))["result"]["total_flows"], 2)
        invalid = await self.reserve(manifest(spec["as_known_then"], [later]))
        await self.send("PUT", invalid + "/segments/0", content=later)
        await self.send("POST", invalid + "/commit", 202)
        self.assertIn("availability", (await self.completed(invalid, "failed"))["error"])
        await self.send("GET", invalid + "/flows", 404)

    async def test_unpublished_child_holds_parent_bytes_through_restart(self):
        spec, (original, later) = resegment_fixture()
        parent = await self.reserve(manifest(spec["as_known_then"], [original]))
        await self.send("PUT", parent + "/segments/0", content=original)
        await self.send("POST", parent + "/commit", 202)
        before = (await self.completed(parent))["result"]
        child = await self.reserve(manifest(spec["complete_capture"], [later], parent=before["job_id"]))
        await self.send("DELETE", parent + "/result", 204)
        await self.send("GET", parent + "/flows", 404)
        self.restart()
        self.assertTrue(self.database(parent).is_file())
        await self.send("PUT", child + "/segments/0", content=later)
        await self.send("POST", child + "/commit", 202)
        published = (await self.completed(child))["result"]
        self.assertEqual(published["total_flows"], 6)
        self.assertEqual(published["revision"]["parent_snapshot_ref"], before["revision"]["snapshot_ref"])
