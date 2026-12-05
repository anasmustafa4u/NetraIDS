import asyncio
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

import httpx

import api
from src.analysis_job_store import CASEBOOK_FILENAME
from src.analysis_jobs import AnalysisJobManager
from src.casebook import Casebook
from src.evidence_package import DIGEST_HEADER
from src.evidence_query_index import FLOW_DIMENSIONS, QUERY_STATS, WINDOW_INCIDENTS, migrate_query_index
from tests.capture_test_support import analyze_capture, issue_job_session
from tests.test_replay_api import CAPTURE, ReplayDetector


@unittest.skipUnless(os.name == "posix", "Casebook uses durable analysis storage.")
class CasebookApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.durable_directory = self.root / "jobs" / "durable-v1"
        self.now = 1_800_000_000.0
        for name, value in {
            "detector": ReplayDetector(),
            "capture_comparison": None,
            "job_manager": None,
            "casebook": None,
        }.items():
            override = patch.object(api, name, value)
            override.start()
            self.addCleanup(override.stop)
        self.open_storage()
        self.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=api.app), base_url="http://test",
        )
        self.addAsyncCleanup(self.client.aclose)
        self.owner = await issue_job_session(self, self.client)

    def open_storage(self):
        manager = AnalysisJobManager(
            self.root / "jobs", api._process_analysis_job, durable=True, clock=lambda: self.now,
        )
        self.addCleanup(manager.close)
        api.job_manager = manager
        api.casebook = Casebook(self.durable_directory / CASEBOOK_FILENAME, clock=lambda: self.now)

    def restart(self):
        api.job_manager.close()
        self.open_storage()

    async def send(self, method, path, headers, status=200, *, body=None):
        response = await self.client.request(method, path, headers=headers, json=body)
        self.assertEqual(response.status_code, status, response.text)
        if status == 204:
            self.assertEqual(response.content, b"")
            return
        return response.json()

    async def capture(self):
        result = await analyze_capture(self, self.client, self.owner, CAPTURE, filename="case-capture.csv")
        window = await self.send("GET", result["evidence_base"] + "/replay/windows/0", self.owner)
        incident_id = window["incidents"]["incidents"][0]["incident_id"]
        return result["job_id"], {"flows": [2], "incidents": [incident_id], "windows": [0]}

    async def create_case(self, job_id, pins):
        return await self.send("POST", "/cases", self.owner, 201, body={
            "job_id": job_id,
            "title": "Investigate a recorded outbound connection",
            "explanation": "Review the source and destination in the recorded evidence.",
            "decision": "open",
            "pins": pins,
            "reason": "Preserve the findings for review.",
        })

    async def invite(self, path, reviewer, label="Peer analyst"):
        invitation = await self.send("POST", path + "/invites", self.owner, 201, body={"label": label})
        case = await self.send("POST", "/cases/invitations/accept", reviewer, body={"token": invitation["token"]})
        self.assertEqual(case["role"], "reviewer")
        return invitation, case

    @staticmethod
    def edit(case, reason, **changes):
        return {
            "title": case["title"],
            "explanation": case["explanation"],
            "decision": case["decision"],
            "pins": case["pins"],
            "expected_revision": case["revision"],
            "reason": reason,
            **changes,
        }

    async def test_case_and_exact_pinned_evidence_reopen_after_restart(self):
        job_id, pins = await self.capture()
        case = await self.create_case(job_id, {**pins, "flows": [2, 2]})
        path = f"/cases/{case['id']}"
        source = f"/jobs/{job_id}"

        self.assertEqual(case["pins"], pins)
        self.assertEqual(case["role"], "owner")
        self.assertEqual(case["revision"], 1)
        flow = (await self.send("GET", source + "/flows?flow_number=2", self.owner))["rows"][0]
        window = (await self.send("GET", source + "/replay/windows/0", self.owner))["window"]
        incident_ref = pins["incidents"][0]
        incident = await self.send("GET", f"{source}/incidents/{incident_ref}", self.owner)
        expected = {
            "flows": flow,
            "incidents": {
                key: value for key, value in incident.items()
                if key not in {"reviews", "latest_review"} and not key.startswith("review_")
            },
            "windows": window,
        }
        reviewer = await issue_job_session(self, self.client)
        _, reviewer_case = await self.invite(path, reviewer)
        self.restart()

        self.assertEqual(await self.send("GET", path, self.owner), case)
        self.assertEqual(await self.send("GET", path, reviewer), reviewer_case)
        self.assertEqual((await self.send("GET", "/cases", self.owner))["cases"], [case])
        for kind, refs in pins.items():
            with self.subTest(kind=kind):
                ref = refs[0]
                response = await self.client.get(f"{path}/evidence/{kind}/{ref}", headers=reviewer)
                self.assertEqual(response.status_code, 200, response.text)
                self.assertEqual(response.headers["cache-control"], "no-store")
                self.assertEqual(response.json(), {"kind": kind, "ref": ref, "evidence": expected[kind]})
        history = (await self.send("GET", path + "/history", self.owner))["revisions"]
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["reason"], "Preserve the findings for review.")
        self.assertEqual(history[0]["pins"], pins)

    async def test_legacy_index_migration_preserves_pages_pins_and_case_package(self):
        job_id, pins = await self.capture()
        token = self.owner["Authorization"].removeprefix("Bearer ")
        database = api.job_manager.result_path(token, job_id, ".sqlite3")
        with closing(sqlite3.connect(database)) as db, db:
            for table in (FLOW_DIMENSIONS, QUERY_STATS, WINDOW_INCIDENTS):
                db.execute(f"DROP TABLE {table}")

        case = await self.create_case(job_id, pins)
        case_path = f"/cases/{case['id']}"
        base = f"/jobs/{job_id}"
        query = ("/flows?paging=cursor&sort=event_time&source_ip=192.0.2.1"
                 "&start=2020-01-01T00:00:00Z&end=2020-01-01T00:01:00Z&limit=1")
        paths = [
            base + "/flows?limit=2&offset=1",
            base + query,
            base + "/replay?buckets=1",
            base + "/replay/windows/0",
            base + "/replay/windows/0/topology",
            *(f"{case_path}/evidence/{kind}/{refs[0]}" for kind, refs in pins.items()),
            f"{case_path}/revisions/1/evidence-package",
        ]
        before = [await self.client.get(path, headers=self.owner) for path in paths]
        self.assertTrue(all(response.status_code == 200 for response in before))
        cursor = before[1].json()["next_cursor"]
        self.assertTrue(cursor)
        continuation = base + query + "&cursor=" + cursor
        second = await self.send("GET", continuation, self.owner)

        api.job_manager.close()
        self.assertTrue(migrate_query_index(database))
        self.assertFalse(migrate_query_index(database))
        self.open_storage()
        for path, expected in zip(paths, before, strict=True):
            with self.subTest(path=path):
                response = await self.client.get(path, headers=self.owner)
                self.assertEqual(response.status_code, 200, response.text if response.status_code != 200 else "")
                self.assertEqual(response.content, expected.content)
                self.assertEqual(response.headers.get(DIGEST_HEADER), expected.headers.get(DIGEST_HEADER))
        self.assertEqual(await self.send("GET", continuation, self.owner), second)

    async def test_simultaneous_edits_preserve_the_current_revision_and_change_reasons(self):
        job_id, pins = await self.capture()
        case = await self.create_case(job_id, pins)
        path = f"/cases/{case['id']}"
        reviewer = await issue_job_session(self, self.client)
        _, shared = await self.invite(path, reviewer)
        edits = [
            (self.owner, "Case owner", self.edit(case, "Open a review", decision="investigating")),
            (reviewer, "Peer analyst", self.edit(shared, "Record a second opinion", explanation="Inspect both endpoints.")),
        ]
        responses = await asyncio.gather(*[
            self.client.patch(path, headers=headers, json=body) for headers, _, body in edits
        ])
        self.assertEqual(sorted(response.status_code for response in responses), [200, 409])
        winner = next(index for index, response in enumerate(responses) if response.status_code == 200)
        published = responses[winner].json()
        detail = responses[1 - winner].json()["detail"]
        self.assertTrue(detail["message"])
        self.assertEqual(
            {key: value for key, value in detail["current"].items() if key != "role"},
            {key: value for key, value in published.items() if key != "role"},
        )
        self.assertEqual(published["revision"], 2)
        self.assertEqual(published["pins"], pins)
        self.assertEqual(published["explanation"], edits[winner][2]["explanation"])
        self.assertEqual(published["decision"], edits[winner][2]["decision"])

        headers, actor, _ = edits[1 - winner]
        final = await self.send("PATCH", path, headers, body=self.edit(
            detail["current"], "Resolve the overlapping review", decision="resolved",
        ))
        self.assertEqual(final["revision"], 3)
        self.restart()
        history = (await self.send("GET", path + "/history", self.owner))["revisions"]
        self.assertEqual([row["revision"] for row in history], [3, 2, 1])
        self.assertEqual([row["actor"] for row in history], [actor, edits[winner][1], "Case owner"])
        self.assertEqual([row["reason"] for row in history], [
            "Resolve the overlapping review", edits[winner][2]["reason"], "Preserve the findings for review.",
        ])
        self.assertEqual([row["decision"] for row in history], ["resolved", published["decision"], "open"])
        self.assertTrue(all(row["changed_at"] for row in history))
        self.assertTrue(all(row["pins"] == pins for row in history))

    async def test_reviewer_can_only_read_case_pins_and_revocation_survives_restart(self):
        job_id, pins = await self.capture()
        case = await self.create_case(job_id, pins)
        path = f"/cases/{case['id']}"
        source = f"/jobs/{job_id}"
        incident_id = pins["incidents"][0]
        note = "Private observation from the source capture."
        await self.send(
            "POST", f"{source}/incidents/{incident_id}/feedback", self.owner,
            body={"disposition": "needs_review", "note": note, "submission_id": str(uuid4())},
        )
        reviewer = await issue_job_session(self, self.client)
        stranger = await issue_job_session(self, self.client)
        self.assertEqual((await self.send("GET", "/cases", stranger))["cases"], [])
        for headers, status in (({}, 401), (stranger, 404), (reviewer, 404)):
            for suffix in ("", "/history", "/members", "/evidence/flows/2"):
                await self.send("GET", path + suffix, headers, status)

        invitation, shared = await self.invite(path, reviewer)
        await self.send("POST", "/cases/invitations/accept", stranger, 404, body={"token": invitation["token"]})
        await self.send("PATCH", path, reviewer, 403, body=self.edit(
            shared, "Try to expand the evidence scope", pins={**pins, "flows": [2, 4]},
        ))
        await self.send("GET", path + "/evidence/flows/4", reviewer, 404)
        await self.send("GET", path + "/evidence/windows/1", reviewer, 404)
        incidents = (await self.send("GET", source + "/incidents", self.owner))["incidents"]
        unpinned = next(item["incident_id"] for item in incidents if item["incident_id"] != incident_id)
        await self.send("GET", f"{path}/evidence/incidents/{unpinned}", reviewer, 404)
        for suffix in ("", "/flows", "/download", "/incidents", "/replay", "/replay/windows/0"):
            await self.send("GET", source + suffix, reviewer, 404)

        incident = (await self.send("GET", f"{path}/evidence/incidents/{incident_id}", reviewer))["evidence"]
        private = await self.send("GET", f"{source}/incidents/{incident_id}", self.owner)
        self.assertEqual(private["latest_review"]["note"], note)
        self.assertNotIn("reviews", incident)
        self.assertNotIn("latest_review", incident)
        self.assertNotIn("review_status", incident)
        self.assertNotIn(note, str(incident))
        members = (await self.send("GET", path + "/members", self.owner))["members"]
        reviewer_id = next(member["id"] for member in members if member["role"] == "reviewer")
        member_path = path + f"/members/{reviewer_id}"
        await self.send("POST", path + "/invites", reviewer, 403, body={"label": "Another reviewer"})
        await self.send("DELETE", member_path, reviewer, 403)
        await self.send("DELETE", member_path, self.owner, 204)

        self.restart()
        self.assertEqual((await self.send("GET", "/cases", reviewer))["cases"], [])
        for suffix in ("", "/history", "/members", "/evidence/flows/2",
                       f"/evidence/incidents/{incident_id}", "/evidence/windows/0"):
            await self.send("GET", path + suffix, reviewer, 404)
        self.assertEqual((await self.send("GET", path + "/members", self.owner))["members"], [
            member for member in members if member["role"] == "owner"
        ])

    async def test_case_creation_and_pin_changes_require_valid_evidence_from_owned_analysis(self):
        job_id, pins = await self.capture()
        stranger = await issue_job_session(self, self.client)
        content = {"job_id": job_id, "title": "Inspect source capture", "pins": pins, "reason": "Review traffic."}
        await self.send("POST", "/cases", stranger, 404, body=content)
        token = self.owner["Authorization"].removeprefix("Bearer ")
        uploading, _ = api.job_manager.reserve(token, "pending.csv")
        await self.send("POST", "/cases", self.owner, 404, body={**content, "job_id": uploading})
        for kind, ref in (("flows", 99999), ("incidents", "incident-123456"), ("windows", 999)):
            with self.subTest(kind=kind):
                await self.send("POST", "/cases", self.owner, 422, body={
                    **content, "pins": {**pins, kind: [ref]},
                })
        self.assertEqual((await self.send("GET", "/cases", self.owner))["cases"], [])

        case = await self.create_case(job_id, pins)
        path = f"/cases/{case['id']}"
        await self.send("PATCH", path, self.owner, 422, body=self.edit(
            case, "Reference a missing flow", pins={**pins, "flows": [99999]},
        ))
        self.assertEqual(await self.send("GET", path, self.owner), case)
        changed = await self.send("PATCH", path, self.owner, body=self.edit(
            case, "Pin the earlier flow for review", pins={**pins, "flows": [4]},
        ))
        self.assertEqual(changed["pins"]["flows"], [4])
        await self.send("GET", path + "/evidence/flows/2", self.owner, 404)
        pin = await self.send("GET", path + "/evidence/flows/4", self.owner)
        self.assertEqual(pin["evidence"]["flow_number"], 4)

    async def test_case_survives_source_expiry_and_removal_while_evidence_becomes_unavailable(self):
        for action in ("expiry", "deletion"):
            with self.subTest(action=action):
                job_id, pins = await self.capture()
                case = await self.create_case(job_id, pins)
                path = f"/cases/{case['id']}"
                reviewer = await issue_job_session(self, self.client)
                await self.invite(path, reviewer)
                if action == "expiry":
                    await self.send("PATCH", f"/jobs/{job_id}/retention", self.owner, body={"seconds": 60})
                    self.now += 61
                else:
                    await self.send("DELETE", f"/jobs/{job_id}/result", self.owner, 204)
                self.restart()

                self.assertEqual(await self.send("GET", path, self.owner), case)
                self.assertEqual((await self.send("GET", path, reviewer))["pins"], pins)
                for kind, refs in pins.items():
                    await self.send("GET", f"{path}/evidence/{kind}/{refs[0]}", reviewer, 410)
                updated = await self.send("PATCH", path, reviewer, body=self.edit(
                    case, "Document that evidence is no longer retained", decision="dismissed",
                ))
                self.assertEqual(updated["revision"], 2)
                self.assertEqual(updated["pins"], pins)
                revised_pins = {**pins, "flows": []}
                revised = await self.send("PATCH", path, self.owner, body=self.edit(
                    updated, "Remove a pin for unavailable evidence", pins=revised_pins,
                ))
                self.assertEqual(revised["pins"], revised_pins)
                await self.send("PATCH", path, self.owner, 404, body=self.edit(
                    revised, "Add a pin from the missing capture", pins=pins,
                ))
                history = (await self.send("GET", path + "/history", reviewer))["revisions"]
                self.assertEqual([entry["pins"] for entry in history], [revised_pins, pins, pins])

    async def test_missing_signing_key_blocks_restart_with_only_casebook_remaining(self):
        signing_key = self.durable_directory / "session.key"
        self.assertTrue(signing_key.is_file())
        job_id, pins = await self.capture()
        case = await self.create_case(job_id, pins)
        await self.send("DELETE", f"/jobs/{job_id}/result", self.owner, 204)
        self.assertFalse((self.durable_directory / job_id).exists())

        backup = signing_key.rename(self.root / "original-session.key")
        try:
            with self.assertRaisesRegex(RuntimeError, "The durable analysis signing key is missing"):
                self.restart()
            self.assertFalse(signing_key.exists())
        finally:
            backup.rename(signing_key)

        self.restart()
        self.assertEqual(await self.send("GET", f"/cases/{case['id']}", self.owner), case)

    async def test_casebook_requires_durable_capture_history(self):
        with patch.object(api, "casebook", None):
            await self.send("GET", "/cases", self.owner, 503)
