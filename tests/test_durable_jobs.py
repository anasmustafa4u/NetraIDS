import hashlib
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

import httpx
import pandas as pd

import api
from src.analysis_jobs import AnalysisJobManager, JobError
from tests.capture_test_support import issue_job_session, wait_for_job


CAPTURE = b"feature_a,Timestamp\n1,2025-01-01T00:00:00Z\n2,2025-01-01T00:01:00Z\n"


class DurableEvidenceDetector:
    feature_columns = ["feature_a"]

    def predict(self, frame):
        return pd.DataFrame({"predicted_class": ["BENIGN"] * len(frame)}, index=frame.index)


@unittest.skipUnless(os.name == "posix", "Durable analysis storage needs POSIX file locking.")
class DurableJobTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.now = 1_800_000_000.0
        for name, value in {"detector": DurableEvidenceDetector(), "capture_comparison": None, "job_manager": None}.items():
            override = patch.object(api, name, value)
            override.start()
            self.addCleanup(override.stop)
        self.open_manager()
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=api.app), base_url="http://test")
        self.addAsyncCleanup(self.client.aclose)
        self.owner = await issue_job_session(self, self.client)
        self.token = self.owner["Authorization"].removeprefix("Bearer ")

    def open_manager(self):
        self.manager = AnalysisJobManager(
            self.root, api._process_analysis_job, durable=True, clock=lambda: self.now,
        )
        api.job_manager = self.manager
        self.addCleanup(self.manager.close)

    def restart(self):
        self.manager.close()
        self.open_manager()

    async def submit(self, submission_id=None):
        params = {"filename": "durable.csv"}
        if submission_id is not None:
            params["submission_id"] = submission_id
        response = await self.client.post("/jobs", params=params, headers=self.owner, content=CAPTURE)
        self.assertEqual(response.status_code, 202, response.text)
        return await wait_for_job(self, self.client, self.owner, response.json()["id"])

    async def test_same_session_can_list_and_read_committed_results_after_restart(self):
        previous = await self.submit()
        path = "/jobs/" + previous["id"]
        before = await self.client.get(path + "/download", headers=self.owner)
        self.assertEqual(before.status_code, 200, before.text)
        self.restart()

        restored = await self.client.get(path, headers=self.owner)
        self.assertEqual(restored.json(), previous)
        listing = await self.client.get("/jobs", headers=self.owner)
        self.assertEqual(listing.status_code, 200, listing.text)
        self.assertEqual(listing.headers["cache-control"], "no-store")
        self.assertTrue(listing.json()["durable"])
        self.assertEqual([row["id"] for row in listing.json()["jobs"]], [previous["id"]])
        self.assertNotIn("result", listing.json()["jobs"][0])
        download = await self.client.get(path + "/download", headers=self.owner)
        self.assertEqual(download.content, before.content)
        replay = await self.client.get(path + "/replay/windows/1", headers=self.owner)
        self.assertEqual(replay.status_code, 200, replay.text)
        self.assertEqual([row["flow_number"] for row in replay.json()["flows"]["rows"]], [2])

    async def test_interrupted_upload_restarts_whole_file_with_same_job_and_stays_private(self):
        submission = str(uuid4())
        job_id, draft, _ = self.manager.reserve_submission(self.token, "durable.csv", submission, source="upload")
        draft.write_bytes(CAPTURE[:19])
        self.manager.record_upload(self.token, job_id, 19)
        self.restart()

        submission_path = "/jobs/submissions/" + submission
        job_path = "/jobs/" + job_id
        recovered = await self.client.get(submission_path, headers=self.owner)
        self.assertEqual(recovered.status_code, 200, recovered.text)
        self.assertEqual((recovered.json()["state"], recovered.json()["upload_bytes_received"]), ("interrupted", 19))
        self.assertFalse(recovered.json()["upload_committed"])
        self.assertFalse(draft.exists())

        stranger = await issue_job_session(self, self.client)
        visible = await self.client.get("/jobs", headers=stranger)
        self.assertEqual(visible.json()["jobs"], [])
        for path in (submission_path, job_path, job_path + "/download", job_path + "/replay"):
            denied = await self.client.get(path, headers=stranger)
            self.assertEqual(denied.status_code, 404, denied.text)

        completed = await self.submit(submission)
        self.assertEqual(completed["id"], job_id)
        self.assertEqual(completed["result"]["analysis_manifest"]["capture"]["sha256"], hashlib.sha256(CAPTURE).hexdigest())

    def test_retried_packet_conversion_isolated_from_previous_attempt(self):
        work = self.root / "capture"
        work.mkdir()
        raw = work / "committed-upload"
        raw.write_bytes(b"recorded packet fixture")
        attempts = []

        def convert(_input_path, output_path, _checkpoint):
            attempts.append(output_path)
            if len(attempts) == 1:
                output_path.write_bytes(b"partial conversion")
                raise JobError(503, "Converter interrupted.")
            with self.assertRaises(FileNotFoundError):
                attempts[0].write_bytes(b"stale conversion")
            output_path.write_bytes(CAPTURE)

        with patch.object(api, "_convert_job_capture", side_effect=convert):
            arguments = (raw, "capture.pcap", str(uuid4()), work, lambda _stage: None)
            with self.assertRaises(JobError):
                api._process_analysis_job(*arguments)
            result = api._process_analysis_job(*arguments)

        self.assertNotEqual(*attempts)
        self.assertFalse(any(path.parent.exists() for path in attempts))
        self.assertEqual(result["analysis_manifest"]["capture"]["total_flows"], 2)

    async def test_expiration_and_deletion_deny_new_reads_and_keep_existing_lease(self):
        for action in ("expire", "delete"):
            with self.subTest(action=action):
                completed = await self.submit()
                job_id = completed["id"]
                path = "/jobs/" + job_id
                with self.manager.result_file(self.token, job_id, ".csv") as lease:
                    original = lease.read_bytes()
                    if action == "expire":
                        changed = await self.client.patch(path + "/retention", json={"seconds": 60}, headers=self.owner)
                        self.assertEqual(changed.status_code, 200, changed.text)
                        self.assertEqual(changed.json()["retention_seconds"], 60)
                        self.now += 61
                    else:
                        deleted = await self.client.delete(path + "/result", headers=self.owner)
                        self.assertEqual(deleted.status_code, 204, deleted.text)
                    for suffix in ("", "/download", "/replay"):
                        missing = await self.client.get(path + suffix, headers=self.owner)
                        self.assertEqual(missing.status_code, 404, missing.text)
                    self.assertEqual(lease.read_bytes(), original)
                self.assertFalse(lease.parent.exists())
                self.restart()
                listing = await self.client.get("/jobs", headers=self.owner)
                self.assertEqual(listing.json()["jobs"], [])
