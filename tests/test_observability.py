import asyncio
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
import time
import unittest

from fastapi import FastAPI, Request
from fastapi.responses import Response
import httpx

from src.analysis_jobs import AnalysisJobManager, JobError
from src.observability import RequestObservability


class RequestObservabilityTests(unittest.IsolatedAsyncioTestCase):
    async def test_correlates_requests_without_logging_capture_or_session_data(self):
        app = FastAPI()
        observation = RequestObservability()
        app.middleware("http")(observation.observe)

        @app.get("/jobs/{job_id}")
        async def job(job_id: str, request: Request):
            return Response(request.state.request_id, headers={"X-Request-ID": job_id})

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            with self.assertLogs("uvicorn.error.netra.requests", level="INFO") as logs:
                responses = await asyncio.gather(*(
                    client.get(
                        f"/jobs/private-job-{index}",
                        params={"filename": "private-capture.csv"},
                        headers={"X-Request-ID": "inbound-id", "Authorization": "Bearer secret-session"},
                    )
                    for index in range(3)
                ))
                missing = await client.request("CUSTOMMETHOD", "/other-private-path")

        request_ids = {response.headers["x-request-id"] for response in [*responses, missing]}
        self.assertEqual(len(request_ids), 4)
        for request_id in request_ids:
            self.assertRegex(request_id, r"^[0-9a-f]{32}$")
        for response in responses:
            self.assertEqual(response.text, response.headers["x-request-id"])

        entries = [json.loads(record.getMessage()) for record in logs.records]
        self.assertEqual({entry["request_id"] for entry in entries}, request_ids)
        self.assertEqual({entry["route"] for entry in entries}, {"/jobs/{job_id}", "unmatched"})
        self.assertEqual({entry["method"] for entry in entries}, {"GET", "OTHER"})
        self.assertEqual({entry["status"] for entry in entries}, {200, 404})
        self.assertTrue(all(entry["duration_ms"] >= 0 for entry in entries))

        metrics = observation.prometheus(None, detector_ready=False)
        matched = '{method="GET",route="/jobs/{job_id}",status="200"}'
        unmatched = '{method="OTHER",route="unmatched",status="404"}'
        self.assertIn(f"netra_http_requests_total{matched} 3\n", metrics)
        self.assertIn(f"netra_http_request_duration_seconds_count{matched} 3\n", metrics)
        self.assertIn(f"netra_http_requests_total{unmatched} 1\n", metrics)
        for sensitive_value in (
            "private-job", "private-capture.csv", "inbound-id", "secret-session",
            "other-private-path", "CUSTOMMETHOD",
        ):
            self.assertNotIn(sensitive_value, metrics + "\n".join(logs.output))

    async def test_unhandled_error_is_counted_without_its_details(self):
        app = FastAPI()
        observation = RequestObservability()
        app.middleware("http")(observation.observe)

        @app.get("/error")
        async def error():
            raise RuntimeError("sensitive exception details")

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, raise_app_exceptions=False), base_url="http://test"
        ) as client:
            with self.assertLogs("uvicorn.error.netra.requests", level="INFO") as logs:
                response = await client.get("/error")

        self.assertEqual(response.status_code, 500)
        entry = json.loads(logs.records[0].getMessage())
        self.assertEqual(entry["route"], "/error")
        self.assertEqual(entry["status"], 500)
        self.assertNotIn("sensitive exception details", logs.output[0])
        self.assertIn(
            'netra_http_requests_total{method="GET",route="/error",status="500"} 1\n',
            observation.prometheus(None, detector_ready=False),
        )


class JobObservabilityTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "POSIX advisory locks are required")
    def test_worker_startup_removes_stale_spools_even_when_the_pid_is_reused(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            stale = root / f"worker-{os.getpid()}-locked.stale"
            stale.mkdir()
            (stale / "old-capture").write_bytes(b"private fixture data")
            manager = AnalysisJobManager(root, lambda *_args: {})
            try:
                self.assertFalse(stale.exists())
                token = manager.issue_session()
                _, active_upload = manager.reserve(token, "active-capture.csv")
                active_upload.write_bytes(b"active fixture data")

                second_manager = AnalysisJobManager(root, lambda *_args: {})
                try:
                    self.assertEqual(active_upload.read_bytes(), b"active fixture data")
                finally:
                    second_manager.close()
            finally:
                manager.close()

    def test_queue_and_outcomes_across_cancellation_failure_and_expiry(self):
        started = Event()
        release = Event()
        now = 1_700_000_000.0

        def process(upload, filename, job_id, directory, checkpoint):
            if filename == "failure.csv":
                raise RuntimeError(f"The fixture fails with sensitive capture path {upload}")
            started.set()
            if not release.wait(timeout=5):
                raise RuntimeError("The fixture worker did not receive its release signal.")
            for suffix in (".csv", ".sqlite3"):
                (directory / f"{job_id}{suffix}").write_bytes(b"fixture")
            return {"filename": filename}

        def wait_for_state(job_id, state):
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if manager.get(token, job_id)["state"] == state:
                    return
                time.sleep(0.01)
            self.fail(f"Job did not enter {state} state.")

        with TemporaryDirectory() as directory:
            manager = AnalysisJobManager(Path(directory), process, max_pending=1, clock=lambda: now, result_ttl=1)
            try:
                token = manager.issue_session()
                first, path = manager.reserve(token, "private-capture.csv")
                self.assertEqual(manager.observability_snapshot()["uploading"], 1)
                path.write_bytes(b"capture")
                manager.enqueue(token, first)
                self.assertTrue(started.wait(timeout=5))

                second, path = manager.reserve(token, "queued-capture.csv")
                path.write_bytes(b"capture")
                manager.enqueue(token, second)
                snapshot = manager.observability_snapshot()
                self.assertEqual((snapshot["running"], snapshot["queued"], snapshot["capacity"]), (1, 1, 2))
                self.assertTrue(snapshot["available"])
                self.assertFalse(snapshot["accepting_jobs"])

                manager.cancel(token, second)
                manager.cancel(token, second)
                release.set()
                wait_for_state(first, "completed")

                third, path = manager.reserve(token, "failure.csv")
                path.write_bytes(b"capture")
                with self.assertLogs("src.analysis_jobs", level="ERROR") as logs:
                    manager.enqueue(token, third)
                    wait_for_state(third, "failed")
                self.assertEqual(len(logs.records), 1)
                self.assertIsNone(logs.records[0].exc_info)
                self.assertNotIn(third, logs.output[0])

                now += 2
                with self.assertRaises(JobError) as expired:
                    manager.get(token, first)
                self.assertEqual(expired.exception.status_code, 404)
                snapshot = manager.observability_snapshot()
                self.assertTrue(snapshot["accepting_jobs"])
                self.assertEqual(snapshot["duration_seconds_count"], 2)
                self.assertGreater(snapshot["duration_seconds_sum"], 0)

                metrics = RequestObservability().prometheus(snapshot, detector_ready=True)
                self.assertIn("netra_detector_ready 1\n", metrics)
                self.assertIn("netra_analysis_capacity 2\n", metrics)
                self.assertIn('netra_analysis_queue_delay_seconds_bucket{le="+Inf"} 2\n', metrics)
                self.assertIn("netra_analysis_queue_delay_seconds_count 2\n", metrics)
                for state in ("completed", "failed", "canceled"):
                    self.assertIn(f'netra_analysis_outcomes_total{{state="{state}"}} 1\n', metrics)
                for sensitive_value in (token, first, second, third, "private-capture.csv"):
                    self.assertNotIn(sensitive_value, metrics)
            finally:
                release.set()
                manager.close()
            self.assertFalse(manager.observability_snapshot()["available"])
