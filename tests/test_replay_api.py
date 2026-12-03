import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

import httpx
import pandas as pd

import api
from src.analysis_jobs import AnalysisJobManager
from tests.capture_test_support import analyze_capture, issue_job_session


CAPTURE = (
    "feature_a,Flow ID,Source IP,Destination IP,Destination Port,Timestamp\n"
    "1,late-flag,192.0.2.5,198.51.100.6,443,2020-01-01T00:03:12Z\n"
    "2,tie-first,192.0.2.1,198.51.100.9,443,2020-01-01T00:00:10.125Z\n"
    "3,untimed,192.0.2.1,198.51.100.9,443,\n"
    "4,early,192.0.2.1,198.51.100.9,443,2020-01-01T00:00:01.125Z\n"
    "5,tie-second,192.0.2.1,198.51.100.9,443,2019-12-31T19:00:10.125-05:00\n"
    "6,late-start,192.0.2.6,198.51.100.6,443,2020-01-01T00:03:00Z\n"
).encode()


class ReplayDetector:
    feature_columns = ["feature_a"]
    source_burst_threshold = 1

    def __init__(self):
        self.calls = 0

    def predict(self, frame):
        self.calls += 1
        marker = frame["feature_a"]
        return pd.DataFrame({
            "flow_identifier": frame["Flow ID"],
            "predicted_class": marker.isin([1, 2, 3]).map({True: "DDoS", False: "BENIGN"}),
            "is_source_burst_alert": marker.isin([2, 4, 5]),
        })


class ReplayApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.detector = ReplayDetector()
        self.manager = AnalysisJobManager(Path(directory.name) / "jobs", api._process_analysis_job)
        for name, value in {
            "capture_comparison": None,
            "detector": self.detector,
            "job_manager": self.manager,
        }.items():
            override = patch.object(api, name, value)
            override.start()
            self.addCleanup(override.stop)
        self.addCleanup(self.manager.close)
        self.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=api.app), base_url="http://test"
        )
        self.addAsyncCleanup(self.client.aclose)
        self.headers = await issue_job_session(self, self.client)

    async def _upload(self, contents=CAPTURE):
        result = await analyze_capture(self, self.client, self.headers, contents, filename="replay.csv")
        return result["evidence_base"], result

    async def _read(self, path, **kwargs):
        response = await self.client.get(path, headers=self.headers, **kwargs)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    async def test_sparse_capture_seeks_and_replays_recorded_evidence(self):
        base, analysis = await self._upload()
        root = f"{base}/replay"
        replay = await self._read(root, params={"buckets": 2})
        summary = analysis["evidence_summary"]["replay"]
        self.assertEqual({key: replay[key] for key in summary}, summary)
        self.assertEqual(replay["schema_version"], 1)
        self.assertEqual(replay["version"], "netra-capture-replay-v1")
        self.assertEqual(replay["total_windows"], 2)
        self.assertEqual(replay["timed_flows"], 5)
        self.assertEqual(replay["untimed_flows"], 1)
        self.assertEqual(replay["first_window_start"], "2020-01-01T00:00:00+00:00")
        self.assertEqual(replay["last_window_start"], "2020-01-01T00:03:00+00:00")
        self.assertEqual(replay["overview"], [
            {
                "first_index": 0, "last_index": 0,
                "start": "2020-01-01T00:00:00+00:00", "end": "2020-01-01T00:01:00+00:00",
                "flow_count": 3, "flagged_flow_count": 3,
            },
            {
                "first_index": 1, "last_index": 1,
                "start": "2020-01-01T00:03:00+00:00", "end": "2020-01-01T00:04:00+00:00",
                "flow_count": 2, "flagged_flow_count": 1,
            },
        ])

        late = await self._read(f"{root}/windows/1")
        early = await self._read(f"{root}/windows/0")
        self.assertEqual([row["flow_number"] for row in early["flows"]["rows"]], [4, 2, 5])
        self.assertEqual([row["flow_number"] for row in late["flows"]["rows"]], [6, 1])
        self.assertEqual(early["window"], {
            "index": 0, "start": "2020-01-01T00:00:00+00:00", "end": "2020-01-01T00:01:00+00:00",
            "flow_count": 3, "flagged_flow_count": 3, "event_count": 1, "incident_count": 1,
        })
        self.assertEqual(late["window"]["event_count"], 0)
        self.assertEqual(late["window"]["incident_count"], 1)
        self.assertEqual(late["events"]["events"], [])
        self.assertEqual(early["incidents"]["incidents"][0]["kind"], "behavioral")
        self.assertEqual(late["incidents"]["incidents"][0]["kind"], "model_window")
        self.assertEqual(early["events"]["events"], (await self._read(f"{base}/events"))["events"])
        self.assertEqual((await self._read(f"{base}/incidents"))["total"], 3)

        page = await self._read(f"{root}/windows/0", params={
            "flow_limit": 1, "flow_offset": 1,
            "event_limit": 1, "event_offset": 1,
            "incident_limit": 1, "incident_offset": 1,
        })
        self.assertEqual(page["window"], early["window"])
        self.assertEqual([row["flow_number"] for row in page["flows"]["rows"]], [2])
        self.assertEqual(page["flows"]["total"], 3)
        self.assertEqual(page["events"], {"events": [], "total": 1, "limit": 1, "offset": 1})
        self.assertEqual(page["incidents"], {"incidents": [], "total": 1, "limit": 1, "offset": 1})

        self.assertEqual(await self._read(f"{root}/windows/1"), late)
        self.assertEqual(await self._read(f"{root}/windows/0"), early)
        self.assertEqual(self.detector.calls, 1)

    async def test_flow_position_follows_replay_order_and_distinguishes_unavailable_time(self):
        base, _ = await self._upload()
        root = f"{base}/replay"
        for index, ordered in enumerate(([4, 2, 5], [6, 1])):
            for offset, flow_number in enumerate(ordered):
                with self.subTest(flow_number=flow_number):
                    position = await self._read(f"{root}/position", params={"flow_number": flow_number})
                    window = await self._read(f"{root}/windows/{index}", params={
                        "flow_limit": 1, "flow_offset": offset,
                    })
                    self.assertEqual(position, {
                        "flow_number": flow_number,
                        "window_index": index,
                        "flow_offset": offset,
                        "start": window["window"]["start"],
                    })
                    self.assertEqual(window["flows"]["rows"][0]["flow_number"], flow_number)

        untimed = await self._read(f"{root}/position", params={"flow_number": 3})
        self.assertEqual(untimed, {
            "flow_number": 3, "window_index": None, "flow_offset": None, "start": None,
        })
        missing = await self.client.get(f"{root}/position", params={"flow_number": 7}, headers=self.headers)
        self.assertEqual(missing.status_code, 404, missing.text)
        self.assertEqual(self.detector.calls, 1)

    async def test_managed_replay_is_private_and_feedback_does_not_change_history(self):
        other = await issue_job_session(self, self.client)
        base, _ = await self._upload()
        replay_path = f"{base}/replay"
        window_path = f"{replay_path}/windows/0"
        position_path = f"{replay_path}/position?flow_number=2"
        for path in (replay_path, window_path, position_path):
            with self.subTest(path=path):
                self.assertEqual((await self.client.get(path)).status_code, 401)
                self.assertEqual((await self.client.get(path, headers=other)).status_code, 404)
                response = await self.client.get(path, headers=self.headers)
                self.assertEqual(response.status_code, 200, response.text)
                self.assertEqual(response.headers["cache-control"], "no-store")

        before = await self._read(window_path)
        incident_id = before["incidents"]["incidents"][0]["incident_id"]
        detail_path = f"{base}/incidents/{incident_id}"
        feedback = await self.client.post(f"{detail_path}/feedback", headers=self.headers, json={
            "disposition": "confirmed", "note": "Reviewed original flow evidence", "submission_id": str(uuid4()),
        })
        self.assertEqual(feedback.status_code, 200, feedback.text)
        detail = await self._read(detail_path)
        self.assertEqual(detail["review_status"], "confirmed")
        self.assertEqual(detail["review_total"], 1)
        await self._read(f"{replay_path}/windows/1")
        self.assertEqual(await self._read(window_path), before)
        self.assertEqual(self.detector.calls, 1)

    async def test_replay_validates_window_and_page_requests(self):
        base, _ = await self._upload()
        root = f"{base}/replay"
        for path, params in (
            (root, {"buckets": 0}),
            (f"{root}/windows/-1", {}),
            (f"{root}/windows/not-a-window", {}),
            (f"{root}/windows/0", {"flow_limit": 0}),
            (f"{root}/windows/0", {"event_limit": 0}),
            (f"{root}/windows/0", {"incident_offset": -1}),
            (f"{root}/position", {}),
            (f"{root}/position", {"flow_number": 0}),
            (f"{root}/position", {"flow_number": 2_147_483_648}),
        ):
            with self.subTest(path=path, params=params):
                response = await self.client.get(path, params=params, headers=self.headers)
                self.assertEqual(response.status_code, 422, response.text)
        missing = await self.client.get(f"{root}/windows/2", headers=self.headers)
        self.assertEqual(missing.status_code, 404, missing.text)

    async def test_old_evidence_without_replay_index_requires_reanalysis(self):
        base, analysis = await self._upload()
        token = self.headers["Authorization"].removeprefix("Bearer ")
        with self.manager.result_file(token, analysis["job_id"], ".sqlite3") as path:
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("DROP TABLE replay_members")
                db.execute("DROP TABLE replay_windows")
        for path in ("replay", "replay/windows/0", "replay/position?flow_number=2"):
            with self.subTest(path=path):
                response = await self.client.get(f"{base}/{path}", headers=self.headers)
                self.assertEqual(response.status_code, 409, response.text)

    async def test_entirely_untimed_capture_has_no_replay_windows(self):
        base, analysis = await self._upload(
            b"feature_a,Flow ID,Timestamp\n1,untimed,not-recorded\n"
        )
        replay = await self._read(f"{base}/replay")
        self.assertEqual(replay["total_windows"], 0)
        self.assertEqual(replay["timed_flows"], 0)
        self.assertEqual(replay["untimed_flows"], 1)
        self.assertIsNone(replay["first_window_start"])
        self.assertIsNone(replay["last_window_start"])
        self.assertEqual(replay["overview"], [])
        self.assertEqual(analysis["total_flows"], 1)
        self.assertEqual((await self._read(f"{base}/flows"))["rows"][0]["flow_identifier"], "untimed")
        response = await self.client.get(f"{base}/replay/windows/0", headers=self.headers)
        self.assertEqual(response.status_code, 404, response.text)
