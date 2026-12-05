import asyncio
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

import httpx
import pandas as pd

import api
from src.analysis_jobs import AnalysisJobManager
from src.flow_feed import FlowFeedError
from src.siem_delivery import SiemDelivery
from src.siem_export import OCSF_PROFILE


_KEY = {"X-Netra-Integration-Token": "test-integration-key"}
_CSV = (
    "feature_a,Source IP,Destination IP,Destination Port,Timestamp,Flow ID\n"
    "1,192.0.2.10,198.51.100.20,443,2024-01-01T02:03:42Z,private-flow-id\n"
    "2,192.0.2.10,198.51.100.20,443,2024-01-01T02:03:43Z,benign-flow\n"
).encode()


class _Detector:
    feature_columns = ["feature_a"]

    def predict(self, frame):
        return pd.DataFrame({"predicted_class": frame["feature_a"].map({1: "DDoS", 2: "BENIGN"})})


class IntegrationsApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.feed = root / "feed"
        self.outbox = root / "outbox"
        self.feed.mkdir()
        self.outbox.mkdir()
        self.source = self.feed / "private-capture.csv"
        self.source.write_bytes(_CSV)
        manager = AnalysisJobManager(root / "jobs", api._process_analysis_job)
        self.addCleanup(manager.close)
        values = {
            "job_manager": manager, "detector": _Detector(), "FLOW_FEED_DIR": self.feed,
            "SIEM_OUTBOX_DIR": self.outbox, "INTEGRATION_TOKEN": _KEY["X-Netra-Integration-Token"],
            "siem_delivery": None,
        }
        for name, value in values.items():
            setting = patch.object(api, name, value)
            setting.start()
            self.addCleanup(setting.stop)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=api.app), base_url="http://test")
        self.addAsyncCleanup(self.client.aclose)

    async def session(self):
        response = await self.client.post("/jobs/session")
        self.assertEqual(response.status_code, 200, response.text)
        return {"Authorization": f"Bearer {response.json()['token']}"}

    async def snapshots(self):
        response = await self.client.get("/integrations/feeds", headers=_KEY)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        return {snapshot["name"]: snapshot["id"] for snapshot in response.json()["snapshots"]}

    async def submit(self, snapshot_id, owner):
        response = await self.client.post(f"/jobs/feeds/{snapshot_id}", headers={**owner, **_KEY})
        self.assertEqual(response.status_code, 202, response.text)
        return response.json()

    async def complete(self, job_id, owner):
        deadline = asyncio.get_running_loop().time() + 5
        while asyncio.get_running_loop().time() < deadline:
            response = await self.client.get(f"/jobs/{job_id}", headers=owner)
            self.assertEqual(response.status_code, 200, response.text)
            job = response.json()
            if job["state"] == "completed":
                return job["result"]
            self.assertNotIn(job["state"], {"failed", "canceled"}, job)
            await asyncio.sleep(0.01)
        self.fail("Imported analysis did not finish.")

    async def test_feed_requires_operator_key_and_private_job_session(self):
        status = await self.client.get("/integrations/status")
        self.assertEqual(status.json(), {
            "feed_configured": True, "siem_outbox_configured": True, "operator_token_required": True,
        })
        self.assertEqual((await self.client.get("/integrations/feeds")).status_code, 403)
        snapshots = await self.snapshots()
        self.assertEqual(set(snapshots), {self.source.name})
        url = f"/jobs/feeds/{snapshots[self.source.name]}"
        self.assertEqual((await self.client.post(url, headers=_KEY)).status_code, 401)
        self.assertEqual((await self.client.post(url, headers=await self.session())).status_code, 403)
        self.assertEqual((await self.client.post(url, headers={**_KEY, "Authorization": "Bearer bogus"})).status_code, 401)

    async def test_concurrent_byte_identical_feed_imports_reuse_job_per_owner(self):
        alias = self.feed / "same-bytes.csv"
        alias.write_bytes(_CSV)
        snapshots = await self.snapshots()
        owner, other = await self.session(), await self.session()
        first, second = await asyncio.gather(*[self.submit(snapshot, owner) for snapshot in snapshots.values()])
        self.assertEqual(first["id"], second["id"])
        self.assertEqual({first["deduplicated"], second["deduplicated"]}, {False, True})
        imported = await self.complete(first["id"], owner)
        self.assertEqual(imported["total_flows"], 2)
        retry = await self.submit(snapshots[self.source.name], owner)
        self.assertEqual(retry["id"], first["id"])
        self.assertTrue(retry["deduplicated"])
        different_session = await self.submit(snapshots[self.source.name], other)
        self.assertNotEqual(different_session["id"], first["id"])
        await self.complete(different_session["id"], other)
        self.assertEqual(self.source.read_bytes(), _CSV)
        self.assertEqual(alias.read_bytes(), _CSV)

    async def test_failed_feed_copy_allows_a_fresh_retry(self):
        snapshot = (await self.snapshots())[self.source.name]
        owner = await self.session()
        with patch.object(api, "copy_flow_snapshot", side_effect=FlowFeedError(503, "Temporary read failure.")):
            failed = await self.client.post(f"/jobs/feeds/{snapshot}", headers={**owner, **_KEY})
        self.assertEqual(failed.status_code, 503)
        retried = await self.submit(snapshot, owner)
        self.assertFalse(retried["deduplicated"])
        self.assertEqual((await self.complete(retried["id"], owner))["total_flows"], 2)

    async def test_siem_download_and_atomic_outbox_are_redacted_and_private(self):
        snapshot = (await self.snapshots())[self.source.name]
        owner, other = await self.session(), await self.session()
        job = await self.submit(snapshot, owner)
        await self.complete(job["id"], owner)
        base = f"/jobs/{job['id']}"
        url = f"{base}/siem-export"
        self.assertEqual((await self.client.get(url, headers=other)).status_code, 404)
        self.assertEqual((await self.client.post(url, headers=owner)).status_code, 403)
        self.assertEqual((await self.client.post(url, headers={**other, **_KEY})).status_code, 404)
        self.assertFalse(list(self.outbox.iterdir()))

        before = await self.client.get(url, headers=owner)
        self.assertEqual(before.status_code, 200, before.text)
        self.assertEqual(before.headers["Cache-Control"], "no-store")
        record = json.loads(before.content)
        self.assertEqual(record["window_start"], "2024-01-01T02:03:00Z")
        self.assertEqual(record["signals"], {"known": 1})
        self.assertEqual(set(record), {"schema_version", "event_type", "event_id", "kind", "flow_count", "signals", "window_start"})
        for private in (self.source.name, "192.0.2.10", "198.51.100.20", "private-flow-id", "02:03:42"):
            self.assertNotIn(private, before.text)

        incident = (await self.client.get(f"{base}/incidents", headers=owner)).json()["incidents"][0]
        review_url = f"{base}/incidents/{incident['incident_id']}/feedback"
        review = await self.client.post(review_url, headers=owner, json={
            "disposition": "confirmed", "note": "Private analyst note", "submission_id": str(uuid4()),
        })
        self.assertEqual(review.status_code, 200, review.text)
        after = await self.client.get(url, headers=owner)
        self.assertEqual(after.content, before.content)

        published = await self.client.post(url, headers={**owner, **_KEY})
        duplicate = await self.client.post(url, headers={**owner, **_KEY})
        self.assertEqual(published.status_code, 200, published.text)
        self.assertEqual(duplicate.status_code, 200, duplicate.text)
        receipt = published.json()
        self.assertEqual(receipt["status"], "published")
        self.assertEqual(duplicate.json(), {**receipt, "status": "duplicate"})
        self.assertEqual((self.outbox / receipt["filename"]).read_bytes(), before.content)
        self.assertEqual(len(list(self.outbox.iterdir())), 1)

    async def test_ocsf_receipt_survives_restart_and_retries_exact_bytes(self):
        snapshot = (await self.snapshots())[self.source.name]
        owner, other = await self.session(), await self.session()
        job = await self.submit(snapshot, owner)
        await self.complete(job["id"], owner)
        base = f"/jobs/{job['id']}"
        url = f"{base}/siem-export?profile={OCSF_PROFILE}"
        status_url = f"{base}/siem-delivery"
        journal = self.outbox.parent / "delivery.sqlite3"
        destination = "https://collector.example.test/findings"
        header = {**owner, **_KEY}
        delivery = SiemDelivery(journal, destination)
        with patch.object(api, "siem_delivery", delivery), patch.object(delivery, "_post", return_value="unavailable") as send:
            self.assertEqual((await self.client.get(status_url, headers=owner)).status_code, 403)
            self.assertEqual((await self.client.get(status_url, headers={**other, **_KEY})).status_code, 404)
            first = (await self.client.post(url, headers=header)).json()
            self.assertEqual(first["delivery"]["state"], "unavailable")
            self.assertEqual(first["delivery"]["attempts"], 1)
            first_batch = send.call_args.args[0]
            self.assertEqual((await self.client.get(url, headers=owner)).content, first_batch.content)
            self.assertIn('netra_siem_delivery_attempts_total{outcome="unavailable"} 1',
                          (await self.client.get("/metrics")).text)

        restarted = SiemDelivery(journal, destination)
        with patch.object(api, "siem_delivery", restarted), patch.object(restarted, "_post", return_value="delivered") as retry:
            lookup = (await self.client.get(status_url, headers=header)).json()
            self.assertEqual(lookup["delivery"], first["delivery"])
            reimport = await self.submit(snapshot, owner)
            self.assertEqual(reimport["id"], job["id"])
            delivered = (await self.client.post(url, headers=header)).json()
            self.assertEqual(delivered["delivery"]["state"], "delivered")
            self.assertEqual(delivered["delivery"]["attempts"], 2)
            self.assertEqual((await self.client.post(url, headers=header)).json(), delivered)
            retry.assert_called_once_with(first_batch)
            self.assertEqual((self.outbox / delivered["filename"]).read_bytes(), first_batch.content)
