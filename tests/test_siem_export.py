import errno
import json
import os
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from src.siem_export import OCSF_PROFILE, SiemExportError, build_siem_export, publish_siem_export


CAPTURE_SHA256 = "a" * 64
POLICY_SHA256 = "b" * 64


class SiemExportTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "evidence.sqlite3"
        self.outbox = Path(directory.name) / "outbox"
        self.outbox.mkdir()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("CREATE TABLE incidents (sequence INTEGER PRIMARY KEY, summary TEXT NOT NULL)")

    def _insert(self, sequence, evidence):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO incidents VALUES (?, ?)", (sequence, json.dumps(evidence)))

    def _export(self, policy_sha256=POLICY_SHA256):
        return build_siem_export(self.path, capture_sha256=CAPTURE_SHA256, policy_sha256=policy_sha256)

    def _one_incident(self):
        self._insert(1, {"kind": "behavioral", "flow_count": 2, "signals": {"source": 2}})
        return self._export()

    def test_prunes_all_unapproved_data_and_coarsens_timestamps(self):
        self._insert(2, {
            "kind": "single_flow", "flow_count": 1,
            "window_start": "invalid timestamp holding a secret",
            "first_seen": "2026-11-23T14:32:11.987654Z",
            "signals": {"anomaly": 1, "binary": True, "source": {"ip": "192.0.2.13"}},
            "source_ip": "192.0.2.15", "filename": "private.csv", "review_note": "private text",
        })
        self._insert(1, {
            "kind": "model_window", "flow_count": 4,
            "window_start": "2026-11-23T10:20:59.999999-05:00",
            "signals": {"known": 3, "binary": 2, "target": 5, "multiport": -1, "custom-secret": 1},
            "incident_id": "private-name", "flow_ids": ["private-flow"],
            "destination_port": 5353, "destination_ip": "203.0.113.9", "reasons": ["private reason"],
        })
        export = self._export()
        rows = [json.loads(line) for line in export.content.splitlines()]
        self.assertEqual(export.record_count, 2)
        expected_fields = {
            "schema_version", "event_type", "event_id", "kind", "flow_count", "signals", "window_start",
        }
        self.assertTrue(all(set(row) == expected_fields for row in rows))
        self.assertTrue(all(row["schema_version"] == 1 and row["event_type"] == "netra.incident" for row in rows))
        self.assertEqual([row["kind"] for row in rows], ["model_window", "single_flow"])
        self.assertEqual([row["signals"] for row in rows], [{"known": 3, "binary": 2}, {"anomaly": 1}])
        self.assertEqual([row["window_start"] for row in rows], ["2026-11-23T15:20:00Z", "2026-11-23T14:32:00Z"])
        for value in (b"192.0.2", b"203.0.113", b"secret", b"private", b"5353", CAPTURE_SHA256.encode(), POLICY_SHA256.encode()):
            with self.subTest(value=value):
                self.assertNotIn(value, export.content)
        self.assertTrue(export.content.endswith(b"\n"))

    def test_build_is_stable_after_review_and_changes_with_fingerprint(self):
        export = self._one_incident()
        original_row = json.loads(export.content)
        self.assertNotIn("window_start", original_row)
        self.assertRegex(original_row["event_id"], r"^[0-9a-f]{64}$")
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("CREATE TABLE incident_feedback (note TEXT)")
            db.execute("INSERT INTO incident_feedback VALUES ('private review')")
        self.assertEqual(self._export(), export)
        changed = self._export(policy_sha256="c" * 64)
        self.assertNotEqual(changed.export_id, export.export_id)
        self.assertNotEqual(json.loads(changed.content)["event_id"], original_row["event_id"])

    def test_ocsf_maps_observed_minutes_and_reports_omitted_untimed_findings(self):
        self._insert(1, {"kind": "single_flow", "flow_count": 1})
        self._insert(2, {
            "kind": "model_window", "flow_count": 4,
            "first_seen": "2024-01-01T02:03:42Z", "signals": {"known": 3, "private tag": 1},
            "source_ip": "192.0.2.15", "review_note": "private review",
        })
        legacy = [json.loads(line) for line in self._export().content.splitlines()]
        export = build_siem_export(self.path, capture_sha256=CAPTURE_SHA256, policy_sha256=POLICY_SHA256,
                                   profile=OCSF_PROFILE)
        self.assertEqual((export.record_count, export.untimed_count), (1, 1))
        self.assertEqual(json.loads(export.content), {
            "category_uid": 2, "class_uid": 2004, "activity_id": 1, "type_uid": 200401,
            "severity_id": 0, "time": 1704074580000,
            "metadata": {"version": "1.4.0", "product": {"name": "NetraIDS", "vendor_name": "NetraIDS"}},
            "finding_info": {"uid": legacy[1]["event_id"], "title": "NetraIDS endpoint activity detection"},
            "unmapped": {"netraids": {"profile": OCSF_PROFILE, "kind": "model_window", "flow_count": 4,
                                     "signals": {"known": 3}}},
        })

    def test_legacy_or_invalid_summaries_fail_closed(self):
        older = self.path.with_name("legacy.sqlite3")
        with closing(sqlite3.connect(older)) as db, db:
            db.execute("CREATE TABLE flows (flow_number INTEGER PRIMARY KEY)")
        with self.assertRaises(SiemExportError) as legacy:
            build_siem_export(older, capture_sha256=CAPTURE_SHA256, policy_sha256=POLICY_SHA256)
        self.assertEqual(legacy.exception.status_code, 409)
        self._insert(1, {"kind": "source 192.0.2.1", "flow_count": True})
        with self.assertRaises(SiemExportError) as invalid:
            self._export()
        self.assertEqual(invalid.exception.status_code, 409)
        self.assertNotIn("192.0.2.1", invalid.exception.detail)

    def test_empty_export_keeps_the_outbox_empty(self):
        export = self._export()
        receipt = publish_siem_export(self.outbox, export)
        self.assertEqual(receipt, {"status": "empty", "record_count": 0, "export_id": export.export_id})
        self.assertEqual(list(self.outbox.iterdir()), [])

    def test_concurrent_publish_and_retry_keep_one_complete_file(self):
        export = self._one_incident()
        with ThreadPoolExecutor(max_workers=6) as executor:
            receipts = list(executor.map(lambda _: publish_siem_export(self.outbox, export), range(8)))
        self.assertEqual(sum(item["status"] == "published" for item in receipts), 1)
        self.assertEqual(sum(item["status"] == "duplicate" for item in receipts), 7)
        path = self.outbox / receipts[0]["filename"]
        self.assertEqual(path.read_bytes(), export.content)
        self.assertEqual(list(self.outbox.iterdir()), [path])
        self.assertEqual(publish_siem_export(self.outbox, export)["status"], "duplicate")

    def test_transient_publish_failure_retries_and_cleans_staged_files(self):
        export = self._one_incident()
        calls = []
        link_file = os.link

        def temporarily_busy(source, destination):
            calls.append((source, destination))
            if len(calls) < 3:
                raise OSError(errno.EAGAIN, "Try again")
            return link_file(source, destination)

        with patch("src.siem_export.os.link", side_effect=temporarily_busy), patch("src.siem_export.time.sleep") as sleep:
            receipt = publish_siem_export(self.outbox, export)
        self.assertEqual(receipt["status"], "published")
        self.assertEqual(len(calls), 3)
        self.assertEqual(sleep.call_count, 2)
        self.assertEqual(list(self.outbox.iterdir()), [self.outbox / receipt["filename"]])

    def test_existing_conflict_or_symlink_is_never_replaced(self):
        export = self._one_incident()
        path = self.outbox / f"netra-{export.export_id}.ndjson"
        path.write_bytes(b"x" * len(export.content))
        with self.assertRaises(SiemExportError) as conflict:
            publish_siem_export(self.outbox, export)
        self.assertEqual(conflict.exception.status_code, 409)
        self.assertEqual(path.read_bytes(), b"x" * len(export.content))

        path.unlink()
        external = self.outbox.parent / "other.ndjson"
        external.write_bytes(export.content)
        path.symlink_to(external)
        with self.assertRaises(SiemExportError) as link_error:
            publish_siem_export(self.outbox, export)
        self.assertEqual(link_error.exception.status_code, 409)
        self.assertTrue(path.is_symlink())
        self.assertEqual(external.read_bytes(), export.content)

    def test_transient_failures_stop_after_three_attempts(self):
        export = self._one_incident()
        with patch("src.siem_export.os.link", side_effect=OSError(errno.EBUSY, "Still busy")) as link:
            with patch("src.siem_export.time.sleep"), self.assertRaises(SiemExportError) as unavailable:
                publish_siem_export(self.outbox, export)
        self.assertEqual(unavailable.exception.status_code, 503)
        self.assertEqual(link.call_count, 3)
        self.assertEqual(list(self.outbox.iterdir()), [])
