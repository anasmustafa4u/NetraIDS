import csv
import io
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

import httpx
import pandas as pd

import api
from src.analysis_jobs import AnalysisJobManager
from src.traffic_features import TARGET_FLOOD_FLOW_THRESHOLD
from tests.capture_test_support import analyze_capture, issue_job_session


class EvidenceDetector:
    feature_columns = ["feature_a"]
    generalized_model_ready = True
    source_burst_threshold = 1
    rf_model = SimpleNamespace(classes_=["BENIGN", "DDoS"])

    def predict(self, frame):
        return pd.DataFrame(
            {
                "flow_identifier": frame["Flow ID"],
                "source_ip": frame["Source IP"],
                "destination_ip": frame["Destination IP"],
                "destination_port": frame["Destination Port"],
                "timestamp": frame["Timestamp"],
                "predicted_class": frame["feature_a"].map(
                    lambda marker: "DDoS" if marker in {1, 2} else "BENIGN"
                ),
                "is_anomaly": frame["feature_a"].eq(4),
                "is_generalized_attack": frame["feature_a"].isin([1, 3]),
                "is_source_burst_alert": frame["feature_a"].isin([0, 1]),
                "imputed_feature_count": frame["feature_a"].eq(4).astype(int) * 2,
            }
        )


def capture_csv(rows):
    contents = io.StringIO()
    writer = csv.writer(contents)
    writer.writerow(
        [
            "feature_a",
            "Flow ID",
            "Source IP",
            "Destination IP",
            "Destination Port",
            "Timestamp",
            "Total Fwd Packets",
            "Total Backward Packets",
        ]
    )
    writer.writerows(rows)
    return contents.getvalue()


def source_capture():
    source_flows = [
        ("minute-start", "192.0.2.1", "01/01/2020 00:00"),
        ("minute-end", " 192.0.2.1 ", "2020-01-01T05:30:59+05:30"),
        ("next-minute", "192.0.2.1", "2020-01-01 00:01:00"),
        ("other-source", "192.0.2.10", "2020-01-01 00:00:01"),
        ("invalid-time", "", "invalid"),
    ]
    rows = [
        (marker, identifier, source, "198.51.100.9", 443, timestamp, 3, 2)
        for marker, (identifier, source, timestamp) in enumerate(source_flows)
    ]
    rows.extend(
        (marker, f"flow-{marker}", "", "198.51.100.9", 443, "", 3, 2)
        for marker in range(len(rows), api.PREVIEW_ROWS + 6)
    )
    rows.append((len(rows), "needle-outside-preview", "", "", 53, "", 1, 1))
    return capture_csv(rows)


class EvidenceApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.detector = EvidenceDetector()
        manager = AnalysisJobManager(Path(directory.name), api._process_analysis_job)
        settings = {"job_manager": manager, "detector": self.detector}
        for name, value in settings.items():
            replacement = patch.object(api, name, value)
            replacement.start()
            self.addCleanup(replacement.stop)
        self.addCleanup(manager.close)
        self.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=api.app), base_url="http://test"
        )
        self.addAsyncCleanup(self.client.aclose)
        self.headers = await issue_job_session(self, self.client)

    async def upload_capture(self, contents):
        return await analyze_capture(self, self.client, self.headers, contents)

    async def read_evidence(self, analysis, resource, **params):
        response = await self.client.get(
            f"{analysis['evidence_base']}/{resource}", params=params, headers=self.headers,
        )
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    async def test_search_and_paging_reach_beyond_the_upload_preview(self):
        analysis = await self.upload_capture(source_capture())
        self.assertEqual(analysis["preview_rows"], api.PREVIEW_ROWS)
        preview_ids = {flow["flow_identifier"] for flow in analysis["results"]}
        self.assertNotIn("needle-outside-preview", preview_ids)

        match = await self.read_evidence(analysis, "flows", q="NEEDLE-outside", limit=1)
        self.assertEqual(match["total"], 1)
        self.assertEqual(match["rows"][0]["flow_identifier"], "needle-outside-preview")
        self.assertEqual(match["rows"][0]["flow_number"], analysis["total_flows"])
        self.assertEqual(match["rows"][0]["destination_port"], 53)
        exact = await self.read_evidence(analysis, "flows", flow_number=analysis["total_flows"], limit=1)
        self.assertEqual(exact, match)
        filtered = await self.read_evidence(analysis, "flows", flow_number=analysis["total_flows"], signal="known")
        self.assertEqual(filtered["rows"], [])
        self.assertEqual(filtered["total"], 0)
        absent = await self.read_evidence(analysis, "flows", flow_number=analysis["total_flows"] + 1, limit=1)
        self.assertEqual(absent, {"rows": [], "total": 0, "limit": 1, "offset": 0})

        first_page = await self.read_evidence(analysis, "flows", limit=2, offset=0)
        second_page = await self.read_evidence(analysis, "flows", limit=2, offset=2)
        self.assertEqual(first_page["total"], analysis["total_flows"])
        self.assertEqual(second_page["total"], first_page["total"])
        self.assertEqual([row["flow_number"] for row in first_page["rows"]], [1, 2])
        self.assertEqual([row["flow_number"] for row in second_page["rows"]], [3, 4])
        self.assertEqual(second_page["limit"], 2)
        self.assertEqual(second_page["offset"], 2)

    async def test_source_event_matches_the_exact_ip_and_minute(self):
        analysis = await self.upload_capture(source_capture())
        timeline = await self.read_evidence(analysis, "events", limit=1)
        self.assertEqual(timeline["total"], 1)
        event = timeline["events"][0]
        self.assertEqual(event["kind"], "source")
        self.assertEqual(event["source_ip"], "192.0.2.1")
        self.assertEqual(event["window_start"], "2020-01-01T00:00:00+00:00")
        self.assertEqual(event["flow_count"], 2)

        matched = await self.read_evidence(
            analysis, "flows", event_id=event["event_id"]
        )
        self.assertEqual(matched["total"], 2)
        self.assertEqual(
            {row["flow_identifier"] for row in matched["rows"]},
            {"minute-start", "minute-end"},
        )
        known = await self.read_evidence(
            analysis, "flows", event_id=event["event_id"], signal="known"
        )
        self.assertEqual(known["total"], 1)
        self.assertEqual(known["rows"][0]["flow_identifier"], "minute-end")

    async def test_incident_evidence_uses_the_original_member_rows(self):
        analysis = await self.upload_capture(source_capture())
        summary = analysis["evidence_summary"]["incidents"]
        self.assertEqual(summary["total"], 4)
        self.assertEqual(summary["flow_count"], 5)
        self.assertEqual(summary["correlation_version"], "netra-incident-correlation-v1")

        first_page = await self.read_evidence(analysis, "incidents", limit=1)
        incident = first_page["incidents"][0]
        self.assertEqual(incident["kind"], "behavioral")
        self.assertEqual(incident["flow_count"], 2)
        self.assertEqual(incident["review_status"], "unreviewed")
        self.assertTrue(incident["reasons"])
        base = f"incidents/{incident['incident_id']}"
        detail = await self.read_evidence(analysis, base)
        self.assertEqual(detail["events"][0]["event_id"], "source-1")

        first_flow = await self.read_evidence(analysis, f"{base}/flows", limit=1)
        second_flow = await self.read_evidence(analysis, f"{base}/flows", limit=1, offset=1)
        self.assertEqual(first_flow["total"], 2)
        self.assertEqual(first_flow["rows"][0]["flow_number"], 1)
        self.assertEqual(second_flow["rows"][0]["flow_number"], 2)
        exact_flow = await self.read_evidence(analysis, f"{base}/flows", flow_number=2)
        self.assertEqual([row["flow_number"] for row in exact_flow["rows"]], [2])
        non_member = await self.read_evidence(analysis, f"{base}/flows", flow_number=3)
        self.assertEqual(non_member["rows"], [])
        missing = await self.client.get(
            f"{analysis['evidence_base']}/incidents/incident-999999/flows", headers=self.headers,
        )
        self.assertEqual(missing.status_code, 404)

    async def test_target_event_matches_the_exact_destination_and_minute(self):
        matching_count = TARGET_FLOOD_FLOW_THRESHOLD + 1
        start = "2020-01-01 00:00:01"
        destination = "198.51.100.9"
        rows = [
            (marker, f"match-{marker}", "", destination, 53, start, 1, 0)
            for marker in range(10, 10 + matching_count)
        ]
        rows.extend(
            [
                (5, "other-target", "", "198.51.100.90", 53, start, 1, 0),
                (6, "other-minute", "", destination, 53, "2020-01-01 00:01:00", 1, 0),
                (7, "count-missing", "", destination, 53, "2019-12-31T19:00:10-05:00", "", 0),
            ]
        )
        analysis = await self.upload_capture(capture_csv(rows))
        timeline = await self.read_evidence(analysis, "events")
        self.assertEqual(timeline["total"], 1)
        event = timeline["events"][0]
        self.assertEqual(event["kind"], "target")
        self.assertEqual(event["destination_ip"], destination)
        self.assertEqual(event["flow_count"], matching_count + 1)
        self.assertEqual(event["known_packet_count_flows"], matching_count)
        self.assertEqual(event["unknown_packet_count_flows"], 1)
        self.assertEqual(analysis["evidence_summary"]["coverage"]["packet_counts"], matching_count + 2)

        matched = await self.read_evidence(
            analysis, "flows", event_id=event["event_id"], offset=matching_count - 1, limit=1
        )
        self.assertEqual(matched["total"], matching_count + 1)
        self.assertEqual(len(matched["rows"]), 1)
        self.assertEqual(
            matched["rows"][0]["flow_identifier"], f"match-{9 + matching_count}"
        )

    async def test_overlapping_events_link_the_exact_shared_evidence_flow(self):
        count = TARGET_FLOOD_FLOW_THRESHOLD + 1
        time = "2020-01-01T00:00:01Z"
        rows = [(10, "overlap", "192.0.2.1", "198.51.100.9", 53, time, 1, 0)]
        rows.extend(
            (marker, f"target-{marker}", "", "198.51.100.9", 53, time, 1, 0)
            for marker in range(11, 10 + count)
        )
        rows.append((11 + count, "source-only", "192.0.2.1", "198.51.100.10", 53, time, 1, 0))
        analysis = await self.upload_capture(capture_csv(rows))
        page = await self.read_evidence(analysis, "incidents")
        self.assertEqual(page["total"], 1)
        incident = page["incidents"][0]
        self.assertEqual(incident["flow_count"], count + 1)
        self.assertEqual(incident["event_links"], [{
            "source_event_id": "source-1", "target_event_id": "target-1",
            "shared_flow_count": 1, "example_flow_number": 1,
        }])
        proof = await self.read_evidence(analysis, f"incidents/{incident['incident_id']}/flows", flow_number=1)
        self.assertEqual(proof["rows"][0]["flow_identifier"], "overlap")

    async def test_summary_reports_disagreement_and_missing_context(self):
        analysis = await self.upload_capture(source_capture())
        summary = analysis["evidence_summary"]
        self.assertEqual(summary["disagreement_count"], 2)
        self.assertEqual(
            summary["model_signals"], {"known": 2, "binary": 2, "anomaly": 1}
        )
        self.assertTrue(summary["provenance"]["binary_available"])
        self.assertEqual(summary["provenance"]["feature_count"], 1)
        self.assertEqual(summary["coverage"]["source_ip"], 4)
        self.assertEqual(summary["coverage"]["timestamp"], 4)
        self.assertEqual(summary["coverage"]["imputed_rows"], 1)
        self.assertEqual(summary["coverage"]["imputed_feature_cells"], 2)

        mismatches = await self.read_evidence(analysis, "flows", signal="disagreement")
        self.assertEqual(mismatches["total"], summary["disagreement_count"])
        self.assertEqual(
            {row["flow_identifier"] for row in mismatches["rows"]},
            {"next-minute", "other-source"},
        )
        for row in mismatches["rows"]:
            self.assertIs(row["model_disagreement"], True)
        matches = await self.read_evidence(analysis, "flows", signal="agreement")
        self.assertEqual(matches["total"], summary["agreement_rows"] - summary["disagreement_count"])
        self.assertTrue(matches["rows"])
        for row in matches["rows"]:
            self.assertIs(row["model_disagreement"], False)

        self.detector.generalized_model_ready = False
        analysis = await self.upload_capture(source_capture())
        self.assertFalse(analysis["evidence_summary"]["provenance"]["binary_available"])
        self.assertEqual(analysis["evidence_summary"]["disagreement_count"], 0)
        page = await self.read_evidence(analysis, "flows", limit=1)
        self.assertIsNone(page["rows"][0]["model_disagreement"])
        matches = await self.read_evidence(analysis, "flows", signal="agreement")
        self.assertEqual(matches["total"], 0)

    async def test_evidence_endpoints_reject_invalid_requests(self):
        for resource in ("flows", "events"):
            invalid_id = await self.client.get(f"/jobs/invalid/{resource}", headers=self.headers)
            missing_id = await self.client.get(f"/jobs/{uuid4()}/{resource}", headers=self.headers)
            self.assertEqual(invalid_id.status_code, 404)
            self.assertEqual(missing_id.status_code, 404)

        analysis = await self.upload_capture(source_capture())
        for resource, params in (
            ("flows", {"limit": 101}),
            ("flows", {"offset": -1}),
            ("flows", {"signal": "invalid"}),
            ("flows", {"flow_number": 0}),
            ("flows", {"flow_number": 2_147_483_648}),
            ("events", {"limit": 0}),
        ):
            with self.subTest(resource=resource, params=params):
                response = await self.client.get(
                    f"{analysis['evidence_base']}/{resource}", params=params, headers=self.headers,
                )
                self.assertEqual(response.status_code, 422)

