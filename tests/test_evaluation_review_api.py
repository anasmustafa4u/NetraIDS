"""Exercise recorded disagreement and read-only cutoff review on synthetic flows."""

from hashlib import sha256
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import httpx
import pandas as pd

import api
from src.analysis_jobs import AnalysisJobManager
from tests.capture_test_support import analyze_capture, issue_job_session


CAPTURE = (
    "feature_a,Flow ID,Source IP,Destination IP,Destination Port,Timestamp,Label\n"
    "1,both-alert,192.0.2.1,198.51.100.9,443,2025-01-01T00:00:01Z,DDoS\n"
    "2,active-only,192.0.2.1,198.51.100.9,443,2025-01-01T00:00:02Z,DDoS\n"
    "3,challenger-labeled,192.0.2.1,198.51.100.9,443,2025-01-01T00:00:03Z,BENIGN\n"
    "4,neither-benign,192.0.2.1,198.51.100.9,443,2025-01-01T00:00:04Z,BENIGN\n"
    "5,challenger-unlabeled,192.0.2.1,198.51.100.9,443,2025-01-01T00:00:05Z,\n"
    "6,missing-challenger,192.0.2.1,198.51.100.9,443,2025-01-01T00:00:06Z,BENIGN\n"
    "7,missing-active,192.0.2.1,198.51.100.9,443,2025-01-01T00:00:07Z,\n"
    "8,neither-attack,192.0.2.1,198.51.100.9,443,2025-01-01T00:00:08Z,DDoS\n"
).encode("utf-8")
CAPTURE_SHA256 = sha256(CAPTURE).hexdigest()
PAIR = {"active": "random_forest", "challenger": "binary_classifier"}
COUNTS = {"both_alert": 1, "active_only": 1, "challenger_only": 2, "neither": 2}


class EvaluationFixtureDetector:
    feature_columns = ["feature_a"]
    generalized_model_ready = True
    generalized_threshold = 0.5
    rf_model = SimpleNamespace(classes_=["BENIGN", "DDoS"])

    def predict(self, frame):
        marker = frame["feature_a"]
        labels = marker.map({1: "DDoS", 2: "DDoS"}).fillna("BENIGN").where(marker.ne(7))
        scores = marker.map({1: 0.9, 2: 0.5, 3: 0.8, 4: 0.2, 5: 0.6, 7: 0.9, 8: 0.4})
        return pd.DataFrame({
            "flow_identifier": frame["Flow ID"],
            "source_ip": frame["Source IP"],
            "destination_ip": frame["Destination IP"],
            "destination_port": frame["Destination Port"],
            "timestamp": frame["Timestamp"],
            "predicted_class": labels,
            "binary_classifier_score": scores,
            "is_binary_classifier_attack": scores.gt(self.generalized_threshold).astype("boolean").where(scores.notna()),
        })


class EvaluationReviewApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.job_root = Path(directory.name)
        override = patch.multiple(
            api, job_manager=None, detector=EvaluationFixtureDetector(),
            serving_registry=None, serving_error=None, research_comparison=None,
            capture_comparison=None, DEVELOPMENT_CAPTURE_SHA256=frozenset({CAPTURE_SHA256}),
        )
        override.start()
        self.addCleanup(override.stop)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=api.app), base_url="http://test")
        self.addAsyncCleanup(self.client.aclose)

    def open_manager(self, *, durable=False):
        manager = AnalysisJobManager(self.job_root, api._process_analysis_job, durable=durable)
        api.job_manager = manager
        self.addCleanup(manager.close)
        return manager

    async def read(self, path, owner, params=None, *, status=200):
        response = await self.client.get(path, headers=owner, params=params)
        self.assertEqual(response.status_code, status, response.text)
        self.assertEqual(response.headers["cache-control"], "no-store")
        return response.json()

    async def test_disagreement_slices_match_recorded_numbers_labels_and_decisions(self):
        self.open_manager()
        owner = await issue_job_session(self, self.client)
        analysis = await analyze_capture(self, self.client, owner, CAPTURE)
        base = analysis["evidence_base"]
        path = f"{base}/evaluation/disagreement"

        review = await self.read(path, owner, PAIR)
        self.assertIsNone(review["page"])
        self.assertEqual(review["counts"], COUNTS)
        population = review["population"]
        self.assertEqual(population["total_rows"], 8)
        self.assertEqual(population["paired_rows"], sum(COUNTS.values()))
        self.assertEqual(population["unscored_rows"], 2)
        self.assertEqual((population["labeled_rows"], population["unlabeled_rows"]), (6, 2))
        self.assertEqual((population["paired_labeled_rows"], population["paired_unlabeled_rows"]), (5, 1))
        self.assertEqual(population["capture_sha256"], CAPTURE_SHA256)
        self.assertEqual(population["policy_sha256"], analysis["detection_policy"]["sha256"])

        expected = {
            "both_alert": [(1, "both-alert", "DDoS", True, True)],
            "active_only": [(2, "active-only", "DDoS", True, False)],
            "challenger_only": [(3, "challenger-labeled", "BENIGN", False, True),
                                (5, "challenger-unlabeled", None, False, True)],
            "neither": [(4, "neither-benign", "BENIGN", False, False),
                        (8, "neither-attack", "DDoS", False, False)],
        }
        for category, rows in expected.items():
            for offset, identity in enumerate(rows):
                with self.subTest(category=category, offset=offset):
                    filtered = await self.read(path, owner, {**PAIR, "category": category, "offset": offset, "limit": 1})
                    page = filtered["page"]
                    self.assertEqual((page["total"], page["offset"], page["limit"]), (len(rows), offset, 1))
                    self.assertEqual(len(page["rows"]), 1)
                    row = page["rows"][0]
                    self.assertEqual(tuple(row[key] for key in (
                        "flow_number", "flow_identifier", "actual_class_for_evaluation", "active_alert", "challenger_alert",
                    )), identity)
                    original = await self.read(f"{base}/flows", owner, {"flow_number": identity[0]})
                    self.assertEqual(original["rows"][0]["flow_identifier"], identity[1])

        reversed_pair = {"active": PAIR["challenger"], "challenger": PAIR["active"]}
        reversed_review = await self.read(path, owner, reversed_pair)
        self.assertEqual(reversed_review["counts"], dict(COUNTS, active_only=2, challenger_only=1))

        stranger = await issue_job_session(self, self.client)
        await self.read(path, stranger, PAIR, status=404)
        await self.read(path, None, PAIR, status=401)

    async def test_only_approved_exact_bytes_can_preview_and_equal_cutoff_is_no_alert(self):
        self.open_manager()
        owner = await issue_job_session(self, self.client)
        approved = await analyze_capture(self, self.client, owner, CAPTURE, filename="development.csv")
        unapproved = await analyze_capture(self, self.client, owner, CAPTURE + b"\n", filename="development.csv")
        for capture, allowed in ((approved, True), (unapproved, False)):
            path = f"{capture['evidence_base']}/evaluation"
            comparison = await self.read(f"{path}/disagreement", owner, PAIR)
            self.assertEqual(comparison["counts"], COUNTS)
            self.assertIs(comparison["cutoff_preview_allowed"], allowed)

        path = f"{approved['evidence_base']}/evaluation/cutoff-preview"
        higher = await self.read(path, owner, {**PAIR, "cutoff": 0.8})
        self.assertEqual((higher["operator"], higher["saved_cutoff"], higher["cutoff"]), (">", 0.5, 0.8))
        self.assertEqual({key: higher["population"][key] for key in ("evaluated_rows", "benign_rows", "attack_rows")},
                         {"evaluated_rows": 5, "benign_rows": 2, "attack_rows": 3})
        self.assertEqual(higher["saved"], {"missed_attacks": 2, "false_alerts": 1, "false_alerts_per_10000_benign": 5000})
        self.assertEqual(higher["preview"], {"missed_attacks": 2, "false_alerts": 0, "false_alerts_per_10000_benign": 0})

        lower = await self.read(path, owner, {**PAIR, "cutoff": 0.3})
        self.assertEqual(lower["saved"], higher["saved"])
        self.assertEqual(lower["preview"], {"missed_attacks": 0, "false_alerts": 1, "false_alerts_per_10000_benign": 5000})
        unapproved_path = f"{unapproved['evidence_base']}/evaluation/cutoff-preview"
        await self.read(unapproved_path, owner, {**PAIR, "cutoff": 0.3}, status=403)
        stranger = await issue_job_session(self, self.client)
        await self.read(path, stranger, {**PAIR, "cutoff": 0.3}, status=404)

    @unittest.skipUnless(os.name == "posix", "Capture history uses durable analysis storage.")
    async def test_previews_leave_saved_evidence_policy_and_locked_receipt_unchanged(self):
        manager = self.open_manager(durable=True)
        owner = await issue_job_session(self, self.client)
        analysis = await analyze_capture(self, self.client, owner, CAPTURE)
        base = analysis["evidence_base"]
        job_id = base.rsplit("/", 1)[1]
        token = owner["Authorization"].split()[1]
        receipt = Path(api.__file__).parent / "benchmarks" / "phase32-evaluation-v1.reference.json"

        def evidence_hashes():
            with api.job_manager.result_file(token, job_id, ".sqlite3") as evidence:
                database_hash = sha256(evidence.read_bytes()).hexdigest()
            with api.job_manager.result_file(token, job_id, ".csv") as csv:
                csv_hash = sha256(csv.read_bytes()).hexdigest()
            return database_hash, csv_hash, sha256(receipt.read_bytes()).hexdigest()

        prior_hashes = evidence_hashes()
        prior_state = await self.read(base, owner)
        for cutoff in (0.3, 0.5, 0.8):
            await self.read(f"{base}/evaluation/cutoff-preview", owner, {**PAIR, "cutoff": cutoff})
        self.assertEqual(await self.read(base, owner), prior_state)
        self.assertEqual(evidence_hashes(), prior_hashes)

        manager.close()
        self.open_manager(durable=True)
        saved = await self.read(f"{base}/evaluation/disagreement", owner, PAIR)
        self.assertEqual(saved["counts"], COUNTS)
        self.assertEqual(evidence_hashes(), prior_hashes)
