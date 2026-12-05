"""Exercise the serving registry through private managed capture jobs."""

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
from src.casebook import Casebook
from src.evidence_package import DIGEST_HEADER
from src.model_comparison import ResearchComparison
from src.serving_bundle import ServingBundle, ServingCatalog
from src.serving_registry import ServingRegistry
from tests.capture_test_support import issue_job_session, submit_capture, wait_for_job


_TOKEN = {"X-Netra-Integration-Token": "serving-test-key"}
_CANDIDATE = "linear_regression"
_CSV = (
    "Flow Duration,Total Fwd Packets,Total Backward Packets,Total Length of Fwd Packets,"
    "Total Length of Bwd Packets,Protocol,Label\n"
    "80,1,0,20,0,6,BENIGN\n"
    "2500,2,1,100,200,17,DDoS\n"
    "2500,2,1,100,200,1,BENIGN\n"
)
_ROLLOUT_CSV = _CSV.replace("2500,2,1,100,200,1,BENIGN", "2500,2,1,100,200,6,BENIGN")


def _capture_for_bucket(bucket):
    for extra_lines in range(10_000):
        capture = _ROLLOUT_CSV + "\n" * extra_lines
        if int(sha256(capture.encode()).hexdigest(), 16) % 100 == bucket:
            return capture
    raise AssertionError(f"No synthetic capture for bucket {bucket}")


def _add_synthetic_confirmation(catalog):
    identity = catalog.identity(_CANDIDATE)
    catalog.selection.update(nominee=_CANDIDATE, selection_status="nominated")
    catalog.selection["results"][_CANDIDATE]["metrics"]["confusion_matrix"] = [[456_308, 3], [1300, 916]]
    groups = {f"synthetic-holdout-{index}": [10_000 - index, index, 80 - index, 20 + index] for index in range(10)}
    rows = sum(map(sum, groups.values()))
    catalog.evaluation.update(phase18_nominee=_CANDIDATE, promotion_status="independent_confirmation_complete")
    catalog.evaluation["external"].update(status="confirmed", rows_scored=rows, confirmation={
        **catalog.fingerprints,
        "candidate_id": _CANDIDATE, "artifact_sha256": identity["sha256"],
        "comparison": ">", "cutoff": identity["cutoff"], "eligible_rows": rows,
        "source_sha256": {"synthetic-holdout.csv": "c" * 64}, "score_sha256": "d" * 64,
        "admission": dict.fromkeys(("source_fingerprints", "shared_feature_parity", "original_recording_lineage",
                                    "independence", "label_eligibility"), True),
        "recording_confusion_counts": groups, "unresolved_subgroups": [],
    })
    return groups


class _LegacyDetector:
    feature_columns = ["Flow Duration"]

    def predict(self, frame):
        if hasattr(self, "before_prediction"):
            self.before_prediction()
        return pd.DataFrame({"predicted_class": ["DDoS", "BENIGN", "BENIGN"]}, index=frame.index)


class _FixtureEstimator:
    def __init__(self, cutoff):
        self.cutoff = cutoff

    def predict(self, features):
        return self.cutoff + (features[:, 0] - 80) / 1000


class ServingApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.catalog = ServingCatalog(root / "bundles")
        identity = self.catalog.identity(_CANDIDATE)
        fixture = ServingBundle(identity, SimpleNamespace(
            id=_CANDIDATE, score_kind="continuous_attack_score", estimator=_FixtureEstimator(identity["cutoff"]),
        ))
        self.catalog.installed = lambda: [_CANDIDATE]
        self.catalog.load = lambda candidate_id: fixture if candidate_id == _CANDIDATE else None
        self.state_path = root / "serving.json"
        self.registry = ServingRegistry(self.state_path, self.catalog)
        self.legacy = _LegacyDetector()
        manager = AnalysisJobManager(root, api._process_analysis_job, durable=os.name == "posix")
        settings = {
            "detector": self.legacy, "job_manager": manager, "capture_comparison": None,
            "research_comparison": ResearchComparison(ServingCatalog(), root / "missing-research-models"),
            "serving_registry": self.registry, "serving_error": None,
            "casebook": Casebook(root / "casebook.sqlite3") if manager.durable else None,
            "INTEGRATION_TOKEN": _TOKEN["X-Netra-Integration-Token"],
        }
        for name, value in settings.items():
            replacement = patch.object(api, name, value)
            replacement.start()
            self.addCleanup(replacement.stop)
        self.addCleanup(manager.close)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=api.app), base_url="http://test")
        self.addAsyncCleanup(self.client.aclose)
        self.session = await issue_job_session(self, self.client)

    async def upload(self, capture=_CSV):
        response = await submit_capture(self.client, self.session, capture)
        self.assertEqual(response.status_code, 202, response.text)
        job_id = response.json()["id"]
        job = await wait_for_job(self, self.client, self.session, job_id)
        return job_id, job["result"]

    async def change(self, action, revision, *, headers=_TOKEN, **fields):
        return await self.client.post(f"/models/serving/{action}", headers=headers, json={
            "expected_revision": revision, "actor": "Analyst A", "reason": "Verify the frozen cutoff", **fields,
        })

    async def case(self, analysis_id, *, decision="confirmed"):
        response = await self.client.post("/cases", headers=self.session, json={
            "job_id": analysis_id, "title": "Review baseline and candidate",
            "decision": decision, "reason": "Review recorded operational impact.",
            "pins": {"flows": [1, 2], "incidents": ["incident-000001"]},
        })
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()

    async def review_change(self, action, revision, case, *, status=200, session=None):
        response = await self.change(action, revision, headers={**_TOKEN, **(session or self.session)},
                                     case_id=case["id"], case_revision=case["revision"])
        self.assertEqual(response.status_code, status, response.text)
        return response.json()

    async def test_shadow_scores_use_strict_cutoff_and_real_evidence_blocks_promotion(self):
        public = await self.client.get("/models/serving/status")
        self.assertFalse(public.json()["qualification"]["eligible"])
        self.assertNotIn("history", public.json())
        self.assertEqual((await self.client.get("/models/serving")).status_code, 403)
        self.assertEqual((await self.change("shadow", 0, headers={}, candidate_id=_CANDIDATE)).status_code, 403)
        shadow = await self.change("shadow", 0, candidate_id=_CANDIDATE)
        self.assertEqual(shadow.status_code, 200, shadow.text)
        self.assertEqual(shadow.json()["history"][0]["actor"], "Analyst A")
        self.assertEqual((await self.change("shadow", 0, candidate_id=None)).status_code, 409)
        job_id, observed = await self.upload()
        serving = observed["model_serving"]
        self.assertEqual(serving["primary_decision_source"], "legacy")
        self.assertEqual(serving["shadow_comparison"], {
            "eligible_rows": 2, "unscored_rows": 1, "alert_rows": 1,
            "unscored_reasons": {"unsupported_protocol": 1}, "compared_rows": 2,
            "disagreement_rows": 2, "active_only_alerts": 1, "shadow_only_alerts": 1,
        })
        self.assertEqual([row["is_research_shadow_alert"] for row in observed["results"]], [False, True, None])
        self.assertEqual(observed["flagged_flow_count"], 1)
        review = await self.client.get(
            f"/jobs/{job_id}/evaluation/disagreement", headers=self.session,
            params={"category": "challenger_only"},
        )
        self.assertEqual(review.status_code, 200, review.text)
        pair = review.json()
        self.assertEqual((pair["active"], pair["challenger"]), ("active_policy", "qualified_shadow"))
        self.assertEqual(pair["counts"], {"both_alert": 0, "active_only": 1, "challenger_only": 1, "neither": 0})
        self.assertEqual(pair["population"]["unscored_rows"], 1)
        self.assertEqual([row["flow_number"] for row in pair["page"]["rows"]], [2])
        saved_shadow = next(model for model in pair["models"] if model["id"] == "qualified_shadow")
        self.assertEqual(saved_shadow["artifact_sha256"], self.catalog.identity(_CANDIDATE)["sha256"])
        rejected = await self.change("promote", 1)
        self.assertEqual(rejected.status_code, 409, rejected.text)
        restored = ServingRegistry(self.state_path, self.catalog)
        self.assertEqual(restored.snapshot().revision, 1)
        self.assertIsNone(restored.snapshot().active)

    @unittest.skipUnless(os.name == "posix", "Serving comparison cases use durable capture history.")
    async def test_qualified_rollout_and_rollback_preserve_saved_capture_and_case(self):
        _add_synthetic_confirmation(self.catalog)
        self.assertTrue(self.catalog.qualification(_CANDIDATE)["eligible"])
        await self.change("shadow", 0, candidate_id=_CANDIDATE)
        earlier_id, earlier = await self.upload(_ROLLOUT_CSV)
        case = await self.case(earlier_id)
        case_url = f"/cases/{case['id']}"
        package_url = f"{case_url}/revisions/1/evidence-package"
        baseline_package = await self.client.get(package_url, headers=self.session)
        self.assertEqual(baseline_package.status_code, 200, baseline_package.text[:500])
        saved_case_history = (await self.client.get(case_url + "/history", headers=self.session)).json()
        self.assertEqual(earlier["analysis_manifest"]["serving"]["revision"], 1)
        self.assertEqual(earlier["model_serving"]["primary_decision_source"], "legacy")
        self.assertEqual(earlier["evidence_summary"]["rollout_impact"], {
            "paired_flows": 3, "unpaired_flows": 0, "disagreeing_flows": 3,
            "baseline": {"incidents": 1, "incident_flows": 1},
            "challenger": {"incidents": 2, "incident_flows": 2},
            "incident_delta": 1, "incident_flow_delta": 1,
        })
        await self.review_change("promote", 1, case, status=409)
        unauthorized = await issue_job_session(self, self.client)
        await self.review_change("stage", 1, case, session=unauthorized, status=404)
        self.assertEqual((await self.change("stage", 1)).status_code, 409)
        started = await self.review_change("stage", 1, case)
        self.assertEqual(started["exposure_percent"], 10)
        self.assertEqual(started["history"][-1]["review"]["impact"], earlier["evidence_summary"]["rollout_impact"])
        self.assertEqual(started["history"][-1]["review"]["capture_sha256"], earlier["analysis_manifest"]["capture"]["sha256"])
        self.assertTrue(started["history"][-1]["qualification"]["eligible"])
        restored = ServingRegistry(self.state_path, self.catalog)
        self.assertEqual(restored.snapshot().exposure_percent, 10)
        self.assertEqual(restored.describe(include_history=True)["history"], started["history"])
        self.assertNotIn("review", (await self.client.get("/models/serving/status")).json())
        self.assertEqual((await self.change("shadow", 2, candidate_id=None)).status_code, 409)
        self.assertEqual((await self.client.post("/models/lifecycle/promote", headers=_TOKEN, json={
            "expected_revision": 0, "reason": "Check rollback baseline is pinned",
        })).status_code, 409)
        await self.review_change("advance", 2, case, status=409)

        _, control = await self.upload(_capture_for_bucket(21))
        self.assertEqual(control["model_serving"]["rollout"]["arm"], "baseline")
        canary_id, canary = await self.upload(_capture_for_bucket(3))
        self.assertEqual(canary["analysis_manifest"]["serving"]["rollout"]["arm"], "challenger")
        self.assertEqual(canary["model_serving"]["active"], self.catalog.identity(_CANDIDATE))
        self.assertEqual(canary["evidence_summary"]["incidents"]["total"], 2)
        comparison = await self.client.get(f"/jobs/{canary_id}/evaluation/disagreement", headers=self.session)
        self.assertEqual(comparison.json()["challenger"], "rollout_baseline")
        review = await self.case(canary_id)
        advanced = await self.review_change("advance", 2, review)
        self.assertEqual(advanced["exposure_percent"], 50)
        expanded_id, expanded = await self.upload(_capture_for_bucket(21))
        self.assertEqual(expanded["model_serving"]["rollout"]["arm"], "challenger")
        _, outside = await self.upload(_capture_for_bucket(80))
        self.assertEqual(outside["model_serving"]["rollout"]["arm"], "baseline")
        promotion = await self.review_change("promote", 3, await self.case(expanded_id))
        self.assertEqual(promotion["exposure_percent"], 0)
        self.assertEqual(promotion["active"], self.catalog.identity(_CANDIDATE))

        active_id, active = await self.upload()
        self.assertEqual(active["model_serving"]["primary_decision_source"], "qualified_candidate")
        self.assertEqual(active["analysis_manifest"]["serving"]["active"], self.catalog.identity(_CANDIDATE))
        self.assertEqual([row["is_primary_model_alert"] for row in active["results"]], [False, True, None])
        self.assertEqual(active["flagged_flow_count"], 1)
        self.assertEqual(active["evidence_summary"]["model_signals"]["primary"], 1)
        comparisons = active["model_comparison"]["models"]
        primary_rows = [model for model in comparisons if model["id"] == _CANDIDATE]
        self.assertEqual(len(primary_rows), 1)
        self.assertEqual(primary_rows[0]["role"], "primary")
        self.assertEqual(primary_rows[0]["predictions"], {"attack": 1, "benign": 1})
        self.assertEqual(primary_rows[0]["metrics"]["accuracy"], 1)

        response = await self.change("rollback", 4)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIsNone(response.json()["active"])
        self.assertEqual(response.json()["history"][-1]["before"]["active"]["candidate_id"], _CANDIDATE)
        for job_id, expected in ((earlier_id, earlier), (canary_id, canary), (active_id, active)):
            saved = (await self.client.get(f"/jobs/{job_id}", headers=self.session)).json()["result"]
            self.assertEqual(saved["analysis_manifest"], expected["analysis_manifest"])
        _, later = await self.upload()
        self.assertEqual(later["analysis_manifest"]["serving"]["revision"], 5)
        self.assertEqual(later["model_serving"]["primary_decision_source"], "legacy")
        self.assertEqual(later["analysis_manifest"]["policy"], earlier["analysis_manifest"]["policy"])
        self.assertEqual((await self.client.get(case_url, headers=self.session)).json(), case)
        self.assertEqual((await self.client.get(case_url + "/history", headers=self.session)).json(), saved_case_history)
        restored_package = await self.client.get(package_url, headers=self.session)
        self.assertEqual(restored_package.headers[DIGEST_HEADER], baseline_package.headers[DIGEST_HEADER])
        self.assertEqual(restored_package.content, baseline_package.content)

    @unittest.skipUnless(os.name == "posix", "Serving comparison cases use durable capture history.")
    async def test_rollout_denies_missing_and_insufficient_evidence_and_cancels_inflight(self):
        await self.change("shadow", 0, candidate_id=_CANDIDATE)
        job_id, _ = await self.upload()
        case = await self.case(job_id)
        await self.review_change("stage", 1, case, status=409)
        groups = _add_synthetic_confirmation(self.catalog)
        for counts in groups.values():
            counts[:2] = [10_000, 0]
        groups["synthetic-holdout-9"][:2] = [9910, 90]
        insufficient = await self.review_change("stage", 1, case, status=409)
        self.assertIn("upper interval endpoint", insufficient["detail"])
        for index, counts in enumerate(groups.values()):
            counts[:2] = [10_000 - index, index]
        open_case = await self.case(job_id, decision="open")
        await self.review_change("stage", 1, open_case, status=409)
        await self.review_change("stage", 1, case)
        self.legacy.before_prediction = lambda: self.registry.change("rollback", "Analyst B", "Abort staged release", 2)
        _, inflight = await self.upload(_capture_for_bucket(3))
        del self.legacy.before_prediction
        self.assertEqual(inflight["model_serving"]["rollout"]["arm"], "challenger")
        _, next_capture = await self.upload(_capture_for_bucket(3))
        self.assertEqual(next_capture["model_serving"]["revision"], 3)
        self.assertEqual(next_capture["model_serving"]["primary_decision_source"], "legacy")

    async def test_failed_primary_bundle_restore_allows_explicit_fallback(self):
        self.catalog.qualification = lambda candidate_id=None: {"eligible": True, "reason": "Test fixture"}
        self.registry.change("shadow", "Analyst A", "Review candidate", 0, candidate_id=_CANDIDATE)
        for revision, action in enumerate(("stage", "advance", "promote"), start=1):
            self.registry.change(action, "Analyst A", "Fixture promotion", revision, review={
                "serving_revision": revision, "baseline": None, "candidate": self.catalog.identity(_CANDIDATE),
            })
        with patch.object(self.catalog, "load", side_effect=ValueError("Damaged artifact")):
            restored = ServingRegistry(self.state_path, self.catalog)
            with patch.object(api, "serving_registry", restored):
                status = await self.client.get("/models/serving/status")
                self.assertEqual(status.json()["active"]["candidate_id"], _CANDIDATE)
                self.assertTrue(status.json()["can_rollback"])
                self.assertFalse((await self.client.get("/health")).json()["detector_ready"])
                self.assertEqual((await submit_capture(self.client, self.session, _CSV)).status_code, 503)
                response = await self.change("rollback", 4)
                self.assertEqual(response.status_code, 200, response.text)
                self.assertTrue((await self.client.get("/health")).json()["detector_ready"])
                _, result = await self.upload()
                self.assertEqual(result["model_serving"]["primary_decision_source"], "legacy")
