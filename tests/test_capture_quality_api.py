"""Verify capture quality against published replay and comparison evidence."""

import hashlib
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import httpx
import numpy as np
import pandas as pd

import api
from src.analysis_jobs import AnalysisJobManager
from src.capture_model_comparison import CaptureModelComparison, MODEL_LABELS
from src.model_comparison import ResearchComparison
from src.serving_bundle import ServingCatalog
from tests.capture_test_support import analyze_capture, issue_job_session


CAPTURE = (
    "Flow ID,Flow Duration,Flow Duration Unit,Total Fwd Packets,Total Backward Packets,"
    "Total Length of Fwd Packets,Total Length of Bwd Packets,Protocol,Source IP,Destination IP,Timestamp\n"
    "usable-zero,0,microseconds,1,0,0,0,6,192.0.2.1,198.51.100.10,2025-01-01T00:00:10Z\n"
    "missing-time,2000,microseconds,1,0,40,0,6,,198.51.100.10,\n"
    "mismatched-unit,3,milliseconds,2,1,100,10,6,192.0.2.1,198.51.100.10,2025-01-01T00:02:10Z\n"
    "invalid-duration,bad,microseconds,1,0,20,0,6,192.0.2.1,unknown,2025-01-01\n"
    "missing-duration,,microseconds,1,0,20,0,6,192.0.2.1,198.51.100.10,2025-01-01T00:02:20Z\n"
).encode()


class QualityFixtureDetector:
    feature_columns = ["Flow Duration"]

    def predict(self, frame):
        duration = pd.to_numeric(frame["Flow Duration"], errors="coerce")
        return pd.DataFrame({
            "flow_identifier": frame["Flow ID"],
            "flow_duration_us": duration,
            "predicted_class": duration.gt(1000).map({True: "DDoS", False: "BENIGN"}),
            "imputed_feature_count": duration.isna().astype(int),
        })


class QualityFixtureEstimator:
    def predict(self, values):
        return (values[:, 0] > 1000).astype(float)

    def predict_proba(self, values):
        attack = self.predict(values)
        return np.column_stack((1 - attack, attack))


class CaptureQualityApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        catalog = ServingCatalog()
        candidate = SimpleNamespace(score=lambda frame: frame["flow_duration_us"].gt(0).astype(float))
        override = patch.object(catalog, "load_for_comparison", return_value=candidate)
        override.start()
        self.addCleanup(override.stop)
        override = patch.multiple(
            api,
            detector=QualityFixtureDetector(),
            serving_registry=None,
            serving_error=None,
            job_manager=None,
            capture_comparison=CaptureModelComparison(
                ("Flow Duration",), dict.fromkeys(MODEL_LABELS, QualityFixtureEstimator()), "a" * 64,
            ),
            research_comparison=ResearchComparison(catalog, self.root / "candidates"),
        )
        override.start()
        self.addCleanup(override.stop)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=api.app), base_url="http://test")
        self.addAsyncCleanup(self.client.aclose)

    def open_manager(self, *, durable=False):
        manager = AnalysisJobManager(self.root / "jobs", api._process_analysis_job, durable=durable)
        api.job_manager = manager
        self.addCleanup(manager.close)
        return manager

    async def read(self, path, session=None, *, status=200):
        response = await self.client.get(path, headers=session)
        self.assertEqual(response.status_code, status, response.text)
        self.assertEqual(response.headers["cache-control"], "no-store")
        return response.json()

    async def test_unlabeled_capture_reconciles_quality_replay_and_model_populations(self):
        self.open_manager()
        owner = await issue_job_session(self, self.client)
        result = await analyze_capture(self, self.client, owner, CAPTURE, filename="recording.csv")
        quality = result["capture_quality"]
        provenance = quality["provenance"]
        self.assertEqual(provenance["sha256"], hashlib.sha256(CAPTURE).hexdigest())
        self.assertEqual(provenance["recording_id"], "recording.csv")
        self.assertEqual(provenance["parser"]["version"], pd.__version__)
        self.assertEqual(provenance["feature_versions"]["shared_contract_sha256"],
                         quality["shared_features"]["contract_sha256"])

        rows = quality["rows"]
        self.assertEqual(rows["total"], 5)
        self.assertEqual(rows["analysis_eligible"], result["total_flows"])
        self.assertEqual(rows["analysis_eligible"] + rows["analysis_excluded"], rows["total"])
        self.assertEqual(rows["imputed_feature_rows"], 2)
        shared = quality["shared_features"]
        self.assertEqual(shared["eligible"], 2)
        self.assertEqual(shared["eligible"] + shared["excluded"], shared["total"])
        self.assertEqual(shared["exclusions"], {"duration_unit_mismatch": 1, "invalid_features": 2})
        self.assertEqual(quality["units"]["duration_input"], "mixed")
        self.assertEqual(quality["units"]["mismatch_rows"], 1)

        duration = quality["measurements"]["flow_duration_us"]
        self.assertEqual((duration["zero"], duration["missing"], duration["invalid"], duration["unit"]),
                         (1, 1, 2, "microseconds"))
        self.assertEqual(duration["observed"] + duration["missing"] + duration["invalid"], rows["total"])
        self.assertEqual(quality["endpoints"]["both"], 3)

        labels = quality["labels"]
        self.assertEqual(labels["ground_truth"], 0)
        self.assertEqual(labels["missing"], 5)
        self.assertEqual(labels["evaluated"], 0)
        self.assertFalse(labels["accuracy_available"])
        self.assertEqual(labels["prediction_counts"], {"BENIGN": 4, "DDoS": 1})
        self.assertIsNone(result["evaluation"])

        replay = await self.read(f"{result['evidence_base']}/replay", owner)
        timing = quality["replay"]
        self.assertEqual((timing["eligible"], timing["missing_timestamp"], timing["invalid_timestamp"]), (3, 1, 1))
        self.assertEqual(replay["timed_flows"], timing["eligible"])
        self.assertEqual(replay["untimed_flows"], timing["missing_timestamp"] + timing["invalid_timestamp"])
        flows = await self.read(f"{result['evidence_base']}/flows", owner)
        reasons = {row["flow_number"]: row.get("shared_feature_exclusion") for row in flows["rows"]}
        self.assertEqual(reasons, {1: None, 2: None, 3: "duration_unit_mismatch", 4: "invalid_features", 5: "invalid_features"})
        self.assertEqual(flows["rows"][0]["flow_duration_us"], 0)
        self.assertIsNone(flows["rows"][2]["flow_duration_us"])

        legacy = result["capture_model_comparison"]
        self.assertEqual(legacy["coverage"], {"total_rows": 5, "scored_rows": 5, "labeled_rows": 0, "evaluated_rows": 0})
        for model in legacy["models"].values():
            self.assertEqual(model["predicted_benign"] + model["predicted_attack"], 5)
            self.assertIsNone(model["evaluation"])
        research = result["model_comparison"]
        self.assertEqual(research["population"]["eligible_rows"], shared["eligible"])
        self.assertEqual(research["population"]["exclusions"], shared["exclusions"])
        for model in research["models"]:
            self.assertEqual(sum(model["predictions"].values()), 2)
            self.assertIsNone(model["metrics"])

    @unittest.skipUnless(os.name == "posix", "Capture history uses durable analysis storage.")
    async def test_identical_recordings_are_owner_scoped_after_restart_and_deletion(self):
        manager = self.open_manager(durable=True)
        owner = await issue_job_session(self, self.client)
        other_owner = await issue_job_session(self, self.client)
        original = await analyze_capture(self, self.client, owner, CAPTURE, filename="original.csv")
        separate = await analyze_capture(self, self.client, other_owner, CAPTURE, filename="separate.csv")
        repeat = await analyze_capture(self, self.client, owner, CAPTURE, filename="renamed.csv")

        original_path, repeat_path, separate_path = (result["evidence_base"] for result in (original, repeat, separate))
        await self.read(original_path, status=401)
        await self.read(repeat_path, other_owner, status=404)
        self.assertEqual(repeat["capture_quality"]["provenance"]["duplicate_recordings"], [
            {"analysis_id": original["analysis_id"], "filename": "original.csv"},
        ])

        manager.close()
        self.open_manager(durable=True)
        reopened = (await self.read(original_path, owner))["result"]["capture_quality"]
        self.assertEqual(reopened["rows"], original["capture_quality"]["rows"])
        self.assertEqual(reopened["provenance"]["duplicate_recordings"], [
            {"analysis_id": repeat["analysis_id"], "filename": "renamed.csv"},
        ])
        isolated = (await self.read(separate_path, other_owner))["result"]["capture_quality"]
        self.assertEqual(isolated["provenance"]["duplicate_recordings"], [])

        removed = await self.client.delete(f"{repeat_path}/result", headers=owner)
        self.assertEqual(removed.status_code, 204, removed.text)
        await self.read(repeat_path, owner, status=404)
        retained = (await self.read(original_path, owner))["result"]["capture_quality"]
        self.assertEqual(retained["provenance"]["duplicate_recordings"], [])
