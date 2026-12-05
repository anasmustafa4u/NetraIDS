import asyncio
import hashlib
import hmac
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
from contextlib import ExitStack, asynccontextmanager, nullcontext
from importlib.util import find_spec
from pathlib import Path, PureWindowsPath
from threading import Event, RLock
from time import monotonic
from uuid import UUID
from typing import Annotated, Any, Dict, Literal, Optional

import numpy as np
import pandas as pd
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi import Path as RoutePath
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.requests import ClientDisconnect
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

from src.evidence_package import DIGEST_HEADER, EvidencePackageError, build_evidence_package
from src.evidence_queries import EvidenceFilters, EvidenceQueryError, read_flow_page, snapshot_reference, time_bound
from src.evidence_read import EvidenceCache, EvidenceReadCancelled, check_read
from src.evidence_revision_schema import MAX_SEGMENTS, RevisionInput
from src.evidence_store import FLOW_SIGNALS, query_events, query_flows, read_flow_signals, store_evidence
from src.analysis_job_store import CASEBOOK_FILENAME
from src.analysis_jobs import AnalysisJobManager, JobError
from src.casebook import Casebook, CasebookError
from src.capture_model_comparison import CaptureComparisonInputError, load_capture_comparison
from src.capture_quality import build_capture_quality, qualify_capture_features, read_capture_csv
from src.detection_policy import describe_detection_policy
from src.detection_policy_metrics import detection_decisions, evaluate_detection_policy
from src.evaluation_metrics import build_evaluation_summary
from src.evaluation_review import EvaluationReviewError, cutoff_preview, read_review
from src.flow_feed import FlowFeedError, copy_flow_snapshot, get_flow_snapshot, list_flow_snapshots
from src.flow_contract import PACKET_COUNT_FEATURES, normalize_flow_labels, normalize_packet_counts
from src.hybrid_detector import MODEL_DIR, FlowFeatureInputError, HybridNIDS
from src.incident_store import FeedbackConflict, IncidentNotFound, query_incidents, read_incident, record_feedback
from src.model_comparison import ResearchComparison
from src.model_comparison_benchmark import build_comparison_benchmark
from src.model_lifecycle import LifecycleError, ModelLifecycle, pinned_active_model_path
from src.model_monitoring import compare_shadow_model, load_drift_reference, measure_capture_drift
from src.model_provenance import describe_detector
from src.observability import REQUEST_ID_HEADER, RequestObservability
from src.pcap_converter import convert_pcap_to_csv, normalize_flow_columns
from src.replay_store import (
    ReplayFlowNotFound,
    ReplayUnavailable,
    ReplayWindowNotFound,
    read_replay,
    read_replay_position,
    read_replay_window,
)
from src.serving_bundle import ServingCatalog, score_capture
from src.serving_registry import ServingRegistry
from src.siem_delivery import SiemDelivery
from src.siem_export import LEGACY_PROFILE, OCSF_PROFILE, SiemExportError, build_siem_export, publish_siem_export
from src.topology_store import TopologyError, compare_topology_windows, read_topology, read_topology_flows
from src.traffic_features import (
    PORT_DIVERSITY_THRESHOLD,
    behavioral_flow_metadata,
    source_minute_event_table,
    source_minute_indicators,
    target_flood_analysis,
)


PROJECT_ROOT = Path(__file__).resolve().parent
TEST_PCAPS_DIR = PROJECT_ROOT / "test_pcaps"
SAMPLE_FILES = {
    "connect_scan": "connect_scan.pcap",
    "syn_flood": "syn_flood.pcap",
    "udp_flood": "udp_flood.pcap",
    "mixed_scan_and_benign": "mixed_scan_and_benign.pcap",
    "benign_only": "benign_only.pcap",
}

MAX_JOB_UPLOAD_BYTES = 64 * 1024 * 1024
MAX_JOB_CONVERTED_BYTES = 128 * 1024 * 1024
MAX_JOB_UPLOAD_SECONDS = 120
MAX_JOB_CONVERSION_SECONDS = 180
MAX_JOB_ROWS = 100_000
MAX_JOB_LABELS = 128
PREVIEW_ROWS = 500
PCAP_SUFFIXES = {".pcap", ".pcapng", ".pcap10"}
IncidentId = Annotated[str, RoutePath(pattern=r"^incident-[0-9]{6,}$", max_length=40)]
ReplayWindowIndex = Annotated[int, RoutePath(ge=0, le=2_147_483_647)]
FlowSnapshotId = Annotated[str, RoutePath(pattern=r"^[0-9a-f]{64}$")]


def _configured_directory(name):
    value = os.getenv(name)
    return Path(value).expanduser() if value else None


FLOW_FEED_DIR = _configured_directory("NETRA_FLOW_FEED_DIR")
SIEM_OUTBOX_DIR = _configured_directory("NETRA_SIEM_OUTBOX_DIR")
FRONTEND_DIR = _configured_directory("NETRA_FRONTEND_DIR")
INTEGRATION_TOKEN = os.getenv("NETRA_INTEGRATION_TOKEN")
MODEL_LIFECYCLE_PATH = Path(os.getenv("NETRA_MODEL_LIFECYCLE_STATE") or MODEL_DIR / "lifecycle-v1.json").expanduser()
SERVING_BUNDLE_DIR = _configured_directory("NETRA_SERVING_BUNDLE_DIR")
SERVING_STATE_PATH = _configured_directory("NETRA_SERVING_STATE") or MODEL_LIFECYCLE_PATH.with_name("serving-v1.json")
RESEARCH_CANDIDATES_DIR = _configured_directory("NETRA_RESEARCH_CANDIDATES_DIR") or PROJECT_ROOT / "data/processed/netraids-candidates-v1"
DEVELOPMENT_CAPTURE_SHA256 = frozenset(
    digest for digest in (item.strip() for item in os.getenv("NETRA_DEVELOPMENT_CAPTURE_SHA256", "").lower().split(","))
    if re.fullmatch(r"[0-9a-f]{64}", digest)
)

RESULTS_DIR = _configured_directory("NETRA_RESULTS_DIR") or Path(tempfile.gettempdir()) / "sentinelai_nids_results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)
SIEM_COLLECTOR_URL = os.getenv("NETRA_SIEM_COLLECTOR_URL")
siem_delivery = (
    SiemDelivery(RESULTS_DIR / "siem-delivery.sqlite3", SIEM_COLLECTOR_URL, os.getenv("NETRA_SIEM_COLLECTOR_TOKEN"))
    if SIEM_COLLECTOR_URL and SIEM_OUTBOX_DIR else None
)
DURABLE_JOBS = os.getenv("NETRA_DURABLE_JOBS") == "1"
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app):
    try:
        yield
    finally:
        await run_in_threadpool(job_manager.close)


app = FastAPI(
    title="NetraIDS API",
    description="Hybrid AI Network Intrusion Detection System — Random Forest, Isolation Forest & Behavioural Heuristics",
    version="2.2.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"] if FRONTEND_DIR is None else [],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=[REQUEST_ID_HEADER, DIGEST_HEADER, "X-Netra-Export-Profile", "X-Netra-Untimed-Findings"],
)
request_observability = RequestObservability()
app.middleware("http")(request_observability.observe)


@app.exception_handler(Exception)
async def handle_unexpected_error(request: Request, _exc: Exception):
    return JSONResponse(
        {"detail": "An internal server error occurred."},
        status_code=500,
        headers={"Cache-Control": "no-store", REQUEST_ID_HEADER: request.state.request_id},
    )


detector = None
detector_error = None

try:
    initial_detector = HybridNIDS(rf_path=pinned_active_model_path(MODEL_LIFECYCLE_PATH, MODEL_DIR))
    detector = ModelLifecycle(
        MODEL_LIFECYCLE_PATH, model_dir=MODEL_DIR, default_detector=initial_detector,
        loader=initial_detector.with_random_forest,
    )
    print("NetraIDS models loaded successfully.")
except Exception as exc:
    detector_error = f"{type(exc).__name__}: {exc}"
    print(f"Model loading failed: {detector_error}")

serving_registry = None
serving_change_lock = RLock()
serving_error = None
serving_catalog = None
try:
    serving_catalog = ServingCatalog(SERVING_BUNDLE_DIR)
    serving_registry = ServingRegistry(SERVING_STATE_PATH, serving_catalog)
except Exception:
    logger.exception("Could not load the qualified detector serving registry.")
    if SERVING_BUNDLE_DIR is not None or SERVING_STATE_PATH.exists():
        serving_error = "The qualified detector serving registry could not be loaded. Check its state and installed bundles."

comparison_benchmark = None
research_comparison = None
if serving_catalog is not None:
    try:
        comparison_benchmark = build_comparison_benchmark(serving_catalog)
        research_comparison = ResearchComparison(serving_catalog, RESEARCH_CANDIDATES_DIR)
    except (ValueError, KeyError, TypeError):
        logger.exception("Could not validate the expanded model comparison benchmark.")

capture_comparison = None
try:
    capture_comparison = load_capture_comparison()
except FileNotFoundError:
    logger.info("Capture comparison models are unavailable until the local bundle is built.")
except Exception:
    logger.exception("Could not load the local capture comparison models.")

drift_reference = None
try:
    drift_reference = load_drift_reference()
except (OSError, ValueError):
    logger.exception("Could not load the capture drift reference.")


def _detector_snapshot():
    current = detector
    if isinstance(current, ModelLifecycle):
        snapshot = current.snapshot()
        return snapshot.active_detector, snapshot.shadow_detector, snapshot.revision
    return current, None, None


def _serving_health_error(snapshot=None):
    if snapshot is None and serving_registry is not None:
        snapshot = serving_registry.snapshot()
    return serving_error or (snapshot.active_error if snapshot is not None else None)


@app.get("/")
def home():
    if FRONTEND_DIR is not None:
        index = FRONTEND_DIR / "index.html"
        if not index.is_file():
            raise HTTPException(503, "The deployed frontend is unavailable.")
        return FileResponse(index, headers={"Cache-Control": "no-cache"})
    active, _, _ = _detector_snapshot()
    return {
        "name": "NetraIDS API",
        "system": "Hybrid Network Intrusion Detection System",
        "status": "online",
        "version": "2.2.0",
        "detector_ready": active is not None and _serving_health_error() is None,
        "generalized_model_ready": bool(getattr(active, "generalized_model_ready", False)),
        "capture_comparison_ready": capture_comparison is not None,
        "max_file_size_mb": MAX_JOB_UPLOAD_BYTES // (1024 * 1024),
        "max_rows_per_analysis": MAX_JOB_ROWS,
        "preview_rows": PREVIEW_ROWS,
        "managed_job_max_upload_bytes": MAX_JOB_UPLOAD_BYTES,
        "managed_job_max_flows": MAX_JOB_ROWS,
        "detector_error": detector_error,
    }


@app.get("/health")
def health():
    active, _, _ = _detector_snapshot()
    error = _serving_health_error()
    return {
        "api_status": "online",
        "detector_ready": active is not None and error is None,
        "generalized_model_ready": bool(getattr(active, "generalized_model_ready", False)),
        "capture_comparison_ready": capture_comparison is not None,
        "managed_job_max_upload_bytes": MAX_JOB_UPLOAD_BYTES,
        "detector_error": detector_error or error,
    }


@app.get("/livez", include_in_schema=False)
def liveness():
    return JSONResponse({"status": "alive"}, headers={"Cache-Control": "no-store"})


@app.get("/readyz", include_in_schema=False)
def readiness():
    active, _, _ = _detector_snapshot()
    checks = {
        "detector": active is not None and _serving_health_error() is None,
        "analysis_worker": job_manager.observability_snapshot()["available"],
        "results_storage": RESULTS_DIR.is_dir() and os.access(RESULTS_DIR, os.R_OK | os.W_OK | os.X_OK),
        "frontend": FRONTEND_DIR is None or (FRONTEND_DIR / "index.html").is_file(),
    }
    ready = all(checks.values())
    return JSONResponse(
        {"status": "ready" if ready else "unavailable", "checks": checks},
        status_code=200 if ready else 503,
        headers={"Cache-Control": "no-store"},
    )


@app.get("/metrics", include_in_schema=False)
def metrics():
    active, _, _ = _detector_snapshot()
    return Response(
        request_observability.prometheus(
            job_manager.observability_snapshot(), detector_ready=active is not None,
            delivery_metrics=siem_delivery.metrics() if siem_delivery is not None else None,
        ),
        media_type="text/plain; version=0.0.4",
        headers={"Cache-Control": "no-store"},
    )


def _capture_sha256(path: Path, checkpoint) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            if checkpoint is not None:
                checkpoint("reading")
            digest.update(chunk)
    return digest.hexdigest()


def _compare_uploaded_models(features, actual_labels, checkpoint):
    reason = "The three comparison models could not load on the server."
    if capture_comparison is not None:
        try:
            labels = actual_labels.set_axis(features.index) if actual_labels is not None else None
            return capture_comparison.compare(features, labels, checkpoint=checkpoint)
        except CaptureComparisonInputError as exc:
            reason = str(exc)
    labeled = 0 if actual_labels is None else int(actual_labels.notna().sum())
    return {
        "schema_version": 1,
        "status": "unavailable",
        "reason": reason,
        "total_flows": len(features),
        "labeled_flows": labeled,
        "coverage": {
            "total_rows": len(features),
            "scored_rows": 0,
            "labeled_rows": labeled,
            "evaluated_rows": 0,
        },
    }


def _capture_model_monitoring(features, actual_labels, active_labels, active, shadow, revision, checkpoint):
    report = {
        "lifecycle_revision": revision,
        "active": getattr(active, "model_fingerprints", {}).get("random_forest"),
        "shadow": getattr(shadow, "model_fingerprints", {}).get("random_forest"),
        "drift": measure_capture_drift(features, drift_reference) if drift_reference is not None else None,
        "comparison": None,
    }
    candidate_labels = None
    if shadow is not None:
        if checkpoint is not None:
            checkpoint("shadow_scoring")
        try:
            candidate_labels = shadow.predict_random_forest(features).reset_index(drop=True)
            report["comparison"] = compare_shadow_model(active_labels, candidate_labels, actual_labels)
        except Exception:
            logger.exception("Shadow Random Forest could not score this capture.")
            report["shadow_error"] = "The shadow candidate could not score this capture."
            candidate_labels = None
    return report, candidate_labels


def _capture_serving(snapshot, serving_features, results, legacy_flags, capture_sha256, *, checkpoint):
    report = {
        "revision": snapshot.revision if snapshot is not None else None,
        "active": None, "shadow": None,
        "primary_decision_source": "legacy", "primary": None,
        "shadow_comparison": None, "shadow_error": None,
    }
    if snapshot is None:
        return report, legacy_flags
    report["shadow"] = snapshot.shadow_reference
    report["shadow_error"] = snapshot.shadow_error
    if snapshot.exposure_percent:
        bucket = int(capture_sha256, 16) % 100
        report["rollout"] = {
            "exposure_percent": snapshot.exposure_percent, "bucket": bucket,
            "arm": "fallback" if bucket < snapshot.exposure_percent else "baseline",
            "baseline": snapshot.active.identity if snapshot.active is not None else None,
        }
    if snapshot.active is None and snapshot.shadow is None:
        return report, legacy_flags

    if checkpoint is not None:
        checkpoint("predicting")
    eligible, reasons = serving_features
    active_flags = legacy_flags
    if snapshot.active is not None:
        scores, active_flags, summary = score_capture(snapshot.active, eligible, reasons)
        results["primary_model_score"] = scores
        results["is_primary_model_alert"] = active_flags
        report.update(active=snapshot.active.identity, primary=summary, primary_decision_source="qualified_candidate")

    if snapshot.shadow is not None:
        if checkpoint is not None:
            checkpoint("predicting")
        try:
            scores, shadow_flags, summary = score_capture(snapshot.shadow, eligible, reasons)
        except Exception:
            logger.exception("Could not score the configured research shadow model.")
            report["shadow_error"] = "The configured research shadow could not score this capture."
        else:
            results["research_shadow_score"] = scores
            results["is_research_shadow_alert"] = shadow_flags
            compared = active_flags.notna() & shadow_flags.notna()
            active_only = int((active_flags[compared] & ~shadow_flags[compared]).sum())
            shadow_only = int((~active_flags[compared] & shadow_flags[compared]).sum())
            report["shadow_comparison"] = {
                **summary, "compared_rows": int(compared.sum()), "disagreement_rows": active_only + shadow_only,
                "active_only_alerts": active_only, "shadow_only_alerts": shadow_only,
            }
            if report.get("rollout", {}).get("arm") == "fallback":
                results["primary_model_score"] = scores
                results["is_primary_model_alert"] = shadow_flags
                report.update(active=snapshot.shadow.identity, primary=summary, primary_decision_source="qualified_candidate")
                report["rollout"]["arm"] = "challenger"
    return report, active_flags


def _evaluation_review_inputs(
    results, decisions, policy, serving, monitoring, *, labels, legacy_flags, shadow_labels, capture_sha256,
    baseline_flags,
):
    recorded = {key: flags for key, flags in decisions.items() if flags is not None}
    definitions = {
        key: {
            "label": policy["signals"][key]["label"],
            "artifact_sha256": policy["signals"][key].get("artifact", {}).get("sha256"),
            "cutoff": None,
        }
        for key in recorded
    }
    scores = {}
    for key, values in (
        ("binary_classifier", results.get("binary_classifier_score", results.get("generalized_attack_probability"))),
        ("isolation_forest", results.get("anomaly_score")),
    ):
        if key in recorded and values is not None:
            condition = policy["signals"][key]["conditions"][0]
            definitions[key]["cutoff"] = {"operator": condition["operator"], "value": condition["value"]}
            scores[key] = values

    recorded["active_policy"] = results.get("is_primary_model_alert", legacy_flags)
    definitions["active_policy"] = {"label": "Active model policy", "cutoff": None}
    for key, label, identity, score_column in (
        ("active_policy", "Active model policy", serving["active"], "primary_model_score"),
        ("qualified_shadow", "Research shadow", serving["shadow"], "research_shadow_score"),
    ):
        if identity is not None and score_column in results:
            definitions[key] = {
                "label": f"{label} ({identity['candidate_id']})",
                "artifact_sha256": identity.get("sha256"),
                "cutoff": {"operator": identity["comparison"], "value": identity["cutoff"]},
            }
            scores[key] = results[score_column]
    if "is_research_shadow_alert" in results:
        recorded["qualified_shadow"] = results["is_research_shadow_alert"]
    if serving.get("rollout", {}).get("arm") == "challenger":
        recorded.pop("qualified_shadow")
        definitions.pop("qualified_shadow")
        scores.pop("qualified_shadow")
        baseline = serving["rollout"]["baseline"]
        recorded["rollout_baseline"] = baseline_flags
        definitions["rollout_baseline"] = {
            "label": "Rollout baseline", "artifact_sha256": baseline["sha256"] if baseline else None, "cutoff": None,
        }
    if shadow_labels is not None:
        recorded["legacy_shadow"] = normalize_flow_labels(shadow_labels).ne("BENIGN")
        definitions["legacy_shadow"] = {
            "label": "Shadow Random Forest",
            "artifact_sha256": (monitoring["shadow"] or {}).get("sha256"),
            "cutoff": None,
        }
    return {
        "decisions": recorded, "definitions": definitions, "labels": labels, "scores": scores,
        "capture_sha256": capture_sha256, "policy_sha256": policy["sha256"],
    }


def _run_detection_pipeline(
    data_path: Path,
    original_filename: str,
    suffix: str,
    *,
    raw_capture_path: Path,
    analysis_id: str,
    output_dir: Path,
    checkpoint=None,
) -> Dict[str, Any]:
    with serving_change_lock:
        active, shadow, lifecycle_revision = _detector_snapshot()
        serving_snapshot = serving_registry.snapshot() if serving_registry is not None else None
    error = _serving_health_error(serving_snapshot)
    if error is not None:
        raise HTTPException(503, error)
    if active is None:
        raise HTTPException(
            status_code=503,
            detail=f"Detection models unavailable: {detector_error}",
        )

    if checkpoint is not None:
        checkpoint("reading")
    try:
        capture_sha256 = _capture_sha256(raw_capture_path, checkpoint)
    except OSError as exc:
        raise HTTPException(status_code=400, detail="Could not read the original capture.") from exc
    try:
        df = read_capture_csv(
            data_path,
            low_memory=False,
            nrows=MAX_JOB_ROWS + 1,
        )
    except Exception as exc:
        source_type = "converted flow CSV" if suffix != ".csv" else "CSV"
        raise HTTPException(
            status_code=400,
            detail=f"Could not read {source_type}: {exc}",
        ) from exc

    if df.empty:
        raise HTTPException(
            status_code=400,
            detail="The file contains no flow records.",
        )
    if len(df) > MAX_JOB_ROWS:
        raise HTTPException(
            status_code=413,
            detail=f"This job supports up to {MAX_JOB_ROWS:,} flows. Choose a smaller capture.",
        )

    try:
        df = normalize_flow_columns(
            df,
            active.feature_columns,
            convert_time_units=suffix in PCAP_SUFFIXES,
            normalize_counts=False,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    missing_features = [
        feature for feature in active.feature_columns if feature not in df.columns
    ]
    if missing_features:
        raise HTTPException(
            status_code=422,
            detail=(
                f"Input is missing {len(missing_features)} required model "
                f"features: {', '.join(missing_features[:8])}. Provide a "
                "CIC-IDS-compatible flow CSV or PCAP."
            ),
        )

    packet_count_columns = df.columns.intersection(PACKET_COUNT_FEATURES)
    packet_count_observations = df.loc[:, packet_count_columns].copy()
    for column in packet_count_columns:
        df[column] = normalize_packet_counts(packet_count_observations[column])

    # Preserve labels separately; never pass them as prediction targets or features
    actual_labels = None
    if "Label" in df.columns:
        actual_labels = normalize_flow_labels(df["Label"]).reset_index(drop=True)
        if actual_labels.nunique(dropna=True) > MAX_JOB_LABELS:
            raise HTTPException(
                status_code=422,
                detail=f"This job supports at most {MAX_JOB_LABELS} distinct ground-truth labels.",
            )

    model_features = df.drop(columns="Label", errors="ignore")
    if checkpoint is not None:
        checkpoint("predicting")
    try:
        predictions = active.predict(model_features)
    except FlowFeatureInputError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    comparison = _compare_uploaded_models(model_features, actual_labels, checkpoint)

    if not isinstance(predictions, pd.DataFrame):
        predictions = pd.DataFrame(predictions)

    results_df = predictions.copy().reset_index(drop=True)

    if len(results_df) != len(df):
        raise RuntimeError(
            f"Expected {len(df)} predictions, got {len(results_df)}."
        )

    if "predicted_class" not in results_df.columns:
        raise RuntimeError(
            "Detector output does not contain 'predicted_class'."
        )

    predicted_labels = normalize_flow_labels(results_df["predicted_class"])
    results_df["predicted_class"] = predicted_labels
    model_monitoring, shadow_labels = _capture_model_monitoring(
        model_features, actual_labels, predicted_labels, active, shadow, lifecycle_revision, checkpoint,
    )
    legacy_model_flags = predicted_labels.ne("BENIGN").fillna(False)
    for flag_column in ("is_generalized_attack", "is_anomaly"):
        if flag_column in results_df.columns:
            legacy_model_flags |= results_df[flag_column].fillna(False).astype(bool)

    if checkpoint is not None:
        checkpoint("qualifying_capture")
    eligible, exclusions, units = qualify_capture_features(model_features, converted_pcap=suffix in PCAP_SUFFIXES)
    if "flow_duration_us" in results_df:
        # Keep the legacy model decision, but avoid publishing a duration in
        # microseconds if the source unit is incompatible or ambiguous.
        results_df.loc[exclusions.str.startswith("duration_unit_"), "flow_duration_us"] = np.nan
    serving_features = eligible, exclusions
    model_serving, baseline_flags = _capture_serving(
        serving_snapshot, serving_features, results_df, legacy_model_flags, capture_sha256, checkpoint=checkpoint,
    )

    capture_filename = PureWindowsPath(original_filename).name
    capture_format = suffix.removeprefix(".")
    detector_provenance = describe_detector(active, source_format=capture_format)
    detection_policy = describe_detection_policy(active, detector_provenance)
    model_comparison = None
    if research_comparison is not None:
        model_comparison = research_comparison.compare(
            *serving_features, actual_labels,
            capture={"sha256": capture_sha256, "filename": capture_filename, "format": capture_format, "analysis_id": analysis_id},
            primary_flags=results_df.get("is_primary_model_alert", legacy_model_flags),
            primary_identity=model_serving["active"], detector=detector_provenance, policy=detection_policy,
            checkpoint=checkpoint,
        )
    if checkpoint is not None:
        checkpoint("building_evidence")
    binary_ready = getattr(active, "generalized_model_ready", False)
    evaluation_summary = build_evaluation_summary(
        actual_labels,
        results_df,
        binary_threshold=getattr(active, "generalized_threshold", None) if binary_ready else None,
    )

    # Optional evaluation against ground truth labels
    evaluation = None
    if actual_labels is not None:
        valid = actual_labels.notna() & predicted_labels.notna()

        y_true = actual_labels[valid].astype(str)
        y_pred = predicted_labels[valid].astype(str)

        if len(y_true) > 0:
            classes = sorted(set(y_true) | set(y_pred))
            saved_classes = getattr(getattr(active, "rf_model", None), "classes_", [])
            rf_classes = set(normalize_flow_labels(saved_classes).dropna())
            actual_support = y_true.value_counts().to_dict()
            unsupported_actual = {
                str(name): int(count)
                for name, count in actual_support.items()
                if str(name) not in rf_classes
            }

            evaluation = {
                "evaluated_rows": int(len(y_true)),
                "accuracy": float(accuracy_score(y_true, y_pred)),
                "balanced_accuracy": float(balanced_accuracy_score(y_true, y_pred)),
                "precision_macro": float(
                    precision_score(
                        y_true,
                        y_pred,
                        average="macro",
                        zero_division=0,
                    )
                ),
                "recall_macro": float(
                    recall_score(
                        y_true,
                        y_pred,
                        average="macro",
                        zero_division=0,
                    )
                ),
                "f1_macro": float(
                    f1_score(
                        y_true,
                        y_pred,
                        average="macro",
                        zero_division=0,
                    )
                ),
                "classes": classes,
                "unsupported_actual_label_counts": unsupported_actual,
                "supported_actual_rows": int(
                    sum(count for name, count in actual_support.items() if str(name) in rf_classes)
                ),
                "confusion_matrix": confusion_matrix(
                    y_true,
                    y_pred,
                    labels=classes,
                ).tolist(),
                "classification_report": classification_report(
                    y_true,
                    y_pred,
                    labels=classes,
                    output_dict=True,
                    zero_division=0,
                ),
                "note": (
                    "Strict label comparison. Actual labels absent from Random Forest training "
                    "classes are counted as unmatched, not mapped to another family."
                ),
            }

    generalization_evaluation = None
    if (
        actual_labels is not None
        and binary_ready
        and "is_generalized_attack" in results_df.columns
    ):
        valid_generalization = (
            actual_labels.notna()
            & results_df["is_generalized_attack"].notna()
        )
        if valid_generalization.any():
            y_true_attack = (
                actual_labels[valid_generalization]
                .ne("BENIGN")
                .astype(int)
            )
            y_pred_attack = (
                results_df.loc[
                    valid_generalization, "is_generalized_attack"
                ]
                .astype(bool)
                .astype(int)
            )
            generalization_evaluation = {
                "evaluated_rows": int(len(y_true_attack)),
                "accuracy": float(accuracy_score(y_true_attack, y_pred_attack)),
                "balanced_accuracy": float(
                    balanced_accuracy_score(y_true_attack, y_pred_attack)
                ),
                "precision_attack": float(
                    precision_score(y_true_attack, y_pred_attack, zero_division=0)
                ),
                "recall_attack": float(
                    recall_score(y_true_attack, y_pred_attack, zero_division=0)
                ),
                "f1_attack": float(
                    f1_score(y_true_attack, y_pred_attack, zero_division=0)
                ),
                "confusion_matrix": confusion_matrix(
                    y_true_attack, y_pred_attack, labels=[0, 1]
                ).tolist(),
                "note": "Binary BENIGN-versus-ATTACK evaluation for generalized classifier.",
            }

    if actual_labels is not None:
        results_df["actual_class_for_evaluation"] = actual_labels

    class_counts = {
        str(name): int(count)
        for name, count in predicted_labels.value_counts().items()
    }

    anomaly_count = 0
    if "is_anomaly" in results_df.columns:
        anomaly_count = int(
            results_df["is_anomaly"]
            .fillna(False)
            .astype(bool)
            .sum()
        )

    logger.info(
        "Analysis complete: rows=%d predicted_classes=%s anomalies=%d",
        len(df),
        class_counts,
        anomaly_count,
    )

    model_generalized_attack_count = 0
    if "is_model_generalized_attack" in results_df.columns:
        model_generalized_attack_count = int(
            results_df["is_model_generalized_attack"]
            .fillna(False)
            .astype(bool)
            .sum()
        )
    elif "is_generalized_attack" in results_df.columns:
        model_generalized_attack_count = int(
            results_df["is_generalized_attack"]
            .fillna(False)
            .astype(bool)
            .sum()
        )

    source_burst_alert_count = 0
    if "is_source_burst_alert" in results_df.columns:
        source_burst_alert_count = int(
            results_df["is_source_burst_alert"]
            .fillna(False)
            .astype(bool)
            .sum()
        )

    any_flow_flag = legacy_model_flags
    high_rate_multiport_flow_count = int(
        results_df.get(
            "is_high_rate_multiport_activity",
            pd.Series(False, index=results_df.index),
        )
        .fillna(False)
        .astype(bool)
        .sum()
    )
    source_burst_flow_count = source_burst_alert_count

    flow_metadata = behavioral_flow_metadata(df)
    ports = results_df.get("unique_destination_ports_per_source_minute")
    destinations = results_df.get("unique_destination_ips_per_source_minute")
    if ports is None or destinations is None:
        diversity = source_minute_indicators(df, metadata=flow_metadata)
        ports, destinations = diversity["ports"], diversity["destinations"]
    behavioral_events = source_minute_event_table(
        df,
        ports,
        destinations,
        getattr(active, "source_burst_threshold", None),
        metadata=flow_metadata,
    )

    source_burst_event_count = int(
        behavioral_events.get(
            "source_burst_rule", pd.Series(dtype=bool)
        ).sum()
    ) if not behavioral_events.empty else 0
    high_rate_multiport_event_count = int(
        behavioral_events.get(
            "high_rate_multiport_rule", pd.Series(dtype=bool)
        ).sum()
    ) if not behavioral_events.empty else 0
    behavioral_alerts = behavioral_events.to_dict(orient="records") if not behavioral_events.empty else []

    target_flood_flags, target_flood_events = target_flood_analysis(df, metadata=flow_metadata)
    results_df["is_target_flood_activity"] = target_flood_flags
    counting_note = (
        "All counts are flow-level. flagged_flow_count is the union of "
        "known-class model flags, generalized model flags, and anomalies. "
        "Source-rate and port-diversity heuristics are separate and are "
        "not included. These are not deduplicated incidents."
    )
    if model_serving["active"] is not None:
        any_flow_flag = results_df["is_primary_model_alert"].fillna(False) | target_flood_flags
        for flag_column in ("is_source_burst_alert", "is_high_rate_multiport_activity"):
            if flag_column in results_df:
                any_flow_flag |= results_df[flag_column].fillna(False).astype(bool)
        counting_note = "Flagged flows are the union of qualified primary alerts and behavioral signals."
    flagged_flow_count = int(any_flow_flag.sum())
    target_flood_flow_count = int(target_flood_flags.sum())
    target_flood_alerts = target_flood_events.to_dict(orient="records") if not target_flood_events.empty else []

    behavioral_findings = {
        "classification": (
            "Source-minute behavioral signals observed"
            if behavioral_alerts
            else (
                "Flood of unanswered flows to one target observed"
                if target_flood_flow_count
                else "No source-minute behavioral signals observed"
            )
        ),
        "target_flood_flow_count": target_flood_flow_count,
        "target_flood_events": target_flood_alerts,
        "source_burst_event_count": source_burst_event_count,
        "source_burst_flow_count": source_burst_flow_count,
        "high_rate_multiport_event_count": high_rate_multiport_event_count,
        "high_rate_multiport_flow_count": high_rate_multiport_flow_count,
        "destination_port_diversity_threshold": PORT_DIVERSITY_THRESHOLD,
        "source_flow_burst_threshold": getattr(
            active, "source_burst_threshold", None
        ),
        "events": behavioral_alerts,
        "note": (
            "One event is one source-IP/minute key; flow_count reports the "
            "associated rows. Rules use source rate and destination-port diversity."
        ),
    }

    evaluation_metadata = flow_metadata.reset_index(drop=True)
    decisions = detection_decisions(results_df, evaluation_metadata, detection_policy)
    detection_policy["evaluation"] = evaluate_detection_policy(
        actual_labels, results_df, evaluation_metadata, detection_policy, decisions=decisions,
    )
    evaluation_review = _evaluation_review_inputs(
        results_df, decisions, detection_policy, model_serving, model_monitoring,
        labels=actual_labels, legacy_flags=legacy_model_flags, shadow_labels=shadow_labels, capture_sha256=capture_sha256,
        baseline_flags=baseline_flags,
    )
    capture_quality = build_capture_quality(
        df,
        metadata=flow_metadata, labels=actual_labels, predicted_labels=predicted_labels,
        eligible=eligible, reasons=exclusions, units=units, filename=capture_filename,
        capture_format=capture_format, capture_sha256=capture_sha256, detector=detector_provenance,
        packet_count_observations=packet_count_observations,
        imputed_feature_count=results_df.get("imputed_feature_count"),
    )
    analysis_manifest = {
        "schema_version": 1,
        "capture": {
            "filename": capture_filename,
            "format": capture_format,
            "total_flows": len(df),
            "sha256": capture_sha256,
        },
        "detector": detector_provenance,
        "policy": {
            "version": detection_policy["version"],
            "sha256": detection_policy["sha256"],
        },
    }
    if lifecycle_revision is not None:
        analysis_manifest["lifecycle"] = {
            "revision": lifecycle_revision,
            "active": model_monitoring["active"],
            "shadow": model_monitoring["shadow"],
        }
    if serving_snapshot is not None:
        analysis_manifest["serving"] = {
            key: model_serving[key] for key in ("revision", "active", "shadow", "primary_decision_source")
        }
        if "rollout" in model_serving:
            analysis_manifest["serving"]["rollout"] = model_serving["rollout"]

    results_path = output_dir / f"{analysis_id}.csv"
    evidence_path = output_dir / f"{analysis_id}.sqlite3"
    try:
        with tempfile.TemporaryDirectory(prefix="evidence_", dir=output_dir) as directory:
            staged_results = Path(directory) / "results.csv"
            staged_evidence = Path(directory) / "evidence.sqlite3"
            evidence_summary = store_evidence(
                staged_evidence, results_df, df, active,
                behavioral_alerts, target_flood_alerts, target_flood_flags,
                checkpoint=checkpoint, metadata=flow_metadata, shared_feature_exclusions=exclusions,
                evaluation_review=evaluation_review,
                rollout_baseline_flags=baseline_flags,
            )
            if checkpoint is not None:
                checkpoint("building_evidence")
            results_df.to_csv(staged_results, index=False, na_rep="")
            staged_evidence.replace(evidence_path)
            staged_results.replace(results_path)
    except Exception:
        evidence_path.unlink(missing_ok=True)
        results_path.unlink(missing_ok=True)
        raise

    preview_df = results_df.head(PREVIEW_ROWS).replace([np.inf, -np.inf], np.nan)
    preview_df = preview_df.astype(object)
    preview_df = preview_df.where(pd.notna(preview_df), None)

    return {
        "analysis_id": analysis_id,
        "filename": capture_filename,
        "total_flows": int(len(df)),
        "anomaly_count": anomaly_count,
        "generalized_attack_count": model_generalized_attack_count,
        "model_generalized_attack_count": model_generalized_attack_count,
        "source_burst_event_count": source_burst_event_count,
        "source_burst_flow_count": source_burst_flow_count,
        "high_rate_multiport_event_count": high_rate_multiport_event_count,
        "high_rate_multiport_flow_count": high_rate_multiport_flow_count,
        "target_flood_flow_count": target_flood_flow_count,
        "flagged_flow_count": flagged_flow_count,
        "behavioral_findings": behavioral_findings,
        "evidence_summary": evidence_summary,
        "counting_note": counting_note,
        "class_counts": class_counts,
        "columns": list(results_df.columns),
        "results": preview_df.to_dict(orient="records"),
        "preview_rows": min(PREVIEW_ROWS, len(results_df)),
        "evaluation": evaluation,
        "generalization_evaluation": generalization_evaluation,
        "evaluation_summary": evaluation_summary,
        "capture_quality": capture_quality,
        "capture_model_comparison": comparison,
        "model_comparison": model_comparison,
        "model_monitoring": model_monitoring,
        "model_serving": model_serving,
        "detection_policy": detection_policy,
        "analysis_manifest": analysis_manifest,
    }


@app.get("/samples")
def list_samples():
    """List the benchmark PCAPs installed on this server."""
    samples = [
        {
            "id": "connect_scan",
            "name": "TCP Connect PortScan",
            "filename": "connect_scan.pcap",
            "attacker_ip": "10.9.0.66",
            "attack_type": "PortScan",
            "expected_verdict": "Elevated / PortScan",
            "description": "TCP connect scan across 1,000 target ports from attacker host 10.9.0.66",
        },
        {
            "id": "syn_flood",
            "name": "Distributed SYN Flood DDoS",
            "filename": "syn_flood.pcap",
            "attacker_ip": "10.9.1.1 - 10.9.1.20",
            "attack_type": "DDoS / SYN Flood",
            "expected_verdict": "Critical Threat",
            "description": "High-volume volumetric SYN flood from 20 distributed bots exhausting socket buffers",
        },
        {
            "id": "udp_flood",
            "name": "UDP Flood DDoS",
            "filename": "udp_flood.pcap",
            "attacker_ip": "10.9.1.1 - 10.9.1.5",
            "attack_type": "UDP Flood",
            "expected_verdict": "Critical Threat",
            "description": "High-rate UDP packet flood aimed at link saturation and socket exhaustion",
        },
        {
            "id": "mixed_scan_and_benign",
            "name": "Stealth Scan in Normal Traffic",
            "filename": "mixed_scan_and_benign.pcap",
            "attacker_ip": "10.9.0.66",
            "attack_type": "PortScan & Normal Traffic",
            "expected_verdict": "Warning / Mixed",
            "description": "Normal enterprise traffic concealing an active reconnaissance scan",
        },
        {
            "id": "benign_only",
            "name": "Clean Enterprise Baseline",
            "filename": "benign_only.pcap",
            "attacker_ip": "None",
            "attack_type": "BENIGN",
            "expected_verdict": "Network Clean",
            "description": "Normal benign application traffic with zero attacks or anomalous flows",
        },
    ]
    return [sample for sample in samples if (TEST_PCAPS_DIR / sample["filename"]).is_file()]


@app.get("/simulate-stream")
def simulate_stream():
    """Generates synthetic real-time telemetry flows for the live packet stream simulator."""
    import random
    import time

    base_time = time.time()
    traffic_types = [
        {"class": "BENIGN", "is_anomaly": False, "prob": 0.02, "sport": 443, "dport": random.randint(1024, 65535)},
        {"class": "BENIGN", "is_anomaly": False, "prob": 0.05, "sport": 80, "dport": random.randint(1024, 65535)},
        {"class": "BENIGN", "is_anomaly": False, "prob": 0.01, "sport": 53, "dport": random.randint(1024, 65535)},
        {"class": "DDoS", "is_anomaly": True, "prob": 0.98, "sport": random.randint(1024, 65535), "dport": 80},
        {"class": "PortScan", "is_anomaly": True, "prob": 0.91, "sport": 45120, "dport": random.randint(20, 1000)},
    ]

    flows = []
    for i in range(15):
        t = random.choices(traffic_types, weights=[60, 20, 10, 5, 5])[0]
        flows.append({
            "flow_id": f"FL-{int(base_time * 1000) % 1000000}-{i:02d}",
            "timestamp": time.strftime("%H:%M:%S", time.localtime(base_time - (15 - i) * 0.4)),
            "source_ip": f"192.168.1.{random.randint(10, 150)}" if t["class"] == "BENIGN" else "10.9.0.66",
            "destination_ip": "172.16.0.5",
            "source_port": t["sport"],
            "destination_port": t["dport"],
            "protocol": 6 if t["sport"] != 53 else 17,
            "predicted_class": t["class"],
            "is_anomaly": t["is_anomaly"],
            "attack_probability": t["prob"],
            "packets_per_sec": random.randint(120, 4800) if t["class"] != "BENIGN" else random.randint(10, 120),
            "bytes": random.randint(64, 1500),
        })

    return {
        "status": "active",
        "throughput_mbps": round(random.uniform(42.5, 128.4), 2),
        "packets_per_second": random.randint(8500, 24000),
        "active_connections": random.randint(310, 680),
        "flows": flows,
    }


def _validate_flow_signal(signal):
    if signal not in FLOW_SIGNALS:
        raise HTTPException(
            status_code=422,
            detail=f"Unknown flow signal. Use one of: {', '.join(FLOW_SIGNALS)}.",
        )
    return signal


def _flow_page(path, *, q, signal, event_id, flow_number, limit, offset):
    return query_flows(
        path, q=q, signal=_validate_flow_signal(signal), event_id=event_id,
        flow_number=flow_number, limit=limit, offset=offset,
    )


async def _read_evidence_request(request, reader):
    disconnected = Event()

    async def listen():
        while (await request.receive())["type"] != "http.disconnect":
            pass
        disconnected.set()

    watcher = asyncio.create_task(listen())
    try:
        return await run_in_threadpool(reader, disconnected.is_set)
    except EvidenceReadCancelled as exc:
        raise JobError(499, "The evidence request was canceled.") from exc
    finally:
        disconnected.set()
        watcher.cancel()
        await asyncio.gather(watcher, return_exceptions=True)


def _incident_detail(path, incident_id, *, review_limit=1, review_offset=0):
    try:
        return read_incident(path, incident_id, review_limit=review_limit, review_offset=review_offset)
    except IncidentNotFound as exc:
        raise JobError(404, "Incident not found in this analysis.") from exc


def _incident_flows(path, incident_id, *, limit, offset, flow_number=None):
    _incident_detail(path, incident_id)
    return query_flows(
        path, q="", signal="all", event_id=None, incident_id=incident_id,
        flow_number=flow_number, limit=limit, offset=offset,
    )


def _replay_pages(
    flow_limit: int = Query(25, ge=1, le=100),
    flow_offset: int = Query(0, ge=0, le=2_147_483_647),
    event_limit: int = Query(10, ge=1, le=100),
    event_offset: int = Query(0, ge=0, le=2_147_483_647),
    incident_limit: int = Query(10, ge=1, le=100),
    incident_offset: int = Query(0, ge=0, le=2_147_483_647),
):
    return {
        "flow_limit": flow_limit, "flow_offset": flow_offset,
        "event_limit": event_limit, "event_offset": event_offset,
        "incident_limit": incident_limit, "incident_offset": incident_offset,
    }


_REPLAY_OVERVIEWS = EvidenceCache(capacity=128)


def _replay_overview(path, *, buckets, cancelled=None):
    try:
        return read_replay(path, buckets=buckets, cancelled=cancelled)
    except ReplayUnavailable as exc:
        raise JobError(409, "Replay is unavailable for this analysis. Analyze the capture again.") from exc


def _replay_window(path, window_index, pages, cancelled=None):
    try:
        return read_replay_window(path, window_index, cancelled=cancelled, **pages)
    except ReplayUnavailable as exc:
        raise JobError(409, "Replay is unavailable for this analysis. Analyze the capture again.") from exc
    except ReplayWindowNotFound as exc:
        raise JobError(404, "Replay window not found in this analysis.") from exc


def _convert_job_capture(input_path, output_path, checkpoint):
    if find_spec("cicflowmeter") is None or find_spec("scapy") is None:
        raise JobError(503, "PCAP conversion is unavailable. Install requirements-pcap.txt or upload a flow CSV.")
    # Use a child process so cancellation and a conversion deadline can stop the
    # offline packet reader even if its parser is blocked.
    converter = """
import os
import sys
from threading import Thread

def stop_when_parent_exits():
    # The parent keeps the other end of this pipe open until it exits.
    os.read(0, 1)
    os._exit(1)

Thread(target=stop_when_parent_exits, daemon=True).start()
from src.pcap_converter import convert_pcap_to_csv
if sys.platform != "win32":
    import resource
    budget = int(sys.argv[3])
    resource.setrlimit(resource.RLIMIT_FSIZE, (budget, budget))
convert_pcap_to_csv(sys.argv[1], sys.argv[2])
"""
    checkpoint("converting")
    deadline = monotonic() + MAX_JOB_CONVERSION_SECONDS
    with subprocess.Popen(
        [sys.executable, "-c", converter, str(input_path), str(output_path), str(MAX_JOB_CONVERTED_BYTES)],
        cwd=PROJECT_ROOT,
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ) as process:
        try:
            while True:
                checkpoint("converting")
                if output_path.exists() and output_path.stat().st_size >= MAX_JOB_CONVERTED_BYTES:
                    raise JobError(413, "Converted flow data exceeds the job limit. Choose a smaller capture.")
                if monotonic() >= deadline:
                    raise JobError(408, "Capture conversion timed out. Choose a smaller capture.")
                try:
                    exit_code = process.wait(timeout=0.2)
                    break
                except subprocess.TimeoutExpired:
                    continue
        finally:
            if process.poll() is None:
                process.kill()
        checkpoint("converting")
    if output_path.exists() and output_path.stat().st_size >= MAX_JOB_CONVERTED_BYTES:
        raise JobError(413, "Converted flow data exceeds the job limit. Choose a smaller capture.")
    if exit_code != 0 or not output_path.is_file() or output_path.stat().st_size == 0:
        raise JobError(422, "The capture could not be converted into flow records.")


def _process_analysis_job(upload_path, filename, analysis_id, work_dir, checkpoint):
    suffix = Path(filename).suffix.lower()
    try:
        with ExitStack() as cleanup:
            feature_path = upload_path
            if suffix in PCAP_SUFFIXES:
                # A converter left behind by a crash must never write into a retry's files.
                directory = cleanup.enter_context(tempfile.TemporaryDirectory(prefix="conversion-", dir=work_dir))
                feature_path = Path(directory) / "flows.csv"
                _convert_job_capture(upload_path, feature_path, checkpoint)
            result = _run_detection_pipeline(
                feature_path, filename, suffix,
                raw_capture_path=upload_path, analysis_id=analysis_id, output_dir=work_dir,
                checkpoint=checkpoint,
            )
    except HTTPException as exc:
        raise JobError(exc.status_code, str(exc.detail)) from exc
    result["job_id"] = analysis_id
    result["download_url"] = f"/jobs/{analysis_id}/download"
    result["evidence_base"] = f"/jobs/{analysis_id}"
    return result


job_manager = AnalysisJobManager(
    RESULTS_DIR / "jobs", _process_analysis_job,
    max_workers=2 if DURABLE_JOBS else 1,
    max_pending=3 if DURABLE_JOBS else 4,
    max_upload_bytes=MAX_JOB_UPLOAD_BYTES,
    max_records=16,
    durable=DURABLE_JOBS,
    result_ttl=int(os.getenv("NETRA_RESULT_TTL_SECONDS", "3600")),
    max_result_ttl=int(os.getenv("NETRA_MAX_RESULT_TTL_SECONDS", "86400")),
)

casebook = Casebook(RESULTS_DIR / "jobs" / "durable-v1" / CASEBOOK_FILENAME) if DURABLE_JOBS else None


@app.exception_handler(TopologyError)
@app.exception_handler(EvaluationReviewError)
@app.exception_handler(CasebookError)
@app.exception_handler(JobError)
async def handle_job_error(_request: Request, exc: JobError | CasebookError | TopologyError | EvaluationReviewError):
    headers = {"Cache-Control": "no-store"}
    if exc.status_code == 401:
        headers["WWW-Authenticate"] = "Bearer"
    return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=headers)


def _private_job_headers(response: Response):
    response.headers["Cache-Control"] = "no-store"


def _job_token(request: Request) -> str:
    scheme, _, token = request.headers.get("Authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token or len(token) > 512:
        raise JobError(401, "A valid analysis session is required.")
    return token


def _job_filename(filename):
    filename = Path(filename.replace("\\", "/")).name
    if any(ord(character) < 32 for character in filename) or len(filename) > 255:
        raise JobError(400, "Invalid capture filename.")
    suffix = Path(filename).suffix.lower()
    if suffix != ".csv" and suffix not in PCAP_SUFFIXES:
        raise JobError(400, "Choose a CSV, PCAP, PCAPNG, or PCAP10 file.")
    return filename


def _require_job_detector():
    error = _serving_health_error()
    if error is not None:
        raise JobError(503, error)
    if detector is None:
        raise JobError(503, "Detection models are unavailable.")


def _integration_access(request: Request):
    if not INTEGRATION_TOKEN:
        raise JobError(503, "The operator has not enabled integration access.")
    supplied = request.headers.get("X-Netra-Integration-Token", "")
    if len(supplied) > 512 or not hmac.compare_digest(supplied.encode(), INTEGRATION_TOKEN.encode()):
        raise JobError(403, "A valid integration operator key is required.")


@app.get("/integrations/status", dependencies=[Depends(_private_job_headers)])
def integration_status():
    return {
        "feed_configured": bool(INTEGRATION_TOKEN and FLOW_FEED_DIR),
        "siem_outbox_configured": bool(INTEGRATION_TOKEN and SIEM_OUTBOX_DIR),
        "operator_token_required": bool(INTEGRATION_TOKEN),
        **({"siem_collector_configured": True} if INTEGRATION_TOKEN and siem_delivery else {}),
    }


@app.get("/integrations/feeds", dependencies=[Depends(_private_job_headers), Depends(_integration_access)])
def integration_feeds():
    if FLOW_FEED_DIR is None:
        raise JobError(503, "No read-only flow feed is configured.")
    try:
        return {"snapshots": list_flow_snapshots(FLOW_FEED_DIR, max_bytes=MAX_JOB_UPLOAD_BYTES)}
    except FlowFeedError as exc:
        raise JobError(exc.status_code, exc.detail) from exc


@app.get("/models/lifecycle/status", dependencies=[Depends(_private_job_headers)])
def model_lifecycle_status():
    runtime = detector
    available = isinstance(runtime, ModelLifecycle)
    state = runtime.describe() if available else {}
    return {
        "available": available,
        "operator_token_required": bool(INTEGRATION_TOKEN),
        **{key: state.get(key) for key in ("revision", "active", "shadow", "previous_active", "shadow_error")},
    }


def _lifecycle_registry():
    runtime = detector
    if not isinstance(runtime, ModelLifecycle):
        raise JobError(503, "The model lifecycle registry is unavailable.")
    return runtime


@app.get("/models/lifecycle", dependencies=[Depends(_private_job_headers), Depends(_integration_access)])
def describe_model_lifecycle():
    return _lifecycle_registry().describe()


class LifecycleChange(BaseModel):
    reason: str = Field(min_length=1, max_length=500)
    expected_revision: int = Field(ge=0, strict=True)


class ShadowChange(LifecycleChange):
    filename: str | None = Field(..., max_length=64)


def _change_lifecycle(operation, *args):
    try:
        return operation(*args)
    except LifecycleError as exc:
        raise JobError(exc.status_code, exc.detail) from exc


@app.post("/models/lifecycle/shadow", dependencies=[Depends(_private_job_headers), Depends(_integration_access)])
def select_shadow_model(change: ShadowChange):
    return _change_lifecycle(
        _lifecycle_registry().select_shadow, change.filename, change.reason, change.expected_revision,
    )


@app.post("/models/lifecycle/promote", dependencies=[Depends(_private_job_headers), Depends(_integration_access)])
def promote_shadow_model(change: LifecycleChange):
    return _change_legacy_primary("promote", change)


@app.post("/models/lifecycle/rollback", dependencies=[Depends(_private_job_headers), Depends(_integration_access)])
def rollback_active_model(change: LifecycleChange):
    return _change_legacy_primary("rollback", change)


def _change_legacy_primary(action, change):
    with serving_change_lock:
        snapshot = serving_registry.snapshot() if serving_registry is not None else None
        if snapshot and (snapshot.exposure_percent or snapshot.active is not None or snapshot.active_error):
            raise JobError(409, "Roll back qualified serving before changing the existing primary policy.")
        return _change_lifecycle(getattr(_lifecycle_registry(), action), change.reason, change.expected_revision)


@app.get("/models/serving/status", dependencies=[Depends(_private_job_headers)])
def model_serving_status():
    state = serving_registry.describe() if serving_registry is not None else {
        "revision": None, "active": None, "shadow": None, "previous_active": None,
        "candidates": [], "can_rollback": False, "exposure_percent": 0,
        "qualification": {"eligible": False, "reason": "Frozen serving evidence is unavailable."},
        "error": serving_error,
    }
    return {**state, "available": serving_registry is not None, "operator_token_required": bool(INTEGRATION_TOKEN)}


def _serving_registry():
    if serving_registry is None:
        raise JobError(503, "The qualified detector serving registry is unavailable.")
    return serving_registry


_SERVING_ACCESS = [Depends(_private_job_headers), Depends(_integration_access)]


@app.get("/models/serving", dependencies=_SERVING_ACCESS)
def describe_model_serving():
    return _serving_registry().describe(include_history=True)


class ServingChange(LifecycleChange):
    actor: str = Field(min_length=1, max_length=120)


class ServingShadowChange(ServingChange):
    candidate_id: str | None = Field(..., max_length=64)


class ServingRolloutChange(ServingChange):
    case_id: UUID | None = None
    case_revision: int | None = Field(default=None, strict=True, ge=1, le=(1 << 63) - 1)


@app.post("/models/serving/shadow", dependencies=_SERVING_ACCESS)
def select_serving_shadow(change: ServingShadowChange):
    try:
        return _serving_registry().change("shadow", change.actor, change.reason, change.expected_revision,
                                          candidate_id=change.candidate_id)
    except LifecycleError as exc:
        raise JobError(exc.status_code, exc.detail) from exc


def _serving_case_review(request, change):
    if change.case_id is None and change.case_revision is None:
        return None
    if change.case_id is None or change.case_revision is None:
        raise JobError(422, "Select both a comparison case and its revision.")
    token = _job_token(request)
    actor = _case_actor(token)
    case = casebook.export_revision(actor, str(change.case_id), change.case_revision, current_only=True)
    if case["decision"] != "confirmed":
        raise JobError(409, "Confirm the comparison case before reviewing a serving change.")
    with job_manager.result_file(token, case["job_id"], ".sqlite3"):
        result = job_manager.get(token, case["job_id"])["result"]
    manifest = result["analysis_manifest"]
    serving = manifest.get("serving", {})
    impact = result["evidence_summary"].get("rollout_impact")
    if not serving.get("shadow") or impact is None:
        raise JobError(409, "The case needs a capture with paired serving decisions.")
    if serving.get("rollout", {}).get("arm") == "fallback":
        raise JobError(409, "The case's assigned candidate failed to score. Review a successful capture.")
    active, _, _ = _detector_snapshot()
    capture = manifest["capture"]
    current_policy = describe_detection_policy(active, describe_detector(active, source_format=capture["format"]))
    if manifest["policy"]["sha256"] != current_policy["sha256"]:
        raise JobError(409, "The existing detector policy changed since the case capture was scored.")
    return {
        "case_id": case["id"], "case_revision": case["revision"], "case_decision": case["decision"],
        "analysis_id": case["job_id"], "capture_sha256": capture["sha256"],
        "policy_sha256": manifest["policy"]["sha256"], "serving_revision": serving["revision"],
        "baseline": serving["rollout"]["baseline"] if "rollout" in serving else serving["active"],
        "candidate": serving["shadow"], "impact": impact,
        "pinned_evidence": {kind: len(refs) for kind, refs in case["pins"].items()},
    }


@app.post("/models/serving/{action}", dependencies=_SERVING_ACCESS)
def change_serving_primary(action: Literal["stage", "advance", "promote", "rollback"], change: ServingRolloutChange,
                           request: Request):
    with serving_change_lock:
        registry = _serving_registry()
        review = _serving_case_review(request, change) if action != "rollback" else None
        try:
            return registry.change(action, change.actor, change.reason, change.expected_revision, review=review)
        except LifecycleError as exc:
            raise JobError(exc.status_code, exc.detail) from exc


@app.get("/models/comparison/benchmark", dependencies=[Depends(_private_job_headers)])
def frozen_model_comparison():
    if comparison_benchmark is None:
        raise JobError(503, "The frozen model comparison benchmark is unavailable.")
    return comparison_benchmark


jobs = APIRouter(prefix="/jobs", dependencies=[Depends(_private_job_headers)])


@jobs.post("/session")
def create_job_session():
    return {"token": job_manager.issue_session(), "max_upload_bytes": MAX_JOB_UPLOAD_BYTES}


RevisionSegmentIndex = Annotated[int, RoutePath(ge=0, lt=MAX_SEGMENTS)]


@jobs.post("/revisions", status_code=202)
def create_evidence_revision(body: RevisionInput, token: str = Depends(_job_token)):
    settings = body.model_dump(mode="json", exclude={"submission_id"})
    filename = _job_filename(body.filename)
    if not filename.lower().endswith(".csv"):
        raise JobError(422, "Flow revisions require normalized CSV segments.")
    settings["filename"] = filename
    return job_manager.reserve_revision(token, str(body.submission_id), settings)


async def _receive_revision_segment(request, stage, expected):
    digest = hashlib.sha256()
    size = 0
    with (stage.open("xb") if stage is not None else nullcontext()) as output:
        async for block in request.stream():
            size += len(block)
            if size > expected["size"]:
                raise JobError(413, "The segment exceeds its declared size.")
            digest.update(block)
            if output is not None:
                output.write(block)
    if size != expected["size"] or digest.hexdigest() != expected["sha256"]:
        raise JobError(422, "The segment bytes do not match the revision manifest.")


@jobs.put("/{job_id}/segments/{index}")
async def put_evidence_segment(request: Request, job_id: str, index: RevisionSegmentIndex,
                               token: str = Depends(_job_token)):
    stage, expected = await run_in_threadpool(job_manager.open_revision_segment, token, job_id, index)
    valid = False
    try:
        await asyncio.wait_for(_receive_revision_segment(request, stage, expected), timeout=MAX_JOB_UPLOAD_SECONDS)
        valid = True
    except asyncio.TimeoutError as exc:
        raise JobError(408, "Segment upload timed out.") from exc
    except ClientDisconnect as exc:
        raise JobError(400, "Segment upload was interrupted.") from exc
    finally:
        if stage is not None:
            status = await run_in_threadpool(job_manager.finish_revision_segment, token, job_id, index, stage, valid=valid)
    return status if stage is not None else await run_in_threadpool(job_manager.get, token, job_id)


@jobs.post("/{job_id}/segments/{index}/feed/{snapshot_id}", dependencies=[Depends(_integration_access)])
def import_evidence_segment(job_id: str, index: RevisionSegmentIndex, snapshot_id: FlowSnapshotId,
                            token: str = Depends(_job_token)):
    if FLOW_FEED_DIR is None:
        raise JobError(503, "No read-only flow feed is configured.")
    stage, expected = job_manager.open_revision_segment(token, job_id, index)
    if stage is None:
        return job_manager.get(token, job_id)
    valid = False
    try:
        snapshot = get_flow_snapshot(FLOW_FEED_DIR, snapshot_id, max_bytes=expected["size"])
        if snapshot.size != expected["size"] or copy_flow_snapshot(
            FLOW_FEED_DIR, snapshot, stage, max_bytes=expected["size"],
        ) != expected["sha256"]:
            raise JobError(422, "The feed snapshot does not match the revision manifest.")
        valid = True
    except FlowFeedError as exc:
        raise JobError(exc.status_code, exc.detail) from exc
    finally:
        status = job_manager.finish_revision_segment(token, job_id, index, stage, valid=valid)
    return status


@jobs.post("/{job_id}/commit", status_code=202)
def commit_evidence_revision(job_id: str, token: str = Depends(_job_token)):
    return job_manager.enqueue_revision(token, job_id)


async def _store_job_upload(request, path, token, job_id, expected_length):
    length = 0
    with path.open("wb") as output:
        async for chunk in request.stream():
            if not chunk:
                continue
            length += len(chunk)
            if length > MAX_JOB_UPLOAD_BYTES:
                raise JobError(413, f"Capture exceeds the {MAX_JOB_UPLOAD_BYTES // (1024 * 1024)} MiB upload limit.")
            output.write(chunk)
            await run_in_threadpool(job_manager.record_upload, token, job_id, length)
    if length == 0:
        raise JobError(400, "Capture is empty.")
    if expected_length is not None and length != expected_length:
        raise JobError(400, "Upload did not contain the declared number of bytes.")


@jobs.post("", status_code=202)
async def create_analysis_job(
    request: Request,
    filename: str = Query(..., min_length=1, max_length=255),
    submission_id: UUID | None = Query(None),
    token: str = Depends(_job_token),
):
    _require_job_detector()
    filename = _job_filename(filename)
    declared_length = request.headers.get("Content-Length")
    expected_length = None
    if declared_length is not None:
        if not declared_length.isascii() or not declared_length.isdecimal() or len(declared_length) > 20:
            raise JobError(400, "Invalid upload length.")
        expected_length = int(declared_length)
        if expected_length > MAX_JOB_UPLOAD_BYTES:
            raise JobError(413, f"Capture exceeds the {MAX_JOB_UPLOAD_BYTES // (1024 * 1024)} MiB upload limit.")

    job_id, path, existing = await run_in_threadpool(
        job_manager.reserve_submission,
        token, filename, str(submission_id) if submission_id is not None else None, source="upload",
    )
    if existing is not None:
        return existing
    try:
        await asyncio.wait_for(
            _store_job_upload(request, path, token, job_id, expected_length), timeout=MAX_JOB_UPLOAD_SECONDS,
        )
        return await run_in_threadpool(job_manager.enqueue, token, job_id)
    except asyncio.TimeoutError as exc:
        job_manager.abort_upload(token, job_id)
        raise JobError(408, "Upload timed out. Please try again.") from exc
    except ClientDisconnect as exc:
        job_manager.abort_upload(token, job_id)
        raise JobError(400, "Upload interrupted.") from exc
    except BaseException:
        job_manager.abort_upload(token, job_id)
        raise


@jobs.post("/samples/{sample_id}", status_code=202)
def create_sample_job(
    sample_id: str,
    submission_id: UUID | None = Query(None),
    token: str = Depends(_job_token),
):
    _require_job_detector()
    filename = SAMPLE_FILES.get(sample_id)
    if filename is None:
        raise JobError(404, "Sample capture is unavailable.")
    job_id, path, existing = job_manager.reserve_submission(
        token, filename, str(submission_id) if submission_id is not None else None, source="sample",
    )
    if existing is not None:
        return existing
    try:
        source = TEST_PCAPS_DIR / filename
        if not source.is_file():
            raise JobError(404, "Sample capture is unavailable.")
        if source.stat().st_size > MAX_JOB_UPLOAD_BYTES:
            raise JobError(413, "Sample capture exceeds the job upload limit.")
        shutil.copyfile(source, path)
        return job_manager.enqueue(token, job_id)
    except BaseException:
        job_manager.abort_upload(token, job_id)
        raise


@jobs.post("/feeds/{snapshot_id}", status_code=202, dependencies=[Depends(_integration_access)])
def create_feed_job(snapshot_id: FlowSnapshotId, token: str = Depends(_job_token)):
    _require_job_detector()
    if FLOW_FEED_DIR is None:
        raise JobError(503, "No read-only flow feed is configured.")
    job_id = None
    try:
        snapshot = get_flow_snapshot(FLOW_FEED_DIR, snapshot_id, max_bytes=MAX_JOB_UPLOAD_BYTES)
        job_id, path, existing = job_manager.reserve_feed(token, _job_filename(snapshot.name), snapshot.id)
        if existing is not None:
            return existing
        digest = copy_flow_snapshot(
            FLOW_FEED_DIR, snapshot, path, max_bytes=MAX_JOB_UPLOAD_BYTES,
            checkpoint=lambda: job_manager.check_upload(token, job_id),
        )
        return job_manager.enqueue_feed(token, job_id, digest)
    except FlowFeedError as exc:
        raise JobError(exc.status_code, exc.detail) from exc
    finally:
        if job_id is not None:
            job_manager.abort_upload(token, job_id)


@jobs.get("/submissions/{submission_id}")
def get_analysis_submission(submission_id: UUID, token: str = Depends(_job_token)):
    return job_manager.get_submission(token, str(submission_id))


@jobs.get("")
def list_capture_jobs(token: str = Depends(_job_token)):
    return {**job_manager.list_jobs(token), "durable": job_manager.durable}


class ResultRetention(BaseModel):
    seconds: int = Field(strict=True, ge=1)


@jobs.patch("/{job_id}/retention")
def set_analysis_retention(job_id: str, change: ResultRetention, token: str = Depends(_job_token)):
    return job_manager.set_retention(token, job_id, change.seconds)


@jobs.delete("/{job_id}/result", status_code=204)
def delete_analysis_result(job_id: str, token: str = Depends(_job_token)):
    job_manager.delete_result(token, job_id)
    return Response(status_code=204, headers={"Cache-Control": "no-store"})


@jobs.get("/{job_id}")
def get_analysis_job(job_id: str, token: str = Depends(_job_token)):
    return job_manager.get(token, job_id)


@jobs.delete("/{job_id}")
def cancel_analysis_job(job_id: str, token: str = Depends(_job_token)):
    return job_manager.cancel(token, job_id)


@jobs.get("/{job_id}/flows")
async def job_flows(
    request: Request,
    job_id: str,
    q: str = Query("", max_length=200),
    signal: str = Query("all"),
    event_id: Optional[str] = Query(None, min_length=1, max_length=100),
    flow_number: Optional[int] = Query(None, ge=1, le=2_147_483_647),
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0, le=2_147_483_647),
    paging: Literal["offset", "cursor"] = "offset",
    cursor: str | None = Query(None, min_length=1, max_length=512),
    sort: Literal["flow", "event_time"] = "flow",
    source_ip: str | None = Query(None, min_length=1, max_length=128),
    destination_ip: str | None = Query(None, min_length=1, max_length=128),
    start: str | None = Query(None, max_length=35),
    end: str | None = Query(None, max_length=35),
    token: str = Depends(_job_token),
):
    use_cursor = paging == "cursor" or cursor is not None
    if use_cursor and offset:
        raise JobError(422, "Use a cursor or an offset for pagination.")

    def read(cancelled):
        with job_manager.evidence_query_file(token, job_id) as (path, owner, manifest):
            scope = snapshot_reference(owner, job_id, manifest)
            filters = EvidenceFilters(
                q=q, signal=_validate_flow_signal(signal), event_id=event_id, flow_number=flow_number,
                source_ip=source_ip.strip().lower() if source_ip is not None else None,
                destination_ip=destination_ip.strip().lower() if destination_ip is not None else None,
                start_ns=time_bound(start), end_ns=time_bound(end), sort=sort,
            )
            return read_flow_page(
                path, filters, limit=limit, offset=offset, snapshot_ref=scope,
                sign=job_manager.sign_evidence_cursor, use_cursor=use_cursor, cursor=cursor, cancelled=cancelled,
            )

    try:
        return await _read_evidence_request(request, read)
    except EvidenceQueryError as exc:
        raise JobError(422, str(exc)) from exc


@jobs.get("/{job_id}/evaluation/disagreement")
def job_evaluation_disagreement(
    job_id: str,
    active: str | None = Query(None, min_length=1, max_length=40),
    challenger: str | None = Query(None, min_length=1, max_length=40),
    category: Literal["both_alert", "active_only", "challenger_only", "neither"] | None = Query(None),
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0, le=2_147_483_647),
    token: str = Depends(_job_token),
):
    with job_manager.result_file(token, job_id, ".sqlite3") as path:
        return read_review(
            path, active=active, challenger=challenger, category=category, limit=limit, offset=offset,
            development_digests=DEVELOPMENT_CAPTURE_SHA256,
        )


@jobs.get("/{job_id}/evaluation/cutoff-preview")
def job_evaluation_cutoff(
    job_id: str,
    active: str = Query(..., min_length=1, max_length=40),
    challenger: str = Query(..., min_length=1, max_length=40),
    cutoff: float = Query(..., allow_inf_nan=False),
    token: str = Depends(_job_token),
):
    with job_manager.result_file(token, job_id, ".sqlite3") as path:
        return cutoff_preview(
            path, active=active, challenger=challenger, cutoff=cutoff,
            development_digests=DEVELOPMENT_CAPTURE_SHA256,
        )


@jobs.get("/{job_id}/events")
def job_events(
    job_id: str,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0, le=2_147_483_647),
    token: str = Depends(_job_token),
):
    with job_manager.result_file(token, job_id, ".sqlite3") as path:
        return query_events(path, limit=limit, offset=offset)


@jobs.get("/{job_id}/incidents")
def job_incidents(
    job_id: str,
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0, le=2_147_483_647),
    token: str = Depends(_job_token),
):
    with job_manager.result_file(token, job_id, ".sqlite3") as path:
        return query_incidents(path, limit=limit, offset=offset)


@jobs.get("/{job_id}/incidents/{incident_id}")
def job_incident(
    job_id: str,
    incident_id: IncidentId,
    review_limit: int = Query(20, ge=1, le=100),
    review_offset: int = Query(0, ge=0, le=2_147_483_647),
    token: str = Depends(_job_token),
):
    with job_manager.result_file(token, job_id, ".sqlite3") as path:
        return _incident_detail(path, incident_id, review_limit=review_limit, review_offset=review_offset)


@jobs.get("/{job_id}/incidents/{incident_id}/flows")
def job_incident_flows(
    job_id: str,
    incident_id: IncidentId,
    limit: int = Query(25, ge=1, le=100),
    offset: int = Query(0, ge=0, le=2_147_483_647),
    flow_number: Optional[int] = Query(None, ge=1, le=2_147_483_647),
    token: str = Depends(_job_token),
):
    with job_manager.result_file(token, job_id, ".sqlite3") as path:
        return _incident_flows(path, incident_id, limit=limit, offset=offset, flow_number=flow_number)


class IncidentFeedback(BaseModel):
    disposition: Literal["confirmed", "false_positive", "needs_review"]
    note: str = Field(default="", max_length=1000)
    submission_id: UUID


@jobs.post("/{job_id}/incidents/{incident_id}/feedback")
def submit_incident_feedback(
    job_id: str,
    incident_id: IncidentId,
    feedback: IncidentFeedback,
    token: str = Depends(_job_token),
):
    with job_manager.result_file(token, job_id, ".sqlite3") as path:
        try:
            return record_feedback(
                path, incident_id, disposition=feedback.disposition,
                note=feedback.note.strip(), submission_id=str(feedback.submission_id),
            )
        except IncidentNotFound as exc:
            raise JobError(404, "Incident not found in this analysis.") from exc
        except FeedbackConflict as exc:
            raise JobError(409, "This review submission ID was already used for different feedback.") from exc


@jobs.get("/{job_id}/replay")
async def job_replay(
    request: Request,
    job_id: str,
    buckets: int = Query(60, ge=1, le=120),
    token: str = Depends(_job_token),
):
    def read(cancelled):
        with job_manager.evidence_query_file(token, job_id) as (path, owner, manifest):
            check_read(cancelled)
            scope = (snapshot_reference(owner, job_id, manifest), buckets)
            return _REPLAY_OVERVIEWS.read(scope, lambda: _replay_overview(path, buckets=buckets, cancelled=cancelled))

    return await _read_evidence_request(request, read)


@jobs.get("/{job_id}/replay/windows/{window_index}")
async def job_replay_window(
    request: Request,
    job_id: str,
    window_index: ReplayWindowIndex,
    pages: dict = Depends(_replay_pages),
    token: str = Depends(_job_token),
):
    def read(cancelled):
        with job_manager.result_file(token, job_id, ".sqlite3") as path:
            return _replay_window(path, window_index, pages, cancelled)

    return await _read_evidence_request(request, read)


@jobs.get("/{job_id}/replay/position")
def job_replay_position(
    job_id: str,
    flow_number: int = Query(..., ge=1, le=2_147_483_647),
    token: str = Depends(_job_token),
):
    with job_manager.result_file(token, job_id, ".sqlite3") as path:
        try:
            return read_replay_position(path, flow_number)
        except ReplayUnavailable as exc:
            raise JobError(409, "Replay is unavailable for this analysis. Analyze the capture again.") from exc
        except ReplayFlowNotFound as exc:
            raise JobError(404, "Flow not found in this analysis.") from exc


TopologyLimit = Annotated[int, Query(ge=1, le=100)]
TopologyOffset = Annotated[int, Query(ge=0, le=2_147_483_647)]
TopologyEndpoint = Annotated[str, Query(min_length=1, max_length=2049)]
TopologyComparisonIndex = Annotated[int, Query(ge=0, le=2_147_483_647)]


def _topology_signal(signal: str = Query("all", max_length=32)):
    return _validate_flow_signal(signal)


@jobs.get("/{job_id}/replay/windows/{window_index}/topology")
async def job_window_topology(
    request: Request, job_id: str, window_index: ReplayWindowIndex,
    limit: TopologyLimit = 20, offset: TopologyOffset = 0,
    signal: str = Depends(_topology_signal), token: str = Depends(_job_token),
):
    def read(cancelled):
        with job_manager.result_file(token, job_id, ".sqlite3") as path:
            return read_topology(path, "window", window_index, signal=signal, limit=limit, offset=offset,
                                 cancelled=cancelled)

    return await _read_evidence_request(request, read)


@jobs.get("/{job_id}/replay/windows/{window_index}/topology/flows")
async def job_window_topology_flows(
    request: Request, job_id: str, window_index: ReplayWindowIndex, source: TopologyEndpoint, destination: TopologyEndpoint,
    limit: TopologyLimit = 25, offset: TopologyOffset = 0,
    signal: str = Depends(_topology_signal), token: str = Depends(_job_token),
):
    def read(cancelled):
        with job_manager.result_file(token, job_id, ".sqlite3") as path:
            return read_topology_flows(
                path, "window", window_index, source=source, destination=destination, signal=signal,
                limit=limit, offset=offset, cancelled=cancelled,
            )

    return await _read_evidence_request(request, read)


@jobs.get("/{job_id}/incidents/{incident_id}/topology")
async def job_incident_topology(
    request: Request, job_id: str, incident_id: IncidentId, limit: TopologyLimit = 20, offset: TopologyOffset = 0,
    signal: str = Depends(_topology_signal), token: str = Depends(_job_token),
):
    def read(cancelled):
        with job_manager.result_file(token, job_id, ".sqlite3") as path:
            return read_topology(path, "incident", incident_id, signal=signal, limit=limit, offset=offset,
                                 cancelled=cancelled)

    return await _read_evidence_request(request, read)


@jobs.get("/{job_id}/incidents/{incident_id}/topology/flows")
async def job_incident_topology_flows(
    request: Request, job_id: str, incident_id: IncidentId, source: TopologyEndpoint, destination: TopologyEndpoint,
    limit: TopologyLimit = 25, offset: TopologyOffset = 0,
    signal: str = Depends(_topology_signal), token: str = Depends(_job_token),
):
    def read(cancelled):
        with job_manager.result_file(token, job_id, ".sqlite3") as path:
            return read_topology_flows(
                path, "incident", incident_id, source=source, destination=destination, signal=signal,
                limit=limit, offset=offset, cancelled=cancelled,
            )

    return await _read_evidence_request(request, read)


@jobs.get("/{job_id}/replay/topology/compare")
async def job_compare_window_topologies(
    request: Request, job_id: str, left_window: TopologyComparisonIndex, right_window: TopologyComparisonIndex,
    left_signal: str = Query("all", max_length=32), right_signal: str = Query("all", max_length=32),
    limit: TopologyLimit = 20, offset: TopologyOffset = 0, token: str = Depends(_job_token),
):
    left_signal = _validate_flow_signal(left_signal)
    right_signal = _validate_flow_signal(right_signal)
    def read(cancelled):
        with job_manager.result_file(token, job_id, ".sqlite3") as path:
            return compare_topology_windows(
                path, left_window=left_window, right_window=right_window, left_signal=left_signal,
                right_signal=right_signal, limit=limit, offset=offset, cancelled=cancelled,
            )

    return await _read_evidence_request(request, read)


SiemProfile = Literal[LEGACY_PROFILE, OCSF_PROFILE]


def _job_siem_export(token, job_id, profile):
    status = job_manager.get(token, job_id)
    with job_manager.result_file(token, job_id, ".sqlite3") as path:
        manifest = status.get("result", {}).get("analysis_manifest", {})
        capture_digest = manifest.get("capture", {}).get("sha256")
        policy_digest = manifest.get("policy", {}).get("sha256")
        if not capture_digest or not policy_digest:
            raise JobError(409, "Capture provenance is unavailable. Analyze the capture again to export findings.")
        primary = manifest.get("serving", {}).get("active")
        if primary is not None:
            # Keep the legacy export namespace and bind qualified findings to their exact decision rule.
            policy_digest = hashlib.sha256(
                bytes.fromhex(policy_digest) + bytes.fromhex(primary["bundle_manifest_sha256"]),
            ).hexdigest()
        try:
            return build_siem_export(path, capture_sha256=capture_digest, policy_sha256=policy_digest, profile=profile)
        except SiemExportError as exc:
            raise JobError(exc.status_code, exc.detail) from exc


@jobs.get("/{job_id}/siem-export")
def download_siem_findings(job_id: str, profile: SiemProfile = LEGACY_PROFILE, token: str = Depends(_job_token)):
    export = _job_siem_export(token, job_id, profile)
    return Response(
        content=export.content,
        media_type="application/x-ndjson",
        headers={
            "Content-Disposition": f'attachment; filename="netra-{export.export_id}.ndjson"',
            "Cache-Control": "no-store",
            "X-Netra-Export-Profile": profile,
            "X-Netra-Untimed-Findings": str(export.untimed_count),
        },
    )


@jobs.post("/{job_id}/siem-export", dependencies=[Depends(_integration_access)])
def publish_siem_findings(job_id: str, profile: SiemProfile = LEGACY_PROFILE, token: str = Depends(_job_token)):
    if SIEM_OUTBOX_DIR is None:
        raise JobError(503, "No local SIEM outbox is configured.")
    export = _job_siem_export(token, job_id, profile)
    try:
        receipt = publish_siem_export(SIEM_OUTBOX_DIR, export)
        if profile == OCSF_PROFILE:
            receipt.update(profile=profile, untimed_count=export.untimed_count)
            if siem_delivery is not None:
                receipt["delivery"] = siem_delivery.deliver(export)
        return receipt
    except SiemExportError as exc:
        raise JobError(exc.status_code, exc.detail) from exc


@jobs.get("/{job_id}/siem-delivery", dependencies=[Depends(_integration_access)])
def siem_delivery_status(job_id: str, token: str = Depends(_job_token)):
    if siem_delivery is None:
        raise JobError(503, "No SIEM collector is configured.")
    export = _job_siem_export(token, job_id, OCSF_PROFILE)
    try:
        delivery = siem_delivery.status(export.export_id) if export.record_count else {
            "state": "empty", "attempts": 0, "updated_at": None,
        }
    except SiemExportError as exc:
        raise JobError(exc.status_code, exc.detail) from exc
    return {"export_id": export.export_id, "record_count": export.record_count, "untimed_count": export.untimed_count,
            "profile": OCSF_PROFILE, "delivery": delivery}


class JobDownload(FileResponse):
    def __init__(self, path, lease, filename):
        super().__init__(path, media_type="text/csv", filename=filename, headers={"Cache-Control": "no-store"})
        self.lease = lease

    async def __call__(self, scope, receive, send):
        try:
            await super().__call__(scope, receive, send)
        finally:
            self.lease.__exit__(None, None, None)


@jobs.get("/{job_id}/download")
def download_job_result(job_id: str, token: str = Depends(_job_token)):
    lease = job_manager.result_file(token, job_id, ".csv")
    path = lease.__enter__()
    try:
        return JobDownload(path, lease, f"netra_detection_results_{path.stem[:8]}.csv")
    except BaseException:
        lease.__exit__(*sys.exc_info())
        raise


app.include_router(jobs)


class CasePins(BaseModel, extra="forbid"):
    flows: list[Annotated[int, Field(strict=True, ge=1, le=1_000_000)]] = Field(default_factory=list, max_length=25)
    incidents: list[Annotated[str, Field(min_length=1, max_length=96)]] = Field(default_factory=list, max_length=15)
    windows: list[Annotated[int, Field(strict=True, ge=0, le=2_147_483_647)]] = Field(default_factory=list, max_length=15)


class CaseContent(BaseModel, extra="forbid"):
    title: str = Field(min_length=1, max_length=160)
    explanation: str = Field(default="", max_length=12_000)
    decision: Literal["open", "investigating", "confirmed", "dismissed", "resolved"] = "open"
    pins: CasePins = Field(default_factory=CasePins)
    reason: str = Field(min_length=1, max_length=1_000)


class CreateCase(CaseContent):
    job_id: UUID


class UpdateCase(CaseContent):
    expected_revision: int = Field(strict=True, ge=1)


class InviteReviewer(BaseModel, extra="forbid"):
    label: str = Field(min_length=1, max_length=80)


class RedeemCaseInvitation(BaseModel, extra="forbid"):
    token: str = Field(min_length=16, max_length=128)


def _case_actor(token: str = Depends(_job_token)):
    if casebook is None:
        raise JobError(503, "Casebook requires durable capture history. Start the backend with NETRA_DURABLE_JOBS=1.")
    return job_manager.session_owner(token)


def _case_content(body):
    values = body.model_dump(exclude={"job_id", "expected_revision"})
    for key in ("title", "reason"):
        values[key] = values[key].strip()
        if not values[key]:
            raise JobError(422, f"A case {key} is required.")
    values["pins"] = {kind: sorted(set(references)) for kind, references in values["pins"].items()}
    return values


def _read_case_pin(path, kind, ref):
    if kind == "flows":
        rows = _flow_page(path, q="", signal="all", event_id=None, flow_number=ref, limit=1, offset=0)["rows"]
        if not rows:
            raise JobError(404, "Flow not found in this analysis.")
        return rows[0]
    if kind == "incidents":
        record = _incident_detail(path, ref, review_limit=0)
        private_fields = {"reviews", "latest_review", "review_status", "review_total", "review_limit", "review_offset"}
        return {field: value for field, value in record.items() if field not in private_fields}
    summary = _replay_window(path, ref, {
        "flow_limit": 0, "flow_offset": 0, "event_limit": 0, "event_offset": 0,
        "incident_limit": 0, "incident_offset": 0,
    })
    return summary["window"]


def _validate_case_pins(actor, job_id, pins):
    with job_manager.case_evidence_file(actor, job_id) as path:
        for kind, references in pins.items():
            for ref in references:
                try:
                    _read_case_pin(path, kind, ref)
                except JobError as exc:
                    if exc.status_code in (404, 409):
                        raise JobError(422, f"The selected {kind} reference {ref} is unavailable in this capture.") from exc
                    raise


cases = APIRouter(prefix="/cases", dependencies=[Depends(_private_job_headers)])


@cases.get("")
def list_investigation_cases(actor: str = Depends(_case_actor)):
    return {"cases": casebook.list_cases(actor)}


@cases.post("", status_code=201)
def create_investigation_case(body: CreateCase, actor: str = Depends(_case_actor)):
    content = _case_content(body)
    job_id = str(body.job_id)
    _validate_case_pins(actor, job_id, content["pins"])
    return casebook.create(actor, job_id, **content)


@cases.post("/invitations/accept")
def accept_case_invitation(body: RedeemCaseInvitation, actor: str = Depends(_case_actor)):
    return casebook.accept(actor, body.token)


@cases.get("/{case_id}")
def get_investigation_case(case_id: UUID, actor: str = Depends(_case_actor)):
    return casebook.get(actor, str(case_id))


@cases.patch("/{case_id}")
def update_investigation_case(case_id: UUID, body: UpdateCase, actor: str = Depends(_case_actor)):
    case_id = str(case_id)
    content = _case_content(body)
    current = casebook.get(actor, case_id)
    if current["role"] == "owner" and current["revision"] == body.expected_revision:
        added_pins = {
            kind: [ref for ref in refs if ref not in current["pins"][kind]]
            for kind, refs in content["pins"].items()
        }
        if any(added_pins.values()):
            _validate_case_pins(actor, current["job_id"], added_pins)
    return casebook.update(actor, case_id, body.expected_revision, **content)


@cases.get("/{case_id}/history")
def investigation_case_history(case_id: UUID, actor: str = Depends(_case_actor)):
    return {"revisions": casebook.history(actor, str(case_id))}


@cases.get(
    "/{case_id}/revisions/{revision}/evidence-package", response_class=Response,
    responses={200: {"content": {"application/zip": {}}}},
)
def download_case_evidence_package(
    case_id: UUID, revision: Annotated[int, RoutePath(ge=1, le=(1 << 63) - 1)],
    actor: str = Depends(_case_actor), token: str = Depends(_job_token),
):
    saved = casebook.export_revision(actor, str(case_id), revision)
    job_id = saved["job_id"]
    pins = saved["pins"]
    try:
        manifest = job_manager.get(token, job_id).get("result", {}).get("analysis_manifest", {})
        with job_manager.result_file(token, job_id, ".sqlite3") as path:
            flows = read_flow_signals(path, pins["flows"])
            if len(flows) != len(pins["flows"]):
                raise JobError(404, "A pinned flow is unavailable.")
            incidents = [_read_case_pin(path, "incidents", ref) for ref in pins["incidents"]]
            windows = [_read_case_pin(path, "windows", ref) for ref in pins["windows"]]
    except JobError as exc:
        if exc.status_code in (404, 409):
            raise JobError(410, "This revision's source evidence is unavailable. The capture may have expired or been deleted.") from exc
        raise

    try:
        content, digest = build_evidence_package(saved, manifest, flows, incidents, windows)
    except EvidencePackageError as exc:
        raise JobError(409, str(exc)) from exc
    return Response(
        content=content,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="netra-case-{case_id}-r{revision}.zip"',
            "Cache-Control": "no-store",
            DIGEST_HEADER: digest,
        },
    )


@cases.get("/{case_id}/evidence/{kind}/{ref}")
def investigation_case_pin(
    case_id: UUID, kind: Literal["flows", "incidents", "windows"],
    ref: Annotated[str, RoutePath(min_length=1, max_length=96)], actor: str = Depends(_case_actor),
):
    item, source_owner = casebook.evidence_scope(actor, str(case_id))
    pinned_ref = ref
    if kind != "incidents":
        if len(ref) > 10 or not ref.isascii() or not ref.isdigit():
            raise JobError(404, "Evidence is not pinned to this case.")
        pinned_ref = int(ref)
    if pinned_ref not in item["pins"][kind]:
        raise JobError(404, "Evidence is not pinned to this case.")
    try:
        with job_manager.case_evidence_file(source_owner, item["job_id"]) as path:
            evidence = _read_case_pin(path, kind, pinned_ref)
    except JobError as exc:
        if exc.status_code in (404, 409):
            raise JobError(410, "This pinned evidence is unavailable. The source capture may have expired or been deleted.") from exc
        raise
    return {"kind": kind, "ref": pinned_ref, "evidence": evidence}


@cases.post("/{case_id}/invites", status_code=201)
def invite_case_reviewer(case_id: UUID, body: InviteReviewer, actor: str = Depends(_case_actor)):
    label = body.label.strip()
    if not label:
        raise JobError(422, "A reviewer label is required.")
    return casebook.invite(actor, str(case_id), label)


@cases.get("/{case_id}/members")
def list_case_members(case_id: UUID, actor: str = Depends(_case_actor)):
    return {"members": casebook.members(actor, str(case_id))}


@cases.delete("/{case_id}/members/{member_id}", status_code=204)
def revoke_case_reviewer(case_id: UUID, member_id: UUID, actor: str = Depends(_case_actor)):
    casebook.revoke(actor, str(case_id), str(member_id))
    return Response(status_code=204, headers={"Cache-Control": "no-store"})


app.include_router(cases)


@app.post("/analyze", include_in_schema=False)
@app.post("/analyze-csv", include_in_schema=False)
@app.post("/analyze-pcap", include_in_schema=False)
@app.post("/analyze-sample/{sample_id}", include_in_schema=False)
@app.get("/analyses/{analysis_path:path}", include_in_schema=False)
@app.get("/download/{analysis_id}", include_in_schema=False)
def retired_analysis_endpoint():
    return JSONResponse(
        {"detail": "This analysis endpoint has moved. Start a private session at POST /jobs/session and use /jobs."},
        status_code=410,
        headers={"Cache-Control": "no-store"},
    )


if FRONTEND_DIR is not None and FRONTEND_DIR.is_dir():
    app.mount("/", StaticFiles(directory=FRONTEND_DIR), name="frontend")
