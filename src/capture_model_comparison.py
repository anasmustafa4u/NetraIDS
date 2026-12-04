"""Score uploaded flows with the three fitted Phase 5.2 comparison models."""

from dataclasses import dataclass
import hashlib
import io
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from .benchmark_captures import ALERT_THRESHOLD, numeric_features
from .evaluation_metrics import compare_detection_flags, wilson_interval
from .flow_contract import normalize_flow_labels
from .hybrid_detector import MODEL_DIR


DEFAULT_CAPTURE_COMPARISON_PATH = MODEL_DIR / "capture_model_comparison_v1.joblib"
COMPARISON_VERSION = "cicids2017-three-models-v1"
MODEL_LABELS = {
    "random_forest": "Random Forest",
    "linear_regression": "Linear Regression",
    "deep_learning": "Deep Learning",
}
_INFERENCE_CHUNK_ROWS = 8192


class CaptureComparisonInputError(ValueError):
    """The capture cannot be scored with the fitted comparison schema."""


def accuracy_metrics(actual, alerts):
    metrics = compare_detection_flags(actual, alerts)
    (tn, fp), (fn, tp) = metrics["confusion_matrix"]
    count = metrics["evaluated_rows"]
    correct = tn + tp
    balanced_accuracy = (tn / (tn + fp) + tp / (tp + fn)) / 2 if (tn + fp) and (tp + fn) else None
    return {
        **metrics,
        "accuracy": correct / count if count else None,
        "accuracy_interval_95": wilson_interval(correct, count),
        "balanced_accuracy": balanced_accuracy,
    }


def attack_scores(name, estimator, values):
    """Return an attack score in the estimator's own scale."""
    if name == "linear_regression":
        return estimator.predict(values)
    return estimator.predict_proba(values)[:, 1]


@dataclass(frozen=True)
class CaptureModelComparison:
    feature_columns: tuple[str, ...]
    estimators: dict
    artifact_sha256: str

    def compare(self, frame, actual_labels=None, *, checkpoint=None):
        """Apply the fitted models to aligned flows, with optional ground truth."""
        if frame.empty:
            raise CaptureComparisonInputError("The capture contains no flows to compare.")
        missing = set(self.feature_columns).difference(frame.columns)
        if missing:
            columns = ", ".join(sorted(missing)[:8])
            raise CaptureComparisonInputError(f"The benchmark models require these features: {columns}.")
        if not frame.columns.is_unique:
            raise CaptureComparisonInputError("The capture contains duplicate feature columns.")
        if actual_labels is not None and not actual_labels.index.equals(frame.index):
            raise CaptureComparisonInputError("Ground-truth labels must align with the capture flows.")

        actual = None
        labeled_flows = 0
        if actual_labels is not None:
            actual = normalize_flow_labels(actual_labels).ne("BENIGN")
            labeled_flows = int(actual.notna().sum())

        alerts = {name: np.empty(len(frame), dtype=bool) for name in MODEL_LABELS}
        for start in range(0, len(frame), _INFERENCE_CHUNK_ROWS):
            stop = start + _INFERENCE_CHUNK_ROWS
            values = numeric_features(frame.iloc[start:stop].loc[:, list(self.feature_columns)])
            for name, estimator in self.estimators.items():
                if checkpoint is not None:
                    checkpoint("comparing_models")
                scores = attack_scores(name, estimator, values)
                if scores.shape != (len(values),) or not np.isfinite(scores).all():
                    raise CaptureComparisonInputError("A comparison model returned an invalid score for this capture.")
                alerts[name][start:stop] = scores >= ALERT_THRESHOLD

        models = {}
        for name, label in MODEL_LABELS.items():
            predicted_attack = int(alerts[name].sum())
            models[name] = {
                "label": label,
                "predicted_benign": len(frame) - predicted_attack,
                "predicted_attack": predicted_attack,
                "evaluation": accuracy_metrics(actual, pd.Series(alerts[name], index=frame.index)) if labeled_flows else None,
            }
        return {
            "schema_version": 1,
            "status": "available",
            "benchmark_version": COMPARISON_VERSION,
            "artifact_sha256": self.artifact_sha256,
            "total_flows": len(frame),
            "labeled_flows": labeled_flows,
            "coverage": {
                "total_rows": len(frame),
                "scored_rows": len(frame),
                "labeled_rows": labeled_flows,
                "evaluated_rows": labeled_flows,
            },
            "models": models,
        }


def load_capture_comparison(path=DEFAULT_CAPTURE_COMPARISON_PATH):
    """Load and validate a bundle from a trusted local training run."""
    content = Path(path).read_bytes()
    bundle = joblib.load(io.BytesIO(content))
    if (
        not isinstance(bundle, dict)
        or bundle.get("schema_version") != 1
        or bundle.get("benchmark_version") != COMPARISON_VERSION
        or bundle.get("threshold") != ALERT_THRESHOLD
    ):
        raise ValueError("Unsupported capture comparison model bundle.")

    columns = bundle.get("feature_columns")
    estimators = bundle.get("estimators")
    if (
        not isinstance(columns, (list, tuple))
        or not columns
        or any(not isinstance(column, str) or not column.strip() for column in columns)
        or len(set(columns)) != len(columns)
        or not isinstance(estimators, dict)
        or set(estimators) != set(MODEL_LABELS)
    ):
        raise ValueError("Invalid capture comparison model schema.")

    for name, estimator in estimators.items():
        method = "predict" if name == "linear_regression" else "predict_proba"
        if getattr(estimator, "n_features_in_", None) != len(columns) or not callable(getattr(estimator, method, None)):
            raise ValueError(f"Invalid model for capture comparison: {name}.")
        if name != "linear_regression" and not np.array_equal(getattr(estimator, "classes_", None), [False, True]):
            raise ValueError(f"Invalid attack classification labels for capture comparison: {name}.")
    return CaptureModelComparison(tuple(columns), estimators, hashlib.sha256(content).hexdigest())
