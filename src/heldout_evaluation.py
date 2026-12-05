"""Load the pinned development split and summarize fixed operating points."""

from collections.abc import Mapping
import hashlib
from numbers import Real
import os
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score

from .evaluation_metrics import summarize_confusion_counts, wilson_interval
from .training_flow_contract import FEATURE_COLUMNS, MEASURED_FEATURES


_CAPTURE_COLUMNS = ("capture_id", "capture_group", "label")
_PROVENANCE_COLUMNS = ("dataset_id", *_CAPTURE_COLUMNS)


def _validate_population(targets, metadata, required_columns):
    if (targets.ndim != 1 or not len(targets) or len(targets) != len(metadata)
            or not np.isin(targets, (0, 1)).all()):
        raise ValueError("Evaluation needs nonempty, aligned binary targets.")
    if not metadata.columns.is_unique or any(name not in metadata.columns for name in required_columns):
        raise ValueError("Evaluation needs capture provenance and canonical labels.")
    for name in required_columns:
        column = metadata[name]
        if (column.isna().any() or not pd.api.types.is_string_dtype(column)
                or column.str.strip().eq("").any()):
            raise ValueError(f"Evaluation metadata column {name!r} needs nonempty text values.")
    if not np.array_equal(metadata["label"].ne("BENIGN").to_numpy(dtype=bool), targets == 1):
        raise ValueError("Evaluation targets disagree with the canonical labels.")
    if metadata.groupby("capture_id", sort=False, observed=True)["capture_group"].nunique().gt(1).any():
        raise ValueError("Each capture ID must belong to one recording group.")


def load_development_matrix(corpus_dir, manifest, *, partition="development_test"):
    """Verify the chosen development evaluation split and parse it in file order."""
    if partition not in {"calibration", "development_test"}:
        raise ValueError("The evaluation partition must be calibration or development_test.")
    expected = manifest["splits"][partition]
    filename = f"{partition}.csv"
    if expected["filename"] != filename:
        raise ValueError(f"The development receipt must name {filename}.")
    with (Path(corpus_dir) / filename).open("rb") as raw:
        initial = os.fstat(raw.fileno())
        if (initial.st_size != expected["size_bytes"]
                or hashlib.file_digest(raw, "sha256").hexdigest() != expected["sha256"]):
            raise ValueError("The development file fingerprint differs from the Phase 16 receipt.")
        raw.seek(0)
        frame = pd.read_csv(
            raw,
            usecols=[*FEATURE_COLUMNS, *_PROVENANCE_COLUMNS, "target"],
            dtype={
                **dict.fromkeys(FEATURE_COLUMNS, "float64"),
                **dict.fromkeys(_PROVENANCE_COLUMNS, "string"),
                "target": "int64",
            },
        )
        final = os.fstat(raw.fileno())
        if (initial.st_size, initial.st_mtime_ns, initial.st_ctime_ns) != (
            final.st_size, final.st_mtime_ns, final.st_ctime_ns
        ):
            raise ValueError("The development CSV changed while it was read.")

    targets = frame["target"].to_numpy()
    metadata = frame[list(_PROVENANCE_COLUMNS)]
    _validate_population(targets, metadata, _PROVENANCE_COLUMNS)
    groups = set(metadata["capture_group"].unique())
    if len(frame) != expected["rows"] or groups != set(manifest["assignments"][partition]):
        raise ValueError("The development row count or recording groups differ from the receipt.")

    counts = {}
    for (dataset, label), count in metadata.groupby(["dataset_id", "label"], observed=True).size().items():
        counts.setdefault(dataset, {})[label] = int(count)
    if counts != expected["by_source_and_label"]:
        raise ValueError("The development source and label counts differ from the receipt.")

    values = np.ascontiguousarray(frame[list(FEATURE_COLUMNS)].to_numpy(dtype="float64"))
    measured = values[:, :len(MEASURED_FEATURES)]
    if np.isinf(values).any() or (values < 0).any() or np.isnan(measured).any():
        raise ValueError("The development matrix contains invalid measurements.")
    return values, targets, metadata


def _measure_subset(scores, attacks, alerts):
    positives = int(attacks.sum())
    negatives = len(attacks) - positives
    tp = int((alerts & attacks).sum())
    fp = int((alerts & ~attacks).sum())
    tn, fn = negatives - fp, positives - tp
    counts = summarize_confusion_counts(tn, fp, fn, tp)
    f1_denominator = 2 * tp + fp + fn
    both_classes = positives > 0 and negatives > 0
    return {
        **counts,
        "scored_rows": len(scores),
        "positive_rows": positives,
        "negative_rows": negatives,
        "accuracy": (tn + tp) / len(scores),
        "accuracy_interval_95": wilson_interval(tn + tp, len(scores)),
        "balanced_accuracy": (tp / positives + tn / negatives) / 2 if both_classes else None,
        "attack_f1": 2 * tp / f1_denominator if f1_denominator else None,
        "roc_auc": float(roc_auc_score(attacks, scores)) if both_classes else None,
        "average_precision": float(average_precision_score(attacks, scores)) if both_classes else None,
    }


def measure_scored_population(scores, targets, metadata, cutoff):
    """Measure aligned scores at a locked threshold and describe capture and class coverage."""
    scores = np.asarray(scores, dtype=np.float64)
    targets = np.asarray(targets)
    _validate_population(targets, metadata, _CAPTURE_COLUMNS)
    if scores.shape != targets.shape or not np.isfinite(scores).all():
        raise ValueError("Evaluation requires one finite score per eligible row.")
    if not isinstance(cutoff, Mapping) or cutoff.get("comparison") != ">":
        raise ValueError("Evaluation requires a locked strict cutoff.")
    threshold = cutoff.get("threshold")
    if not isinstance(threshold, Real) or isinstance(threshold, bool) or not np.isfinite(threshold):
        raise ValueError("The locked threshold must be finite.")

    attacks = targets == 1
    alerts = scores > threshold
    pooled = _measure_subset(scores, attacks, alerts)
    pooled["score_sha256"] = hashlib.sha256(scores.astype("<f8", copy=False).tobytes()).hexdigest()

    by_capture = {
        name: _measure_subset(scores[rows], attacks[rows], alerts[rows])
        for name, rows in metadata.groupby("capture_id", observed=True).indices.items()
    }
    by_group = {
        name: _measure_subset(scores[rows], attacks[rows], alerts[rows])
        for name, rows in metadata.groupby("capture_group", observed=True).indices.items()
    }
    by_attack_class = {}
    for label, rows in metadata.groupby("label", observed=True).indices.items():
        if label == "BENIGN":
            continue
        hits = int(alerts[rows].sum())
        by_attack_class[label] = {
            "positive_rows": len(rows),
            "true_positives": hits,
            "false_negatives": len(rows) - hits,
            "attack_recall": hits / len(rows),
            "attack_recall_interval_95": wilson_interval(hits, len(rows)),
        }
    return {"pooled": pooled, "by_capture": by_capture, "by_group": by_group, "by_attack_class": by_attack_class}
