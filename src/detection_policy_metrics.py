"""Measure deployed detection decisions against the available flow evidence."""

import pandas as pd

from .evaluation_metrics import compare_detection_flags, parse_alert_flags, wilson_interval
from .flow_contract import normalize_flow_labels
from .traffic_features import target_flood_known_packet_counts


_MODEL_PAIRS = (
    ("random_forest", "binary_classifier"),
    ("random_forest", "isolation_forest"),
    ("binary_classifier", "isolation_forest"),
)


def detection_decisions(results, metadata, policy):
    """Return each enabled signal's recorded decisions on usable observations."""
    predicted_class = results.get("predicted_class")
    binary = results.get("is_model_generalized_attack")
    if binary is None:
        binary = results.get("is_binary_classifier_attack", results.get("is_generalized_attack"))

    source_context = metadata["source_ip"].notna() & metadata["window_start"].notna()
    multiport_context = source_context & metadata["destination_port"].notna()
    target_context = (
        metadata["destination_ip"].notna()
        & metadata["window_start"].notna()
        & target_flood_known_packet_counts(metadata)
    )
    raw_flags = {
        "random_forest": (
            normalize_flow_labels(predicted_class).ne("BENIGN") if predicted_class is not None else None,
            None,
        ),
        "binary_classifier": (binary, None),
        "isolation_forest": (results.get("is_anomaly"), None),
        "source_burst": (results.get("is_source_burst_alert"), source_context),
        "high_rate_multiport": (results.get("is_high_rate_multiport_activity"), multiport_context),
        "target_flood": (results.get("is_target_flood_activity"), target_context),
    }
    decisions = {}
    for name, (flags, context) in raw_flags.items():
        parsed = parse_alert_flags(flags) if policy["signals"][name]["enabled"] else None
        decisions[name] = parsed.where(context) if parsed is not None and context is not None else parsed
    return decisions


def _measure_signal(actual_attack, flags):
    metrics = compare_detection_flags(actual_attack, flags)
    (tn, fp), (fn, tp) = metrics["confusion_matrix"]
    return {
        **metrics,
        "eligible_rows": int(flags.notna().sum()) if flags is not None else 0,
        "flagged_rows": int(flags.sum()) if flags is not None else 0,
        "eligible_attack_rows": fn + tp,
        "eligible_benign_rows": tn + fp,
    }


def _measure_disagreement(left, right, decisions, total_rows):
    left_flags = decisions[left]
    right_flags = decisions[right]
    neither = right_only = left_only = both = 0
    if left_flags is not None and right_flags is not None:
        # The other model's decisions supply the second column of a paired table.
        paired = compare_detection_flags(left_flags, right_flags)
        (neither, right_only), (left_only, both) = paired["confusion_matrix"]
    compared = neither + right_only + left_only + both
    disagreements = left_only + right_only
    return {
        "left": left,
        "right": right,
        "compared_rows": compared,
        "unpaired_rows": total_rows - compared,
        "disagreement_rows": disagreements,
        "rate": disagreements / compared if compared else None,
        "interval_95": wilson_interval(disagreements, compared),
        "left_only": left_only,
        "right_only": right_only,
        "both_flagged": both,
        "neither_flagged": neither,
    }


def evaluate_detection_policy(actual_labels, results, metadata, policy, *, decisions=None):
    """Evaluate aligned flow decisions and pairwise model disagreement.

    A signal is eligible on rows with usable decisions and its required
    observed context. Recall and false-alert rates use eligible rows with
    known labels. Model pairs use overlapping eligible decisions regardless
    of whether the flows have labels.
    """
    if not metadata.index.equals(results.index):
        raise ValueError("Flow metadata and predictions must share the same row index.")
    if actual_labels is None:
        actual_attack = pd.Series(pd.NA, index=results.index, dtype="boolean")
    else:
        labels = normalize_flow_labels(actual_labels)
        if not labels.index.equals(results.index):
            raise ValueError("Ground-truth labels and predictions must share the same row index.")
        actual_attack = labels.ne("BENIGN")

    if decisions is None:
        decisions = detection_decisions(results, metadata, policy)
    total_rows = len(results)
    return {
        "total_flows": total_rows,
        "labeled_flows": int(actual_attack.notna().sum()),
        "signals": {
            name: _measure_signal(actual_attack, flags) for name, flags in decisions.items()
        },
        "disagreements": [
            _measure_disagreement(left, right, decisions, total_rows) for left, right in _MODEL_PAIRS
        ],
    }
