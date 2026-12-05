"""Exercise the Phase 31 evidence gates and fixed-population selection."""

import numpy as np
import pandas as pd
import pytest

from src.development_policy_selection import (
    _ABSTAIN,
    _calibrate,
    _decisions,
    _training_ranges,
    evidence_coverage,
    select_policy,
    summarize_policy,
)


def test_measurement_gates_distinguish_missing_values_from_range_excursions():
    training = np.array([
        [0, 1, 0, 0, 0, np.nan, np.nan],
        [10, 3, 2, 5, 6, 100, 40],
    ])
    lower, upper = _training_ranges(training)
    measured = np.array([
        [0, 1, 0, 0, 0, np.nan, np.nan],
        [10, 1, 0, 0, 0, 100, 40],
        [10, 4, 0, 0, 0, 100, 40],
        [10, 4, 0, 0, 0, np.nan, np.nan],
    ])
    assert {name: mask.tolist() for name, mask in evidence_coverage(measured, lower, upper).items()} == {
        "cutoff_only": [True, True, True, True],
        "missing_rates": [False, True, True, False],
        "outside_training_range": [True, True, False, False],
    }


def test_cutoff_uses_all_benign_rows_and_keeps_abstentions_explicit():
    scores = np.array([0.99, 0.98, 0.90, 0.80, 0.85])
    targets = np.array([0, 0, 0, 0, 1])
    covered = np.array([False, False, True, True, True])
    cutoff = _calibrate(scores, targets, covered, {"numerator": 1, "denominator": 4})
    assert cutoff["false_alert_budget"] == 1
    assert cutoff["threshold"] == pytest.approx(0.80)
    assert _decisions(scores, covered, cutoff).tolist() == [_ABSTAIN, _ABSTAIN, 1, 0, 1]


def test_summary_reconciles_full_scored_and_abstained_counts():
    decisions = np.array([1, _ABSTAIN, 1, _ABSTAIN, 0, 0], dtype=np.uint8)
    targets = np.array([1, 1, 0, 0, 1, 0])
    metadata = pd.DataFrame({
        "capture_group": ["one", "one", "one", "two", "two", "two"],
        "label": ["family-a", "family-a", "BENIGN", "BENIGN", "family-b", "BENIGN"],
    })
    report = summarize_policy(decisions, targets, metadata)
    assert report["coverage"] == pytest.approx(4 / 6)
    assert report["total_rows"] == 6
    assert report["scored_rows"] == 4
    assert report["insufficient_evidence"] == {"benign": 1, "attack": 1}
    full, scored = report["all_in_scope"], report["scored_only"]
    assert full["attack_recall"] == full["benign_false_alert_rate"] == pytest.approx(1 / 3)
    assert scored["attack_recall"] == scored["benign_false_alert_rate"] == pytest.approx(1 / 2)
    assert full["missed_attacks"] == 2
    assert scored["missed_attacks"] == 1
    assert report["by_recording_group"]["two"]["insufficient_evidence"] == {"benign": 1, "attack": 0}
    assert report["by_attack_family"]["family-a"]["scored_only"]["attack_recall"] == 1
    assert report["by_attack_family"]["family-b"]["all_in_scope"]["missed_attacks"] == 1


def test_nomination_uses_whole_population_recall_and_benign_alert_cap():
    targets = np.array([1] * 20 + [0, 0])
    metadata = pd.DataFrame({
        "capture_group": ["calibration"] * 22,
        "label": ["family"] * 20 + ["BENIGN", "BENIGN"],
    })
    comparator = np.zeros(22, dtype=np.uint8)
    gated = np.array([1] + [_ABSTAIN] * 19 + [0, 0], dtype=np.uint8)
    outside_range = np.array([1, 1] + [0] * 18 + [0, 1], dtype=np.uint8)
    metrics = {
        name: summarize_policy(decisions, targets, metadata)
        for name, decisions in [
            ("cutoff_only", comparator),
            ("missing_rates", gated),
            ("outside_training_range", outside_range),
        ]
    }
    assert metrics["missing_rates"]["scored_only"]["attack_recall"] == 1
    assert metrics["missing_rates"]["all_in_scope"]["attack_recall"] == 0.05
    assert metrics["outside_training_range"]["all_in_scope"]["attack_recall"] == 0.1
    ranking, nominee = select_policy(metrics, 0.10, {"numerator": 1, "denominator": 1000})
    assert ranking == ["outside_training_range", "missing_rates", "cutoff_only"]
    assert nominee is None
