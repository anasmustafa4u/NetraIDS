"""Verify independent confirmation with synthetic recording groups and the promotion gate."""

from copy import deepcopy
import csv
from hashlib import sha256
import json
from types import SimpleNamespace
from unittest.mock import Mock

import numpy as np
import pandas as pd
import pytest

from src.capture_group_intervals import paired_group_uncertainty
from src.independent_confirmation import confirm_candidate
from src.serving_bundle import ServingCatalog
from src.serving_qualification import promotion_qualification
from src.training_flow_contract import FEATURE_COLUMNS


_CANDIDATE = "boosted_trees"
_TESTBED = "synthetic-independent-testbed"
_ADMISSION_CHECKS = (
    "source_fingerprints", "shared_feature_parity", "original_recording_lineage", "independence", "label_eligibility",
)


def _sha(data):
    return sha256(data).hexdigest()


def _rewrite_admission(options, receipt):
    content = json.dumps(receipt).encode("utf-8")
    options["admission_path"].write_bytes(content)
    options["admission_sha256"] = _sha(content)


@pytest.fixture
def nominated_catalog():
    frozen = ServingCatalog()
    protocol, selection = deepcopy(frozen.protocol), deepcopy(frozen.selection)
    protocol["holdouts"]["primary_external_candidate"] = _TESTBED
    selection.update(nominee=_CANDIDATE, selection_status="nominated")
    selection["results"][_CANDIDATE]["metrics"]["confusion_matrix"] = [[456_308, 3], [1300, 916]]
    # Rebind changed synthetic records, leaving the serving model and contract identity intact.
    fingerprints = dict(frozen.fingerprints, protocol_sha256=_sha(json.dumps(protocol).encode()))
    selection["protocol_sha256"] = fingerprints["protocol_sha256"]
    fingerprints["selection_sha256"] = _sha(json.dumps(selection).encode())
    identity = deepcopy(frozen.identity(_CANDIDATE))
    identity["provenance"].update(fingerprints)
    cutoff = identity["cutoff"]

    def score(features):
        assert tuple(features.columns) == FEATURE_COLUMNS
        scores = np.where(features["flow_duration_us"].eq(4_000_000), cutoff + 0.25, cutoff)
        return pd.Series(scores, index=features.index)

    return SimpleNamespace(
        protocol=protocol, selection=selection, fingerprints=fingerprints,
        identity=Mock(return_value=identity), load=Mock(return_value=SimpleNamespace(score=score, identity=identity)),
    )


@pytest.fixture
def make_admission(tmp_path, nominated_catalog):
    def write(*, benign_groups=5, meet_recall=True, alerts_by_group=None):
        matrix_path = tmp_path / "matrix.csv"
        confusion = {}
        source_digests = {}
        totals = {}
        expected_scores = []
        cutoff = nominated_catalog.identity(_CANDIDATE)["cutoff"]
        with matrix_path.open("w", encoding="utf-8", newline="") as matrix:
            writer = csv.writer(matrix)
            writer.writerow(["dataset_id", "capture_id", "capture_group", "label", "target", "source_row", *FEATURE_COLUMNS])
            for index in range(10):
                source = f"synthetic-source-{index:02d}.csv"
                group = f"synthetic-recording-{index:02d}"
                source_digests[source] = _sha(source.encode())
                attack = index >= benign_groups
                row_count = 20 if attack else 1_200
                alerts = index % 2
                if attack and meet_recall:
                    alerts = 5 + index % 5
                if alerts_by_group is not None:
                    alerts = alerts_by_group[index]
                totals[group] = {"benign": 0 if attack else row_count, "attack": row_count if attack else 0}
                confusion[group] = (0, 0, row_count - alerts, alerts) if attack else (row_count - alerts, alerts, 0, 0)
                for row in range(1, row_count + 1):
                    seconds = 4 if row <= alerts else 2
                    writer.writerow([
                        _TESTBED, source, group, "ATTACK" if attack else "BENIGN", int(attack), row,
                        seconds * 1_000_000, 2, 1, 18, 4, 3 / seconds, 22 / seconds,
                    ])
                    expected_scores.append(cutoff + 0.25 if row <= alerts else cutoff)

        fingerprints = nominated_catalog.fingerprints
        admission = {
            "schema_version": 1,
            "testbed_id": _TESTBED,
            **{key: fingerprints[key] for key in ("contract_sha256", "protocol_sha256", "selection_sha256")},
            "source_sha256": source_digests,
            "matrix_sha256": _sha(matrix_path.read_bytes()),
            "matrix_rows": len(expected_scores),
            "admission": dict.fromkeys(_ADMISSION_CHECKS, True),
            "unresolved_subgroups": [],
            "recording_groups": totals,
        }
        admission_path = tmp_path / "admission.json"
        data = json.dumps(admission).encode("utf-8")
        admission_path.write_bytes(data)
        expected_digest = _sha(np.asarray(expected_scores, dtype="<f8").tobytes())
        options = {"admission_path": admission_path, "admission_sha256": _sha(data), "matrix_path": matrix_path}
        return options, confusion, expected_digest

    return write


def test_confirmed_report_can_be_verified_by_the_real_promotion_gate(nominated_catalog, make_admission):
    options, confusion, expected_score_digest = make_admission()

    report = confirm_candidate(nominated_catalog, **options)

    assert report["phase18_nominee"] == _CANDIDATE
    assert report["promotion_status"] == "independent_confirmation_complete"
    external = report["external"]
    assert (external["candidate_id"], external["status"], external["rows_scored"]) == (_TESTBED, "confirmed", 6_100)
    assert external["qualification_sha256"] == options["admission_sha256"]
    confirmation = external["confirmation"]
    assert confirmation["cutoff"] == nominated_catalog.identity(_CANDIDATE)["cutoff"]
    assert confirmation["comparison"] == ">"
    assert confirmation["score_sha256"] == expected_score_digest
    assert confirmation["eligible_rows"] == 6_100
    assert {group: tuple(counts) for group, counts in confirmation["recording_confusion_counts"].items()} == confusion
    identity = nominated_catalog.identity(_CANDIDATE)
    accepted = promotion_qualification(
        _CANDIDATE, artifact_sha256=identity["sha256"], cutoff=identity["cutoff"],
        protocol=nominated_catalog.protocol, selection=nominated_catalog.selection,
        evaluation=report, fingerprints=nominated_catalog.fingerprints,
    )
    assert accepted["eligible"], accepted
    assert accepted["attack_recall"]["interval"][0] >= 0.10
    assert accepted["benign_false_alert_rate"]["interval"][1] <= 0.001
    nominated_catalog.load.assert_called_once_with(_CANDIDATE)


def test_failed_recall_is_recorded_without_confirmation(nominated_catalog, make_admission):
    options, _, expected_score_digest = make_admission(meet_recall=False)

    report = confirm_candidate(nominated_catalog, **options)

    external = report["external"]
    assert external["status"] == "threshold_requirements_not_met"
    assert external["rows_scored"] == 6_100
    assert external["confirmation"]["score_sha256"] == expected_score_digest
    assert report["promotion_status"] != "independent_confirmation_complete"


@pytest.mark.parametrize(
    ("alerts_by_group", "metric", "estimate_bound", "interval_index", "failure_reason"),
    [
        ([0, 1, 0, 1, 0, 0, 0, 2, 5, 8], "attack_recall", 0.10, 0, "lower interval endpoint"),
        ([6, 0, 0, 0, 0, 5, 6, 7, 8, 9], "benign_false_alert_rate", 0.001, 1, "upper interval endpoint"),
    ],
)
def test_observed_rates_pass_but_recording_interval_blocks_promotion(
    alerts_by_group, metric, estimate_bound, interval_index, failure_reason, nominated_catalog, make_admission,
):
    options, group_counts, _ = make_admission(alerts_by_group=alerts_by_group)

    report = confirm_candidate(nominated_catalog, **options)

    external = report["external"]
    assert external["status"] == "threshold_requirements_not_met"
    assert not external["qualification_result"]["eligible"]
    assert failure_reason in external["qualification_result"]["reason"]
    assert external["metrics"]["pooled"]["attack_recall"] >= 0.10
    assert external["metrics"]["pooled"]["benign_false_positive_rate"] <= 0.001
    baseline = {group: (tn + fp, 0, fn + tp, 0) for group, (tn, fp, fn, tp) in group_counts.items()}
    settings = nominated_catalog.protocol["uncertainty"]["paired_group_bootstrap"]
    bounds = paired_group_uncertainty(group_counts, baseline, settings)["candidate"][metric]["interval"]
    if interval_index == 0:
        assert bounds[0] < estimate_bound
    else:
        assert bounds[1] > estimate_bound


def test_frozen_no_nominee_exits_before_opening_either_input(tmp_path):
    catalog = ServingCatalog()
    assert catalog.selection["nominee"] is None

    with pytest.raises(ValueError, match="(?i)no nominee"):
        confirm_candidate(
            catalog, admission_path=tmp_path / "absent.json", admission_sha256="0" * 64,
            matrix_path=tmp_path / "absent.csv",
        )


@pytest.mark.parametrize("corrupt", ["admission", "matrix"])
def test_unpinned_inputs_are_rejected_without_loading_a_model(corrupt, nominated_catalog, make_admission):
    options, _, _ = make_admission()
    path = options[f"{corrupt}_path"]
    path.write_bytes(path.read_bytes() + b"\n")

    with pytest.raises(ValueError, match="(?i)fingerprint|sha-?256|digest"):
        confirm_candidate(nominated_catalog, **options)

    nominated_catalog.load.assert_not_called()


@pytest.mark.parametrize("benign_groups", [4, 6])
def test_four_groups_bearing_either_class_are_insufficient_even_with_ten_total(
    benign_groups, nominated_catalog, make_admission,
):
    options, _, _ = make_admission(benign_groups=benign_groups)

    with pytest.raises(ValueError, match="(?i)group|recording|support"):
        confirm_candidate(nominated_catalog, **options)

    nominated_catalog.load.assert_not_called()


def test_mixed_groups_cannot_make_up_for_too_few_original_recordings(nominated_catalog, make_admission):
    options, _, _ = make_admission()
    receipt = json.loads(options["admission_path"].read_bytes())
    groups = receipt["recording_groups"]
    removed = groups.pop("synthetic-recording-09")
    groups["synthetic-recording-00"]["attack"] += removed["attack"]
    _rewrite_admission(options, receipt)
    options["matrix_path"].unlink()

    with pytest.raises(ValueError, match="too few independent groups"):
        confirm_candidate(nominated_catalog, **options)

    nominated_catalog.load.assert_not_called()


def test_rehashed_matrix_still_requires_admitted_class_counts(nominated_catalog, make_admission):
    options, _, _ = make_admission()
    matrix = pd.read_csv(options["matrix_path"])
    matrix.loc[0, ["label", "target"]] = ["ATTACK", 1]
    matrix.to_csv(options["matrix_path"], index=False)
    receipt = json.loads(options["admission_path"].read_bytes())
    receipt["matrix_sha256"] = _sha(options["matrix_path"].read_bytes())
    _rewrite_admission(options, receipt)

    with pytest.raises(ValueError, match="class counts differ"):
        confirm_candidate(nominated_catalog, **options)

    nominated_catalog.load.assert_not_called()


def test_mutating_the_locked_cutoff_stops_before_opening_evaluation_inputs(nominated_catalog, make_admission):
    options, _, _ = make_admission()
    nominated_catalog.identity.return_value["cutoff"] += 0.1
    options["admission_path"].unlink()
    options["matrix_path"].unlink()

    with pytest.raises(ValueError, match="cutoff"):
        confirm_candidate(nominated_catalog, **options)

    nominated_catalog.load.assert_not_called()
