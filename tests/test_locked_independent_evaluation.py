"""Verify the Phase 32 preflight and locked scoring with synthetic recordings."""

import csv
from hashlib import sha256
import json
from shutil import copyfile
from types import SimpleNamespace
from unittest.mock import Mock

import numpy as np
import pandas as pd
import pytest

from src import locked_independent_evaluation as study
from src.candidate_models import Candidate
from src.development_policy_selection import _encode, summarize_policy
from src.independent_admission import _group_support
from src.training_flow_contract import FEATURE_COLUMNS


_MODEL = "boosted_trees"
_TESTBED = "synthetic-phase32"
_CUTOFF = 0.5
_MATRIX_FIELDS = ["dataset_id", "capture_id", "capture_group", "label", "target", "source_row", *FEATURE_COLUMNS]


def _sha(data):
    return sha256(data).hexdigest()


def _write_json(path, data):
    raw = _encode(data).encode("utf-8")
    path.write_bytes(raw)
    return _sha(raw)


@pytest.fixture
def copied_study(tmp_path):
    plan = json.loads(study.PLAN.read_bytes())
    path = tmp_path / study.PLAN.name
    copyfile(study.PLAN, path)
    for pin in plan["inputs"].values():
        copyfile(study.PLAN.with_name(pin["filename"]), path.with_name(pin["filename"]))
    return path, plan


def _input_path(path, plan, key):
    return path.with_name(plan["inputs"][key]["filename"])


def _pin(path, plan, key, data):
    digest = _write_json(_input_path(path, plan, key), data)
    plan["inputs"][key]["sha256"] = digest


def _write_matrix(path):
    sources, groups, confusion, decisions = {}, {}, {}, []
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(_MATRIX_FIELDS)
        for index, alerts in enumerate([0, 1, 0, 1, 0, 5, 6, 7, 8, 9]):
            source = f"synthetic-capture-{index:02d}.csv"
            group = f"{_TESTBED}/recording-{index:02d}"
            sources[source] = _sha(source.encode("utf-8"))
            attack = index >= 5
            count = 20 if attack else 1200
            groups[group] = {"benign": 0 if attack else count, "attack": count if attack else 0}
            confusion[group] = [0, 0, count - alerts, alerts] if attack else [count - alerts, alerts, 0, 0]
            for source_row in range(1, count + 1):
                seconds = 0 if source_row == count else 4 if source_row <= alerts else 2
                decisions.append(2 if seconds == 0 else int(seconds == 4))
                rates = [3 / seconds, 22 / seconds] if seconds else ["", ""]
                if index == 0 and source_row == 1:
                    rates[-1] = "11.00000000000001"  # Within parity tolerance, above the recomputed float.
                writer.writerow([
                    _TESTBED, source, group, "ATTACK" if attack else "BENIGN", int(attack), source_row,
                    seconds * 1_000_000, 2, 1, 18, 4, *rates,
                ])
    return sources, groups, confusion, np.array(decisions, dtype=np.uint8)


def _calibration_metrics():
    targets = np.array([0] * 1200 + [1] * 100)
    metadata = pd.DataFrame({"capture_group": "synthetic-calibration",
                             "label": np.where(targets == 1, "ATTACK", "BENIGN")})
    results = {}
    for name, alerts in [("cutoff_only", 10), ("missing_rates", 20), ("outside_training_range", 4)]:
        decisions = np.zeros(len(targets), dtype=np.uint8)
        decisions[1200:1200 + alerts] = 1
        if name == "missing_rates":
            decisions[[0, -1]] = 2
        results[name] = summarize_policy(decisions, targets, metadata)
    return results


@pytest.fixture
def admitted_study(copied_study, monkeypatch):
    path, plan = copied_study
    inputs = {key: json.loads(_input_path(path, plan, key).read_bytes()) for key in plan["inputs"]}
    protocol = inputs["protocol"]
    protocol["holdouts"]["primary_external_candidate"] = _TESTBED
    _pin(path, plan, "protocol", protocol)
    protocol_sha = plan["inputs"]["protocol"]["sha256"]

    matrix = path.with_name("synthetic-matrix.csv")
    sources, groups, confusion, decisions = _write_matrix(matrix)
    admission = inputs["admission"]
    primary = admission["candidates"][0]
    primary.update({
        "id": _TESTBED,
        "admission_status": "admitted",
        "blockers": [],
        "recording_families": [_TESTBED],
        "recording_groups": groups,
        "group_support": _group_support(groups, protocol["uncertainty"]["paired_group_bootstrap"]),
        "files": [{"name": name, "sha256": digest, "size_bytes": len(name), "verification": "verified",
                   "evidence": "Synthetic source identity."} for name, digest in sources.items()],
        "review": {"reviewer": "Fixture reviewer", "decision": "admitted", "reason": "Synthetic fixture."},
    })
    for field in ("reuse", "feature_parity", "label_definition", "recording_lineage", "independence"):
        primary[field] = {"status": "verified", "evidence": "Synthetic reviewed evidence."}
    for check in primary["overlap_checks"]:
        primary["overlap_checks"][check] = {"status": "no_known_overlap", "matches": []}
    admission.update(candidates=[primary], registered_primary=_TESTBED, admitted_sources=1,
                     status="admitted_before_scoring")
    admission["reference_inputs"]["protocol"]["sha256"] = protocol_sha
    _pin(path, plan, "admission", admission)

    selection = inputs["selection"]
    selection["inputs"]["protocol_sha256"] = protocol_sha
    selection["calibration"] = _calibration_metrics()
    selection["selection_status"] = "nominated"
    lock = selection["locked_calibration"]
    lock.update(nominee="missing_rates", ranking=["missing_rates", "cutoff_only", "outside_training_range"])
    lock["cutoffs"]["missing_rates"].update(threshold=_CUTOFF, comparison=">")
    selection["locked_calibration_sha256"] = _sha(_encode(lock).encode("utf-8"))
    _pin(path, plan, "selection", selection)
    plan_sha = _write_json(path, plan)

    review = {
        "schema_version": 1, "testbed_id": _TESTBED,
        **{f"{key}_sha256": plan["inputs"][key]["sha256"] for key in ("contract", "protocol", "selection")},
        "source_sha256": sources, "matrix_sha256": _sha(matrix.read_bytes()), "matrix_rows": len(decisions),
        "admission": dict.fromkeys(("source_fingerprints", "shared_feature_parity", "original_recording_lineage",
                                    "independence", "label_eligibility"), True),
        "unresolved_subgroups": [], "recording_groups": groups,
    }
    review_path = path.with_name("reviewed-admission.json")
    review_sha = _write_json(review_path, review)

    def predict_proba(values):
        assert values.shape == (6090, len(FEATURE_COLUMNS))
        assert np.isfinite(values).all()
        assert values[0, -1] == 11.00000000000001
        attack = np.where(values[:, 0] == 4_000_000, 0.75, _CUTOFF)
        return np.column_stack((1 - attack, attack))

    predictor = Mock(side_effect=predict_proba)
    estimator = SimpleNamespace(classes_=np.array([0, 1]), predict_proba=predictor)
    loader = Mock(return_value=Candidate(_MODEL, estimator, "attack_probability"))
    monkeypatch.setattr(study, "load_verified_candidate", loader)
    monkeypatch.setattr(study, "_runtime", lambda: selection["runtime"])
    options = {
        "plan_path": path, "plan_sha256": plan_sha, "admission_path": review_path,
        "admission_sha256": review_sha, "matrix_path": matrix, "candidates_dir": path.with_name("absent-models"),
    }
    return options, review, confusion, decisions, loader, predictor


def test_current_phase_reports_blockers_without_opening_private_inputs(tmp_path, monkeypatch, capsys):
    for name in ("_reviewed_admission", "_admitted_matrix", "load_verified_candidate", "_score"):
        monkeypatch.setattr(study, name, Mock(side_effect=AssertionError(f"{name} must not run")))
    study.main([
        "--admission", str(tmp_path / "absent.json"), "--admission-sha256", "0" * 64,
        "--matrix", str(tmp_path / "absent.csv"), "--candidates-dir", str(tmp_path / "absent-models"),
    ])
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "inconclusive_before_scoring"
    assert set(report["blockers"]) == {
        "no_admitted_independent_population", "no_locked_calibration_nominee", "recording_support_unverified",
    }
    assert report["population"] == {"eligible_rows": None, "rows_scored": 0, "matrix_sha256": None}
    assert report["metrics"] is report["recording_confusion_counts"] is report["scored_values_sha256"] is None
    assert report["qualification"] == {"eligible": False, "status": report["status"], "uncertainty": None}


def test_modified_input_receipt_fails_its_study_pin(copied_study):
    path, plan = copied_study
    receipt = _input_path(path, plan, "admission")
    receipt.write_bytes(receipt.read_bytes() + b"\n")

    with pytest.raises(ValueError, match="locked admission input fingerprint"):
        study.evaluate_locked_study(path)


def test_reference_check_uses_only_the_repository_study(copied_study, monkeypatch, capsys):
    path, _ = copied_study
    loader = Mock(side_effect=AssertionError("reference check must not open an alternate study"))
    monkeypatch.setattr(study, "evaluate_locked_study", loader)
    with pytest.raises(SystemExit) as error:
        study.main(["--check", "--plan", str(path)])
    assert error.value.code == 2
    assert "metadata only" in capsys.readouterr().err
    loader.assert_not_called()


def test_rehashed_selection_receipt_cannot_hide_modified_nested_lock(copied_study):
    path, plan = copied_study
    selection = json.loads(_input_path(path, plan, "selection").read_bytes())
    selection["locked_calibration"]["cutoffs"]["missing_rates"]["threshold"] = _CUTOFF
    _pin(path, plan, "selection", selection)
    reviewed_plan_digest = _write_json(path, plan)

    with pytest.raises(ValueError, match="frozen lock"):
        study.evaluate_locked_study(path, plan_sha256=reviewed_plan_digest)


def test_locked_policy_scores_only_covered_flows_and_keeps_full_population_counts(admitted_study):
    options, review, confusion, decisions, loader, predictor = admitted_study

    report = study.evaluate_locked_study(**options)

    assert report["status"] == "meets_registered_bounds"
    assert report["policy"]["policy_id"] == "missing_rates"
    assert report["policy"]["comparison"] == ">"
    assert report["policy"]["cutoff"] == _CUTOFF
    assert report["policy"]["calibration_lock_sha256"] == report["calibration_lock_sha256"]
    assert report["source_sha256"] == review["source_sha256"]
    assert report["reviewed_admission_sha256"] == options["admission_sha256"]
    assert report["population"] == {"eligible_rows": 6100, "rows_scored": 6090, "matrix_sha256": review["matrix_sha256"]}
    assert report["recording_confusion_counts"] == confusion
    assert report["metrics"]["decision_sha256"] == _sha(decisions.tobytes())
    assert report["scored_values_sha256"] == _sha(np.where(decisions[decisions != 2], 0.75, _CUTOFF).astype("<f8").tobytes())
    assert report["metrics"]["insufficient_evidence"] == {"benign": 5, "attack": 5}
    assert report["metrics"]["all_in_scope"]["attack_recall"] == pytest.approx(35 / 100)
    assert report["metrics"]["scored_only"]["attack_recall"] == pytest.approx(35 / 95)
    assert report["metrics"]["all_in_scope"]["benign_false_alert_rate"] == pytest.approx(2 / 6000)
    assert report["metrics"]["scored_only"]["benign_false_alert_rate"] == pytest.approx(2 / 5995)
    gate = report["qualification"]
    assert gate["eligible"]
    interval = gate["uncertainty"]
    assert interval["groups"] == {"total": 10, "scored": 10, "benign_bearing": 5, "attack_bearing": 5}
    assert interval["candidate"]["attack_recall"]["interval"][0] >= 0.10
    assert interval["candidate"]["benign_false_alert_rate"]["interval"][1] <= 0.001
    loader.assert_called_once()
    predictor.assert_called_once()
    assert study.evaluate_locked_study(**options) == report


def test_nominee_alone_does_not_authorize_opening_scoring_inputs(admitted_study):
    options, _, _, _, loader, predictor = admitted_study
    del options["plan_sha256"]
    options["admission_path"].unlink()
    options["matrix_path"].unlink()

    with pytest.raises(ValueError, match="separately reviewed study and admission SHA-256s"):
        study.evaluate_locked_study(**options)

    loader.assert_not_called()
    predictor.assert_not_called()


def test_changed_source_fingerprint_cannot_pass_preflight(admitted_study):
    options, review, _, _, loader, predictor = admitted_study
    first_source = next(iter(review["source_sha256"]))
    review["source_sha256"][first_source] = _sha(b"different source bytes")
    options["admission_sha256"] = _write_json(options["admission_path"], review)
    options["matrix_path"].unlink()

    with pytest.raises(ValueError, match="differs from the reviewed population"):
        study.evaluate_locked_study(**options)

    loader.assert_not_called()
    predictor.assert_not_called()


def test_rehashed_matrix_cannot_add_unreviewed_capture(admitted_study):
    options, review, _, _, loader, predictor = admitted_study
    matrix = pd.read_csv(options["matrix_path"])
    matrix.loc[0, "capture_id"] = "unknown-capture.csv"
    matrix.to_csv(options["matrix_path"], index=False)
    review["matrix_sha256"] = _sha(options["matrix_path"].read_bytes())
    options["admission_sha256"] = _write_json(options["admission_path"], review)

    with pytest.raises(ValueError, match="capture outside the reviewed source files"):
        study.evaluate_locked_study(**options)

    loader.assert_not_called()
    predictor.assert_not_called()
