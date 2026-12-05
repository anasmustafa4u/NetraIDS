import json
import sqlite3
from contextlib import closing
from hashlib import sha256

import numpy as np
import pandas as pd
import pytest

from src.evaluation_review import EvaluationReviewError, cutoff_preview, read_review, store_review


CAPTURE = "a" * 64
POLICY = "b" * 64
ACTIVE = "active_policy"
CHALLENGER = "binary_classifier"


def _build_review(path, *, labels=True, operator=">"):
    decisions = {
        ACTIVE: pd.Series([True, True, False, False, False, None, True, False, None], dtype="boolean"),
        CHALLENGER: pd.Series([True, False, True, False, False, True, None, True, None], dtype="boolean"),
    }
    definitions = {
        ACTIVE: {"label": "Active policy"},
        CHALLENGER: {"label": "Binary", "cutoff": {"operator": operator, "value": 0.5}},
    }
    actual = pd.Series(["BENIGN", "DDoS", "UNKNOWN", "DDoS", "BENIGN", "BENIGN", "DDoS", "DDoS", None])
    scores = {CHALLENGER: pd.Series([0.8, 0.5, 0.95, 0.2, 0.5, 0.9, 0.1, np.inf, 0.7])}
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("CREATE TABLE flows (flow_number INTEGER PRIMARY KEY, evidence TEXT NOT NULL)")
        db.executemany("INSERT INTO flows VALUES (?, ?)", [
            (number, json.dumps({"flow_number": number, "flow_identifier": f"flow-{number}"}))
            for number in range(1, 10)
        ])
        store_review(db, decisions, definitions, actual if labels else None, scores=scores,
                     capture_sha256=CAPTURE, policy_sha256=POLICY)


def _preview(path, cutoff, *, allowed=(CAPTURE,)):
    return cutoff_preview(path, active=ACTIVE, challenger=CHALLENGER, cutoff=cutoff,
                          development_digests=allowed)


def test_saved_pairs_reconcile_and_pages_open_recorded_flows(tmp_path):
    path = tmp_path / "evidence.db"
    _build_review(path)

    review = read_review(path, development_digests=(CAPTURE,))

    assert (review["active"], review["challenger"]) == (ACTIVE, CHALLENGER)
    assert review["cutoff_preview_allowed"]
    assert review["counts"] == {"both_alert": 1, "active_only": 1, "challenger_only": 2, "neither": 2}
    assert review["population"] == {
        "total_rows": 9, "paired_rows": 6, "unscored_rows": 3,
        "labeled_rows": 7, "unlabeled_rows": 2, "paired_labeled_rows": 5, "paired_unlabeled_rows": 1,
        "capture_sha256": CAPTURE, "policy_sha256": POLICY,
    }
    assert sum(review["counts"].values()) == review["population"]["paired_rows"]
    for category, flow_numbers in {
        "both_alert": [1], "active_only": [2], "challenger_only": [3, 8], "neither": [4, 5],
    }.items():
        page = read_review(path, category=category)["page"]
        assert [row["flow_number"] for row in page["rows"]] == flow_numbers
    page = read_review(path, category="challenger_only", offset=1, limit=1)["page"]
    assert page == {
        "rows": [{"flow_number": 8, "flow_identifier": "flow-8", "active_alert": False,
                  "challenger_alert": True}],
        "total": 2, "offset": 1, "limit": 1,
    }


def test_preview_preserves_ties_coverage_and_saved_bytes(tmp_path):
    path = tmp_path / "evidence.db"
    _build_review(path)
    baseline = sha256(path.read_bytes()).hexdigest()

    preview = _preview(path, 0.2)

    assert preview["saved_cutoff"] == 0.5
    assert preview["population"] == {"paired_rows": 6, "evaluated_rows": 4, "benign_rows": 2, "attack_rows": 2}
    assert preview["saved"] == {"missed_attacks": 2, "false_alerts": 1, "false_alerts_per_10000_benign": 5000}
    assert preview["preview"] == {"missed_attacks": 1, "false_alerts": 2, "false_alerts_per_10000_benign": 10000}
    assert sha256(path.read_bytes()).hexdigest() == baseline


@pytest.mark.parametrize(("operator", "missed", "false"), [("<", 1, 0), (">=", 1, 2)])
def test_preview_uses_the_recorded_comparator(tmp_path, operator, missed, false):
    path = tmp_path / "evidence.db"
    _build_review(path, operator=operator)

    preview = _preview(path, 0.5)

    assert preview["operator"] == operator
    assert preview["preview"]["missed_attacks"] == missed
    assert preview["preview"]["false_alerts"] == false


def test_unlabeled_captures_keep_disagreements_but_deny_preview(tmp_path):
    path = tmp_path / "evidence.db"
    _build_review(path, labels=False)
    review = read_review(path, development_digests=(CAPTURE,))

    assert review["population"]["paired_unlabeled_rows"] == review["population"]["paired_rows"] == 6
    assert not review["cutoff_preview_allowed"]
    with pytest.raises(EvaluationReviewError) as denied:
        _preview(path, 0.5)
    assert denied.value.status_code == 403


def test_preview_requires_explicit_capture_digest_authorization(tmp_path):
    path = tmp_path / "evidence.db"
    _build_review(path)

    assert not read_review(path)["cutoff_preview_allowed"]
    with pytest.raises(EvaluationReviewError) as denied:
        _preview(path, 0.5, allowed=())
    assert denied.value.status_code == 403


def test_missing_class_measures_are_unavailable(tmp_path):
    path = tmp_path / "evidence.db"
    _build_review(path)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("DELETE FROM evaluation_labels WHERE attack = 1")

    preview = _preview(path, 0.9)

    assert preview["population"]["attack_rows"] == 0
    assert preview["saved"]["missed_attacks"] is None
    assert preview["preview"] == {"missed_attacks": None, "false_alerts": 0, "false_alerts_per_10000_benign": 0}


def test_old_evidence_is_explicitly_unavailable(tmp_path):
    path = tmp_path / "old.db"
    with closing(sqlite3.connect(path)):
        pass
    with pytest.raises(EvaluationReviewError) as unavailable:
        read_review(path)
    assert unavailable.value.status_code == 409
