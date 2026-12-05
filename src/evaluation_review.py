"""Index frozen flow decisions and preview cutoffs over an authorized cohort."""

import json
import math
import sqlite3
from contextlib import closing, contextmanager

import numpy as np
import pandas as pd

from .evaluation_metrics import parse_alert_flags
from .flow_contract import normalize_flow_labels


VERSION = "netra-evaluation-review-v1"
_CATEGORIES = {
    "both_alert": (1, 1),
    "active_only": (1, 0),
    "challenger_only": (0, 1),
    "neither": (0, 0),
}
_CATEGORY_FOR_FLAGS = {flags: name for name, flags in _CATEGORIES.items()}
_OPERATORS = {">", "<", ">="}
_BATCH_SIZE = 2048
_PAIR_JOINS = """
    FROM evaluation_decisions AS a
    JOIN evaluation_decisions AS c USING (flow_number)
    LEFT JOIN evaluation_labels AS l USING (flow_number)
"""
_PAIR_FILTER = "WHERE a.model_key = ? AND c.model_key = ?"


class EvaluationReviewError(Exception):
    """A review failure safe to return to the owner of the analysis."""

    def __init__(self, status_code, detail):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def _aligned(values, index):
    if not values.index.equals(index):
        raise ValueError("Evaluation observations must align with the recorded flow order.")
    return values


def _insert_batches(db, statement, batches, checkpoint):
    for batch in batches:
        if checkpoint is not None:
            checkpoint("building_evidence")
        db.executemany(statement, batch)


def _batches(rows, total):
    for start in range(0, total, _BATCH_SIZE):
        yield rows(start, min(start + _BATCH_SIZE, total))


def store_review(db, decisions, definitions, labels, *, scores=None, capture_sha256, policy_sha256, checkpoint=None):
    """Store recorded flags and their finite scores in the caller's transaction."""
    total = db.execute("SELECT COUNT(*) FROM flows").fetchone()[0]
    first = next(iter(decisions.values()), labels)
    index = first.index if first is not None else pd.RangeIndex(total)
    if len(index) != total or not index.is_unique or decisions.keys() != definitions.keys():
        raise ValueError("Evaluation models and decisions must describe the recorded flow population.")
    scores = scores or {}
    if not scores.keys() <= decisions.keys():
        raise ValueError("Evaluation scores need a matching recorded model.")

    db.execute("CREATE TABLE evaluation_review (record TEXT NOT NULL)")
    db.execute("""
        CREATE TABLE evaluation_labels (
            flow_number INTEGER PRIMARY KEY REFERENCES flows(flow_number),
            attack INTEGER NOT NULL CHECK (attack IN (0, 1))
        )
    """)
    db.execute("""
        CREATE TABLE evaluation_decisions (
            model_key INTEGER NOT NULL,
            flow_number INTEGER NOT NULL REFERENCES flows(flow_number),
            alert INTEGER NOT NULL CHECK (alert IN (0, 1)),
            score REAL,
            PRIMARY KEY (model_key, flow_number)
        ) WITHOUT ROWID
    """)

    labeled = 0
    if labels is not None:
        actual = normalize_flow_labels(_aligned(labels, index)).ne("BENIGN").astype("Int8")
        actual = actual.to_numpy(dtype=np.int8, na_value=-1)
        labeled = int((actual >= 0).sum())

        def label_rows(start, stop):
            return ((row + 1, int(actual[row])) for row in range(start, stop) if actual[row] >= 0)

        _insert_batches(db, "INSERT INTO evaluation_labels VALUES (?, ?)", _batches(label_rows, total), checkpoint)

    models = []
    for key, (model_id, values) in enumerate(decisions.items()):
        flags = parse_alert_flags(_aligned(values, index)).astype("Int8").to_numpy(dtype=np.int8, na_value=-1)
        numeric = None
        score_min = score_max = None
        definition = definitions[model_id]
        cutoff = definition.get("cutoff")
        if cutoff is not None:
            if cutoff["operator"] not in _OPERATORS or not math.isfinite(cutoff["value"]):
                raise ValueError("An evaluation cutoff needs a supported operator and finite value.")
            cutoff = {"operator": cutoff["operator"], "value": float(cutoff["value"])}
        if model_id in scores and cutoff is not None:
            numeric = pd.to_numeric(_aligned(scores[model_id], index), errors="coerce").to_numpy(
                dtype=float, na_value=np.nan,
            )
            measured = numeric[(flags >= 0) & np.isfinite(numeric)]
            if measured.size:
                score_min, score_max = float(measured.min()), float(measured.max())
        models.append({
            "id": model_id, "label": definition["label"], "artifact_sha256": definition.get("artifact_sha256"),
            "cutoff": cutoff, "score_min": score_min, "score_max": score_max, "scored_rows": int((flags >= 0).sum()),
        })

        def decision_rows(start, stop):
            return (
                (key, row + 1, int(flags[row]), float(numeric[row])
                 if numeric is not None and math.isfinite(numeric[row]) else None)
                for row in range(start, stop) if flags[row] >= 0
            )

        _insert_batches(db, "INSERT INTO evaluation_decisions VALUES (?, ?, ?, ?)",
                        _batches(decision_rows, total), checkpoint)
    db.execute("INSERT INTO evaluation_review VALUES (?)", (json.dumps({
        "version": VERSION, "models": models, "total_rows": total, "labeled_rows": labeled,
        "capture_sha256": capture_sha256, "policy_sha256": policy_sha256,
    }, allow_nan=False),))


@contextmanager
def _open_review(path):
    with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)) as db, db:
        db.execute("BEGIN")
        table = db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'evaluation_review'").fetchone()
        row = db.execute("SELECT record FROM evaluation_review").fetchone() if table else None
        record = json.loads(row[0]) if row else None
        if record is None or record["version"] != VERSION:
            raise EvaluationReviewError(409, "Model disagreement review is unavailable for this analysis. Analyze the capture again.")
        yield db, record


def _model_pair(models, active, challenger):
    keys = {model["id"]: key for key, model in enumerate(models)}
    if active is None:
        active = "active_policy" if "active_policy" in keys else next(iter(keys), None)
    elif active not in keys:
        raise EvaluationReviewError(422, "The active model is unavailable for this analysis.")
    if challenger is None:
        preference = ("qualified_shadow", "rollout_baseline", "legacy_shadow", "binary_classifier", *keys)
        challenger = next((key for key in preference if key in keys and key != active), None)
    elif challenger not in keys:
        raise EvaluationReviewError(422, "The challenger model is unavailable for this analysis.")
    if active is not None and active == challenger:
        raise EvaluationReviewError(422, "Select two different recorded models.")
    if active is None or challenger is None:
        return active, challenger, None
    return active, challenger, (keys[active], keys[challenger])


def read_review(path, *, active=None, challenger=None, category=None, limit=20, offset=0, development_digests=()):
    """Compare the saved decisions only where both models recorded an outcome."""
    if category is not None and category not in _CATEGORIES:
        raise EvaluationReviewError(422, "Unknown model disagreement category.")
    with _open_review(path) as (db, record):
        models = record["models"]
        active, challenger, pair = _model_pair(models, active, challenger)
        counts = dict.fromkeys(_CATEGORIES, 0)
        paired_labeled = paired_score_labels = 0
        if pair is not None:
            for a, c, count, labeled, score_labels in db.execute(f"""
                SELECT a.alert, c.alert, COUNT(*), COUNT(l.attack),
                       COUNT(CASE WHEN l.attack IS NOT NULL THEN c.score END)
                {_PAIR_JOINS} {_PAIR_FILTER}
                GROUP BY a.alert, c.alert
            """, pair):
                counts[_CATEGORY_FOR_FLAGS[(a, c)]] = count
                paired_labeled += labeled
                paired_score_labels += score_labels
        paired = sum(counts.values())
        page = None
        if category is not None:
            rows = []
            if pair is not None and counts[category]:
                # Join the numbered rows to the same immutable evidence returned by /flows.
                rows = [
                    {**json.loads(raw), "active_alert": bool(a), "challenger_alert": bool(c)}
                    for raw, a, c in db.execute(f"""
                        SELECT f.evidence, a.alert, c.alert
                        {_PAIR_JOINS} JOIN flows AS f USING (flow_number)
                        {_PAIR_FILTER}
                        AND a.alert = ? AND c.alert = ?
                        ORDER BY a.flow_number LIMIT ? OFFSET ?
                    """, (*pair, *_CATEGORIES[category], limit, offset))
                ]
            page = {"rows": rows, "total": counts[category], "limit": limit, "offset": offset}
        return {
            "version": record["version"], "models": models, "active": active, "challenger": challenger,
            "counts": counts, "page": page,
            "population": {
                "total_rows": record["total_rows"], "paired_rows": paired, "unscored_rows": record["total_rows"] - paired,
                "labeled_rows": record["labeled_rows"], "unlabeled_rows": record["total_rows"] - record["labeled_rows"],
                "paired_labeled_rows": paired_labeled, "paired_unlabeled_rows": paired - paired_labeled,
                "capture_sha256": record["capture_sha256"], "policy_sha256": record["policy_sha256"],
            },
            "cutoff_preview_allowed": (
                paired_score_labels > 0 and record["capture_sha256"] in development_digests
            ),
        }


def _counts(missed, false, attacks, benign):
    return {
        "missed_attacks": missed if attacks else None,
        "false_alerts": false if benign else None,
        "false_alerts_per_10000_benign": false * 10_000 / benign if benign else None,
    }


def cutoff_preview(path, *, active, challenger, cutoff, development_digests=()):
    """Compare saved and preview outcomes on the same labeled, scored pair."""
    if not math.isfinite(cutoff):
        raise EvaluationReviewError(422, "The alert cutoff must be finite.")
    with _open_review(path) as (db, record):
        if record["capture_sha256"] not in development_digests or not record["labeled_rows"]:
            raise EvaluationReviewError(403, "Cutoff preview requires an approved labeled development capture.")
        models = record["models"]
        active, challenger, pair = _model_pair(models, active, challenger)
        model_cutoff = models[pair[1]]["cutoff"] if pair is not None else None
        if model_cutoff is None:
            raise EvaluationReviewError(409, "The challenger has no recorded score cutoff.")
        operator = model_cutoff["operator"]
        if operator not in _OPERATORS:
            raise EvaluationReviewError(409, "The challenger has no supported score cutoff.")
        paired, benign, attacks, saved_misses, saved_false, preview_misses, preview_false = db.execute(f"""
            WITH paired AS (
                SELECT c.alert, l.attack, c.score, c.score {operator} ? AS preview
                {_PAIR_JOINS} {_PAIR_FILTER}
            )
            SELECT COUNT(*),
                   COUNT(CASE WHEN attack = 0 AND score IS NOT NULL THEN 1 END),
                   COUNT(CASE WHEN attack = 1 AND score IS NOT NULL THEN 1 END),
                   COUNT(CASE WHEN attack = 1 AND score IS NOT NULL AND alert = 0 THEN 1 END),
                   COUNT(CASE WHEN attack = 0 AND score IS NOT NULL AND alert = 1 THEN 1 END),
                   COUNT(CASE WHEN attack = 1 AND preview = 0 THEN 1 END),
                   COUNT(CASE WHEN attack = 0 AND preview = 1 THEN 1 END)
            FROM paired
        """, (cutoff, *pair)).fetchone()
        if not benign and not attacks:
            raise EvaluationReviewError(409, "The paired population has no labeled challenger scores.")
        return {
            "active": active, "challenger": challenger, "operator": operator,
            "saved_cutoff": model_cutoff["value"], "cutoff": cutoff,
            "population": {"paired_rows": paired, "evaluated_rows": benign + attacks,
                           "benign_rows": benign, "attack_rows": attacks},
            "saved": _counts(saved_misses, saved_false, attacks, benign),
            "preview": _counts(preview_misses, preview_false, attacks, benign),
        }
