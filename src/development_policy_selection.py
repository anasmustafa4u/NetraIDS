"""Calibrate and compare evidence-aware policies on pinned development flows."""

import argparse
from datetime import datetime
import hashlib
import json
from pathlib import Path

import numpy as np
from threadpoolctl import threadpool_limits

from .candidate_models import attack_scores
from .heldout_evaluation import load_development_matrix
from .select_operating_points import _CONFIG_FIELDS, _pinned, calibrate_cutoff, load_verified_candidate
from .train_candidates import _load_corpus_manifest, _read_partition, _runtime
from .training_flow_contract import CONTRACT_BYTES, FEATURE_COLUMNS, MEASURED_FEATURES


BENCHMARKS = Path(__file__).resolve().parents[1] / "benchmarks"
PLAN = BENCHMARKS / "phase31-selection-v1.json"
REFERENCE = BENCHMARKS / "phase31-selection-v1.reference.json"
POLICIES = ("cutoff_only", "missing_rates", "outside_training_range")
COMPARATORS = ("locked_boosted_trees", "locked_logistic_regression", "always_benign")
RANKING = ("true_positives_desc", "false_alerts_asc", "scored_rows_desc", "policy_id_asc")
_ABSTAIN = 2


def _digest(blob):
    return hashlib.sha256(blob).hexdigest()


def _encode(record):
    return json.dumps(record, indent=2, sort_keys=True, allow_nan=False) + "\n"


def _load_plan():
    raw = PLAN.read_bytes()
    plan = json.loads(raw)
    if (plan["schema_version"] != 1 or plan["version"] != "netraids-phase31-selection-v1"
            or datetime.fromisoformat(plan["registered_at"]).utcoffset() is None
            or set(plan["candidate_gates"]) != set(POLICIES)
            or tuple(plan["comparators"]) != COMPARATORS
            or tuple(plan["calibration"]["ranking"]) != RANKING
            or plan["calibration"]["comparison"] != ">"
            or plan["base_model"] != "boosted_trees"):
        raise ValueError("Unsupported Phase 31 selection plan.")
    return plan, _digest(raw)


def _training_ranges(values):
    if not np.isfinite(values).any(axis=0).all():
        raise ValueError("Each feature requires at least one finite training measurement.")
    return np.nanmin(values, axis=0), np.nanmax(values, axis=0)


def evidence_coverage(values, lower, upper):
    """Reconcile each registered gate to the same eligible population."""
    rates = values[:, len(MEASURED_FEATURES):]
    return {
        "cutoff_only": np.ones(len(values), dtype=bool),
        "missing_rates": np.isfinite(rates).all(axis=1),
        "outside_training_range": ~((values < lower) | (values > upper)).any(axis=1),
    }


def _calibrate(scores, targets, covered, budget):
    # The boosted-trees scores are probabilities in [0, 1]. A finite sentinel
    # preserves the full benign denominator in the existing strict-cutoff rule.
    if not np.isfinite(scores).all() or (scores < 0).any() or (scores > 1).any():
        raise ValueError("Phase 31 requires a probability score between zero and one.")
    return calibrate_cutoff(np.where(covered, scores, -1.0), targets, **budget)


def _decisions(scores, covered, cutoff):
    return np.where(covered, scores > cutoff["threshold"], _ABSTAIN).astype(np.uint8)


def _metrics(decisions, targets):
    scored = decisions != _ABSTAIN
    alerts = decisions == 1
    attack = targets == 1
    tp = int((alerts & attack).sum())
    fp = int((alerts & ~attack).sum())
    total_attack = int(attack.sum())
    total_benign = len(targets) - total_attack
    scored_attack = int((scored & attack).sum())
    scored_benign = int(scored.sum()) - scored_attack
    return {
        "total_rows": len(targets),
        "scored_rows": scored_attack + scored_benign,
        "coverage": (scored_attack + scored_benign) / len(targets),
        "insufficient_evidence": {
            "benign": total_benign - scored_benign,
            "attack": total_attack - scored_attack,
        },
        "all_in_scope": _class_metrics(tp, fp, total_attack, total_benign),
        "scored_only": _class_metrics(tp, fp, scored_attack, scored_benign),
    }


def _class_metrics(tp, fp, attacks, benign):
    return {
        "attack_rows": attacks,
        "benign_rows": benign,
        "true_positives": tp,
        "missed_attacks": attacks - tp,
        "false_alerts": fp,
        "attack_recall": tp / attacks if attacks else None,
        "benign_false_alert_rate": fp / benign if benign else None,
    }


def summarize_policy(decisions, targets, metadata):
    """Keep abstentions visible in the pooled, original-group, and family counts."""
    overall = _metrics(decisions, targets)
    return {
        **overall,
        "decision_sha256": _digest(decisions.tobytes()),
        "by_recording_group": {
            group: _metrics(decisions[rows], targets[rows])
            for group, rows in metadata.groupby("capture_group", observed=True).indices.items()
        },
        "by_attack_family": {
            label: _metrics(decisions[rows], targets[rows])
            for label, rows in metadata.groupby("label", observed=True).indices.items() if label != "BENIGN"
        },
    }


def select_policy(metrics, minimum_recall, budget):
    """Rank using only the calibration population and return any eligible nominee."""
    def key(name):
        result = metrics[name]
        full = result["all_in_scope"]
        return -full["true_positives"], full["false_alerts"], -result["scored_rows"], name

    ranking = sorted(POLICIES, key=key)
    for name in ranking:
        full = metrics[name]["all_in_scope"]
        if (full["attack_recall"] is not None and full["attack_recall"] >= minimum_recall
                and full["false_alerts"] * budget["denominator"] <= full["benign_rows"] * budget["numerator"]):
            return ranking, name
    return ranking, None


def _score(models, values):
    with threadpool_limits(limits=1):
        return {name: attack_scores(model, values) for name, model in models.items()}


def _measure_partition(scores, coverage, cutoffs, targets, metadata):
    boosted = scores["boosted_trees"]
    full = coverage["cutoff_only"]
    decisions = {
        name: _decisions(boosted, coverage[name], cutoffs[name])
        for name in POLICIES
    }
    decisions.update({
        f"{name}_at_locked_cutoff": _decisions(boosted, coverage[name], cutoffs["locked_boosted_trees"])
        for name in POLICIES if name != "cutoff_only"
    })
    decisions.update(
        locked_boosted_trees=_decisions(boosted, full, cutoffs["locked_boosted_trees"]),
        locked_logistic_regression=_decisions(scores["logistic_regression"], full, cutoffs["locked_logistic_regression"]),
        always_benign=np.zeros(len(targets), dtype=np.uint8),
    )
    return {name: summarize_policy(values, targets, metadata) for name, values in decisions.items()}


def _evaluate_partition(corpus_dir, corpus, name, models, lower, upper):
    values, targets, metadata = load_development_matrix(corpus_dir, corpus, partition=name)
    return _score(models, values), evidence_coverage(values, lower, upper), targets, metadata


def run_development_selection(corpus_dir, candidates_dir):
    """Use only the three pinned development partitions and two verified models."""
    plan, plan_sha = _load_plan()
    bindings = plan["inputs"]
    protocol = _pinned(BENCHMARKS / "evaluation-protocol-v1.json", bindings["protocol_sha256"])
    selection = _pinned(BENCHMARKS / "calibration-selection-v1.reference.json", bindings["locked_selection_sha256"])
    candidate_receipt = _pinned(BENCHMARKS / "model-candidates-v1.reference.json", bindings["candidate_receipt_sha256"])
    corpus, corpus_sha = _load_corpus_manifest(Path(corpus_dir), BENCHMARKS / "training-corpus-v1.reference.json")
    settings = plan["calibration"]
    if (corpus_sha != bindings["corpus_sha256"] or protocol["corpus_sha256"] != corpus_sha
            or plan["matched_training_rows"] != corpus["splits"]["train"]["rows"]
            or _digest(CONTRACT_BYTES) != bindings["contract_sha256"]
            or candidate_receipt["corpus_manifest_sha256"] != corpus_sha
            or candidate_receipt["training_csv_sha256"] != corpus["splits"]["train"]["sha256"]
            or selection["protocol_sha256"] != bindings["protocol_sha256"]
            or selection["candidate_receipt_sha256"] != bindings["candidate_receipt_sha256"]
            or settings["benign_false_alert_budget"] != protocol["calibration"]["benign_false_alert_budget"]
            or settings["minimum_attack_recall"] != protocol["calibration"]["minimum_attack_recall"]):
        raise ValueError("Phase 31 inputs or risk budget differ from the registered plan.")

    model_ids = (plan["base_model"], "logistic_regression")
    entries = {name: candidate_receipt["candidates"][name] for name in model_ids}
    config = {key: candidate_receipt[key] for key in _CONFIG_FIELDS}
    implementations = {
        filename: _digest(Path(__file__).with_name(filename).read_bytes())
        for filename in (*config["implementation_sha256"], Path(__file__).name,
                         "heldout_evaluation.py", "select_operating_points.py")
    }
    if any(implementations[name] != digest for name, digest in config["implementation_sha256"].items()):
        raise ValueError("The Phase 17 candidate implementation differs from its receipt.")
    environment = _runtime()
    runtime = {name: environment[name] for name in ("python", "os", "architecture", "packages")}
    if any(value != candidate_receipt["runtime"][name] for name, value in runtime.items()):
        raise ValueError("Phase 31 reproduction requires the Phase 17 Python, platform, and package versions.")
    models = {
        name: load_verified_candidate(candidates_dir, name, entry, config)
        for name, entry in entries.items()
    }
    model_sha = {name: entry["artifact"]["sha256"] for name, entry in entries.items()}
    train, _ = _read_partition(Path(corpus_dir), corpus, "train")
    lower, upper = _training_ranges(train)
    del train
    ranges = dict(zip(FEATURE_COLUMNS, map(list, zip(lower.tolist(), upper.tolist())), strict=True))

    scores, coverage, targets, metadata = _evaluate_partition(
        corpus_dir, corpus, "calibration", models, lower, upper,
    )
    budget = settings["benign_false_alert_budget"]
    cutoffs = {name: selection["results"][model]["cutoff"]
               for name, model in zip(COMPARATORS[:2], model_ids, strict=True)}
    cutoffs.update({name: _calibrate(scores["boosted_trees"], targets, coverage[name], budget) for name in POLICIES})
    calibration = _measure_partition(scores, coverage, cutoffs, targets, metadata)
    ranking, nominee = select_policy(calibration, settings["minimum_attack_recall"], budget)
    lock = {
        "plan_sha256": plan_sha,
        "model_sha256": model_sha,
        "training_ranges": ranges,
        "cutoffs": cutoffs,
        "ranking": ranking,
        "nominee": nominee,
    }
    lock_sha = _digest(_encode(lock).encode("utf-8"))

    scores, coverage, targets, metadata = _evaluate_partition(
        corpus_dir, corpus, "development_test", models, lower, upper,
    )
    development = _measure_partition(scores, coverage, cutoffs, targets, metadata)
    return {
        "schema_version": 1,
        "version": plan["version"],
        "scope": "recording_separated_development",
        "inputs": bindings,
        "implementation_sha256": implementations,
        "runtime": runtime,
        "populations": {
            name: {**item, "recording_groups": corpus["assignments"][name]}
            for name, item in corpus["splits"].items()
        },
        "group_uncertainty": {
            "status": "unavailable_insufficient_recording_groups",
            "requirements": protocol["uncertainty"]["paired_group_bootstrap"],
        },
        "locked_calibration": lock,
        "locked_calibration_sha256": lock_sha,
        "selection_status": "no_nominee" if nominee is None else "nominated",
        "independent_rows_scored": 0,
        "calibration": calibration,
        "development_test": development,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus-dir", type=Path, required=True)
    parser.add_argument("--candidates-dir", type=Path, required=True)
    parser.add_argument("--check", action="store_true", help="verify the aggregate receipt against the reference")
    options = parser.parse_args(argv)
    try:
        report = run_development_selection(options.corpus_dir, options.candidates_dir)
        encoded = _encode(report)
        if options.check:
            if REFERENCE.read_bytes() != encoded.encode("utf-8"):
                raise ValueError("The development selection differs from the checked-in reference.")
            print("The Phase 31 development selection matches the checked-in reference.")
        else:
            print(encoded, end="")
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        parser.exit(1, f"Development policy selection failed: {error}\n")


if __name__ == "__main__":
    main()
