"""Verify a locked Phase 32 study and evaluate only its admitted population."""

import argparse
from datetime import datetime
import hashlib
from pathlib import Path

import numpy as np

from .development_policy_selection import (
    POLICIES, _decisions, _encode, _score, evidence_coverage, select_policy, summarize_policy,
)
from .independent_admission import _GATES, _group_support, _read_metadata
from .independent_confirmation import _admitted_matrix, _reviewed_admission
from .select_operating_points import _CONFIG_FIELDS, load_verified_candidate
from .serving_qualification import _digest, evaluate_recording_intervals
from .train_candidates import _runtime
from .training_flow_contract import CONTRACT_BYTES, FEATURE_COLUMNS


_ROOT = Path(__file__).resolve().parents[1]
PLAN = _ROOT / "benchmarks" / "phase32-evaluation-v1.json"
REFERENCE = _ROOT / "benchmarks" / "phase32-evaluation-v1.reference.json"
VERSION = "netraids-phase32-locked-evaluation-v1"
_INPUTS = {"admission", "selection", "protocol", "contract", "candidates"}
_MODEL = "boosted_trees"


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _locked_study(path, expected_sha256):
    plan, digest = _read_metadata(path)
    if expected_sha256 is not None and digest != expected_sha256:
        raise ValueError("The study fingerprint differs from the reviewed SHA-256.")
    if (type(plan["schema_version"]) is not int or plan["schema_version"] != 1
            or plan["version"] != VERSION or set(plan["inputs"]) != _INPUTS
            or datetime.fromisoformat(plan["registered_at"]).utcoffset() is None):
        raise ValueError("Unsupported locked evaluation study.")

    records = {}
    for key, pin in plan["inputs"].items():
        filename = pin["filename"]
        if not filename.endswith(".json") or Path(filename).name != filename or not _digest(pin["sha256"]):
            raise ValueError(f"The locked {key} input needs a sibling JSON filename and SHA-256.")
        record, actual = _read_metadata(path.with_name(filename))
        if actual != pin["sha256"]:
            raise ValueError(f"The locked {key} input fingerprint differs from the study.")
        records[key] = record
    return plan, digest, records


def _study_evidence(plan, records):
    pins = {key: item["sha256"] for key, item in plan["inputs"].items()}
    protocol, admission, selection = (records[key] for key in ("protocol", "admission", "selection"))
    candidates = records["candidates"]
    testbed = protocol["holdouts"]["primary_external_candidate"]
    if (admission["version"] != "netraids-phase30-admission-v1"
            or selection["version"] != "netraids-phase31-selection-v1"
            or admission["registered_primary"] != testbed
            or admission["rows_scored"] != 0 or selection["independent_rows_scored"] != 0
            or admission["reference_inputs"]["protocol"]["sha256"] != pins["protocol"]
            or admission["reference_inputs"]["feature_contract"]["sha256"] != pins["contract"]
            or admission["reference_inputs"]["development_corpus"]["sha256"] != protocol["corpus_sha256"]
            or selection["inputs"]["protocol_sha256"] != pins["protocol"]
            or selection["inputs"]["contract_sha256"] != pins["contract"]
            or selection["inputs"]["corpus_sha256"] != protocol["corpus_sha256"]
            or selection["inputs"]["candidate_receipt_sha256"] != pins["candidates"]
            or protocol["candidate_receipt_sha256"] != pins["candidates"]
            or pins["contract"] != _sha(CONTRACT_BYTES)
            or candidates["contract_sha256"] != pins["contract"]
            or candidates["corpus_manifest_sha256"] != protocol["corpus_sha256"]
            or tuple(candidates["feature_columns"]) != FEATURE_COLUMNS):
        raise ValueError("Admission, nomination, protocol, and feature contract identities disagree.")

    primary = [source for source in admission["candidates"] if source["id"] == testbed]
    admitted = [source for source in admission["candidates"] if source["admission_status"] == "admitted"]
    if (len(primary) != 1 or any(source["id"] != testbed for source in admitted)
            or admission["admitted_sources"] != len(admitted)
            or admission["status"] != ("admitted_before_scoring" if admitted else "inconclusive_before_scoring")):
        raise ValueError("The admission receipt is inconsistent with the registered primary.")
    primary = primary[0]
    groups = primary["recording_groups"]
    support = _group_support(groups, protocol["uncertainty"]["paired_group_bootstrap"])
    if support != primary["group_support"]:
        raise ValueError("Independent recording support differs from the reviewed class counts.")
    if admitted and (primary["review"]["decision"] != "admitted" or primary["blockers"]
                     or any(primary[gate]["status"] != "verified" for gate in _GATES)
                     or any(result["status"] != "no_known_overlap" for result in primary["overlap_checks"].values())):
        raise ValueError("The primary has unresolved admission or overlap checks.")

    lock = selection["locked_calibration"]
    restrictions = protocol["calibration"]
    ranking, nominee = select_policy(
        selection["calibration"], restrictions["minimum_attack_recall"], restrictions["benign_false_alert_budget"],
    )
    if (_sha(_encode(lock).encode("utf-8")) != selection["locked_calibration_sha256"]
            or lock["ranking"] != ranking or lock["nominee"] != nominee
            or selection["selection_status"] != ("no_nominee" if nominee is None else "nominated")):
        raise ValueError("The calibration ranking or nominee differs from the frozen lock.")
    return primary, support, lock


def _policy(lock, selection, candidates):
    nominee = lock["nominee"]
    if nominee is None:
        return None
    if nominee not in POLICIES:
        raise ValueError("The locked nominee does not use a registered evidence gate.")
    entry = candidates["candidates"][_MODEL]
    artifact = entry["artifact"]
    cutoff = lock["cutoffs"][nominee]
    threshold = cutoff["threshold"]
    if (entry["score_kind"] != "attack_probability" or lock["model_sha256"][_MODEL] != artifact["sha256"]
            or not _digest(artifact["sha256"])
            or cutoff["comparison"] != ">" or type(threshold) not in {int, float}
            or not (-1 <= threshold <= 1)):
        raise ValueError("The locked nominee artifact or probability cutoff is invalid.")
    ranges = np.asarray([lock["training_ranges"][name] for name in FEATURE_COLUMNS], dtype=float)
    if (ranges.shape != (len(FEATURE_COLUMNS), 2) or not np.isfinite(ranges).all()
            or np.any(ranges[:, 0] > ranges[:, 1])):
        raise ValueError("The locked evidence gate does not have valid training ranges.")
    return {
        "policy_id": nominee,
        "artifact_id": _MODEL,
        "artifact_sha256": artifact["sha256"],
        "cutoff": cutoff["threshold"],
        "comparison": cutoff["comparison"],
        "calibration_lock_sha256": selection["locked_calibration_sha256"],
        "training_ranges": lock["training_ranges"],
    }


def _implementation():
    files = (
        Path(__file__).name, "independent_confirmation.py", "independent_admission.py",
        "serving_qualification.py", "capture_group_intervals.py", "development_policy_selection.py",
        "candidate_models.py", "select_operating_points.py", "train_candidates.py",
        "training_flow_contract.py", "heldout_evaluation.py",
    )
    return {name: _sha(Path(__file__).with_name(name).read_bytes()) for name in files}


def _reviewed_population(review, review_sha, matrix, primary, known, protocol, fingerprints):
    receipt = _reviewed_admission(review, review_sha, protocol, fingerprints)
    files = {item["name"]: item["sha256"] for item in primary["files"] if item["verification"] == "verified"}
    if (not files or len(files) != len(primary["files"]) or receipt["source_sha256"] != files
            or receipt["recording_groups"] != primary["recording_groups"]
            or set(files.values()) & set(known["file_sha256"].values())
            or set(receipt["recording_groups"]) & set(known["recording_groups"])
            or set(primary["recording_families"]) & set(known["recording_families"])):
        raise ValueError("The independent matrix receipt differs from the reviewed population or overlaps known data.")
    _, targets, metadata = _admitted_matrix(matrix, receipt)
    if not metadata["capture_id"].isin(files).all():
        raise ValueError("The matrix references a capture outside the reviewed source files.")
    return receipt, targets, metadata


def _evaluate(report, records, primary, model_dir, review, review_sha, matrix):
    selection, candidates = records["selection"], records["candidates"]
    protocol = records["protocol"]
    if any(report["implementation_sha256"].get(name) != sha
           for name, sha in selection["implementation_sha256"].items()):
        raise ValueError("The scorer implementation differs from the locked calibration run.")
    environment = _runtime()
    runtime = {key: environment[key] for key in ("python", "os", "architecture", "packages")}
    if runtime != selection["runtime"] or any(candidates["runtime"][key] != value for key, value in runtime.items()):
        raise ValueError("The scoring runtime differs from the locked model and calibration runtime.")
    pins = report["inputs"]
    fingerprints = {key: pins[key.removesuffix("_sha256")]["sha256"]
                    for key in ("contract_sha256", "protocol_sha256", "selection_sha256")}
    receipt, targets, metadata = _reviewed_population(
        review, review_sha, matrix, primary, records["admission"]["known_data"], protocol, fingerprints,
    )
    policy = report["policy"]
    ranges = np.asarray([policy["training_ranges"][name] for name in FEATURE_COLUMNS], dtype=float)
    # The parity check above recomputes rates. Apply the learned bounds to the
    # same CSV-parsed representation the calibration policy used.
    values = metadata[list(FEATURE_COLUMNS)].to_numpy(dtype="float64")
    covered = evidence_coverage(values, ranges[:, 0], ranges[:, 1])[policy["policy_id"]]
    entry = candidates["candidates"][_MODEL]
    config = {key: candidates[key] for key in _CONFIG_FIELDS}
    model = load_verified_candidate(model_dir, _MODEL, entry, config)
    scores = np.zeros(len(values), dtype="float64")
    if covered.any():
        scores[covered] = _score({_MODEL: model}, values[covered])[_MODEL]
        if np.any((scores < 0) | (scores > 1)):
            raise ValueError("The locked candidate returned a score outside its probability scale.")
    decisions = _decisions(scores, covered, {"threshold": policy["cutoff"]})
    measured = summarize_policy(decisions, targets, metadata)
    counts = {}
    for name, group in measured["by_recording_group"].items():
        rates = group["all_in_scope"]
        tp, fp = rates["true_positives"], rates["false_alerts"]
        counts[name] = [rates["benign_rows"] - fp, fp, rates["missed_attacks"], tp]
    gate = evaluate_recording_intervals(counts, protocol)
    return {
        **report, "status": gate["status"], "runtime": runtime,
        "reviewed_admission_sha256": review_sha, "source_sha256": receipt["source_sha256"],
        "population": {"eligible_rows": len(values), "rows_scored": measured["scored_rows"],
                       "matrix_sha256": receipt["matrix_sha256"]},
        "recording_confusion_counts": counts, "metrics": measured,
        "scored_values_sha256": _sha(scores[covered].astype("<f8", copy=False).tobytes()),
        "qualification": gate,
    }


def evaluate_locked_study(plan_path=PLAN, *, plan_sha256=None, admission_path=None,
                          admission_sha256=None, matrix_path=None, candidates_dir=None):
    """Report preregistered blockers, or apply the authorized frozen policy once."""
    plan, digest, records = _locked_study(Path(plan_path), plan_sha256)
    primary, support, lock = _study_evidence(plan, records)
    policy = _policy(lock, records["selection"], records["candidates"])
    blockers = []
    if primary["admission_status"] != "admitted":
        blockers.append("no_admitted_independent_population")
    if policy is None:
        blockers.append("no_locked_calibration_nominee")
    if support["sufficient"] is not True:
        blockers.append("recording_support_unverified" if support["sufficient"] is None else "insufficient_recording_support")
    supplied = (admission_path, admission_sha256, matrix_path, candidates_dir)
    if not blockers and not all(supplied):
        blockers.append("reviewed_scoring_inputs_required")

    protocol = records["protocol"]
    report = {
        "schema_version": 1, "version": VERSION, "status": "inconclusive_before_scoring",
        "plan_sha256": digest, "registered_at": plan["registered_at"], "inputs": plan["inputs"],
        "implementation_sha256": _implementation(), "runtime": None,
        "testbed_id": primary["id"], "admission_status": primary["admission_status"],
        "recording_support": support, "policy": policy, "blockers": blockers,
        "calibration_lock_sha256": records["selection"]["locked_calibration_sha256"],
        "reviewed_admission_sha256": None, "source_sha256": None,
        "population": {"eligible_rows": None, "rows_scored": 0, "matrix_sha256": None},
        "metrics": None, "recording_confusion_counts": None, "scored_values_sha256": None,
        "qualification": {"eligible": False, "status": "inconclusive_before_scoring", "uncertainty": None},
        "requirements": {
            "minimum_attack_recall": protocol["confirmation"]["minimum_attack_recall"],
            "max_benign_false_alert_rate": protocol["confirmation"]["max_benign_false_alert_rate"],
            "recording_bootstrap": protocol["uncertainty"]["paired_group_bootstrap"],
        },
    }
    if blockers:
        return report
    if not _digest(plan_sha256) or not _digest(admission_sha256):
        raise ValueError("Independent scoring requires separately reviewed study and admission SHA-256s.")
    return _evaluate(report, records, primary, candidates_dir, admission_path, admission_sha256, matrix_path)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, default=PLAN)
    parser.add_argument("--plan-sha256", help="study SHA-256 from the research reviewer")
    parser.add_argument("--admission", type=Path, help="reviewed score-ready admission receipt")
    parser.add_argument("--admission-sha256", help="admission SHA-256 from the research reviewer")
    parser.add_argument("--matrix", type=Path, help="reviewed normalized independent matrix")
    parser.add_argument("--candidates-dir", type=Path, help="trusted fitted model directory")
    parser.add_argument("--check", action="store_true", help="compare against the pinned Phase 32 reference")
    args = parser.parse_args(argv)
    if args.check and (args.plan.resolve() != PLAN or any((
        args.admission, args.admission_sha256, args.matrix, args.candidates_dir,
    ))):
        parser.error("--check verifies the repository study using its metadata only.")
    try:
        report = evaluate_locked_study(
            args.plan, plan_sha256=args.plan_sha256, admission_path=args.admission,
            admission_sha256=args.admission_sha256, matrix_path=args.matrix, candidates_dir=args.candidates_dir,
        )
        encoded = _encode(report)
        if args.check:
            if REFERENCE.read_bytes() != encoded.encode("utf-8"):
                raise ValueError("The locked evaluation differs from the checked-in Phase 32 reference.")
            print("The Phase 32 locked evaluation matches the checked-in reference.")
        else:
            print(encoded, end="")
    except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError) as error:
        parser.exit(1, f"Locked independent evaluation failed: {error}\n")


if __name__ == "__main__":
    main()
