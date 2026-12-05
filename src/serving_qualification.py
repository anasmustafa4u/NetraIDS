"""Evaluate whether pinned selection and independent results authorize serving."""

import math
import re

from .capture_group_intervals import paired_group_uncertainty


_DIGEST = re.compile(r"[0-9a-f]{64}")
_ADMISSION_CHECKS = (
    "source_fingerprints", "shared_feature_parity", "original_recording_lineage",
    "independence", "label_eligibility",
)
_BINDINGS = ("contract_sha256", "candidate_receipt_sha256", "protocol_sha256", "selection_sha256")


def _blocked(reason):
    return {"eligible": False, "reason": reason}


def _finite(value):
    return type(value) in (int, float) and math.isfinite(value)


def _digest(value):
    return isinstance(value, str) and _DIGEST.fullmatch(value) is not None


def _counts(value):
    if len(value) != 4 or any(type(count) is not int or count < 0 for count in value):
        raise ValueError("Expected four nonnegative confusion counts.")
    return tuple(value)


def _calibration_matches(candidate_id, artifact_sha256, cutoff, protocol, selection):
    settings = protocol["calibration"]
    entry = selection["results"][candidate_id]
    cutoff_record = entry["cutoff"]
    if (entry["candidate_id"] != candidate_id or entry["artifact_sha256"] != artifact_sha256
            or cutoff_record["comparison"] != ">" or not _finite(cutoff_record["threshold"])
            or cutoff_record["threshold"] != cutoff):
        return False
    (tn, fp), (fn, tp) = entry["metrics"]["confusion_matrix"]
    tn, fp, fn, tp = _counts((tn, fp, fn, tp))
    budget = settings["benign_false_alert_budget"]
    floor = settings["minimum_attack_recall"]
    return (_finite(floor) and 0 <= floor <= 1 and tn + fp > 0 and fn + tp > 0
            and tn + fp + fn + tp == selection["calibration"]["receipt"]["rows"]
            and tp / (fn + tp) >= floor
            and fp * budget["denominator"] <= (tn + fp) * budget["numerator"])


def evaluate_recording_intervals(counts, protocol):
    """Measure the registered recall and false-alert bounds on original groups."""
    # The paired estimator needs matching denominators. Only the candidate's
    # intervals govern the operating-point claim.
    baseline = {group: (tn + fp, 0, fn + tp, 0) for group, (tn, fp, fn, tp) in counts.items()}
    uncertainty = paired_group_uncertainty(counts, baseline, protocol["uncertainty"]["paired_group_bootstrap"])
    recall = uncertainty["candidate"]["attack_recall"]
    false_alert = uncertainty["candidate"]["benign_false_alert_rate"]
    bounds = protocol["confirmation"]
    floor, cap = bounds["minimum_attack_recall"], bounds["max_benign_false_alert_rate"]
    if not all(_finite(bound) and 0 <= bound <= 1 for bound in (floor, cap)):
        raise ValueError("The independent confirmation bounds are invalid.")
    status = "meets_registered_bounds"
    reason = "The frozen calibration nominee meets the independent recall and false-alert requirements."
    if not recall["available"] or not false_alert["available"]:
        status = "inconclusive"
        reason = "The independent recording groups do not support both required uncertainty intervals."
    elif recall["estimate"] < floor or recall["interval"][0] < floor:
        status = "threshold_requirements_not_met"
        reason = "Independent attack recall or its lower interval endpoint is below the registered floor."
    elif false_alert["estimate"] > cap or false_alert["interval"][1] > cap:
        status = "threshold_requirements_not_met"
        reason = "Independent benign false-alert rate or its upper interval endpoint exceeds the registered cap."
    return {"status": status, "eligible": status == "meets_registered_bounds",
            "reason": reason, "uncertainty": uncertainty}


def _qualified_external(candidate_id, artifact_sha256, cutoff, protocol, evaluation, fingerprints):
    external = evaluation["external"]
    if external["candidate_id"] != protocol["holdouts"]["primary_external_candidate"] or external["status"] != "confirmed":
        return _blocked("Independent confirmation remains pending for the reserved testbed.")
    confirmation = external["confirmation"]
    source_files = confirmation["source_sha256"]
    if (not _digest(external["qualification_sha256"]) or not _digest(confirmation["score_sha256"]) or not source_files
            or any(not name.strip() or not _digest(digest) for name, digest in source_files.items())
            or any(confirmation["admission"].get(check) is not True for check in _ADMISSION_CHECKS)
            or confirmation["unresolved_subgroups"] != []):
        return _blocked("Independent source fingerprints, lineage, or subgroup admission remain unresolved.")
    if (confirmation["candidate_id"] != candidate_id or confirmation["artifact_sha256"] != artifact_sha256
            or confirmation["comparison"] != ">" or not _finite(confirmation["cutoff"]) or confirmation["cutoff"] != cutoff
            or any(confirmation.get(key) != fingerprints[key] for key in _BINDINGS)):
        return _blocked("Independent confirmation belongs to a different artifact, contract, or operating point.")

    excluded_groups = {*protocol["calibration"]["recording_groups"], *protocol["holdouts"]["development_recording_groups"]}
    counts = {group: _counts(values) for group, values in confirmation["recording_confusion_counts"].items()}
    rows = sum(sum(group_counts) for group_counts in counts.values())
    if (set(counts) & excluded_groups or rows <= 0 or type(external["rows_scored"]) is not int
            or rows != external["rows_scored"] or type(confirmation["eligible_rows"]) is not int
            or rows != confirmation["eligible_rows"]):
        return _blocked("Independent confirmation has overlapping recordings or incomplete scoring coverage.")

    gate = evaluate_recording_intervals(counts, protocol)
    if not gate["eligible"]:
        return _blocked(gate["reason"])
    uncertainty = gate["uncertainty"]
    return {
        "eligible": True,
        "reason": gate["reason"],
        "testbed": external["candidate_id"], "rows_scored": rows,
        "recording_groups": uncertainty["groups"], **uncertainty["candidate"],
    }


def promotion_qualification(candidate_id, *, artifact_sha256, cutoff, protocol, selection, evaluation, fingerprints):
    """Require the same frozen nominee and score rule through independent confirmation."""
    try:
        if selection["nominee"] is None:
            return _blocked("Phase 18 nominated no candidate. Phase 19 independent confirmation remains pending.")
        if candidate_id != selection["nominee"] or candidate_id not in protocol["calibration"]["candidate_ids"]:
            return _blocked("This candidate was not nominated by the frozen calibration selection.")
        if (not _digest(artifact_sha256) or not _finite(cutoff)
                or any(not _digest(fingerprints[key]) for key in (*_BINDINGS, "evaluation_sha256"))
                or selection["selection_status"] != "nominated"
                or selection["corpus_manifest_sha256"] != protocol["corpus_sha256"]
                or protocol["candidate_receipt_sha256"] != fingerprints["candidate_receipt_sha256"]
                or selection["protocol_sha256"] != fingerprints["protocol_sha256"]
                or selection["candidate_receipt_sha256"] != fingerprints["candidate_receipt_sha256"]
                or evaluation["protocol_sha256"] != fingerprints["protocol_sha256"]
                or evaluation["calibration_selection_sha256"] != fingerprints["selection_sha256"]
                or evaluation["phase18_nominee"] != candidate_id
                or not _calibration_matches(candidate_id, artifact_sha256, cutoff, protocol, selection)):
            return _blocked("Frozen evidence does not bind this artifact and cutoff to an eligible calibration nominee.")
        if evaluation["promotion_status"] != "independent_confirmation_complete":
            return _blocked("Independent confirmation remains pending for the reserved testbed.")
        return _qualified_external(candidate_id, artifact_sha256, cutoff, protocol, evaluation, fingerprints)
    except (AttributeError, KeyError, TypeError, ValueError, OverflowError):
        return _blocked("Frozen qualification evidence is incomplete or invalid.")
