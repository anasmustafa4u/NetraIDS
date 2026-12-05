"""Verify the metadata-only screening gate against the registered criteria."""

import json

import pytest

from src.independent_admission import MANIFEST, build_admission_report


def _write_review(tmp_path, candidates):
    review = json.loads(MANIFEST.read_text(encoding="utf-8"))
    review["candidates"] = candidates
    path = tmp_path / "review.json"
    path.write_text(json.dumps(review), encoding="utf-8")
    return path


def _verified_primary(benign_groups, attack_groups):
    evidence = {"status": "verified", "evidence": "Synthetic evidence for screening tests."}
    groups = {
        **{f"upct-trust-lab/benign-{i}": {"benign": 1, "attack": 0} for i in range(benign_groups)},
        **{f"upct-trust-lab/attack-{i}": {"benign": 0, "attack": 1} for i in range(attack_groups)},
    }
    return {
        "id": "trust-lab-v0",
        "version": "Synthetic screening test",
        "recording_families": ["upct-trust-lab"],
        "references": ["https://example.org/source"],
        "reuse": evidence,
        "feature_parity": evidence,
        "label_definition": evidence,
        "recording_lineage": evidence,
        "independence": evidence,
        "files": [{
            "name": "synthetic.csv", "sha256": "a" * 64, "size_bytes": 1,
            "verification": "verified", "evidence": "Synthetic identity.",
        }],
        "recording_groups": groups,
        "review": {"reviewer": "Synthetic reviewer", "decision": "admitted", "reason": "Synthetic decision."},
        "next_step": "Keep model scores sealed.",
    }


def test_review_keeps_missing_recording_lineage_inconclusive():
    report = build_admission_report()
    assert report["status"] == "inconclusive_before_scoring"
    assert report["admitted_sources"] == report["rows_scored"] == 0
    candidates = {candidate["id"]: candidate for candidate in report["candidates"]}
    primary = candidates["trust-lab-v0"]
    assert primary["protocol_role"] == "registered_primary"
    assert primary["admission_status"] == "pending"
    assert primary["group_support"] == {
        "eligible_groups": None,
        "benign_bearing_groups": None,
        "attack_bearing_groups": None,
        "minimum": {"eligible_groups": 10, "benign_bearing_groups": 5, "attack_bearing_groups": 5},
        "sufficient": None,
    }
    assert primary["overlap_checks"]["recording_groups"]["status"] == "unverified"
    assert primary["overlap_checks"]["recording_families"]["status"] == "no_known_overlap"
    assert "recording_group_support_unverified" in primary["blockers"]

    regression = candidates["aseados-sdn-iot-publisher-2025-10-15"]
    assert regression["admission_status"] == "excluded"
    assert regression["overlap_checks"]["recording_families"]["matches"] == ["aseados-sdn-iot"]
    matches = regression["overlap_checks"]["file_sha256"]["matches"]
    assert len(matches) == 1
    assert matches[0]["sha256"] == report["known_data"]["file_sha256"]["ASEADOS_SDN_IoT.csv"]


@pytest.mark.parametrize("benign_groups, attack_groups", [(5, 4), (4, 6), (6, 4)])
def test_reviewer_cannot_override_registered_group_minima(tmp_path, benign_groups, attack_groups):
    candidate = _verified_primary(benign_groups, attack_groups)
    with pytest.raises(ValueError, match="insufficient_recording_group_support"):
        build_admission_report(_write_review(tmp_path, [candidate]))


def test_mixed_recordings_count_once_toward_the_total(tmp_path):
    candidate = _verified_primary(5, 4)
    candidate["recording_groups"]["upct-trust-lab/benign-0"]["attack"] = 1
    with pytest.raises(ValueError, match="insufficient_recording_group_support"):
        build_admission_report(_write_review(tmp_path, [candidate]))


def test_reviewer_cannot_override_overlap_with_a_renamed_file(tmp_path):
    candidate = _verified_primary(5, 5)
    known = build_admission_report()["known_data"]["file_sha256"]
    candidate["files"][0]["sha256"] = known["ASEADOS_SDN_IoT.csv"]

    with pytest.raises(ValueError, match="file_sha256_overlap"):
        build_admission_report(_write_review(tmp_path, [candidate]))


def test_reviewer_can_record_a_screening_decision_with_sufficient_evidence(tmp_path):
    candidate = _verified_primary(5, 5)
    report = build_admission_report(_write_review(tmp_path, [candidate]))
    assert report["status"] == "admitted_before_scoring"
    assert report["admitted_sources"] == 1
    assert report["rows_scored"] == 0
    assert report["candidates"][0]["group_support"]["sufficient"] is True


def test_sufficient_group_support_still_requires_recorded_admission(tmp_path):
    candidate = _verified_primary(5, 5)
    candidate["review"]["decision"] = "pending"
    report = build_admission_report(_write_review(tmp_path, [candidate]))
    assert report["admitted_sources"] == report["rows_scored"] == 0
    assert report["candidates"][0]["blockers"] == ["review_pending"]
