import json
from pathlib import Path

import pytest

from scripts.phase37_fixture import FIXTURE, read_flows, reproduce
from src.reconstruction_contract import flow_ref, legacy_pin, legacy_snapshot, snapshot


ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def reconstruction():
    return reproduce(FIXTURE.with_suffix(".csv").read_bytes(), FIXTURE.with_suffix(".json").read_bytes())


def test_frozen_reconstruction_pins_late_evidence_and_paired_policy_change(reconstruction):
    assert reconstruction == json.loads(FIXTURE.with_suffix(".reference.json").read_bytes())
    then = reconstruction["snapshots"]["as_known_then"]
    complete = reconstruction["snapshots"]["complete_capture"]
    assert sorted(row["ordinal"] for row in then["flows"]) == [1, 3]
    assert sorted(row["ordinal"] for row in complete["flows"]) == list(range(1, 7))
    assert then["snapshot_ref"] != complete["snapshot_ref"]
    by_number = {row["ordinal"]: row for row in complete["flows"]}
    assert reconstruction["late_flow_refs"] == [by_number[2]["flow_ref"]]
    assert by_number[2]["event_time"] < then["as_of"] < by_number[2]["availability_time"]
    for original in then["flows"]:
        assert original == by_number[original["ordinal"]]

    gap = next(window for window in complete["coverage"] if window["state"] == "incomplete")
    quiet = complete["coverage"][-1]
    assert gap["start"] == "2025-01-01T12:01:00Z"
    assert gap not in then["coverage"]
    assert quiet["state"] == "observed"
    for interval in (gap, quiet):
        assert all(not (interval["start"] <= flow["event_time"] < interval["end"]) for flow in complete["flows"])

    decision = reconstruction["opening_decision"]
    paired = reconstruction["paired_comparison"]
    assert decision["snapshot_ref"] == then["snapshot_ref"]
    assert decision["outcome"] == "alert"
    assert paired["snapshot_ref"] == complete["snapshot_ref"]
    assert paired["eligible_flows"] == 5
    assert paired["baseline_alerts"] == 3
    assert paired["challenger_alerts"] == 2
    assert paired["changed_flow_refs"] == [decision["flow_ref"]]
    assert [row["flow_ref"] for row in paired["baseline"]] == [row["flow_ref"] for row in paired["challenger"]]


def test_snapshot_uses_inclusive_availability_and_keeps_missing_event_time():
    first = read_flows(FIXTURE.with_suffix(".csv").read_bytes())[0]
    first["event_time"] = None
    second = {**first, "source_id": "tap-secondary"}
    early = snapshot("workspace-a", "2025-01-01T12:00:10.999999Z", [first], [])
    ready = snapshot("workspace-a", first["availability_time"], [first, second], [])
    assert early["flows"] == []
    assert len(ready["flows"]) == 2
    assert all(row["event_time"] is None for row in ready["flows"])
    assert ready == snapshot("workspace-a", first["availability_time"], [second, first], [])
    assert ready["snapshot_ref"] != snapshot("workspace-b", first["availability_time"], [first, second], [])["snapshot_ref"]
    assert ready["flows"][0]["flow_ref"] != ready["flows"][1]["flow_ref"]
    with pytest.raises(ValueError, match="Duplicate"):
        snapshot("workspace-a", first["availability_time"], [first, first], [])
    with pytest.raises(ValueError, match="ordinal"):
        flow_ref(first["source_id"], first["segment_sha256"], first["extractor_sha256"], 0)


def test_snapshot_rejects_overlapping_coverage_for_one_sensor():
    entries = json.loads(FIXTURE.with_suffix(".json").read_bytes())["coverage"]
    cutoff = "2025-01-01T12:04:00Z"
    overlap = {**entries[0], "end": "2025-01-01T12:01:30Z", "availability_time": cutoff}
    with pytest.raises(ValueError, match="Overlapping"):
        snapshot("workspace-a", cutoff, [], [overlap, entries[1]])
    separate_sensor = {**overlap, "source_id": "tap-secondary"}
    assert len(snapshot("workspace-a", cutoff, [], [separate_sensor, entries[1]])["coverage"]) == 2


def test_legacy_mapping_preserves_scope_and_frozen_case_pins():
    evidence = json.loads((ROOT / "release/phase36/expected-case.json").read_bytes())["expected_evidence"]
    manifest = {key: evidence[key] for key in ("schema_version", "capture", "policy")}
    legacy = legacy_snapshot("private-owner-a", "frozen-job", manifest)
    assert legacy["capture_sha256"] == evidence["capture"]["sha256"]
    assert legacy["policy_sha256"] == evidence["policy"]["sha256"]
    assert legacy["as_of"] is legacy["coverage"] is legacy["availability_time"] is None
    assert legacy == legacy_snapshot("private-owner-a", "frozen-job", manifest)
    assert legacy["snapshot_ref"] != legacy_snapshot("private-owner-b", "frozen-job", manifest)["snapshot_ref"]
    flows = [legacy_pin(legacy, "flow", row["flow_number"]) for row in evidence["findings"] if row["kind"] == "flow"]
    windows = [legacy_pin(legacy, "window", row["index"]) for row in evidence["findings"] if row["kind"] == "replay_window"]
    assert [flow["key"] for flow in flows] == [1, 3]
    assert [window["key"] for window in windows] == [0, 1]
    assert all(pin["snapshot_ref"] == legacy["snapshot_ref"] for pin in flows + windows)
    with pytest.raises(ValueError, match="outside"):
        legacy_pin(legacy, "flow", legacy["flow_count"] + 1)
