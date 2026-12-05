"""Versioned evidence identities and point-in-time views for reconstruction."""

from datetime import datetime
from hashlib import sha256
import json
import re


VERSION = "netraids-reconstruction-v1"
_SHA256 = re.compile(r"[0-9a-f]{64}")
_COVERAGE_STATES = {"observed", "incomplete", "unknown"}


def _digest(value):
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return sha256(encoded).hexdigest()


def _identity(kind, record):
    return f"{kind}:v1:{_digest({'schema': VERSION, 'kind': kind, 'record': record})}"


def _sha256(value):
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ValueError("Expected a lowercase SHA-256 fingerprint.")
    return value


def _name(value):
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError("Expected a nonempty identifier.")
    return value


def _ordinal(value, minimum=1):
    if type(value) is not int or value < minimum:
        raise ValueError(f"Expected an integer ordinal of at least {minimum}.")
    return value


def _utc(value):
    """Validate the canonical UTC format and return a comparable datetime."""
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ValueError("Expected a canonical UTC timestamp.")
    parsed = datetime.fromisoformat(value)
    if parsed.isoformat().replace("+00:00", "Z") != value:
        raise ValueError("Expected a canonical UTC timestamp.")
    return parsed


def flow_ref(source_id, segment_sha256, extractor_sha256, ordinal):
    """Identify an immutable normalized flow within an exact input segment."""
    return _identity("flow", {
        "source_id": _name(source_id),
        "segment_sha256": _sha256(segment_sha256),
        "extractor_sha256": _sha256(extractor_sha256),
        "ordinal": _ordinal(ordinal),
    })


def policy_fingerprint(policy):
    """Hash a canonical definition including its rules, inputs, and versions."""
    return _digest({"schema": VERSION, "policy": policy})


def snapshot(workspace_id, as_of, observations, coverage):
    """Select evidence by availability time while retaining observed time."""
    _name(workspace_id)
    cutoff = _utc(as_of)
    rows = {}
    for observation in observations:
        if observation["event_time"] is not None:
            _utc(observation["event_time"])
        available = _utc(observation["availability_time"])
        key = flow_ref(
            observation["source_id"], observation["segment_sha256"], observation["extractor_sha256"],
            observation["ordinal"],
        )
        if available <= cutoff:
            if key in rows:
                raise ValueError("Duplicate flow in snapshot.")
            rows[key] = {**observation, "flow_ref": key}

    intervals = []
    for entry in coverage:
        start, end = _utc(entry["start"]), _utc(entry["end"])
        available = _utc(entry["availability_time"])
        _name(entry["source_id"])
        if start >= end or entry["state"] not in _COVERAGE_STATES:
            raise ValueError("Invalid sensor coverage window.")
        if available <= cutoff:
            intervals.append(dict(entry))
    intervals.sort(key=lambda entry: (entry["source_id"], _utc(entry["start"])))
    for earlier, later in zip(intervals, intervals[1:]):
        if earlier["source_id"] == later["source_id"] and _utc(earlier["end"]) > _utc(later["start"]):
            raise ValueError("Overlapping coverage windows for a source.")

    payload = {
        "schema": VERSION,
        "workspace_id": workspace_id,
        "as_of": as_of,
        "flows": [rows[key] for key in sorted(rows)],
        "coverage": intervals,
    }
    return {**payload, "snapshot_ref": _identity("snapshot", payload)}


def decision_receipt(snapshot_ref, flow_ref, policy_sha256, *, decision_time, outcome):
    _utc(decision_time)
    if outcome not in {"alert", "clear", "abstained", "unsupported"}:
        raise ValueError("Unknown decision outcome.")
    record = {
        "snapshot_ref": _name(snapshot_ref),
        "flow_ref": _name(flow_ref),
        "policy_sha256": _sha256(policy_sha256),
        "decision_time": decision_time,
        "outcome": outcome,
    }
    return {**record, "decision_ref": _identity("decision", record)}


def legacy_snapshot(workspace_id, job_id, analysis_manifest):
    """Project archived job evidence into the contract without guessing times."""
    if analysis_manifest.get("schema_version") != 1:
        raise ValueError("Expected a version 1 analysis manifest.")
    capture = analysis_manifest["capture"]
    policy = analysis_manifest["policy"]
    record = {
        "schema": VERSION,
        "origin": "legacy-analysis",
        "workspace_id": _name(workspace_id),
        "job_id": _name(job_id),
        "capture_sha256": _sha256(capture["sha256"]),
        "flow_count": _ordinal(capture["total_flows"], minimum=0),
        "policy_sha256": _sha256(policy["sha256"]),
        "as_of": None,
        "availability_time": None,
        "coverage": None,
    }
    return {**record, "snapshot_ref": _identity("legacy-snapshot", record)}


def legacy_pin(snapshot, kind, key):
    """Bind an existing Casebook pin to its job without renumbering it."""
    if kind == "flow":
        if _ordinal(key) > snapshot["flow_count"]:
            raise ValueError("Legacy flow pin is outside the recorded analysis.")
    elif kind == "window":
        _ordinal(key, minimum=0)
    elif kind == "incident":
        _name(key)
    else:
        raise ValueError("Unknown legacy pin kind.")
    return {"snapshot_ref": snapshot["snapshot_ref"], "kind": kind, "key": key}
