"""Build and verify portable Casebook evidence using only the standard library."""

import argparse
from datetime import datetime, timezone
from hashlib import sha256
from hmac import compare_digest
from io import BytesIO
import json
from pathlib import Path
import re
from uuid import UUID
from zipfile import BadZipFile, ZIP_STORED, ZipFile, ZipInfo


DIGEST_HEADER = "X-Evidence-SHA256"
_SCHEMA = {"schema_version": 1, "redaction_profile": "shareable-v1"}
_FILES = ("manifest.json", "evidence.json", "report.txt")
_MAX_ARCHIVE_BYTES = 256 * 1024
_SHA256 = re.compile(r"[0-9a-f]{64}")
_POLICY_VERSION = re.compile(r"netra-detection-policy-v[1-9][0-9]{0,8}|normalized-observations-v1")
_DECISIONS = {"open", "investigating", "confirmed", "dismissed", "resolved"}
_CAPTURE_FORMATS = {"csv", "pcap", "pcapng", "pcap10"}
_MODEL_ROLES = ("random_forest", "isolation_forest", "binary_classifier")
_SIGNALS = {
    "known": "Random Forest class alert",
    "binary": "Binary classifier alert",
    "anomaly": "Isolation Forest anomaly",
    "source": "Source burst",
    "multiport": "High-rate multiport",
    "target": "Target flood",
    "primary": "Qualified primary alert",
}
_WINDOW_COUNTS = ("flow_count", "flagged_flow_count", "event_count", "incident_count")


class EvidencePackageError(ValueError):
    """The export has unavailable provenance or the package could not be verified."""


def _canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _fingerprint(value):
    return value if isinstance(value, str) and _SHA256.fullmatch(value) else None


def _utc(value, *, minute=False):
    if isinstance(value, str) and len(value) <= 64:
        try:
            if value.endswith("Z"):
                value = value[:-1] + "+00:00"
            timestamp = datetime.fromisoformat(value)
            if timestamp.tzinfo is not None:
                utc = timestamp.astimezone(timezone.utc)
                if minute:
                    utc = utc.replace(second=0, microsecond=0)
                return utc.isoformat().replace("+00:00", "Z")
        except (ValueError, OverflowError):
            pass
    return None


def _count(value):
    if type(value) is not int or value < 0:
        raise EvidencePackageError("A saved evidence count is unavailable.")
    return value


def _provenance(analysis):
    capture = analysis.get("capture", {})
    policy = analysis.get("policy", {})
    capture_hash = _fingerprint(capture.get("sha256"))
    policy_hash = _fingerprint(policy.get("sha256"))
    version = policy.get("version")
    capture_format = capture.get("format")
    if (
        not capture_hash or not policy_hash or not isinstance(version, str)
        or not _POLICY_VERSION.fullmatch(version) or capture_format not in _CAPTURE_FORMATS
    ):
        raise EvidencePackageError("Capture or policy provenance is unavailable for this analysis.")

    models = {}
    artifacts = analysis.get("detector", {}).get("models", {})
    for role in _MODEL_ROLES:
        model = artifacts.get(role)
        if model is not None:
            models[role] = {key: _fingerprint(model.get(key)) for key in ("sha256", "feature_schema_sha256")}
    primary = analysis.get("serving", {}).get("active")
    if primary is not None:
        models["qualified_primary"] = {
            key: _fingerprint(primary.get(key)) for key in ("sha256", "bundle_manifest_sha256")
        }

    return {
        "capture": {"sha256": capture_hash, "format": capture_format, "total_flows": _count(capture.get("total_flows"))},
        "policy": {"version": version, "sha256": policy_hash},
        "models": models,
    }


def _grouping_reason(incident):
    kind = incident.get("kind")
    if kind == "model_window":
        return "Flagged flows share a directed endpoint pair within one UTC minute."
    if kind == "single_flow":
        return "The flagged flow lacks endpoint or time evidence required for grouping."
    if kind == "behavioral":
        events = incident.get("events", [])
        if len(events) > 1:
            return "Overlapping behavioral events share capture flows within one UTC minute."
        if len(events) == 1:
            if events[0].get("kind") == "source":
                return "Flows share the source address and UTC minute of a behavioral event."
            if events[0].get("kind") == "target":
                return "Flows share the destination address and UTC minute of a behavioral event."
    raise EvidencePackageError("A pinned incident's grouping evidence is unavailable.")


def _incident_finding(number, incident):
    reason = _grouping_reason(incident)
    flow_count = _count(incident.get("flow_count"))
    counts = incident.get("signals", {})
    return {
        "id": f"incident-{number}", "kind": "incident", "incident_kind": incident["kind"],
        "grouping_reason": reason, "window_start": _utc(incident.get("window_start"), minute=True),
        "flow_count": flow_count,
        "signals": {key: _count(counts[key]) for key in _SIGNALS if key in counts},
    }


def _window_finding(number, window):
    start, end = (_utc(window[key], minute=True) for key in ("start", "end"))
    if start is None or end is None:
        raise EvidencePackageError("A pinned replay window's UTC bounds are unavailable.")
    return {
        "id": f"window-{number}", "kind": "replay_window", "index": _count(window.get("index")),
        "start": start, "end": end, **{key: _count(window.get(key)) for key in _WINDOW_COUNTS},
    }


def _render_report(evidence, evidence_sha256):
    case = evidence["case"]
    capture = evidence["capture"]
    policy = evidence["policy"]
    lines = [
        "NetraIDS case evidence report",
        "",
        f"Case {case['id']}, revision {case['revision']}",
        f"Decision: {case['decision'].capitalize()} | Saved: {case['changed_at']}",
        f"Redaction profile: {evidence['redaction_profile']}",
        f"Capture: {capture['total_flows']} flows ({capture['format']})",
        f"Capture SHA-256: {capture['sha256']}",
        f"Policy: {policy['version']}",
        f"Policy SHA-256: {policy['sha256']}",
        f"Evidence SHA-256: {evidence_sha256}",
        "",
        "Model fingerprints",
    ]
    for role, fingerprints in evidence["models"].items():
        lines.append(f"  {role.replace('_', ' ').capitalize()}")
        for key, value in fingerprints.items():
            label = {
                "sha256": "Artifact", "feature_schema_sha256": "Feature schema", "bundle_manifest_sha256": "Bundle manifest",
            }[key]
            lines.append(f"    {label} SHA-256: {value or 'Unavailable'}")
    if not evidence["models"]:
        lines.append("  Unavailable for this capture.")

    lines.extend(("", "Pinned findings", "Find each entry by its ID in the findings array in evidence.json."))
    for finding in evidence["findings"]:
        label = f"[{finding['id']}]"
        if finding["kind"] == "flow":
            signals = ", ".join(_SIGNALS[key] for key in finding["signals"]) or "none"
            lines.append(f"{label} Recorded flow {finding['flow_number']} | Signals: {signals}")
        elif finding["kind"] == "incident":
            kind = finding["incident_kind"].replace("_", " ").capitalize()
            when = finding["window_start"] or "UTC minute unavailable"
            signals = ", ".join(f"{_SIGNALS[key]} ({count})" for key, count in finding["signals"].items()) or "none"
            lines.extend((
                f"{label} {kind} incident | {finding['flow_count']} flows | {when}",
                f"  Grouping: {finding['grouping_reason']}",
                f"  Signals: {signals}",
            ))
        else:
            lines.extend((
                f"{label} Replay window {finding['index']} | {finding['start']} to {finding['end']}",
                f"  {finding['flow_count']} flows, {finding['flagged_flow_count']} flagged, "
                f"{finding['event_count']} events, {finding['incident_count']} incidents",
            ))
    if not evidence["findings"]:
        lines.append("  This revision has no pinned evidence.")
    return ("\n".join(lines) + "\n").encode("utf-8")


def _archive(files):
    output = BytesIO()
    with ZipFile(output, "w") as archive:
        for filename in _FILES:
            entry = ZipInfo(filename)
            entry.create_system = 3
            archive.writestr(entry, files[filename])
    return output.getvalue()


def build_evidence_package(revision, analysis_manifest, flow_signals, incidents, windows):
    """Return canonical ZIP bytes and the SHA-256 of their canonical manifest."""
    changed_at = _utc(revision.get("changed_at"))
    decision = revision.get("decision")
    if changed_at is None or decision not in _DECISIONS:
        raise EvidencePackageError("The saved revision metadata is unavailable.")

    findings = [
        {"id": f"flow-{index}", "kind": "flow", "flow_number": _count(number),
         "signals": [key for key in _SIGNALS if key in signals]}
        for index, (number, signals) in enumerate(sorted(flow_signals.items()), start=1)
    ]
    findings.extend(_incident_finding(index, incident) for index, incident in enumerate(incidents, start=1))
    findings.extend(_window_finding(index, window) for index, window in enumerate(windows, start=1))
    evidence = {
        **_SCHEMA,
        "case": {"id": str(UUID(revision["id"])), "revision": _count(revision["revision"]),
                 "decision": decision, "changed_at": changed_at},
        **_provenance(analysis_manifest),
        "findings": findings,
    }
    payload = _canonical_json(evidence)
    report = _render_report(evidence, sha256(payload).hexdigest())
    files = {"evidence.json": payload, "report.txt": report}
    manifest = _canonical_json({
        **_SCHEMA,
        "files": {name: {"sha256": sha256(body).hexdigest(), "size": len(body)} for name, body in files.items()},
    })
    return _archive({**files, "manifest.json": manifest}), sha256(manifest).hexdigest()


def _read_canonical_json(contents, label):
    try:
        value = json.loads(contents)
        if isinstance(value, dict) and _canonical_json(value) == contents:
            return value
    except (ValueError, RecursionError) as exc:
        raise EvidencePackageError(f"The {label} is invalid JSON.") from exc
    raise EvidencePackageError(f"The {label} is not canonical JSON.")


def verify_evidence_package(path, expected_sha256):
    """Verify a package against an independently supplied manifest digest and return its evidence."""
    expected = _fingerprint(expected_sha256.strip().lower()) if isinstance(expected_sha256, str) else None
    if expected is None:
        raise EvidencePackageError("Supply a trusted 64-character SHA-256 digest.")

    with Path(path).open("rb") as source:
        contents = source.read(_MAX_ARCHIVE_BYTES + 1)
    if len(contents) > _MAX_ARCHIVE_BYTES:
        raise EvidencePackageError("The evidence package is too large.")
    try:
        with ZipFile(BytesIO(contents)) as archive:
            if sorted(archive.namelist()) != sorted(_FILES):
                raise EvidencePackageError("The package must contain exactly manifest.json, evidence.json, and report.txt.")
            if any(info.compress_type != ZIP_STORED or info.file_size > _MAX_ARCHIVE_BYTES for info in archive.infolist()):
                raise EvidencePackageError("The package has an unsupported ZIP entry.")
            manifest_bytes = archive.read("manifest.json")
            if not compare_digest(sha256(manifest_bytes).hexdigest(), expected):
                raise EvidencePackageError("The manifest SHA-256 does not match the trusted digest.")
            manifest = _read_canonical_json(manifest_bytes, "manifest")
            files = manifest.get("files")
            payload_names = _FILES[1:]
            if (
                type(manifest.get("schema_version")) is not int or manifest["schema_version"] != _SCHEMA["schema_version"]
                or manifest.get("redaction_profile") != _SCHEMA["redaction_profile"]
                or set(manifest) != {*_SCHEMA, "files"} or not isinstance(files, dict) or set(files) != set(payload_names)
            ):
                raise EvidencePackageError("The package manifest schema or redaction profile is unsupported.")
            verified = {"manifest.json": manifest_bytes}
            for filename in payload_names:
                body = archive.read(filename)
                entry = files[filename]
                if (
                    entry != {"sha256": sha256(body).hexdigest(), "size": len(body)}
                    or type(entry["size"]) is not int
                ):
                    raise EvidencePackageError(f"{filename} does not match the verified manifest.")
                verified[filename] = body
    except (BadZipFile, EOFError, RuntimeError, UnicodeError) as exc:
        raise EvidencePackageError("The evidence package could not be read as a ZIP archive.") from exc

    if _archive(verified) != contents:
        raise EvidencePackageError("The ZIP contains noncanonical metadata or extra bytes.")
    evidence = _read_canonical_json(verified["evidence.json"], "evidence payload")
    if type(evidence.get("schema_version")) is not int or any(evidence.get(key) != value for key, value in _SCHEMA.items()):
        raise EvidencePackageError("The evidence schema or redaction profile is unsupported.")
    return evidence


def main():
    parser = argparse.ArgumentParser(description="Verify a NetraIDS evidence package offline.")
    parser.add_argument("package", type=Path)
    parser.add_argument("--expected-sha256", required=True, help="Manifest digest obtained from a trusted source.")
    args = parser.parse_args()
    try:
        verify_evidence_package(args.package, args.expected_sha256)
    except (OSError, EvidencePackageError) as exc:
        parser.exit(1, f"Verification failed: {exc}\n")
    print(f"Verified manifest SHA-256 {args.expected_sha256.strip().lower()} and both package files.")


if __name__ == "__main__":
    main()
