"""Screen independent recording metadata without opening captures or scoring models."""

import argparse
from datetime import date
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "benchmarks" / "phase30-admission-v1.json"
REFERENCE = ROOT / "benchmarks" / "phase30-admission-v1.reference.json"
VERSION = "netraids-phase30-admission-v1"
_DIGEST = re.compile(r"[0-9a-f]{64}")
_REFERENCES = {
    "protocol": ("evaluation-protocol-v1.json", "20c44228ba690c3a9ea894de165d6534bc2faf97c6056c7aba400be1f5c1e0a5"),
    "feature_contract": ("shared-flow-contract-v1.json", "feff3c3a28930dec734e372d638da9486c1433b0bfb3d2008e6dee8f8ed5468d"),
    "development_corpus": ("training-corpus-v1.reference.json", "20cf68fe89c6b5289dbdca33741e0144b3010c4ec4f4617b14af0b34ea58c03a"),
    "dataset_inventory": ("dataset-inventory-v1.json", "15c82c7675054ae03311c02ba1608a4350cdd08323131161a8fef90f585f769a"),
    "development_sample": ("cicids2017-v1.json", "a9f703ce28fe067518e232d8f31f8e889ad55775370b71fb5b793e2137d06262"),
    "historical_regression": ("independent-release-v1.json", "83f4c63335fc08970fdbf2dd5f1aa495f5ede59bf0579d8285fff6d95e9299d7"),
}
_UDPLAG_DIGEST = "ca078fea77a7214f4d77d5185929c71731219f3028c7368c9a83be040debdb72"
_GATES = ("reuse", "feature_parity", "label_definition", "recording_lineage", "independence")
_GATE_STATES = {"verified", "unverified", "incompatible"}
_CLASSES = ("benign", "attack")


def _unique_fields(pairs):
    parsed = dict(pairs)
    if len(parsed) != len(pairs):
        raise ValueError("The metadata contains a duplicate JSON field.")
    return parsed


def _read_metadata(path):
    contents = path.read_bytes()
    return json.loads(contents, object_pairs_hook=_unique_fields), hashlib.sha256(contents).hexdigest()


def _reference_inputs():
    records, bindings = {}, {}
    for key, (filename, expected_digest) in _REFERENCES.items():
        path = ROOT / "benchmarks" / filename
        record, digest = _read_metadata(path)
        if digest != expected_digest:
            raise ValueError(f"Frozen admission reference changed: {filename}.")
        records[key] = record
        bindings[key] = {"path": path.relative_to(ROOT).as_posix(), "sha256": digest}
    return records, bindings


def _known_data(records):
    corpus = records["development_corpus"]
    sample = records["development_sample"]
    historical = records["historical_regression"]
    artifacts = {
        source["capture_id"]: source["sha256"] for source in corpus["sources"]
    }
    artifacts.update({item["filename"]: item["sha256"] for item in corpus["splits"].values()})
    artifacts[Path(sample["dataset_file"]).name] = sample["dataset_sha256"]
    artifacts["udplag_sample.csv.gz"] = _UDPLAG_DIGEST
    artifacts[historical["filename"]] = historical["sha256"]
    return {
        "recording_families": sorted({
            family
            for item in records["dataset_inventory"]["datasets"]
            if item["role"] in {"development", "regression"}
            for family in item["recording_families"]
        }),
        "recording_groups": sorted({group for groups in corpus["assignments"].values() for group in groups}),
        "file_sha256": dict(sorted(artifacts.items())),
    }


def _text(value, field):
    if not isinstance(value, str) or not value or value.strip() != value:
        raise ValueError(f"{field} needs nonempty text.")


def _public_reference(value):
    _text(value, "Reference")
    parts = urlsplit(value)
    if parts.scheme != "https" or not parts.hostname or parts.username is not None:
        raise ValueError("References require public HTTPS URLs without embedded credentials.")


def _checked_files(files):
    if not isinstance(files, list):
        raise ValueError("Publisher files must be a list.")
    names = set()
    for item in files:
        name, digest, size = item["name"], item["sha256"], item["size_bytes"]
        _text(name, "Publisher file name")
        _text(item["evidence"], "File identity evidence")
        if name in names:
            raise ValueError("Publisher file names must be unique for a source.")
        names.add(name)
        if digest is not None and (not isinstance(digest, str) or not _DIGEST.fullmatch(digest)):
            raise ValueError("An exact file SHA-256 must contain 64 lowercase hexadecimal characters.")
        if size is not None and (type(size) is not int or size <= 0):
            raise ValueError("An exact publisher file size must be a positive integer.")
        verification = item["verification"]
        if verification not in {"verified", "unverified"}:
            raise ValueError("Publisher file verification must be verified or unverified.")
        if verification == "verified" and (digest is None or size is None):
            raise ValueError("A verified file needs a byte size and exact SHA-256.")
    return bool(files) and all(item["verification"] == "verified" for item in files)


def _group_support(recording_groups, settings):
    minima = {
        "eligible_groups": settings["minimum_groups"],
        "benign_bearing_groups": settings["minimum_benign_bearing_groups"],
        "attack_bearing_groups": settings["minimum_attack_bearing_groups"],
    }
    counts = dict.fromkeys(minima)
    if recording_groups is not None:
        if not isinstance(recording_groups, dict):
            raise ValueError("Verified recording groups must map original group IDs to class counts.")
        for group, classes in recording_groups.items():
            _text(group, "Recording group ID")
            if (not isinstance(classes, dict) or set(classes) != set(_CLASSES)
                    or any(type(value) is not int or value < 0 for value in classes.values())
                    or sum(classes.values()) == 0):
                raise ValueError("Each original group requires nonnegative integer counts and at least one eligible row.")
        counts = {
            "eligible_groups": len(recording_groups),
            **{f"{label}_bearing_groups": sum(classes[label] > 0 for classes in recording_groups.values())
               for label in _CLASSES},
        }
    return {
        **counts, "minimum": minima,
        "sufficient": None if recording_groups is None else all(counts[key] >= value for key, value in minima.items()),
    }


def _overlap_result(matches, *, checked):
    status = "overlap" if matches else "no_known_overlap" if checked else "unverified"
    return {"status": status, "matches": matches}


def _assess(candidate, protocol, known):
    candidate_id = candidate["id"]
    for field in ("id", "version", "next_step"):
        _text(candidate[field], f"Candidate {field}")
    references, families = candidate["references"], candidate["recording_families"]
    if not isinstance(references, list) or not references:
        raise ValueError(f"{candidate_id} needs public source references.")
    for reference in references:
        _public_reference(reference)
    if not isinstance(families, list) or not families:
        raise ValueError(f"{candidate_id} needs a recording family.")
    for family in families:
        _text(family, "Recording family")
    if len(families) != len(set(families)):
        raise ValueError(f"{candidate_id} repeats a recording family.")

    for key in _GATES:
        gate = candidate[key]
        if gate["status"] not in _GATE_STATES:
            raise ValueError(f"{candidate_id} has an invalid {key} status.")
        _text(gate["evidence"], f"{key} evidence")
    review = candidate["review"]
    for field in ("reviewer", "reason"):
        _text(review[field], f"Review {field}")
    decision = review["decision"]
    if decision not in {"pending", "excluded", "admitted"}:
        raise ValueError(f"{candidate_id} has an invalid review decision.")

    groups = candidate.get("recording_groups")
    if groups is not None and candidate["recording_lineage"]["status"] != "verified":
        raise ValueError(f"{candidate_id} supplies group counts without verified original recording lineage.")
    support = _group_support(groups, protocol["uncertainty"]["paired_group_bootstrap"])
    files = candidate["files"]
    files_verified = _checked_files(files)
    file_matches = sorted(
        ({"candidate_file": item["name"], "known_file": known_file, "sha256": item["sha256"]}
         for item in files for known_file, digest in known["file_sha256"].items() if item["sha256"] == digest),
        key=lambda match: (match["candidate_file"], match["known_file"]),
    )
    checks = {
        "file_sha256": _overlap_result(file_matches, checked=files_verified),
        "recording_groups": _overlap_result(
            sorted(set(groups or {}) & set(known["recording_groups"])), checked=groups is not None,
        ),
        "recording_families": _overlap_result(sorted(set(families) & set(known["recording_families"])), checked=True),
    }
    registered = candidate_id == protocol["holdouts"]["primary_external_candidate"]
    blockers = [f"{key}_{candidate[key]['status']}" for key in _GATES if candidate[key]["status"] != "verified"]
    blockers.extend(f"{key}_overlap" for key, result in checks.items() if result["status"] == "overlap")
    if not files_verified:
        blockers.append("exact_source_fingerprints_unverified")
    if support["sufficient"] is not True:
        blockers.append("recording_group_support_unverified" if groups is None else "insufficient_recording_group_support")
    if not registered:
        blockers.append("not_protocol_primary")
    if decision == "admitted" and blockers:
        raise ValueError(f"Reviewer cannot admit {candidate_id} with unmet criteria: {', '.join(blockers)}.")
    if decision != "admitted":
        blockers.append(f"review_{decision}")
    exclusion = any(result["status"] == "overlap" for result in checks.values()) or any(
        candidate[key]["status"] == "incompatible" for key in _GATES
    )
    status = "excluded" if decision == "excluded" or exclusion else decision
    return {
        **candidate,
        "protocol_role": "registered_primary" if registered else "unregistered",
        "overlap_checks": checks,
        "group_support": support,
        "admission_status": status,
        "blockers": blockers,
    }


def build_admission_report(manifest=MANIFEST):
    """Build a metadata-only report from a versioned review and frozen references."""
    declared, digest = _read_metadata(Path(manifest))
    if type(declared["schema_version"]) is not int or declared["schema_version"] != 1 or declared["version"] != VERSION:
        raise ValueError("Unsupported independent admission metadata version.")
    reviewed_on = declared["reviewed_on"]
    if date.fromisoformat(reviewed_on).isoformat() != reviewed_on:
        raise ValueError("The review date must use YYYY-MM-DD.")
    source_metadata = declared["candidates"]
    if not isinstance(source_metadata, list) or not source_metadata:
        raise ValueError("The review needs at least one candidate.")
    records, bindings = _reference_inputs()
    known = _known_data(records)
    protocol = records["protocol"]
    candidates = [_assess(candidate, protocol, known) for candidate in source_metadata]
    if len({candidate["id"] for candidate in candidates}) != len(candidates):
        raise ValueError("Candidate IDs must be unique in a review.")
    admitted = sum(candidate["admission_status"] == "admitted" for candidate in candidates)
    return {
        "schema_version": 1,
        "version": VERSION,
        "reviewed_on": reviewed_on,
        "manifest_sha256": digest,
        "status": "admitted_before_scoring" if admitted else "inconclusive_before_scoring",
        "admitted_sources": admitted,
        "rows_scored": 0,
        "registered_primary": protocol["holdouts"]["primary_external_candidate"],
        "feature_columns": [item["name"] for item in records["feature_contract"]["features"]],
        "reference_inputs": bindings,
        "known_data": known,
        "candidates": candidates,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=MANIFEST, help="read a versioned metadata review")
    parser.add_argument("--check", action="store_true", help="verify the generated report against the committed reference")
    options = parser.parse_args(argv)
    try:
        report = build_admission_report(options.manifest)
        encoded = json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n"
        if options.check:
            if REFERENCE.read_bytes() != encoded.encode("utf-8"):
                raise ValueError("The generated report differs from the checked-in Phase 30 reference.")
            print("The Phase 30 admission report matches the checked-in reference.")
        else:
            print(encoded, end="")
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        parser.exit(1, f"Independent admission check failed: {error}\n")


if __name__ == "__main__":
    main()
