"""Audit uploaded flow coverage without imputing observations or treating labels as features."""

import hashlib
from ipaddress import ip_address
import re

import pandas as pd

from .flow_contract import read_flow_csv
from .serving_flow_features import _numeric_input, _whole_extractor_duration, serving_flow_features
from .training_flow_contract import (
    CONTRACT,
    CONTRACT_BYTES,
    MEASURED_FEATURES,
    SOURCE_ADAPTERS,
    _measurement_checks,
)


CAPTURE_QUALITY_VERSION = "netra-capture-quality-v1"
_CONTRACT_SHA256 = hashlib.sha256(CONTRACT_BYTES).hexdigest()
_MEASUREMENT_UNITS = {column["name"]: column["unit"] for column in CONTRACT["features"]}
_MEASUREMENT_HEADERS = SOURCE_ADAPTERS["cic-ids2017-generated-flows"]["input_features"]
_MEASUREMENT_HEADERS_REVERSED = {header: name for name, header in _MEASUREMENT_HEADERS.items()}
_DURATION_UNITS = {
    "s": "seconds", "sec": "seconds", "second": "seconds", "seconds": "seconds",
    "ms": "milliseconds", "millisecond": "milliseconds", "milliseconds": "milliseconds",
    "us": "microseconds", "microsecond": "microseconds", "microseconds": "microseconds",
    "ns": "nanoseconds", "nanosecond": "nanoseconds", "nanoseconds": "nanoseconds",
}
_DURATION_HEADERS = {"flow_duration_unit", "flow_duration_units", "duration_unit", "duration_units"}
_RECORDING_ID_HEADERS = ("original_recording_id", "recording_id", "capture_id")
_RECORDING_GROUP_HEADERS = ("original_recording_group", "recording_group", "capture_group")
_MISSING_TEXT = {"", "-", "<na>", "n/a", "na", "nan", "nat", "none", "null", "unknown"}
_MAX_RECORDING_TEXT = 200
_MAX_RECORDING_IDENTITIES = 20
_DOTTED_IP = re.compile(r"[0-9]+(?:\.[0-9]+)+")
_HOSTNAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.IGNORECASE | re.ASCII)


def _header_key(column):
    return re.sub(r"[\s_-]+", "_", str(column).strip().casefold())


def _column_keys(frame):
    return {_header_key(column): column for column in frame.columns}


def _metadata_columns(columns, keys):
    present = {_header_key(column) for column in columns}
    for column in columns:
        name = _header_key(column)
        base, _, duplicate = name.rpartition(".")
        if name in keys or (base in keys and base in present and duplicate.isascii() and duplicate.isdecimal()):
            yield column


def read_capture_csv(path, **kwargs):
    """Keep declared recording identifiers verbatim through CSV type inference."""
    columns = read_flow_csv(path, nrows=0).columns
    text_keys = _DURATION_HEADERS.union(_RECORDING_ID_HEADERS, _RECORDING_GROUP_HEADERS)
    text_columns = dict.fromkeys(_metadata_columns(columns, text_keys), "string")
    frame = read_flow_csv(path, dtype=text_columns, **kwargs)
    if not isinstance(frame.index, pd.RangeIndex):
        raise ValueError("CSV records contain more fields than the header.")
    return frame


def _text_column(frame, column):
    if column is None:
        return pd.Series(pd.NA, index=frame.index, dtype="string")
    text = frame[column].astype("string").str.strip()
    return text.mask(text.str.casefold().isin(_MISSING_TEXT))


def _duration_units(frame, *, converted_pcap):
    canonical_unit = _MEASUREMENT_UNITS["flow_duration_us"]
    expected = "seconds" if converted_pcap else canonical_unit
    declared = pd.Series(False, index=frame.index)
    conflict = declared.copy()
    units = pd.Series(pd.NA, index=frame.index, dtype="string")
    if not converted_pcap:
        for column in _metadata_columns(frame.columns, _DURATION_HEADERS):
            text = frame[column].astype("string").str.strip().replace("", pd.NA)
            unit = (
                text.str.casefold().str.replace("µ", "u", regex=False).str.replace("μ", "u", regex=False)
                .map(_DURATION_UNITS).astype("string").fillna("unknown").where(text.notna())
            )
            declared |= text.notna()
            conflict |= units.notna() & unit.notna() & units.ne(unit).fillna(False)
            units = units.fillna(unit)

    units = units.fillna(expected)
    unknown = units.eq("unknown") & ~conflict
    mismatch = units.ne(expected) & ~unknown & ~conflict
    reasons = pd.Series("", index=frame.index, dtype="string")
    reasons.loc[mismatch] = "duration_unit_mismatch"
    reasons.loc[unknown] = "duration_unit_unknown"
    reasons.loc[conflict] = "duration_unit_conflict"
    reported_units = units.mask(conflict, "conflicting").unique()
    input_unit = expected
    if len(reported_units):
        input_unit = str(reported_units[0]) if len(reported_units) == 1 else "mixed"
    source = "pcap_converter" if converted_pcap else "csv_contract_assumption"
    if declared.any():
        source = "csv_declaration"
    return reasons, {
        "duration_expected": expected,
        "duration_input": input_unit,
        "duration_normalized": canonical_unit,
        "source": source,
        "declared_rows": int(declared.sum()),
        "assumed_rows": 0 if converted_pcap else int((~declared).sum()),
        "mismatch_rows": int(mismatch.sum()),
        "unknown_rows": int(unknown.sum()),
        "conflicting_rows": int(conflict.sum()),
    }


def qualify_capture_features(frame, *, converted_pcap=False):
    """Share the runtime's training measurement checks and honor explicit duration units."""
    eligible, reasons = serving_flow_features(frame, converted_pcap=converted_pcap)
    unit_reasons, units = _duration_units(frame, converted_pcap=converted_pcap)
    eligible = eligible.loc[unit_reasons.loc[eligible.index].eq("")]
    return eligible, reasons.mask(unit_reasons.ne(""), unit_reasons), units


def _field_coverage(values, *, missing=None, valid=None, unit=None):
    if missing is None:
        missing = values.isna()
    if valid is None:
        valid = ~missing
    coverage = {
        "total": len(values),
        "observed": int(valid.sum()),
        "missing": int(missing.sum()),
        "invalid": int((~valid & ~missing).sum()),
    }
    if unit is not None:
        coverage.update(unit=unit, zero=int((valid & values.eq(0)).sum()))
    return coverage


def _valid_endpoint(value):
    if ":" in value or _DOTTED_IP.fullmatch(value):
        try:
            ip_address(value)
        except ValueError:
            return False
        return True
    hostname = value.removesuffix(".")
    return len(hostname) <= 253 and all(_HOSTNAME.fullmatch(label) for label in hostname.split("."))


def _usable_endpoints(values):
    invalid = {value for value in values.dropna().unique() if not _valid_endpoint(value)}
    return values.notna() & ~values.isin(invalid)


def _measurement_coverage(frame, eligible, reasons, *, converted_pcap, packet_count_observations):
    observed = frame.reindex(columns=list(_MEASUREMENT_HEADERS.values())).rename(columns=_MEASUREMENT_HEADERS_REVERSED)
    if packet_count_observations is not None:
        for header in packet_count_observations:
            observed[_MEASUREMENT_HEADERS_REVERSED[header]] = packet_count_observations[header]
    missing = observed.isna()
    for column in observed.select_dtypes(exclude="number"):
        missing[column] |= _text_column(observed, column).isna()
    numeric = observed.apply(_numeric_input)
    if converted_pcap:
        numeric["flow_duration_us"] = _whole_extractor_duration(numeric["flow_duration_us"])
    quantities, valid, _ = _measurement_checks(numeric)
    valid["flow_duration_us"] &= ~reasons.str.startswith("duration_unit_")
    physical = {
        column: _field_coverage(quantities[column], missing=missing[column], valid=valid[column],
                                unit=_MEASUREMENT_UNITS[column])
        for column in MEASURED_FEATURES
    }
    rates = {
        column: _field_coverage(eligible[column], unit=_MEASUREMENT_UNITS[column])
        for column in eligible.columns if column not in MEASURED_FEATURES
    }
    return {**physical, **rates}


def _recording_provenance(frame, filename, *, capture_format):
    columns = _column_keys(frame)
    id_column = next((columns[key] for key in _RECORDING_ID_HEADERS if key in columns), None)
    group_column = next((columns[key] for key in _RECORDING_GROUP_HEADERS if key in columns), None)
    ids = _text_column(frame, id_column)
    groups = _text_column(frame, group_column)
    ids = ids.where(ids.str.len().le(_MAX_RECORDING_TEXT))
    groups = groups.where(groups.str.len().le(_MAX_RECORDING_TEXT))
    declared = ids.notna() | groups.notna()
    if declared.any():
        identified = pd.DataFrame({"id": ids[declared], "group": groups[declared]})
        counts = identified.value_counts(dropna=False)
        recordings = [
            {"id": None if pd.isna(identity) else identity, "group": None if pd.isna(group) else group, "rows": int(rows)}
            for (identity, group), rows in counts.head(_MAX_RECORDING_IDENTITIES).items()
        ]
        return {
            "recording_id": recordings[0]["id"] if len(counts) == 1 else None,
            "recording_group": recordings[0]["group"] if len(counts) == 1 else None,
            "recording_source": "csv_declaration",
            "recordings": recordings,
            "recording_identity_count": len(counts),
            "recording_unidentified_rows": int((~declared).sum()),
        }

    group = None
    if capture_format == "csv":
        for adapter in SOURCE_ADAPTERS.values():
            day = adapter["recordings"].get(filename)
            if day is not None:
                group = f"{adapter['recording_family']}/{day}"
                break
    return {
        "recording_id": filename,
        "recording_group": group,
        "recording_source": "known_filename" if group is not None else "upload_filename",
        "recordings": [],
    }


def build_capture_quality(frame, *, metadata, labels, predicted_labels, eligible, reasons, units,
                          filename, capture_format, capture_sha256, detector,
                          packet_count_observations=None, imputed_feature_count=None):
    """Report the separate input populations for inference, replay, and shared feature comparisons."""
    total = len(frame)
    timestamp_column = _column_keys(frame).get("timestamp")
    missing_time = _text_column(frame, timestamp_column).isna()
    observed_time = metadata["timestamp"].notna()
    has_source = _usable_endpoints(metadata["source_ip"])
    has_destination = _usable_endpoints(metadata["destination_ip"])
    predicted = predicted_labels.set_axis(frame.index).notna()
    labeled = labels.set_axis(frame.index).notna() if labels is not None else pd.Series(False, index=frame.index)
    class_counts = predicted_labels.value_counts()
    evaluated = int((labeled & predicted).sum())
    provenance = {
        "filename": filename,
        "format": capture_format,
        "sha256": capture_sha256,
        "duplicate_recordings": [],
        **_recording_provenance(frame, filename, capture_format=capture_format),
        "parser": {
            "name": "pandas.read_csv",
            "version": detector.get("runtime", {}).get("pandas"),
            "flow_contract_version": detector.get("flow_contract_version"),
            "extractor": detector.get("extractor"),
        },
        "feature_versions": {
            "shared_contract_version": CONTRACT["version"],
            "shared_contract_sha256": _CONTRACT_SHA256,
            "model_schema_sha256": detector.get("models", {}).get("random_forest", {}).get("feature_schema_sha256"),
        },
    }
    return {
        "version": CAPTURE_QUALITY_VERSION,
        "rows": {
            "total": total, "analysis_eligible": total, "analysis_excluded": 0, "analysis_exclusions": {},
            "imputed_feature_rows": None if imputed_feature_count is None else int(imputed_feature_count.gt(0).sum()),
        },
        "labels": {
            "column_present": labels is not None,
            "ground_truth": int(labeled.sum()), "missing": int((~labeled).sum()),
            "evaluated": evaluated, "accuracy_available": bool(evaluated),
            "predictions": int(predicted.sum()),
            "prediction_counts": {str(label): int(count) for label, count in class_counts.items()},
        },
        "replay": {
            "total": total, "column_present": timestamp_column is not None,
            "eligible": int(observed_time.sum()), "missing_timestamp": int(missing_time.sum()),
            "invalid_timestamp": int((~observed_time & ~missing_time).sum()),
        },
        "endpoints": {
            "total": total,
            "both": int((has_source & has_destination).sum()),
            "source_only": int((has_source & ~has_destination).sum()),
            "destination_only": int((~has_source & has_destination).sum()),
            "neither": int((~has_source & ~has_destination).sum()),
            "source": _field_coverage(metadata["source_ip"], valid=has_source),
            "destination": _field_coverage(metadata["destination_ip"], valid=has_destination),
        },
        "shared_features": {
            "total": total, "eligible": len(eligible), "excluded": total - len(eligible),
            "exclusions": {str(reason): int(count) for reason, count in reasons[reasons.ne("")].value_counts().items()},
            "contract_version": CONTRACT["version"], "contract_sha256": _CONTRACT_SHA256,
        },
        "measurements": _measurement_coverage(
            frame, eligible, reasons, converted_pcap=capture_format != "csv", packet_count_observations=packet_count_observations,
        ),
        "units": units,
        "provenance": provenance,
    }
