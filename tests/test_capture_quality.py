import pandas as pd
import pytest

from src.capture_quality import build_capture_quality, qualify_capture_features, read_capture_csv
from src.flow_contract import PACKET_COUNT_FEATURES, normalize_flow_labels, normalize_packet_counts
from src.pcap_converter import normalize_flow_columns
from src.traffic_features import behavioral_flow_metadata


def test_capture_quality_reconciles_measurements_labels_and_scope(tmp_path):
    path = tmp_path / "capture.csv"
    path.write_text(
        "Protocol,Flow Duration,Total Fwd Packets,Total Backward Packets,"
        "Total Length of Fwd Packets,Total Length of Bwd Packets,"
        "Duration Unit,Timestamp,Source IP,Destination IP,Original Recording ID,Recording Group,Label\n"
        "6,0,1,0,0,0,µs,2025-01-02T18:04:12Z,192.0.2.1,collector.local,00042,session-a,BENIGN\n"
        "6,20,2,0,8,0,ms,incomplete,999.2.2.1,2001:db8::14,00042,session-a,unknown\n"
        "6,20,-1,,0,0,,, ,unknown,00042,session-a,ATTACK\n"
        "17,40,1,0,0,0,microseconds,2025-01-02T18:05:13Z,,collector.local,00043,session-a,\n",
        encoding="utf-8",
    )
    frame = normalize_flow_columns(read_capture_csv(path), convert_time_units=False, normalize_counts=False)
    raw_counts = frame.loc[:, list(PACKET_COUNT_FEATURES)].copy()
    for column in PACKET_COUNT_FEATURES:
        frame[column] = normalize_packet_counts(frame[column])

    eligible, reasons, units = qualify_capture_features(frame)
    assert list(eligible.index) == [0, 3]
    assert reasons.tolist() == ["", "duration_unit_mismatch", "invalid_features", ""]
    assert units == {
        "duration_expected": "microseconds", "duration_input": "mixed", "duration_normalized": "microseconds",
        "source": "csv_declaration", "declared_rows": 3, "assumed_rows": 1,
        "mismatch_rows": 1, "unknown_rows": 0, "conflicting_rows": 0,
    }
    quality = build_capture_quality(
        frame, metadata=behavioral_flow_metadata(frame), labels=normalize_flow_labels(frame["Label"]),
        predicted_labels=normalize_flow_labels(["BENIGN", "BENIGN", "ATTACK", "BENIGN"]),
        eligible=eligible, reasons=reasons, units=units, filename=path.name, capture_format="csv",
        capture_sha256="a" * 64, detector={}, packet_count_observations=raw_counts,
        imputed_feature_count=pd.Series([0, 0, 2, 0]),
    )
    assert quality["rows"]["analysis_eligible"] == 4
    assert quality["rows"]["imputed_feature_rows"] == 1
    assert quality["labels"]["ground_truth"] == quality["labels"]["evaluated"] == 2
    assert quality["labels"]["prediction_counts"] == {"BENIGN": 3, "ATTACK": 1}
    assert quality["replay"] == {
        "total": 4, "column_present": True, "eligible": 2, "missing_timestamp": 1, "invalid_timestamp": 1,
    }
    assert quality["endpoints"]["source"] == {"total": 4, "observed": 1, "missing": 2, "invalid": 1}
    assert quality["endpoints"]["both"] == 1
    assert quality["endpoints"]["destination_only"] == 2
    assert quality["endpoints"]["neither"] == 1
    assert quality["shared_features"]["exclusions"] == {"duration_unit_mismatch": 1, "invalid_features": 1}
    measurements = quality["measurements"]
    assert measurements["forward_packets"] == {
        "total": 4, "observed": 3, "zero": 0, "missing": 0, "invalid": 1, "unit": "packets",
    }
    assert measurements["backward_packets"] == {
        "total": 4, "observed": 3, "zero": 3, "missing": 1, "invalid": 0, "unit": "packets",
    }
    assert measurements["payload_bytes_per_second"] == {
        "total": 2, "observed": 1, "zero": 1, "missing": 1, "invalid": 0, "unit": "bytes/second",
    }
    assert quality["provenance"]["recordings"] == [
        {"id": "00042", "group": "session-a", "rows": 3},
        {"id": "00043", "group": "session-a", "rows": 1},
    ]


def test_unit_declarations_are_distinct_from_predetermined_converter_units():
    frame = pd.DataFrame({
        "Flow Duration": [50, 50, 50], "Duration Unit": ["unknown", "µs", "ns"],
        "Flow Duration Units": [pd.NA, "microseconds", "ms"], "Protocol": [6, 6, 6],
        "Total Fwd Packets": [1, 1, 1], "Total Backward Packets": [0, 0, 0],
        "Total Length of Fwd Packets": [0, 0, 0], "Total Length of Bwd Packets": [0, 0, 0],
    })
    eligible, reasons, units = qualify_capture_features(frame)
    assert list(eligible.index) == [1]
    assert reasons.tolist() == ["duration_unit_unknown", "", "duration_unit_conflict"]
    assert units["unknown_rows"] == units["conflicting_rows"] == 1
    eligible, reasons, units = qualify_capture_features(frame, converted_pcap=True)
    assert len(eligible) == 3
    assert reasons.eq("").all()
    assert units["source"] == "pcap_converter"
    assert units["duration_input"] == "seconds"
    assert units["duration_normalized"] == "microseconds"


def test_capture_parser_rejects_records_with_implicit_index(tmp_path):
    path = tmp_path / "wider-than-header.csv"
    path.write_text("Flow Duration,Total Fwd Packets\n1,2,3\n", encoding="utf-8")
    with pytest.raises(ValueError, match="more fields than the header"):
        read_capture_csv(path)


def test_repeated_duration_headers_are_audited_for_conflicting_declarations(tmp_path):
    path = tmp_path / "repeated-units.csv"
    path.write_text("Flow Duration,Duration Unit,Duration Unit\n120,microseconds,milliseconds\n", encoding="utf-8")
    _, reasons, units = qualify_capture_features(read_capture_csv(path))
    assert reasons.tolist() == ["duration_unit_conflict"]
    assert units["conflicting_rows"] == 1
