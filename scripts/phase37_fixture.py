"""Reproduce the flagship reconstruction fixture and its frozen expectations."""

import argparse
import csv
from datetime import datetime
from hashlib import sha256
from io import StringIO
from ipaddress import ip_address
import json
from pathlib import Path

from src.reconstruction_contract import decision_receipt, policy_fingerprint, snapshot


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "benchmarks/phase37-reconstruction-v1"
EXTRACTOR_SHA256 = sha256(b"netraids-reconstruction-fixture-csv-v1").hexdigest()


def _counter(value):
    number = int(value)
    if number < 0:
        raise ValueError("Synthetic counters must be nonnegative.")
    return number


def read_flows(capture):
    segment_sha256 = sha256(capture).hexdigest()
    reader = csv.DictReader(StringIO(capture.decode("utf-8"), newline=""))
    return [
        {
            "source_id": row["Sensor"],
            "segment_sha256": segment_sha256,
            "extractor_sha256": EXTRACTOR_SHA256,
            "ordinal": number,
            "event_time": row["Timestamp"] or None,
            "availability_time": row["Available At"],
            "source_ip": str(ip_address(row["Source IP"])),
            "destination_ip": str(ip_address(row["Destination IP"])),
            "source_port": _counter(row["Source Port"]),
            "destination_port": _counter(row["Destination Port"]),
            "protocol": _counter(row["Protocol"]),
            "duration_us": _counter(row["Flow Duration"]),
            "forward_packets": _counter(row["Total Fwd Packets"]),
            "backward_packets": _counter(row["Total Backward Packets"]),
            "forward_bytes": _counter(row["Total Length of Fwd Packets"]),
            "backward_bytes": _counter(row["Total Length of Bwd Packets"]),
        }
        for number, row in enumerate(reader, start=1)
    ]


def _decision(flow, view, policy):
    if (
        policy["schema"] != "netraids-fixture-packet-count-v1"
        or policy["score"] != "fwd_packets_plus_bwd_packets"
        or policy["operator"] != ">="
        or type(policy["cutoff"]) is not int
        or policy["cutoff"] < 0
    ):
        raise ValueError("Unsupported synthetic policy.")
    score = flow["forward_packets"] + flow["backward_packets"]
    outcome = "alert" if score >= policy["cutoff"] else "clear"
    return {
        **decision_receipt(view["snapshot_ref"], flow["flow_ref"], policy_fingerprint(policy),
                           decision_time=view["as_of"], outcome=outcome),
        "ordinal": flow["ordinal"],
        "packet_count": score,
        "cutoff": policy["cutoff"],
    }


def _connection(flow):
    return {key: flow[key] for key in ("source_ip", "destination_ip", "destination_port", "protocol")}


def reproduce(capture, settings):
    spec = json.loads(settings)
    if spec["schema"] != "netraids-reconstruction-fixture-v1":
        raise ValueError("Unsupported reconstruction fixture.")
    flows = read_flows(capture)
    then = snapshot(spec["workspace_id"], spec["as_known_then"], flows, spec["coverage"])
    complete = snapshot(spec["workspace_id"], spec["complete_capture"], flows, spec["coverage"])
    opening = next(flow for flow in then["flows"] if flow["ordinal"] == spec["opening_flow"])
    connection = _connection(opening)
    cohort = sorted((flow for flow in complete["flows"] if _connection(flow) == connection),
                    key=lambda flow: flow["ordinal"])
    baseline, challenger = spec["policies"]["baseline"], spec["policies"]["challenger"]
    baseline_results = [_decision(flow, complete, baseline) for flow in cohort]
    challenger_results = [_decision(flow, complete, challenger) for flow in cohort]
    changed = [before["flow_ref"] for before, after in zip(baseline_results, challenger_results, strict=True)
               if before["outcome"] != after["outcome"]]
    earlier_refs = {flow["flow_ref"] for flow in then["flows"]}
    decision_time = datetime.fromisoformat(then["as_of"])
    delayed = [
        flow["flow_ref"] for flow in complete["flows"]
        if flow["flow_ref"] not in earlier_refs and flow["event_time"] is not None
        and datetime.fromisoformat(flow["event_time"]) <= decision_time
    ]
    return {
        "schema": "netraids-reconstruction-fixture-receipt-v1",
        "capture_sha256": sha256(capture).hexdigest(),
        "settings_sha256": sha256(settings).hexdigest(),
        "focus_connection": connection,
        "snapshots": {"as_known_then": then, "complete_capture": complete},
        "opening_decision": _decision(opening, then, baseline),
        "late_flow_refs": delayed,
        "paired_comparison": {
            "snapshot_ref": complete["snapshot_ref"],
            "eligible_flows": len(cohort),
            "baseline_alerts": sum(row["outcome"] == "alert" for row in baseline_results),
            "challenger_alerts": sum(row["outcome"] == "alert" for row in challenger_results),
            "baseline": baseline_results,
            "challenger": challenger_results,
            "changed_flow_refs": changed,
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Verify the checked-in fixture expectations")
    args = parser.parse_args()
    result = reproduce(FIXTURE.with_suffix(".csv").read_bytes(), FIXTURE.with_suffix(".json").read_bytes())
    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.check:
        expected = FIXTURE.with_suffix(".reference.json").read_text(encoding="utf-8")
        if rendered != expected:
            parser.exit(1, "The reconstructed evidence differs from the frozen expectation.\n")
        print("Verified both snapshot identities, late evidence, coverage, and paired policy decisions.")
    else:
        print(rendered, end="")


if __name__ == "__main__":
    main()
