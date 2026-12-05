"""Store and query the flow evidence from a completed analysis."""

import json
import math
import sqlite3
from contextlib import closing
from pathlib import Path

import numpy as np
import pandas as pd

from .incident_correlation import CORRELATION_VERSION, correlate_incidents
from .incident_store import store_incidents
from .evidence_query_index import create_query_index
from .evidence_read import open_evidence
from .replay_store import store_replay
from .traffic_features import behavioral_flow_metadata, target_flood_known_packet_counts


_SIGNAL_BITS = {
    "known": 1,
    "binary": 2,
    "anomaly": 4,
    "source": 8,
    "multiport": 16,
    "target": 32,
    "disagreement": 64,
    "agreement": 128,
    "primary": 256,
}
_SIGNAL_BITS["behavioral"] = (
    _SIGNAL_BITS["source"] | _SIGNAL_BITS["multiport"] | _SIGNAL_BITS["target"]
)
FLOW_SIGNALS = ("all", *_SIGNAL_BITS)
_LEGACY_MODEL_SIGNALS = ("known", "binary", "anomaly")
SEARCH_FIELDS = (
    "flow_number", "flow_identifier", "flow_id", "source_ip", "destination_ip",
    "source_port", "destination_port", "protocol", "timestamp", "predicted_class",
    "actual_class_for_evaluation", "binary_classifier_result",
    "behavioral_indicators", "decision_label", "severity",
)
_BOOL_VALUES = {
    True: True, False: False, "True": True, "False": False,
    "true": True, "false": False, "1": True, "0": False,
}
_BATCH_SIZE = 2048
_MAX_DISPLAY_TEXT = 2048


def _get_column(frame, *names):
    columns = {str(name).strip().casefold(): name for name in frame.columns}
    for name in names:
        if name in columns:
            return frame[columns[name]]
    return None


def _text_column(frame, *names):
    values = _get_column(frame, *names)
    if values is None:
        return pd.Series(pd.NA, index=frame.index, dtype="string")
    text = values.astype("string").str.strip()
    return text.where(text.ne(""))


def _bool_column(frame, *names):
    values = _get_column(frame, *names)
    if values is None:
        return pd.Series(pd.NA, index=frame.index, dtype="boolean")
    return values.map(_BOOL_VALUES).astype("boolean")


def _binary_decisions(results, ready):
    if not ready:
        return pd.Series(pd.NA, index=results.index, dtype="boolean")
    if "binary_classifier_result" in results:
        labels = results["binary_classifier_result"].astype("string").str.strip().str.upper()
        return labels.map({"ATTACK": True, "BENIGN": False}).astype("boolean")

    flags = _bool_column(
        results, "is_binary_classifier_attack", "is_model_generalized_attack",
        "is_generalized_attack",
    )
    scores = _get_column(results, "binary_classifier_score", "generalized_attack_probability")
    if scores is not None:
        finite = np.isfinite(pd.to_numeric(scores, errors="coerce")).fillna(False)
        flags = flags.where(finite)
    return flags


def _json_value(value):
    if value is pd.NA or value is pd.NaT:
        return None
    if isinstance(value, np.generic):
        value = value.item()
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, pd.Timestamp):
        return value.isoformat()
    if isinstance(value, str) and len(value) > _MAX_DISPLAY_TEXT:
        return value[:_MAX_DISPLAY_TEXT] + "…"
    if isinstance(value, dict):
        return {key: _json_value(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [_json_value(item) for item in value]
    return value


def _encode(value):
    return json.dumps(_json_value(value), ensure_ascii=False, allow_nan=False)


def _event_records(source_events, target_events):
    for kind, events in (("source", source_events), ("target", target_events)):
        for sequence, event in enumerate(events, start=1):
            event_record = {
                **event,
                "event_id": f"{kind}-{sequence}",
                "kind": kind,
            }
            if kind == "target":
                event_record["flow_count"] = event["flows"]
            yield event_record


def _flow_batches(results, masks, disagreement, source, destination, windows, event_keys, exclusions):
    names = list(results.columns)
    has_events = any(event_keys.values())
    for start in range(0, len(results), _BATCH_SIZE):
        end = min(len(results), start + _BATCH_SIZE)
        batch = []
        for index, values in enumerate(
            results.iloc[start:end].itertuples(index=False, name=None), start=start
        ):
            row = dict(zip(names, values))
            row["flow_number"] = index + 1
            row["model_disagreement"] = disagreement.iat[index]
            if exclusions is not None and exclusions[index]:
                row["shared_feature_exclusion"] = exclusions[index]
            source_event = target_event = None
            if has_events:
                minute = windows.iat[index]
                if pd.notna(minute):
                    source_event = event_keys["source"].get((source.iat[index], minute))
                    target_event = event_keys["target"].get((destination.iat[index], minute))
            search = "\n".join(
                str(_json_value(row[field])).casefold()
                for field in SEARCH_FIELDS
                if field in row and pd.notna(row[field])
            )
            batch.append((index + 1, int(masks[index]), source_event, target_event, search, _encode(row)))
        yield batch


def _rollout_impact(context, flags, events, baseline, challenger, checkpoint):
    paired = baseline.notna() & challenger.notna()
    if not paired.any():
        return None
    baseline_flags, challenger_flags = baseline.where(paired), challenger.where(paired)
    workloads = {}
    for arm, decisions in (("baseline", baseline_flags), ("challenger", challenger_flags)):
        incidents, memberships = correlate_incidents(context, {**flags, "primary": decisions}, events, checkpoint=checkpoint)
        workloads[arm] = {"incidents": len(incidents), "incident_flows": len(memberships)}
    return {
        "paired_flows": int(paired.sum()), "unpaired_flows": int((~paired).sum()),
        "disagreeing_flows": int(baseline_flags.ne(challenger_flags).fillna(False).sum()),
        **workloads,
        "incident_delta": workloads["challenger"]["incidents"] - workloads["baseline"]["incidents"],
        "incident_flow_delta": workloads["challenger"]["incident_flows"] - workloads["baseline"]["incident_flows"],
    }


def store_evidence(
    path, results, capture, detector, source_events, target_events, target_flags,
    *, checkpoint=None, metadata=None, shared_feature_exclusions=None, evaluation_review=None,
    rollout_baseline_flags=None,
):
    """Index every flow, retaining the original one-minute group memberships."""
    exclusions = None
    if shared_feature_exclusions is not None:
        if not shared_feature_exclusions.index.equals(results.index):
            raise ValueError("Shared feature exclusions must align with flow evidence.")
        exclusions = shared_feature_exclusions.to_numpy()
    context = behavioral_flow_metadata(capture) if metadata is None else metadata
    source = context["source_ip"]
    destination = context["destination_ip"]
    windows = context["window_start"]
    source_context = source.notna() & windows.notna()
    known_packet_counts = target_flood_known_packet_counts(context)
    target_context = destination.notna() & windows.notna() & known_packet_counts
    imputed = _get_column(results, "imputed_feature_count")
    if imputed is None:
        imputed = pd.Series(0, index=results.index)
    else:
        imputed = pd.to_numeric(imputed, errors="coerce").replace([np.inf, -np.inf], np.nan)
        imputed = imputed.fillna(0).clip(lower=0)

    binary_ready = bool(getattr(detector, "generalized_model_ready", False))
    binary = _binary_decisions(results, binary_ready)
    labels = _text_column(results, "predicted_class")
    known = labels.str.upper().ne("BENIGN").where(labels.notna())
    disagreement = known.ne(binary).where(known.notna() & binary.notna())
    flags = {
        "known": known,
        "binary": binary,
        "anomaly": _bool_column(results, "is_anomaly"),
        "source": _bool_column(results, "is_source_burst_alert"),
        "multiport": _bool_column(results, "is_high_rate_multiport_activity"),
        "target": pd.Series(target_flags, index=results.index, dtype="boolean"),
        "disagreement": disagreement,
        "agreement": disagreement.eq(False),
    }
    primary_active = "is_primary_model_alert" in results.columns
    if primary_active:
        flags["primary"] = _bool_column(results, "is_primary_model_alert")
    counted_signals = (*_LEGACY_MODEL_SIGNALS, "primary") if primary_active else _LEGACY_MODEL_SIGNALS
    signal_counts = {
        name: int(flags[name].fillna(False).sum()) for name in counted_signals
    }
    masks = np.zeros(len(results), dtype=np.uint16)
    for signal, values in flags.items():
        masks |= values.fillna(False).to_numpy(dtype=np.uint16) * _SIGNAL_BITS[signal]
    model_alerts = ("primary",) if primary_active else _LEGACY_MODEL_SIGNALS
    alert_bits = _SIGNAL_BITS["behavioral"] | sum(_SIGNAL_BITS[signal] for signal in model_alerts)

    event_keys = {"source": {}, "target": {}}
    events = list(_event_records(source_events, target_events))
    with closing(sqlite3.connect(path)) as db, db:
        # Pack the original flow JSON and the new indexes within the job's disk budget.
        db.execute("PRAGMA page_size = 8192")
        db.execute("PRAGMA foreign_keys = ON")
        db.executescript("""
            CREATE TABLE flows (
                flow_number INTEGER PRIMARY KEY,
                signals INTEGER NOT NULL,
                source_event TEXT,
                target_event TEXT,
                search_text TEXT NOT NULL,
                evidence TEXT NOT NULL
            );
            CREATE TABLE events (
                event_id TEXT PRIMARY KEY,
                sort_time INTEGER NOT NULL,
                evidence TEXT NOT NULL
            );
        """)
        for event in events:
            kind = event["kind"]
            timestamp = pd.Timestamp(event["window_start"])
            host_key = "source_ip" if kind == "source" else "destination_ip"
            event_keys[kind][(event[host_key], timestamp)] = event["event_id"]
            seconds = int(timestamp.asm8.astype("datetime64[s]").astype("int64"))
            db.execute(
                "INSERT INTO events VALUES (?, ?, ?)",
                (event["event_id"], seconds, _encode(event)),
            )
        for batch in _flow_batches(results, masks, disagreement, source, destination, windows, event_keys, exclusions):
            if checkpoint is not None:
                checkpoint("building_evidence")
            db.executemany("INSERT INTO flows VALUES (?, ?, ?, ?, ?, ?)", batch)
        db.execute("CREATE INDEX source_event_flows ON flows(source_event) WHERE source_event IS NOT NULL")
        db.execute("CREATE INDEX target_event_flows ON flows(target_event) WHERE target_event IS NOT NULL")
        db.execute("CREATE INDEX event_timeline ON events(sort_time, event_id)")
        incidents, memberships = correlate_incidents(context, flags, events, checkpoint=checkpoint)
        store_incidents(db, incidents, memberships, checkpoint=checkpoint)
        replay = store_replay(db, context, masks, alert_bits=alert_bits, checkpoint=checkpoint)
        create_query_index(db, checkpoint)
        if evaluation_review is not None:
            from .evaluation_review import store_review

            store_review(db, **evaluation_review, checkpoint=checkpoint)

    rollout_impact = None
    if rollout_baseline_flags is not None and "is_research_shadow_alert" in results.columns:
        rollout_impact = _rollout_impact(
            context, flags, events, rollout_baseline_flags, results["is_research_shadow_alert"], checkpoint,
        )
    binary_threshold = getattr(detector, "generalized_threshold", None)
    thresholds = (
        {"binary_classifier": float(binary_threshold)}
        if binary_ready and binary_threshold is not None and math.isfinite(binary_threshold)
        else {}
    )
    return {
        "coverage": {
            "source_ip": int(source.notna().sum()),
            "destination_ip": int(destination.notna().sum()),
            "timestamp": int(context["timestamp"].notna().sum()),
            "packet_counts": int(known_packet_counts.sum()),
            "behavioral_source": int(source_context.sum()),
            "behavioral_target": int(target_context.sum()),
            "imputed_rows": int(imputed.gt(0).sum()),
            "imputed_feature_cells": int(imputed.sum()),
        },
        "disagreement_count": int(disagreement.fillna(False).sum()),
        "agreement_rows": int(disagreement.notna().sum()),
        "model_signals": signal_counts,
        "replay": replay,
        **({"evaluation_review": True} if evaluation_review is not None else {}),
        **({"rollout_impact": rollout_impact} if rollout_impact is not None else {}),
        "incidents": {
            "correlation_version": CORRELATION_VERSION,
            "total": len(incidents),
            "flow_count": len(memberships),
        },
        "provenance": {
            "feature_count": len(detector.feature_columns),
            "binary_available": binary_ready,
            "thresholds": thresholds,
            "models": {
                key: Path(value).name
                for key, value in getattr(detector, "model_artifacts", {}).items()
                if key in {"random_forest", "isolation_forest", "binary_classifier"}
            },
        },
    }


def flow_conditions(*, q, signal, event_id, incident_id=None, flow_number=None):
    clauses = []
    params = []
    if q.strip():
        clauses.append("instr(search_text, ?) > 0")
        params.append(q.strip().casefold())
    if signal != "all":
        clauses.append("(signals & ?) != 0")
        params.append(_SIGNAL_BITS[signal])
    if event_id is not None:
        clauses.append("(source_event = ? OR target_event = ?)")
        params.extend((event_id, event_id))
    if incident_id is not None:
        clauses.append("flows.flow_number IN (SELECT flow_number FROM incident_flows WHERE incident_id = ?)")
        params.append(incident_id)
    if flow_number is not None:
        clauses.append("flows.flow_number = ?")
        params.append(flow_number)
    return clauses, params


def query_flows(path, *, q, signal, event_id, limit, offset, incident_id=None, flow_number=None, cancelled=None):
    clauses, params = flow_conditions(q=q, signal=signal, event_id=event_id,
                                     incident_id=incident_id, flow_number=flow_number)
    where = f" WHERE {' AND '.join(clauses)}" if clauses else ""

    with open_evidence(path, cancelled) as db:
        total = db.execute(f"SELECT COUNT(*) FROM flows{where}", params).fetchone()[0]
        page = db.execute(
            f"SELECT evidence FROM flows{where} ORDER BY flow_number LIMIT ? OFFSET ?",
            (*params, limit, offset),
        )
        return {
            "rows": [json.loads(body) for (body,) in page],
            "total": total,
            "limit": limit,
            "offset": offset,
        }


def read_flow_signals(path, flow_numbers):
    """Read only indexed signal flags for the requested flows."""
    if not flow_numbers:
        return {}
    placeholders = ",".join("?" for _ in flow_numbers)
    with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)) as db:
        rows = db.execute(
            f"SELECT flow_number, signals FROM flows WHERE flow_number IN ({placeholders})", flow_numbers,
        )
        return {number: [signal for signal, bit in _SIGNAL_BITS.items() if mask & bit] for number, mask in rows}


def query_events(path, *, limit, offset):
    with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)) as db:
        total = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        page = db.execute(
            "SELECT evidence FROM events ORDER BY sort_time, event_id LIMIT ? OFFSET ?",
            (limit, offset),
        )
        return {
            "events": [json.loads(body) for (body,) in page],
            "total": total,
            "limit": limit,
            "offset": offset,
        }
