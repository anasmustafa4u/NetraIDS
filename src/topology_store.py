"""Read directed address pairs and their contributing recorded flows."""

import json
from collections import Counter
from contextlib import contextmanager

from .evidence_query_index import QUERY_STATS
from .evidence_read import open_evidence
from .evidence_store import _SIGNAL_BITS
from .replay_store import _SECONDS_PER_MINUTE, _format_time
from .traffic_features import _MISSING_IDENTIFIERS


_SCOPES = {
    "window": ("replay_windows", "replay_members", "window_index"),
    "incident": ("incidents", "incident_flows", "incident_id"),
}
_SOURCE = "observed_text(json_extract(f.evidence, '$.source_ip'))"
_DESTINATION = "observed_text(json_extract(f.evidence, '$.destination_ip'))"
_NO_TIMESTAMP = "observed_text(json_extract(f.evidence, '$.timestamp')) IS NULL"


class TopologyError(Exception):
    """An evidence scope failure safe to return to the capture owner."""

    def __init__(self, status_code, detail):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def _observed_text(value):
    if isinstance(value, str):
        value = value.strip()
        if value.casefold() not in _MISSING_IDENTIFIERS:
            return value
    return None


@contextmanager
def _read_topology(path, cancelled=None):
    with open_evidence(path, cancelled) as db, db:
        db.create_function("observed_text", 1, _observed_text, deterministic=True)
        db.execute("BEGIN")
        tables = {name for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        yield db, tables


def _scope_info(db, tables, kind, ref):
    table, members, key = _SCOPES[kind]
    if kind == "window":
        if not {table, members}.issubset(tables):
            raise TopologyError(409, "Replay is unavailable for this analysis. Analyze the capture again.")
        row = db.execute("SELECT start_seconds FROM replay_windows WHERE window_index = ?", (ref,)).fetchone()
        if row is None:
            raise TopologyError(404, "Replay window not found in this analysis.")
        (start,) = row
        return {"index": ref, "start": _format_time(start), "end": _format_time(start + _SECONDS_PER_MINUTE)}
    if {table, members}.issubset(tables):
        if db.execute(f"SELECT 1 FROM {table} WHERE {key} = ?", (ref,)).fetchone() is not None:
            return None
    raise TopologyError(404, "Incident not found in this analysis.")


def _scope_query(kind, ref, signal):
    _, members, key = _SCOPES[kind]
    relation = f"FROM {members} AS m JOIN flows AS f USING (flow_number) WHERE m.{key} = ?"
    if signal == "all":
        return relation, (ref,)
    return relation + " AND (f.signals & ?) != 0", (ref, _SIGNAL_BITS[signal])


def _capture_untimed(db, tables):
    if QUERY_STATS in tables:
        return db.execute(f"SELECT untimed_flow_count FROM {QUERY_STATS}").fetchone()[0]
    if "replay_members" in tables:
        return db.execute("SELECT (SELECT COUNT(*) FROM flows) - (SELECT COUNT(*) FROM replay_members)").fetchone()[0]
    return db.execute(f"SELECT COUNT(*) FROM flows AS f WHERE {_NO_TIMESTAMP}").fetchone()[0]


def _pair_counts(db, kind, ref, signal, *, replay_indexed, capture_untimed):
    relation, params = _scope_query(kind, ref, signal)
    if kind == "window":
        untimed = "0"
    elif replay_indexed:
        untimed = "NOT EXISTS (SELECT 1 FROM replay_members WHERE flow_number = f.flow_number)"
    else:
        untimed = _NO_TIMESTAMP
    groups = db.execute(f"""
        WITH scoped AS MATERIALIZED (
            SELECT {_SOURCE} AS source, {_DESTINATION} AS destination, {untimed} AS untimed
            {relation}
        )
        SELECT source, destination, COUNT(*), SUM(untimed)
        FROM scoped GROUP BY source, destination
    """, params)
    pairs = Counter()
    coverage = dict.fromkeys((
        "scoped_flows", "mapped_flows", "missing_source", "missing_destination", "missing_endpoint", "missing_timestamp",
    ), 0)
    coverage["capture_untimed_flows"] = capture_untimed
    for source, destination, count, without_time in groups:
        coverage["scoped_flows"] += count
        coverage["missing_timestamp"] += without_time
        if source is None:
            coverage["missing_source"] += count
        if destination is None:
            coverage["missing_destination"] += count
        if source is None or destination is None:
            coverage["missing_endpoint"] += count
        else:
            pairs[source, destination] = count
            coverage["mapped_flows"] += count
    return coverage, pairs


def read_topology(path, kind, ref, *, signal, limit, offset, cancelled=None):
    with _read_topology(path, cancelled) as (db, tables):
        _scope_info(db, tables, kind, ref)
        coverage, pairs = _pair_counts(
            db, kind, ref, signal, replay_indexed="replay_members" in tables, capture_untimed=_capture_untimed(db, tables),
        )
    ranked = sorted(pairs, key=lambda pair: (-pairs[pair], pair))
    return {
        "coverage": coverage,
        "edges": [{"source": source, "destination": destination, "count": pairs[source, destination]}
                  for source, destination in ranked[offset:offset + limit]],
        "total": len(pairs), "limit": limit, "offset": offset,
    }


def read_topology_flows(path, kind, ref, *, source, destination, signal, limit, offset, cancelled=None):
    with _read_topology(path, cancelled) as (db, tables):
        _scope_info(db, tables, kind, ref)
        relation, params = _scope_query(kind, ref, signal)
        relation += f" AND {_SOURCE} = ? AND {_DESTINATION} = ?"
        params += (source, destination)
        order = "m.observed_ns, f.flow_number" if kind == "window" else "f.flow_number"
        total = db.execute(f"SELECT COUNT(*) {relation}", params).fetchone()[0]
        rows = db.execute(f"SELECT f.evidence {relation} ORDER BY {order} LIMIT ? OFFSET ?", (*params, limit, offset))
        return {
            "rows": [json.loads(body) for (body,) in rows],
            "total": total, "limit": limit, "offset": offset,
        }


def compare_topology_windows(path, *, left_window, right_window, left_signal, right_signal, limit, offset, cancelled=None):
    with _read_topology(path, cancelled) as (db, tables):
        windows = {
            side: {"window": _scope_info(db, tables, "window", index), "signal": signal}
            for side, index, signal in (("left", left_window, left_signal), ("right", right_window, right_signal))
        }
        capture_untimed = _capture_untimed(db, tables)
        pairs = {}
        for side, entry in windows.items():
            entry["coverage"], pairs[side] = _pair_counts(
                db, "window", entry["window"]["index"], entry["signal"], replay_indexed=True, capture_untimed=capture_untimed,
            )
    left, right = pairs["left"], pairs["right"]
    keys = left.keys() | right.keys()
    ranked = sorted(keys, key=lambda pair: (-abs(right[pair] - left[pair]), pair))
    return {
        **windows,
        "edges": [{"source": source, "destination": destination,
                   "left_count": left[source, destination], "right_count": right[source, destination]}
                  for source, destination in ranked[offset:offset + limit]],
        "total": len(keys), "limit": limit, "offset": offset,
    }
