"""Index recorded capture evidence for deterministic UTC-minute replay."""

import json
import sqlite3
from contextlib import contextmanager
from itertools import islice
from pathlib import Path

import numpy as np
import pandas as pd

from .evidence_query_index import QUERY_STATS, WINDOW_INCIDENTS, has_table
from .evidence_read import open_evidence


REPLAY_VERSION = "netra-capture-replay-v1"
_ALERT_BITS = 63
_NANOS_PER_SECOND = 1_000_000_000
_SECONDS_PER_MINUTE = 60
_BATCH_SIZE = 2048


class ReplayUnavailable(LookupError):
    """Replay evidence was not indexed for this analysis."""


class ReplayWindowNotFound(LookupError):
    """The requested index has no recorded minute."""


class ReplayFlowNotFound(LookupError):
    """The requested flow number is absent from this analysis."""


def _format_time(seconds):
    if seconds is None:
        return None
    return pd.Timestamp(int(seconds), unit="s", tz="UTC").isoformat()


def _summary(window_count, timed_flows, untimed_flows, first, last):
    return {
        "schema_version": 1,
        "version": REPLAY_VERSION,
        "total_windows": window_count,
        "timed_flows": timed_flows,
        "untimed_flows": untimed_flows,
        "first_window_start": _format_time(first),
        "last_window_start": _format_time(last),
    }


def _insert_batches(db, statement, rows, checkpoint):
    rows = iter(rows)
    while batch := list(islice(rows, _BATCH_SIZE)):
        if checkpoint is not None:
            checkpoint("indexing_replay")
        db.executemany(statement, batch)


def store_replay(db, metadata, masks, *, alert_bits=_ALERT_BITS, checkpoint=None):
    """Index observed flow timestamps inside the caller's evidence transaction."""
    if len(metadata) != len(masks):
        raise ValueError("Replay timestamps and signals must have one entry per flow.")
    if checkpoint is not None:
        checkpoint("indexing_replay")
    if not db.in_transaction:
        db.execute("BEGIN")
    db.execute("""
        CREATE TABLE replay_windows (
            window_index INTEGER PRIMARY KEY,
            start_seconds INTEGER NOT NULL,
            flow_count INTEGER NOT NULL,
            flagged_flow_count INTEGER NOT NULL
        )
    """)
    db.execute("""
        CREATE TABLE replay_members (
            flow_number INTEGER PRIMARY KEY REFERENCES flows(flow_number),
            window_index INTEGER NOT NULL REFERENCES replay_windows(window_index),
            observed_ns INTEGER NOT NULL
        )
    """)

    timestamps = metadata["timestamp"]
    windows = metadata["window_start"]
    timed = timestamps.notna().to_numpy() & windows.notna().to_numpy()
    flow_numbers = np.flatnonzero(timed) + 1
    observed = timestamps[timed].to_numpy(dtype="datetime64[ns]").view(np.int64)
    window_seconds = windows[timed].to_numpy(dtype="datetime64[ns]").view(np.int64) // _NANOS_PER_SECOND
    starts, indices, counts = np.unique(window_seconds, return_inverse=True, return_counts=True)
    alert_flows = (np.asarray(masks, dtype=np.uint16)[timed] & alert_bits) != 0
    flagged = np.bincount(indices[alert_flows], minlength=len(starts))

    _insert_batches(db, "INSERT INTO replay_windows VALUES (?, ?, ?, ?)", (
        (index, int(start), int(count), int(flag_count))
        for index, (start, count, flag_count) in enumerate(zip(starts, counts, flagged))
    ), checkpoint)
    _insert_batches(db, "INSERT INTO replay_members VALUES (?, ?, ?)", (
        (int(flow), int(index), int(at)) for flow, index, at in zip(flow_numbers, indices, observed)
    ), checkpoint)
    if checkpoint is not None:
        checkpoint("indexing_replay")
    db.execute("CREATE INDEX replay_member_order ON replay_members(window_index, observed_ns, flow_number)")
    return _summary(
        len(starts), len(flow_numbers), len(metadata) - len(flow_numbers),
        starts[0] if len(starts) else None, starts[-1] if len(starts) else None,
    )


@contextmanager
def _read_database(path, cancelled=None):
    path = Path(path).resolve()
    try:
        with open_evidence(path, cancelled) as db, db:
            db.execute("BEGIN")
            if not has_table(db, "replay_windows"):
                raise ReplayUnavailable("Run the capture again to index replay windows.")
            yield db
    except sqlite3.OperationalError as exc:
        if not path.is_file():
            raise ReplayUnavailable("The analysis evidence is unavailable.") from exc
        raise


def read_replay(path, *, buckets=60, cancelled=None):
    """Return bounded, consecutive groups of occupied replay windows."""
    if buckets < 1:
        raise ValueError("Replay requires at least one overview bucket.")
    with _read_database(path, cancelled) as db:
        window_count, timed, first, last = db.execute("""
            SELECT COUNT(*), COALESCE(SUM(flow_count), 0), MIN(start_seconds), MAX(start_seconds)
            FROM replay_windows
        """).fetchone()
        total_query = f"SELECT flow_count FROM {QUERY_STATS}" if has_table(db, QUERY_STATS) else "SELECT COUNT(*) FROM flows"
        total_flows = db.execute(total_query).fetchone()[0]
        summary = _summary(window_count, timed, total_flows - timed, first, last)
        overview = []
        if window_count:
            rows = db.execute("""
                SELECT MIN(window_index), MAX(window_index), MIN(start_seconds), MAX(start_seconds),
                       SUM(flow_count), SUM(flagged_flow_count)
                FROM replay_windows
                GROUP BY (window_index * ?) / ?
                ORDER BY MIN(window_index)
            """, (min(buckets, window_count), window_count))
            for first_index, last_index, start, end, flow_count, flagged in rows:
                overview.append({
                    "first_index": first_index,
                    "last_index": last_index,
                    "start": _format_time(start),
                    "end": _format_time(end + _SECONDS_PER_MINUTE),
                    "flow_count": flow_count,
                    "flagged_flow_count": flagged,
                })
        return {**summary, "overview": overview}


def read_replay_position(path, flow_number):
    """Locate a flow in replay's time-ordered minute, preserving untimed flows."""
    with _read_database(path) as db:
        row = db.execute("""
            SELECT target.window_index, window.start_seconds,
                   CASE WHEN target.window_index IS NOT NULL THEN (
                       SELECT COUNT(*)
                       FROM replay_members AS earlier
                       WHERE earlier.window_index = target.window_index
                         AND (earlier.observed_ns, earlier.flow_number)
                             < (target.observed_ns, target.flow_number)
                   ) END
            FROM flows
            LEFT JOIN replay_members AS target USING (flow_number)
            LEFT JOIN replay_windows AS window USING (window_index)
            WHERE flows.flow_number = ?
        """, (flow_number,)).fetchone()
        if row is None:
            raise ReplayFlowNotFound("The flow does not exist in this analysis.")
        window_index, start, flow_offset = row
        return {
            "flow_number": flow_number,
            "window_index": window_index,
            "flow_offset": flow_offset,
            "start": _format_time(start),
        }


def _page(key, rows, total, limit, offset):
    return {
        key: [json.loads(body) for (body,) in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


def _revision_window_context(db, start, end):
    start_ns = max(-(2**63), start * _NANOS_PER_SECOND)
    last_ns = min(2**63 - 1, end * _NANOS_PER_SECOND - 1)
    coverage = [json.loads(payload) for (payload,) in db.execute("""
        SELECT payload FROM revision_coverage WHERE start_ns <= ? AND end_ns > ?
        ORDER BY source_id, start_ns
    """, (last_ns, start_ns))]
    late = dict(db.execute("""
        SELECT source_id, COUNT(*) FROM revision_flow_times
        WHERE minute_seconds=? AND late=1 GROUP BY source_id ORDER BY source_id
    """, (start,)))
    return {"coverage": coverage, "late_flows_by_source": late}


def read_replay_window(
    path, index, *, flow_limit, flow_offset, event_limit, event_offset,
    incident_limit, incident_offset, cancelled=None,
):
    """Read synchronized evidence for one UTC minute in one read transaction."""
    with _read_database(path, cancelled) as db:
        window = db.execute("""
            SELECT start_seconds, flow_count, flagged_flow_count
            FROM replay_windows WHERE window_index = ?
        """, (index,)).fetchone()
        if window is None:
            raise ReplayWindowNotFound("The replay window does not exist.")
        start, flow_count, flagged_flow_count = window
        end = start + _SECONDS_PER_MINUTE

        flows = db.execute("""
            SELECT flows.evidence
            FROM replay_members JOIN flows USING (flow_number)
            WHERE replay_members.window_index = ?
            ORDER BY replay_members.observed_ns, replay_members.flow_number
            LIMIT ? OFFSET ?
        """, (index, flow_limit, flow_offset))
        flow_page = _page("rows", flows, flow_count, flow_limit, flow_offset)

        event_count = db.execute("SELECT COUNT(*) FROM events WHERE sort_time >= ? AND sort_time < ?", (start, end)).fetchone()[0]
        events = db.execute("""
            SELECT evidence FROM events WHERE sort_time >= ? AND sort_time < ?
            ORDER BY sort_time, event_id LIMIT ? OFFSET ?
        """, (start, end, event_limit, event_offset))
        event_page = _page("events", events, event_count, event_limit, event_offset)

        if has_table(db, WINDOW_INCIDENTS):
            incident_count = db.execute(f"SELECT COUNT(*) FROM {WINDOW_INCIDENTS} WHERE window_index=?", (index,)).fetchone()[0]
            incidents = db.execute(f"""
                SELECT incidents.summary FROM {WINDOW_INCIDENTS} AS members
                JOIN incidents USING (incident_id)
                WHERE members.window_index=? ORDER BY members.sequence LIMIT ? OFFSET ?
            """, (index, incident_limit, incident_offset))
        else:
            incident_matches = """
                SELECT incident_flows.incident_id
                FROM replay_members JOIN incident_flows USING (flow_number)
                WHERE replay_members.window_index = ?
            """
            incident_count = db.execute(f"SELECT COUNT(*) FROM incidents WHERE incident_id IN ({incident_matches})", (index,)).fetchone()[0]
            incidents = db.execute(f"""
                SELECT summary FROM incidents WHERE incident_id IN ({incident_matches})
                ORDER BY sequence LIMIT ? OFFSET ?
            """, (index, incident_limit, incident_offset))
        incident_page = _page("incidents", incidents, incident_count, incident_limit, incident_offset)

        return {
            "window": {
                "index": index,
                "start": _format_time(start),
                "end": _format_time(end),
                "flow_count": flow_count,
                "flagged_flow_count": flagged_flow_count,
                "event_count": event_count,
                "incident_count": incident_count,
            },
            "flows": flow_page,
            "events": event_page,
            "incidents": incident_page,
            **({"revision_context": _revision_window_context(db, start, end)}
               if has_table(db, "revision_manifest") else {}),
        }
