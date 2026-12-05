"""Snapshot-scoped flow paging over legacy and indexed SQLite evidence."""

import binascii
import hmac
import json
import re
from base64 import b64decode, urlsafe_b64encode
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256

from .evidence_query_index import FLOW_DIMENSIONS, QUERY_STATS, flow_dimensions, has_table
from .evidence_read import EvidenceCache, open_evidence
from .evidence_store import flow_conditions
from .reconstruction_contract import legacy_snapshot


_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_TIME_BOUND = re.compile(
    r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)",
    re.ASCII,
)
_COUNTS = EvidenceCache(capacity=512)


class EvidenceQueryError(ValueError):
    """Invalid filter or continuation token."""


def time_bound(value):
    if value is None:
        return None
    match = _TIME_BOUND.fullmatch(value)
    if match is None:
        raise EvidenceQueryError("Time bounds require an RFC 3339 timestamp with a UTC offset.")
    whole_seconds, fraction, zone = match.groups()
    try:
        delta = datetime.fromisoformat(whole_seconds + zone) - _EPOCH
    except ValueError as exc:
        raise EvidenceQueryError("Invalid evidence timestamp.") from exc
    nanos = (delta.days * 86_400 + delta.seconds) * 10**9 + int((fraction or "").ljust(9, "0"))
    if not -(1 << 63) <= nanos < (1 << 63):
        raise EvidenceQueryError("Time bound is outside the evidence timestamp range.")
    return nanos


def _canonical(value):
    return json.dumps(value, separators=(",", ":"), allow_nan=False).encode("utf-8")


def snapshot_reference(owner, job_id, analysis_manifest):
    revision = analysis_manifest.get("evidence_revision")
    if revision is not None:
        return revision["snapshot_ref"]
    if analysis_manifest.get("schema_version") == 1:
        try:
            return legacy_snapshot(owner, job_id, analysis_manifest)["snapshot_ref"]
        except (KeyError, TypeError, ValueError):
            pass
    # Older completed analyses may predate the provenance manifest.
    return "job-snapshot:v1:" + sha256(_canonical([owner, job_id])).hexdigest()


@dataclass(frozen=True)
class EvidenceFilters:
    q: str
    signal: str
    event_id: str | None = None
    flow_number: int | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    start_ns: int | None = None
    end_ns: int | None = None
    sort: str = "flow"

    def __post_init__(self):
        if "" in (self.source_ip, self.destination_ip):
            raise EvidenceQueryError("An endpoint filter must contain a recorded address.")
        if self.start_ns is not None and self.end_ns is not None and self.start_ns >= self.end_ns:
            raise EvidenceQueryError("The start time must precede the end time.")

    def select(self, db):
        clauses, params = flow_conditions(q=self.q, signal=self.signal, event_id=self.event_id,
                                         flow_number=self.flow_number)
        old_filters = len(clauses)
        for column in ("source_ip", "destination_ip"):
            if (value := getattr(self, column)) is not None:
                clauses.append(f"d.{column} = ?")
                params.append(value)
        if self.start_ns is not None or self.end_ns is not None:
            clauses.append("d.untimed = 0")
        for bound, operation in ((self.start_ns, ">="), (self.end_ns, "<")):
            if bound is not None:
                clauses.append(f"d.observed_ns {operation} ?")
                params.append(bound)
        if len(clauses) == old_filters and self.sort == "flow":
            return "flows", "flows", ("flows.flow_number",), clauses, params

        dimensions = FLOW_DIMENSIONS if has_table(db, FLOW_DIMENSIONS) else f"({flow_dimensions(db)})"
        dimensions += " AS d"
        joined = f"{dimensions} JOIN flows USING (flow_number)"
        order = ("d.untimed", "d.observed_ns", "d.flow_number") if self.sort == "event_time" else ("d.flow_number",)
        # Typed filters can count directly from the narrow projection.
        return joined, joined if old_filters else dimensions, order, clauses, params


def _where(clauses):
    return " WHERE " + " AND ".join(clauses) if clauses else ""


def _encode_cursor(signature, scope, keys, offset, backwards):
    payload = _canonical([scope, keys, offset, backwards])
    return urlsafe_b64encode(signature(payload) + payload).decode("ascii").rstrip("=")


def _decode_cursor(signature, cursor, expected_scope):
    try:
        data = b64decode(cursor + "=" * (-len(cursor) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise EvidenceQueryError("Invalid evidence cursor.") from exc
    digest, payload = data[:32], data[32:]
    if not hmac.compare_digest(signature(payload), digest):
        raise EvidenceQueryError("Invalid evidence cursor. Start from the first page.")
    scope, keys, offset, backwards = json.loads(payload)
    if scope != expected_scope:
        raise EvidenceQueryError("The evidence cursor belongs to another snapshot or filter.")
    return keys, offset, backwards


def read_flow_page(path, filters, *, limit, offset, snapshot_ref, sign, use_cursor=False, cursor=None, cancelled=None):
    scope = sha256(_canonical([
        snapshot_ref, filters.q.strip().casefold(), filters.signal, filters.event_id, filters.flow_number,
        filters.source_ip, filters.destination_ip, filters.start_ns, filters.end_ns, filters.sort, limit,
    ])).hexdigest()
    keys, backwards = None, False
    if cursor is not None:
        keys, offset, backwards = _decode_cursor(sign, cursor, scope)
    with open_evidence(path, cancelled) as db, db:
        db.execute("BEGIN")
        joined, count_table, order, clauses, params = filters.select(db)
        if not clauses and has_table(db, QUERY_STATS):
            total = db.execute(f"SELECT flow_count FROM {QUERY_STATS}").fetchone()[0]
        else:
            total = _COUNTS.read(scope, lambda: db.execute(
                f"SELECT COUNT(*) FROM {count_table}{_where(clauses)}", params,
            ).fetchone()[0])
        keys_sql = ", ".join(order)
        order_sql = ", ".join(f"{key} DESC" for key in order) if backwards else keys_sql
        if keys is not None:
            placeholders = ", ".join("?" for _ in order)
            comparison = "<" if backwards else ">"
            clauses.append(f"({keys_sql}) {comparison} ({placeholders})")
            params.extend(keys)
        rows = db.execute(f"""
            SELECT flows.evidence, {keys_sql} FROM {joined}{_where(clauses)}
            ORDER BY {order_sql} LIMIT ? OFFSET ?
        """, (*params, limit, 0 if use_cursor else offset)).fetchall()
        if backwards:
            rows.reverse()
        result = {
            "rows": [json.loads(row[0]) for row in rows[:limit]], "total": total, "limit": limit, "offset": offset,
        }
        if use_cursor:
            result["snapshot_ref"] = snapshot_ref
            result["next_cursor"] = (
                _encode_cursor(sign, scope, rows[-1][1:], offset + limit, False)
                if rows and offset + len(rows) < total else None
            )
            result["previous_cursor"] = (
                _encode_cursor(sign, scope, rows[0][1:], max(0, offset - limit), True) if rows and offset else None
            )
        return result
