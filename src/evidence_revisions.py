"""Stream normalized flow segments into an immutable, queryable evidence revision."""

import argparse
from contextlib import closing
import csv
from functools import lru_cache
from hashlib import sha256
from ipaddress import ip_address
from itertools import islice
import json
import os
from pathlib import Path
import sqlite3

from .analysis_job_store import _sync_directory, _sync_file
from .evidence_query_index import FLOW_DIMENSIONS, QUERY_STATS, WINDOW_INCIDENTS, create_query_index
from .evidence_revision_schema import MAX_COVERAGE, MAX_FLOWS, VERSION, utc_nanoseconds
from .incident_store import store_incidents
from .reconstruction_contract import flow_ref, policy_fingerprint
from .replay_store import _summary


EXTRACTOR_SHA256 = sha256(b"netraids-normalized-flow-csv-v1").hexdigest()
POLICY_VERSION = "normalized-observations-v1"
POLICY_SHA256 = policy_fingerprint({"version": POLICY_VERSION, "scoring": "unsupported", "extractor": EXTRACTOR_SHA256})
NANOS_PER_MINUTE = 60_000_000_000
BATCH_ROWS = 2048
FIELDS = {
    "Flow ID": "flow_identifier",
    "Source IP": "source_ip",
    "Destination IP": "destination_ip",
    "Source Port": "source_port",
    "Destination Port": "destination_port",
    "Protocol": "protocol",
    "Timestamp": "timestamp",
    "Flow Duration": "flow_duration",
    "Total Fwd Packets": "total_forward_packets",
    "Total Backward Packets": "total_backward_packets",
    "Total Length of Fwd Packets": "total_length_forward",
    "Total Length of Bwd Packets": "total_length_backward",
    "Available At": "availability_time",
    "Sensor": "source_id",
}
COUNTERS = {
    "Source Port": 65535, "Destination Port": 65535, "Protocol": 255,
    **dict.fromkeys(("Flow Duration", "Total Fwd Packets", "Total Backward Packets",
                     "Total Length of Fwd Packets", "Total Length of Bwd Packets"), 2**63 - 1),
}
CSV_FIELDS = ("flow_number", "flow_ref", "segment_sha256", "extractor_sha256", "segment_ordinal", "late", *FIELDS.values())


class RevisionDataError(ValueError):
    """Segment content or a revision dependency does not meet the recorded contract."""


def _json(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)


def segment_path(directory, number):
    return directory / f"segment-{number:03d}.csv"


def _connect(path, *, read_only=False):
    db = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True) if read_only else sqlite3.connect(path)
    db.execute("PRAGMA cache_size=-8192")
    db.execute("PRAGMA temp_store=FILE")
    return db


def _initialize(path, parent, checkpoint):
    staging = path.with_name("revision-initializing.sqlite3")
    staging.unlink(missing_ok=True)
    with closing(_connect(staging)) as db:
        db.execute("PRAGMA page_size=8192")
        if parent is not None:
            with closing(_connect(parent, read_only=True)) as source:
                source.backup(db, pages=256, progress=lambda *_: checkpoint("preparing_revision"))
            with db:
                db.execute("DELETE FROM revision_manifest")
        else:
            db.executescript("""
                CREATE TABLE flows (
                    flow_number INTEGER PRIMARY KEY, signals INTEGER NOT NULL,
                    source_event TEXT, target_event TEXT, search_text TEXT NOT NULL, evidence TEXT NOT NULL
                );
                CREATE TABLE events (event_id TEXT PRIMARY KEY, sort_time INTEGER NOT NULL, evidence TEXT NOT NULL);
                CREATE TABLE revision_flow_times (
                    flow_number INTEGER PRIMARY KEY, observed_ns INTEGER, available_ns INTEGER NOT NULL,
                    minute_seconds INTEGER, source_id TEXT NOT NULL, late INTEGER NOT NULL
                );
                CREATE TABLE revision_segments (
                    position INTEGER PRIMARY KEY,
                    source_id TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL,
                    first_flow INTEGER NOT NULL, row_count INTEGER NOT NULL, evidence_sha256 TEXT NOT NULL,
                    UNIQUE (source_id, sha256)
                );
                CREATE TABLE revision_coverage (
                    source_id TEXT NOT NULL, start_ns INTEGER NOT NULL, end_ns INTEGER NOT NULL,
                    availability_ns INTEGER NOT NULL, payload TEXT NOT NULL,
                    PRIMARY KEY(source_id, start_ns, end_ns)
                ) WITHOUT ROWID;
                CREATE TABLE revision_manifest (payload TEXT NOT NULL);
            """)
            with db:
                store_incidents(db, (), ())
    _sync_file(staging)
    staging.replace(path)
    _sync_directory(path.parent)


def _address(value):
    return str(ip_address(value)) if value else None


def _number(value, ceiling):
    if value == "":
        return None
    if len(value) > 19 or not value.isascii() or not value.isdecimal() or int(value) > ceiling:
        raise RevisionDataError("A flow counter, port, or protocol is outside the normalized range.")
    return int(value)


def _read_segment(path, segment, first, as_of, parent_as_of):
    addresses = lru_cache(maxsize=4096)(_address)
    timestamps = lru_cache(maxsize=4096)(utc_nanoseconds)
    with path.open(newline="", encoding="utf-8-sig") as stream:
        reader = csv.DictReader(stream, strict=True)
        if len(reader.fieldnames or ()) != len(FIELDS) or set(reader.fieldnames or ()) != set(FIELDS):
            raise RevisionDataError("Flow segments must use the normalized CSV header.")
        for ordinal, row in enumerate(reader, start=1):
            if None in row or None in row.values() or row["Sensor"] != segment["source_id"]:
                raise RevisionDataError("A flow row is incomplete or belongs to another sensor.")
            if not 0 < len(row["Flow ID"]) <= 128 or not row["Flow ID"].isprintable():
                raise RevisionDataError("A flow identifier is missing or invalid.")
            if first + ordinal - 1 > MAX_FLOWS:
                raise RevisionDataError("The revision exceeds the flow count limit.")
            event = timestamps(row["Timestamp"]) if row["Timestamp"] else None
            available = timestamps(row["Available At"])
            if available > as_of or (parent_as_of is not None and available <= parent_as_of):
                raise RevisionDataError("A flow availability time is outside its revision interval.")
            late = parent_as_of is not None and event is not None and event <= parent_as_of
            number = first + ordinal - 1
            body = {key: row[column] or None for column, key in FIELDS.items()}
            body.update({FIELDS[column]: _number(row[column], ceiling) for column, ceiling in COUNTERS.items()})
            body.update(
                flow_number=number, late=late,
                source_ip=addresses(row["Source IP"]), destination_ip=addresses(row["Destination IP"]),
                segment_ordinal=ordinal, segment_sha256=segment["sha256"], extractor_sha256=EXTRACTOR_SHA256,
                flow_ref=flow_ref(segment["source_id"], segment["sha256"], EXTRACTOR_SHA256, ordinal),
            )
            search = "\n".join(str(body[key]).casefold() for key in (
                "flow_identifier", "source_ip", "destination_ip", "source_port", "destination_port", "timestamp",
            ) if body[key] is not None)
            minute = event // NANOS_PER_MINUTE * 60 if event is not None else None
            yield (number, 0, None, None, search, _json(body)), (
                number, event, available, minute, segment["source_id"], int(late),
            )


def _ingest_segment(db, path, segment, position, first, as_of, parent_as_of, checkpoint):
    if db.execute("SELECT 1 FROM revision_segments WHERE source_id=? AND sha256=?",
                  (segment["source_id"], segment["sha256"])).fetchone():
        raise RevisionDataError("The source segment already belongs to the parent revision.")
    rows = _read_segment(path, segment, first, as_of, parent_as_of)
    digest = sha256()
    count = 0
    try:
        with db, closing(rows):
            while batch := list(islice(rows, BATCH_ROWS)):
                checkpoint("ingesting_segments")
                flow_rows, time_rows = zip(*batch)
                db.executemany("INSERT INTO flows VALUES (?, ?, ?, ?, ?, ?)", flow_rows)
                db.executemany("INSERT INTO revision_flow_times VALUES (?, ?, ?, ?, ?, ?)", time_rows)
                for row in flow_rows:
                    digest.update(row[-1].encode("utf-8") + b"\n")
                count += len(batch)
            if not count:
                raise RevisionDataError("A flow segment has no observations.")
            db.execute("INSERT INTO revision_segments VALUES (?, ?, ?, ?, ?, ?, ?)",
                       (position, segment["source_id"], segment["sha256"], segment["size"], first, count, digest.hexdigest()))
    except RevisionDataError:
        raise
    except (ValueError, csv.Error) as exc:
        raise RevisionDataError("A flow segment contains an invalid normalized record.") from exc
    return count


def _ledger(db):
    columns = ("source_id", "sha256", "size", "first_flow", "row_count", "evidence_sha256")
    return [dict(zip(columns, row)) for row in db.execute(
        "SELECT source_id, sha256, size, first_flow, row_count, evidence_sha256 FROM revision_segments ORDER BY position",
    )]


def _coverage(db):
    return [json.loads(payload) for (payload,) in db.execute(
        "SELECT payload FROM revision_coverage ORDER BY source_id, start_ns, end_ns",
    )]


def _save_coverage(db, intervals, sources, parent_as_of):
    for entry in intervals:
        if entry["source_id"] not in sources:
            raise RevisionDataError("Coverage refers to a sensor outside this revision.")
        start, end, available = (utc_nanoseconds(entry[key]) for key in ("start", "end", "availability_time"))
        if parent_as_of is not None and available <= parent_as_of:
            raise RevisionDataError("Coverage availability is outside its revision interval.")
        db.execute("""
            INSERT INTO revision_coverage VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(source_id, start_ns, end_ns) DO UPDATE
            SET availability_ns=excluded.availability_ns, payload=excluded.payload
        """, (entry["source_id"], start, end, available, _json(entry)))
    rows = db.execute("SELECT source_id, start_ns, end_ns FROM revision_coverage ORDER BY source_id, start_ns").fetchall()
    if len(rows) > MAX_COVERAGE or any(a[0] == b[0] and a[2] > b[1] for a, b in zip(rows, rows[1:])):
        raise RevisionDataError("Revision coverage is too large or overlaps for a sensor.")


def _rebuild_read_indexes(db, checkpoint):
    for table in (WINDOW_INCIDENTS, QUERY_STATS, FLOW_DIMENSIONS, "replay_members", "replay_windows"):
        db.execute(f"DROP TABLE IF EXISTS {table}")
    db.execute("CREATE INDEX IF NOT EXISTS revision_minute ON revision_flow_times(minute_seconds, source_id, late)")
    db.execute("""
        CREATE TABLE replay_windows (
            window_index INTEGER PRIMARY KEY, start_seconds INTEGER NOT NULL, flow_count INTEGER NOT NULL,
            flagged_flow_count INTEGER NOT NULL
        )
    """)
    db.execute("""
        INSERT INTO replay_windows
        SELECT ROW_NUMBER() OVER (ORDER BY minute_seconds) - 1, minute_seconds, COUNT(*), 0
        FROM revision_flow_times WHERE minute_seconds IS NOT NULL GROUP BY minute_seconds
    """)
    db.execute("CREATE UNIQUE INDEX revision_replay_start ON replay_windows(start_seconds)")
    db.execute("""
        CREATE TABLE replay_members (
            flow_number INTEGER PRIMARY KEY, window_index INTEGER NOT NULL, observed_ns INTEGER NOT NULL
        )
    """)
    checkpoint("indexing_replay")
    db.execute("""
        INSERT INTO replay_members
        SELECT flow_number, window_index, observed_ns FROM revision_flow_times
        JOIN replay_windows ON start_seconds = minute_seconds
    """)
    db.execute("CREATE INDEX replay_member_order ON replay_members(window_index, observed_ns, flow_number)")
    create_query_index(db, checkpoint)


def _manifest(db):
    row = db.execute("SELECT payload FROM revision_manifest").fetchone()
    return json.loads(row[0]) if row else None


def _snapshot_ref(body):
    return "snapshot:v1:" + sha256(_json(body).encode("utf-8")).hexdigest()


def _finish(db, settings, owner, job_id, ledger, parent_as_of, checkpoint):
    checkpoint("indexing_replay")
    with db:
        db.execute("BEGIN")
        _save_coverage(db, settings["coverage"], {row["source_id"] for row in ledger}, parent_as_of)
        _rebuild_read_indexes(db, checkpoint)
        body = {
            "schema": VERSION,
            "workspace_sha256": sha256(owner.encode()).hexdigest(),
            "job_id": job_id,
            "as_of": settings["as_of"],
            "parent_snapshot_ref": settings["parent_snapshot_ref"],
            "segments": ledger,
            "coverage": _coverage(db),
        }
        manifest = {**body, "snapshot_ref": _snapshot_ref(body)}
        db.execute("INSERT INTO revision_manifest VALUES (?)", (_json(manifest),))
    return manifest


def _write_csv(db, target, checkpoint):
    stage = target.with_name("revision-export.csv")
    with stage.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=CSV_FIELDS, extrasaction="ignore")
        writer.writeheader()
        cursor = db.execute("SELECT evidence FROM flows ORDER BY flow_number")
        while batch := cursor.fetchmany(BATCH_ROWS):
            checkpoint("writing_revision_export")
            for (payload,) in batch:
                record = json.loads(payload)
                if record["flow_identifier"].startswith(("=", "+", "-", "@")):
                    record["flow_identifier"] = "'" + record["flow_identifier"]
                writer.writerow(record)
        stream.flush()
        os.fsync(stream.fileno())
    stage.replace(target)
    _sync_directory(target.parent)


def ingest_revision(directory, settings, owner, job_id, parent_path, checkpoint):
    path = directory / f"{job_id}.sqlite3"
    export = path.with_suffix(".csv")
    if not path.exists():
        checkpoint("preparing_revision")
        _initialize(path, parent_path, checkpoint)
    parent_as_of = utc_nanoseconds(settings["parent_as_of"]) if settings["parent_as_of"] else None
    as_of = utc_nanoseconds(settings["as_of"])
    with closing(_connect(path)) as db:
        manifest = _manifest(db)
        if manifest is None:
            ledger = _ledger(db)
            base = settings["parent_segments"]
            if len(ledger) < base:
                raise RevisionDataError("The stored revision checkpoint is incomplete.")
            count = sum(segment["row_count"] for segment in ledger)
            for index, segment in enumerate(settings["segments"]):
                position = base + index
                if position < len(ledger):
                    if any(ledger[position][key] != value for key, value in segment.items()):
                        raise RevisionDataError("The stored segment checkpoint has changed.")
                else:
                    count += _ingest_segment(db, segment_path(directory, index), segment, position + 1,
                                             count + 1, as_of, parent_as_of, checkpoint)
                checkpoint("ingesting_segments", progress={"segments_indexed": index + 1, "rows_indexed": count})
            manifest = _finish(db, settings, owner, job_id, _ledger(db), parent_as_of, checkpoint)
        if not export.is_file():
            _write_csv(db, export, checkpoint)
        total = sum(segment["row_count"] for segment in manifest["segments"])
        windows, timed, first, last = db.execute("""
            SELECT COUNT(*), COALESCE(SUM(flow_count), 0), MIN(start_seconds), MAX(start_seconds)
            FROM replay_windows
        """).fetchone()
        rows = [json.loads(row[0]) for row in db.execute("SELECT evidence FROM flows ORDER BY flow_number LIMIT 25")]
        late = db.execute("SELECT COUNT(*) FROM revision_flow_times WHERE late=1").fetchone()[0]
    return {
        "job_id": job_id, "analysis_id": job_id, "filename": settings["filename"], "total_flows": total,
        "results": rows, "download_url": f"/jobs/{job_id}/download", "evidence_base": f"/jobs/{job_id}",
        "analysis_manifest": {
            "schema_version": 1,
            "capture": {"sha256": manifest["snapshot_ref"].rsplit(":", 1)[1], "format": "csv", "total_flows": total},
            "policy": {"version": POLICY_VERSION, "sha256": POLICY_SHA256},
            "evidence_revision": manifest,
        },
        "evidence_summary": {"replay": _summary(windows, timed, total - timed, first, last)},
        "revision": {"snapshot_ref": manifest["snapshot_ref"], "parent_snapshot_ref": manifest["parent_snapshot_ref"],
                     "as_of": manifest["as_of"], "late_flows": late, "segments": len(manifest["segments"])},
    }


def verify_revision(path, expected):
    """Verify a copied evidence database against its privately recorded reference."""
    with closing(_connect(path, read_only=True)) as db:
        manifest = _manifest(db)
        if manifest is None:
            raise RevisionDataError("The database has no published revision.")
        body = {**manifest, "segments": _ledger(db), "coverage": _coverage(db)}
        reference = body.pop("snapshot_ref")
        if reference != expected or _snapshot_ref(body) != expected:
            raise RevisionDataError("The revision manifest does not match its recorded reference.")
        count = db.execute("SELECT COUNT(*) FROM flows").fetchone()[0]
        if count != sum(segment["row_count"] for segment in body["segments"]):
            raise RevisionDataError("The number of stored observations has changed.")
        for segment in body["segments"]:
            first = segment["first_flow"]
            digest = sha256()
            for (payload,) in db.execute("""
                SELECT evidence FROM flows WHERE flow_number >= ? AND flow_number < ? ORDER BY flow_number
            """, (first, first + segment["row_count"])):
                digest.update(payload.encode("utf-8") + b"\n")
            if digest.hexdigest() != segment["evidence_sha256"]:
                raise RevisionDataError("A recorded flow segment has changed.")
    return count


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=verify_revision.__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("snapshot_ref")
    args = parser.parse_args()
    print(f"Verified {verify_revision(args.database, args.snapshot_ref):,} recorded observations.")
