"""Compare SQLite evidence layouts and a Parquet/Arrow read projection."""

import argparse
import json
import platform
import shutil
import sqlite3
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from time import perf_counter

import pyarrow as pa
import pyarrow.dataset as ds
import pyarrow.parquet as pq

from scripts.phase37_baseline import timings
from src.evidence_query_index import FLOW_DIMENSIONS, QUERY_STATS, flow_dimensions, migrate_query_index


SCHEMA = "netraids-phase38-layout-comparison-v1"
EPOCH_NS = 1_735_732_800_000_000_000
PAGE_SIZE = 100
WARMUPS = 4
SAMPLES = 20
SOURCE = "198.51.100.5"


def phase38_capture_row(number):
    """A deterministic, entirely synthetic endpoint and payload."""
    source = f"198.51.100.{number % 32 + 1}"
    destination = f"192.0.2.{number % 11 + 1}"
    evidence = json.dumps({
        "flow_number": number, "flow_identifier": f"query-fixture-{number}",
        "source_ip": source, "destination_ip": destination,
        "source_port": 40000 + number % 20000, "destination_port": 443,
        "protocol": 6, "flow_duration": 15_000 + number % 800,
        "total_forward_packets": number % 97 + 3, "total_backward_packets": number % 13 + 1,
        "total_length_forward": 5214 + number % 412,
        "total_length_backward": 834 + number % 267,
        "predicted_class": "BENIGN", "is_anomaly": False, "decision_label": "No alert",
    }, separators=(",", ":"))
    return source, destination, evidence


def build_base(path, rows):
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript("""
            CREATE TABLE flows (
                flow_number INTEGER PRIMARY KEY, signals INTEGER NOT NULL, source_event TEXT,
                target_event TEXT, search_text TEXT NOT NULL, evidence TEXT NOT NULL
            );
            CREATE TABLE replay_members (
                flow_number INTEGER PRIMARY KEY, window_index INTEGER NOT NULL, observed_ns INTEGER NOT NULL
            );
            CREATE INDEX replay_member_order ON replay_members(window_index, observed_ns, flow_number);
        """)
        for first in range(1, rows + 1, 10_000):
            stop = min(rows + 1, first + 10_000)
            batch = []
            for number in range(first, stop):
                source, destination, evidence = phase38_capture_row(number)
                batch.append((number, number % 2, None, None, f"{source}\n{destination}", evidence))
            db.executemany("INSERT INTO flows VALUES (?, ?, ?, ?, ?, ?)", batch)
            db.executemany("INSERT INTO replay_members VALUES (?, ?, ?)", (
                (number, number // 600, EPOCH_NS + (number // 10) * 10**9)
                for number in range(first, stop)
            ))


def build_arrow(database, path):
    schema = pa.schema([
        ("flow_number", pa.int64()), ("observed_ns", pa.int64()),
        ("source_ip", pa.string()), ("destination_ip", pa.string()), ("evidence", pa.string()),
    ])
    with closing(sqlite3.connect(database)) as db, pq.ParquetWriter(path, schema, compression="zstd") as writer:
        cursor = db.execute(f"""
            SELECT d.flow_number, d.observed_ns, d.source_ip, d.destination_ip, flows.evidence
            FROM ({flow_dimensions(db)}) AS d JOIN flows USING(flow_number)
            ORDER BY d.flow_number
        """)
        while rows := cursor.fetchmany(32_768):
            batch = pa.table(dict(zip(schema.names, zip(*rows), strict=True)), schema=schema)
            writer.write_table(batch)


def sqlite_reads(path, indexed, start, stop, after):
    db = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
    dimensions = FLOW_DIMENSIONS if indexed else f"({flow_dimensions(db)})"
    predicate = "source_ip=? AND untimed=0 AND observed_ns>=? AND observed_ns<?"

    def range_page():
        where = (SOURCE, start, stop)
        count = db.execute(f"SELECT COUNT(*) FROM {dimensions} WHERE {predicate}", where).fetchone()[0]
        page = db.execute(f"""
            SELECT flows.evidence FROM {dimensions} AS d JOIN flows USING(flow_number)
            WHERE {predicate} ORDER BY d.observed_ns, d.flow_number LIMIT ?
        """, (*where, PAGE_SIZE)).fetchall()
        return count, [body for (body,) in page]

    def deep_page():
        if indexed:
            count = db.execute(f"SELECT flow_count FROM {QUERY_STATS}").fetchone()[0]
            page = db.execute(
                "SELECT evidence FROM flows WHERE flow_number>? ORDER BY flow_number LIMIT ?", (after, PAGE_SIZE),
            )
        else:
            count = db.execute("SELECT COUNT(*) FROM flows").fetchone()[0]
            page = db.execute("SELECT evidence FROM flows ORDER BY flow_number LIMIT ? OFFSET ?", (PAGE_SIZE, after))
        return count, [body for (body,) in page]

    return db, {"source_time": range_page, "deep_page": deep_page}


def arrow_reads(path, start, stop, after):
    dataset = ds.dataset(path, format="parquet")
    source_time = ((ds.field("source_ip") == SOURCE) & (ds.field("observed_ns") >= start)
                   & (ds.field("observed_ns") < stop))

    def read(predicate, population):
        count = dataset.count_rows(filter=population)
        page = dataset.head(PAGE_SIZE, columns=["evidence"], filter=predicate, use_threads=False)
        return count, page.column("evidence").to_pylist()

    return {
        "source_time": lambda: read(source_time, source_time),
        "deep_page": lambda: read(ds.field("flow_number") > after, None),
    }


def measure(workloads):
    results = {}
    for name, query in workloads.items():
        samples = []
        for repeat in range(WARMUPS + SAMPLES):
            start = perf_counter()
            count, payloads = query()
            elapsed = (perf_counter() - start) * 1000
            if repeat >= WARMUPS:
                samples.append(elapsed)
        assert len(payloads) == PAGE_SIZE
        digest = sha256("\n".join(payloads).encode("utf-8")).hexdigest()
        results[name] = {"matched_rows": count, "page_sha256": digest, **timings(samples)}
    return results


def run(output, sizes):
    output.mkdir(mode=0o700)
    records = {}
    for size in sizes:
        legacy = output / f"legacy-{size}.sqlite3"
        indexed = output / f"indexed-{size}.sqlite3"
        arrow = output / f"columnar-{size}.parquet"
        start = perf_counter()
        build_base(legacy, size)
        base_seconds = perf_counter() - start
        shutil.copyfile(legacy, indexed)
        start = perf_counter()
        migrate_query_index(indexed)
        migration_seconds = perf_counter() - start
        start = perf_counter()
        build_arrow(legacy, arrow)
        arrow_seconds = perf_counter() - start
        start_ns = EPOCH_NS + (size // 20) * 10**9
        stop_ns = start_ns + (size // 50) * 10**9
        after = size * 8 // 10
        base_db, base_workloads = sqlite_reads(legacy, False, start_ns, stop_ns, after)
        index_db, index_workloads = sqlite_reads(indexed, True, start_ns, stop_ns, after)
        with closing(base_db), closing(index_db):
            paths = {
                "sqlite_legacy": {"file_bytes": legacy.stat().st_size, "queries": measure(base_workloads)},
                "sqlite_indexed": {"file_bytes": indexed.stat().st_size, "queries": measure(index_workloads)},
                "parquet_arrow": {"file_bytes": arrow.stat().st_size,
                                  "queries": measure(arrow_reads(arrow, start_ns, stop_ns, after))},
            }
        for query in base_workloads:
            assert len({(entry["queries"][query]["matched_rows"], entry["queries"][query]["page_sha256"])
                        for entry in paths.values()}) == 1, f"Evidence differs for {size} rows in {query}"
        records[str(size)] = {
            "sqlite_write_seconds": round(base_seconds, 3),
            "sqlite_index_seconds": round(migration_seconds, 3),
            "parquet_projection_seconds": round(arrow_seconds, 3),
            "source_time_scope": {"source_ip": SOURCE, "start_ns": start_ns, "end_ns": stop_ns},
            "deep_page_after": after,
            "layouts": paths,
        }
        print(f"Compared three layouts for {size:,} rows with equal counts and page payloads.", flush=True)
    report = {
        "schema": SCHEMA,
        "script_sha256": sha256(Path(__file__).read_bytes()).hexdigest(),
        "environment": {"architecture": platform.machine(), "os": platform.platform(),
                        "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
                        "pyarrow": pa.__version__},
        "page_size": PAGE_SIZE, "warmup_per_query": WARMUPS, "samples_per_query": SAMPLES, "workloads": records,
    }
    (output / "comparison.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=lambda value: Path(value).resolve())
    parser.add_argument("--rows", type=int, nargs="+", default=[100_000, 1_000_000],
                        choices=[100_000, 1_000_000])
    args = parser.parse_args()
    run(args.output, args.rows)
