"""Additive SQLite indexes for typed evidence queries."""

import argparse
import sqlite3
from contextlib import closing
from pathlib import Path


FLOW_DIMENSIONS = "flow_query_dimensions_v1"
QUERY_STATS = "flow_query_stats_v1"
WINDOW_INCIDENTS = "replay_incidents_v1"


def has_table(db, name):
    return db.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?", (name,)).fetchone() is not None


def flow_dimensions(db):
    """Legacy projection with the same semantics as the materialized table."""
    replay = has_table(db, "replay_members")
    observed = "replay_members.observed_ns" if replay else "NULL"
    source = "flows LEFT JOIN replay_members USING (flow_number)" if replay else "flows"
    return f"""
        SELECT flows.flow_number, ({observed} IS NULL) AS untimed,
               COALESCE({observed}, 0) AS observed_ns,
               lower(trim(CAST(json_extract(flows.evidence, '$.source_ip') AS TEXT))) AS source_ip,
               lower(trim(CAST(json_extract(flows.evidence, '$.destination_ip') AS TEXT))) AS destination_ip
        FROM {source}
    """


def create_query_index(db, checkpoint=None):
    """Build in the caller's transaction, with a single versioned publication."""
    if not db.in_transaction:
        raise ValueError("Evidence index creation requires a write transaction.")
    if has_table(db, FLOW_DIMENSIONS):
        return False
    db.execute(f"""
        CREATE TABLE {FLOW_DIMENSIONS} (
            flow_number INTEGER PRIMARY KEY REFERENCES flows(flow_number),
            untimed INTEGER NOT NULL,
            observed_ns INTEGER NOT NULL,
            source_ip TEXT,
            destination_ip TEXT
        )
    """)
    count = db.execute(f"INSERT INTO {FLOW_DIMENSIONS} {flow_dimensions(db)}").rowcount
    replay = has_table(db, "replay_members")
    timed = db.execute("SELECT COUNT(*) FROM replay_members").fetchone()[0] if replay else 0
    db.execute(f"CREATE TABLE {QUERY_STATS} (flow_count INTEGER NOT NULL, untimed_flow_count INTEGER NOT NULL)")
    db.execute(f"INSERT INTO {QUERY_STATS} VALUES (?, ?)", (count, count - timed))
    for suffix, fields in (
        ("time", "untimed, observed_ns"),
        ("source_time", "source_ip, untimed, observed_ns"),
        ("destination_time", "destination_ip, untimed, observed_ns"),
    ):
        if checkpoint is not None:
            checkpoint("indexing_replay")
        db.execute(f"CREATE INDEX evidence_{suffix}_v1 ON {FLOW_DIMENSIONS} ({fields})")
    if replay and has_table(db, "incident_flows"):
        db.execute(f"""
            CREATE TABLE {WINDOW_INCIDENTS} (
                window_index INTEGER NOT NULL REFERENCES replay_windows(window_index),
                sequence INTEGER NOT NULL,
                incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
                PRIMARY KEY (window_index, sequence)
            ) WITHOUT ROWID
        """)
        db.execute(f"""
            INSERT INTO {WINDOW_INCIDENTS}
            SELECT DISTINCT replay_members.window_index, incidents.sequence, incidents.incident_id
            FROM replay_members JOIN incident_flows USING (flow_number) JOIN incidents USING (incident_id)
        """)
    return True


def migrate_query_index(path):
    """Index an existing evidence database in place, preserving its original tables."""
    with closing(sqlite3.connect(f"{Path(path).resolve().as_uri()}?mode=rw", uri=True)) as db, db:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("BEGIN IMMEDIATE")
        return create_query_index(db)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path, help="Evidence SQLite file from a stopped deployment")
    changed = migrate_query_index(parser.parse_args().database)
    print("Evidence index built." if changed else "Evidence index already present.")
