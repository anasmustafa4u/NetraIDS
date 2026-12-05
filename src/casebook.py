"""Store shared investigations, review history, and case-specific permissions."""

from contextlib import closing, contextmanager
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import sqlite3
import time
from uuid import uuid4


_INVITE_SECONDS = 3600
_CASE_ACCESS = """
    SELECT c.*, m.role, m.id AS actor_id, m.label AS actor_label
    FROM cases AS c
    JOIN case_members AS m ON m.case_id = c.id
    WHERE m.actor = ?
"""
_SCHEMA = """
    CREATE TABLE IF NOT EXISTS cases (
        id TEXT PRIMARY KEY,
        job_id TEXT NOT NULL,
        owner_id TEXT NOT NULL,
        title TEXT NOT NULL,
        explanation TEXT NOT NULL,
        decision TEXT NOT NULL,
        pins TEXT NOT NULL,
        revision INTEGER NOT NULL,
        updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS case_members (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(id),
        actor TEXT NOT NULL,
        label TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('owner', 'reviewer')),
        UNIQUE (case_id, actor)
    );
    CREATE INDEX IF NOT EXISTS case_member_actor ON case_members(actor);
    CREATE TABLE IF NOT EXISTS case_invitations (
        digest TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(id),
        label TEXT NOT NULL,
        expires_at REAL NOT NULL
    );
    CREATE TABLE IF NOT EXISTS case_revisions (
        case_id TEXT NOT NULL REFERENCES cases(id),
        revision INTEGER NOT NULL,
        title TEXT NOT NULL,
        explanation TEXT NOT NULL,
        decision TEXT NOT NULL,
        pins TEXT NOT NULL,
        actor TEXT NOT NULL,
        actor_id TEXT NOT NULL,
        reason TEXT NOT NULL,
        changed_at TEXT NOT NULL,
        PRIMARY KEY (case_id, revision)
    );
"""


class CasebookError(Exception):
    """A case request failure safe to return to its caller."""

    def __init__(self, status_code, detail):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def _utc(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat()


def _encode_pins(pins):
    return json.dumps(
        {kind: sorted(set(pins[kind])) for kind in ("flows", "incidents", "windows")},
        separators=(",", ":"),
    )


def _public_case(row):
    return {
        **{key: row[key] for key in ("id", "job_id", "role", "title", "explanation", "decision", "revision", "updated_at")},
        "pins": json.loads(row["pins"]),
    }


class Casebook:
    """Authorize every case operation by its authenticated session membership."""

    def __init__(self, path: Path, *, clock=time.time):
        self.path = Path(path)
        self.clock = clock
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            if os.name == "posix":
                os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
        with closing(sqlite3.connect(self.path)) as db:
            db.executescript(_SCHEMA)

    @contextmanager
    def _transaction(self, *, write=False):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys = ON")
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db

    @staticmethod
    def _access(db, actor, case_id):
        row = db.execute(_CASE_ACCESS + " AND c.id = ?", (actor, case_id)).fetchone()
        if row is None:
            raise CasebookError(404, "Investigation case not found.")
        return row

    @staticmethod
    def _require_owner(case):
        if case["role"] != "owner":
            raise CasebookError(403, "Only the case owner can manage reviewer access.")

    @staticmethod
    def _append_revision(db, case, reason):
        db.execute("""
            INSERT INTO case_revisions
                (case_id, revision, title, explanation, decision, pins, actor, actor_id, reason, changed_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            case["id"], case["revision"], case["title"], case["explanation"], case["decision"],
            case["pins"], case["actor_label"], case["actor_id"], reason, case["updated_at"],
        ))

    def list_cases(self, actor):
        with self._transaction() as db:
            rows = db.execute(_CASE_ACCESS + " ORDER BY c.updated_at DESC, c.id", (actor,))
            return [_public_case(row) for row in rows]

    def create(self, actor, job_id, title, explanation, decision, pins, reason):
        case_id = str(uuid4())
        with self._transaction(write=True) as db:
            db.execute("""
                INSERT INTO cases (id, job_id, owner_id, title, explanation, decision, pins, revision, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)
            """, (case_id, job_id, actor, title, explanation, decision, _encode_pins(pins), _utc(self.clock())))
            db.execute("""
                INSERT INTO case_members (id, case_id, actor, label, role)
                VALUES (?, ?, ?, 'Case owner', 'owner')
            """, (str(uuid4()), case_id, actor))
            row = self._access(db, actor, case_id)
            self._append_revision(db, row, reason)
            return _public_case(row)

    def get(self, actor, case_id):
        with self._transaction() as db:
            return _public_case(self._access(db, actor, case_id))

    def evidence_scope(self, actor, case_id):
        """Return the authorized case and the internal owner of its source job."""
        with self._transaction() as db:
            row = self._access(db, actor, case_id)
            return _public_case(row), row["owner_id"]

    def export_revision(self, actor, case_id, revision, *, current_only=False):
        """Read the owner's immutable revision without selecting analyst prose."""
        with self._transaction() as db:
            case = self._access(db, actor, case_id)
            if case["role"] != "owner":
                raise CasebookError(403, "Only the case owner can export an evidence package.")
            if current_only and case["revision"] != revision:
                raise CasebookError(409, "The comparison case changed. Review its current revision.")
            row = db.execute("""
                SELECT revision, decision, pins, changed_at
                FROM case_revisions WHERE case_id = ? AND revision = ?
            """, (case_id, revision)).fetchone()
            if row is None:
                raise CasebookError(404, "Investigation case revision not found.")
            return {**dict(row), "id": case_id, "job_id": case["job_id"], "pins": json.loads(row["pins"])}

    def update(self, actor, case_id, expected_revision, title, explanation, decision, pins, reason):
        with self._transaction(write=True) as db:
            current = self._access(db, actor, case_id)
            if current["revision"] != expected_revision:
                raise CasebookError(409, {
                    "message": "This case changed after you opened it. Review the current revision before saving.",
                    "current": _public_case(current),
                })
            encoded = _encode_pins(pins)
            if current["role"] != "owner" and encoded != current["pins"]:
                raise CasebookError(403, "Only the case owner can change pinned evidence.")
            db.execute("""
                UPDATE cases
                SET title = ?, explanation = ?, decision = ?, pins = ?, revision = revision + 1, updated_at = ?
                WHERE id = ?
            """, (title, explanation, decision, encoded, _utc(self.clock()), case_id))
            row = self._access(db, actor, case_id)
            self._append_revision(db, row, reason)
            return _public_case(row)

    def history(self, actor, case_id):
        with self._transaction() as db:
            self._access(db, actor, case_id)
            rows = db.execute("""
                SELECT revision, title, explanation, decision, pins, actor, actor_id, reason, changed_at
                FROM case_revisions WHERE case_id = ? ORDER BY revision DESC
            """, (case_id,))
            return [{**dict(row), "pins": json.loads(row["pins"])} for row in rows]

    def invite(self, actor, case_id, label):
        with self._transaction(write=True) as db:
            self._require_owner(self._access(db, actor, case_id))
            now = self.clock()
            token = secrets.token_urlsafe(32)
            expires_at = now + _INVITE_SECONDS
            db.execute("DELETE FROM case_invitations WHERE expires_at <= ?", (now,))
            db.execute("""
                INSERT INTO case_invitations (digest, case_id, label, expires_at)
                VALUES (?, ?, ?, ?)
            """, (sha256(token.encode()).hexdigest(), case_id, label, expires_at))
            return {"token": token, "expires_at": _utc(expires_at)}

    def accept(self, actor, token):
        digest = sha256(token.encode()).hexdigest()
        with self._transaction(write=True) as db:
            invitation = db.execute("""
                SELECT case_id, label FROM case_invitations WHERE digest = ? AND expires_at > ?
            """, (digest, self.clock())).fetchone()
            if invitation is None:
                raise CasebookError(404, "Reviewer invitation not found or expired.")
            case_id = invitation["case_id"]
            added = db.execute("""
                INSERT INTO case_members (id, case_id, actor, label, role)
                VALUES (?, ?, ?, ?, 'reviewer') ON CONFLICT (case_id, actor) DO NOTHING
            """, (str(uuid4()), case_id, actor, invitation["label"]))
            if added.rowcount == 0:
                raise CasebookError(409, "This session already has access to the investigation case.")
            db.execute("DELETE FROM case_invitations WHERE digest = ?", (digest,))
            return _public_case(self._access(db, actor, case_id))

    def members(self, actor, case_id):
        with self._transaction() as db:
            self._access(db, actor, case_id)
            rows = db.execute("""
                SELECT id, label, role FROM case_members WHERE case_id = ? ORDER BY role, label, id
            """, (case_id,))
            return [dict(row) for row in rows]

    def revoke(self, actor, case_id, member_id):
        with self._transaction(write=True) as db:
            self._require_owner(self._access(db, actor, case_id))
            row = db.execute(
                "SELECT role FROM case_members WHERE case_id = ? AND id = ?", (case_id, member_id),
            ).fetchone()
            if row is None:
                raise CasebookError(404, "Case member not found.")
            if row["role"] == "owner":
                raise CasebookError(409, "The case owner's access cannot be removed.")
            db.execute("DELETE FROM case_members WHERE case_id = ? AND id = ?", (case_id, member_id))
