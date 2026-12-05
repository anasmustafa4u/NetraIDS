"""Persist delivery attempts for the configured redacted OCSF destination."""

from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
from hashlib import sha256
import os
from pathlib import Path
import sqlite3
from threading import Lock
from time import perf_counter
from urllib.parse import urlsplit

import requests

from .siem_export import OCSF_PROFILE, SiemExportError


DELIVERY_OUTCOMES = ("delivered", "unavailable", "rejected")


class SiemDelivery:
    def __init__(self, path, url, token=None):
        endpoint = urlsplit(url)
        if endpoint.scheme not in ("http", "https") or not endpoint.hostname or endpoint.username or endpoint.fragment:
            raise ValueError("Configure a collector HTTP or HTTPS URL without user credentials or a fragment.")
        self.path = Path(path)
        self.url = url
        self.token = token
        self.destination = sha256(url.encode()).hexdigest()
        self._lock = Lock()
        self._in_flight = set()
        self._outcomes = Counter()
        self._seconds = 0.0

    def _connect(self):
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        os.close(fd)
        return closing(sqlite3.connect(self.path))

    @staticmethod
    def _create_table(db):
        db.execute("""
            CREATE TABLE IF NOT EXISTS deliveries (
                destination TEXT NOT NULL,
                export_id TEXT NOT NULL,
                state TEXT NOT NULL,
                attempts INTEGER NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (destination, export_id)
            )
        """)

    def _read(self, db, export_id):
        row = db.execute(
            "SELECT state, attempts, updated_at FROM deliveries WHERE destination = ? AND export_id = ?",
            (self.destination, export_id),
        ).fetchone()
        return {"state": row[0], "attempts": row[1], "updated_at": row[2]} if row else {
            "state": "not_sent", "attempts": 0, "updated_at": None,
        }

    def _write(self, db, export_id, state, attempts):
        updated_at = datetime.now(timezone.utc).isoformat()
        db.execute("""
            INSERT INTO deliveries VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(destination, export_id) DO UPDATE SET
                state = excluded.state, attempts = excluded.attempts, updated_at = excluded.updated_at
        """, (self.destination, export_id, state, attempts, updated_at))
        return {"state": state, "attempts": attempts, "updated_at": updated_at}

    def status(self, export_id):
        try:
            with self._lock, self._connect() as db, db:
                self._create_table(db)
                result = self._read(db, export_id)
                if export_id in self._in_flight:
                    result["state"] = "sending"
                return result
        except (OSError, sqlite3.Error) as exc:
            raise SiemExportError(503, "The SIEM delivery journal is unavailable.") from exc

    def _post(self, export):
        headers = {
            "Content-Type": "application/x-ndjson",
            "Idempotency-Key": export.export_id,
            "X-Netra-Export-Profile": OCSF_PROFILE,
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        try:
            with requests.Session() as client:
                with client.post(self.url, data=export.content, headers=headers,
                                 timeout=(2, 5), allow_redirects=False, stream=True) as response:
                    if 200 <= response.status_code < 300:
                        return "delivered"
                    if response.status_code < 500 and response.status_code not in (408, 429):
                        return "rejected"
        except requests.RequestException:
            pass
        return "unavailable"

    def deliver(self, export):
        if not export.record_count:
            return {"state": "empty", "attempts": 0, "updated_at": None}
        try:
            with self._lock, self._connect() as db, db:
                self._create_table(db)
                result = self._read(db, export.export_id)
                if result["state"] == "delivered":
                    return result
                if export.export_id in self._in_flight:
                    return {**result, "state": "sending"}
                attempts = result["attempts"] + 1
                self._write(db, export.export_id, "pending", attempts)
                db.commit()
                self._in_flight.add(export.export_id)

            started = perf_counter()
            try:
                outcome = self._post(export)
                with self._lock, self._connect() as db, db:
                    self._outcomes[outcome] += 1
                    self._seconds += perf_counter() - started
                    return self._write(db, export.export_id, outcome, attempts)
            finally:
                with self._lock:
                    self._in_flight.discard(export.export_id)
        except (OSError, sqlite3.Error) as exc:
            raise SiemExportError(503, "The SIEM delivery journal is unavailable.") from exc

    def metrics(self):
        with self._lock:
            return {**self._outcomes, "duration_seconds_sum": self._seconds}
