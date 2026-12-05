"""Read-side SQLite cancellation and bounded private evidence caches."""

import sqlite3
from collections import OrderedDict
from contextlib import closing, contextmanager
from pathlib import Path
from threading import Lock
from time import monotonic


class EvidenceReadCancelled(Exception):
    """The caller disconnected before its evidence query completed."""


def check_read(cancelled):
    if cancelled is not None and cancelled():
        raise EvidenceReadCancelled


@contextmanager
def open_evidence(path, cancelled=None):
    check_read(cancelled)
    with closing(sqlite3.connect(f"{Path(path).resolve().as_uri()}?mode=ro", uri=True)) as db:
        if cancelled is not None:
            db.set_progress_handler(cancelled, 1000)
        try:
            yield db
            check_read(cancelled)
        except sqlite3.OperationalError as exc:
            if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_INTERRUPT:
                check_read(cancelled)
            raise


class EvidenceCache:
    """Cache immutable values under caller-supplied, authorized snapshot keys."""

    def __init__(self, *, capacity, lifetime=60):
        self._items = OrderedDict()
        self._lock = Lock()
        self._capacity = capacity
        self._lifetime = lifetime

    def read(self, key, load):
        with self._lock:
            item = self._items.pop(key, None)
            if item is not None and item[0] > monotonic():
                self._items[key] = item
                return item[1]
        value = load()
        with self._lock:
            self._items[key] = (monotonic() + self._lifetime, value)
            self._items.move_to_end(key)
            if len(self._items) > self._capacity:
                self._items.popitem(last=False)
        return value
