"""Redacted incident exports for an operator-managed local SIEM collector.

Schema 1 emits one JSON line per incident with an opaque event ID, kind,
member-flow count, recognized signal counts, and optional UTC minute. The
collector reads completed ``netra-*.ndjson`` files from an append-only outbox.
"""

from contextlib import closing, suppress
from dataclasses import dataclass
from datetime import datetime, timezone
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile
import time

from .analysis_job_store import _sync_directory


_SCHEMA_VERSION = 1
_EVENT_TYPE = "netra.incident"
OCSF_PROFILE = "ocsf-1.4.0-netraids-v1"
LEGACY_PROFILE = "netra-v1"
_KINDS = frozenset({"behavioral", "model_window", "single_flow"})
_FINDING_TITLES = {
    "behavioral": "NetraIDS behavioral detection",
    "model_window": "NetraIDS endpoint activity detection",
    "single_flow": "NetraIDS flow detection",
}
_SIGNALS = ("known", "binary", "anomaly", "source", "multiport", "target", "primary")
_HEX_SHA256 = re.compile(r"[a-fA-F0-9]{64}")
_MAX_ATTEMPTS = 3
_TRANSIENT_ERRORS = {errno.EAGAIN, errno.EBUSY, errno.EINTR, errno.ETIMEDOUT}
_READ_CHUNK_SIZE = 128 * 1024


class SiemExportError(Exception):
    """An expected export failure safe to report to an analysis owner."""

    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


@dataclass(frozen=True)
class SiemExport:
    export_id: str
    record_count: int
    content: bytes
    untimed_count: int = 0


def _digest_bytes(value):
    if not isinstance(value, str) or not _HEX_SHA256.fullmatch(value):
        raise SiemExportError(409, "Analysis fingerprints are unavailable for SIEM export.")
    return bytes.fromhex(value)


def _utc_minute(value):
    if isinstance(value, str) and len(value) <= 64:
        try:
            iso_time = value[:-1] + "+00:00" if value.endswith("Z") else value
            timestamp = datetime.fromisoformat(iso_time)
            if timestamp.tzinfo is not None:
                minute = timestamp.astimezone(timezone.utc).replace(second=0, microsecond=0)
                return minute.isoformat(timespec="seconds").replace("+00:00", "Z")
        except (OverflowError, ValueError):
            pass
    return None


def _record(namespace, sequence, body):
    try:
        incident = json.loads(body)
    except (TypeError, ValueError) as exc:
        raise SiemExportError(409, "The saved incident evidence is invalid.") from exc
    if not isinstance(incident, dict):
        raise SiemExportError(409, "The saved incident evidence is invalid.")
    kind, flow_count = incident.get("kind"), incident.get("flow_count")
    if not isinstance(kind, str) or kind not in _KINDS or type(flow_count) is not int or flow_count <= 0:
        raise SiemExportError(409, "The saved incident kind or flow count is unavailable for SIEM export.")
    raw_signals = incident.get("signals")
    signals = {}
    if isinstance(raw_signals, dict):
        for key in _SIGNALS:
            count = raw_signals.get(key)
            if type(count) is int and 0 < count <= flow_count:
                signals[key] = count

    event_id = hashlib.sha256(namespace + str(sequence).encode("ascii")).hexdigest()
    record = {
        "schema_version": _SCHEMA_VERSION,
        "event_type": _EVENT_TYPE,
        "event_id": event_id,
        "kind": kind,
        "flow_count": flow_count,
        "signals": signals,
    }
    minute = _utc_minute(incident.get("window_start")) or _utc_minute(incident.get("first_seen"))
    if minute is not None:
        record["window_start"] = minute
    return record


def _detection_finding(record):
    minute = record["window_start"]
    return {
        "category_uid": 2, "class_uid": 2004, "activity_id": 1, "type_uid": 200401,
        "severity_id": 0,
        "time": int(datetime.fromisoformat(minute[:-1] + "+00:00").timestamp()) * 1000,
        "metadata": {"version": "1.4.0", "product": {"name": "NetraIDS", "vendor_name": "NetraIDS"}},
        "finding_info": {"uid": record["event_id"], "title": _FINDING_TITLES[record["kind"]]},
        "unmapped": {"netraids": {
            "profile": OCSF_PROFILE, "kind": record["kind"], "flow_count": record["flow_count"],
            "signals": record["signals"],
        }},
    }


def build_siem_export(path, *, capture_sha256, policy_sha256, profile=LEGACY_PROFILE):
    """Build deterministic JSON Lines from immutable summaries in analysis order."""
    namespace = b"netra-siem-incident-v1\x00" + _digest_bytes(capture_sha256) + _digest_bytes(policy_sha256)
    path = Path(path).resolve()
    content = bytearray()
    record_count = 0
    untimed_count = 0
    if profile not in (LEGACY_PROFILE, OCSF_PROFILE):
        raise SiemExportError(422, "Unknown SIEM export profile.")
    try:
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as db, db:
            db.execute("BEGIN")
            exists = db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'incidents'").fetchone()
            if exists is None:
                raise SiemExportError(409, "Analyze this capture again to generate exportable incidents.")
            for sequence, body in db.execute("SELECT sequence, summary FROM incidents ORDER BY sequence"):
                record = _record(namespace, sequence, body)
                if profile == OCSF_PROFILE:
                    if "window_start" not in record:
                        untimed_count += 1
                        continue
                    record = _detection_finding(record)
                content.extend((json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8"))
                record_count += 1
    except sqlite3.Error as exc:
        if not path.is_file():
            raise SiemExportError(404, "Analysis evidence is unavailable.") from exc
        raise SiemExportError(409, "The saved incident evidence could not be read for SIEM export.") from exc
    return SiemExport(hashlib.sha256(content).hexdigest(), record_count, bytes(content), untimed_count)


def _check_duplicate(target, export):
    conflict = "The SIEM export filename already holds different evidence."
    original = target.lstat()
    if not stat.S_ISREG(original.st_mode) or original.st_size != len(export.content):
        raise SiemExportError(409, conflict)

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(target, flags), "rb") as source:
        opened = os.fstat(source.fileno())
        if (opened.st_dev, opened.st_ino) != (original.st_dev, original.st_ino):
            raise SiemExportError(409, conflict)
        digest = hashlib.sha256()
        length = 0
        for chunk in iter(lambda: source.read(_READ_CHUNK_SIZE), b""):
            length += len(chunk)
            if length > len(export.content):
                raise SiemExportError(409, conflict)
            digest.update(chunk)
        if length != len(export.content) or digest.hexdigest() != export.export_id:
            raise SiemExportError(409, conflict)


def _publish_once(root, target, export):
    try:
        _check_duplicate(target, export)
    except FileNotFoundError:
        pass
    else:
        return "duplicate"

    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="wb", dir=root, prefix=".netra-export-", suffix=".tmp", delete=False) as staged:
            temporary = Path(staged.name)
            staged.write(export.content)
            staged.flush()
            os.fsync(staged.fileno())
        try:
            os.link(temporary, target)
        except FileExistsError:
            try:
                _check_duplicate(target, export)
            except FileNotFoundError as exc:
                raise OSError(errno.EAGAIN, "SIEM export changed during publication.") from exc
            return "duplicate"
        return "published"
    finally:
        if temporary is not None:
            with suppress(OSError):
                temporary.unlink()


def publish_siem_export(root, export):
    """Publish to a local outbox without replacing an existing receipt file."""
    if (
        hashlib.sha256(export.content).hexdigest() != export.export_id
        or export.content.count(b"\n") != export.record_count
        or (export.content and not export.content.endswith(b"\n"))
    ):
        raise SiemExportError(409, "The SIEM export failed its integrity check.")
    receipt = {"export_id": export.export_id, "record_count": export.record_count}
    if export.record_count == 0:
        return {**receipt, "status": "empty"}
    if not root:
        raise SiemExportError(503, "The SIEM outbox is unavailable.")
    try:
        root = Path(root).resolve(strict=True)
        if not root.is_dir():
            raise NotADirectoryError
    except (OSError, RuntimeError) as exc:
        raise SiemExportError(503, "The SIEM outbox is unavailable.") from exc

    filename = f"netra-{export.export_id}.ndjson"
    target = root / filename
    for attempt in range(_MAX_ATTEMPTS):
        try:
            status = _publish_once(root, target, export)
            if os.name == "posix":
                _sync_directory(root)
            return {**receipt, "status": status, "filename": filename}
        except OSError as exc:
            if exc.errno not in _TRANSIENT_ERRORS or attempt + 1 == _MAX_ATTEMPTS:
                raise SiemExportError(503, "The SIEM export could not be published. Try again.") from exc
            time.sleep(0.05 * (2 ** attempt))
