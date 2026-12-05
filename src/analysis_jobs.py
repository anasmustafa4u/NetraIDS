"""Bounded, owner-scoped execution for locally submitted capture analyses."""

from bisect import bisect_left
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import hmac
import logging
import os
from pathlib import Path
import re
import secrets
import shutil
import tempfile
from threading import Event, RLock, Thread
import time
from typing import Callable
from uuid import uuid4

from src.analysis_job_store import DurableAnalysisStore, _sync_directory, _sync_file
from src.evidence_revision_schema import MAX_RESULT_BYTES as MAX_REVISION_RESULT_BYTES, MAX_REVISION_SEGMENTS, utc_nanoseconds
from src.evidence_revisions import RevisionDataError, ingest_revision, segment_path

if os.name == "posix":
    import fcntl


LOGGER = logging.getLogger(__name__)
TERMINAL = {"completed", "failed", "canceled"}
ACTIVE = {"uploading", "queued", "running", "canceling"}
_EXPIRABLE = TERMINAL | {"interrupted"}
MIN_RETENTION_SECONDS = 60
_UPLOAD_PROGRESS_BYTES = 1024 * 1024
_UPLOAD_RETRY_MESSAGE = "Upload was interrupted. Select the same capture to restart the upload."
RESULT_SUFFIXES = {".csv", ".sqlite3"}
_WORKER_PREFIX = "worker-"
_WORKER_DIRECTORY = re.compile(r"worker-([0-9]+)-(locked\.)?[a-zA-Z0-9_-]+")
_STAGING_PREFIX = ".worker-starting-"
_QUEUE_DELAY_BOUNDS = (0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30, 60)


class JobError(Exception):
    """An expected job request or processing error safe to return to the client."""

    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


class _Canceled(Exception):
    pass


@dataclass
class _Job:
    id: str
    owner: str
    filename: str
    directory: Path
    created_at: float
    updated_at: float
    state: str = "uploading"
    stage: str = "uploading"
    result: dict | None = None
    error: str | None = None
    expires_at: float | None = None
    upload_complete: bool = False
    upload_bytes_received: int = 0
    retention_seconds: float | None = None
    deleted: bool = False
    canceled: Event = field(default_factory=Event)
    readers: int = 0
    feed_snapshots: set[str] = field(default_factory=set)
    feed_digest: str | None = None
    submission_id: str | None = None
    submission_source: str | None = None
    revision: dict | None = None
    revision_progress: dict | None = None
    revision_lease: str | None = None
    revision_segment_upload: Path | None = None

    @property
    def upload_path(self):
        return self.directory / "upload"


def _iso(timestamp):
    if timestamp is None:
        return None
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat()


def _scavenge_dead_workers(root):
    """Remove private artifacts left by interrupted POSIX worker processes."""
    if os.name != "posix":
        return
    for child in root.iterdir():
        match = _WORKER_DIRECTORY.fullmatch(child.name)
        if match is None or child.is_symlink() or not child.is_dir():
            continue
        pid = int(match[1])
        if pid <= 0:
            continue
        if match[2]:
            try:
                lock_fd = os.open(child, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            except OSError:
                continue
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                pass
            else:
                shutil.rmtree(child, ignore_errors=True)
            finally:
                os.close(lock_fd)
            continue

        # Older spools only had a PID marker.
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            shutil.rmtree(child, ignore_errors=True)
        except (PermissionError, OverflowError):
            continue


def _create_worker_spool(root):
    prefix = f"{_WORKER_PREFIX}{os.getpid()}-"
    if os.name != "posix":
        return Path(tempfile.mkdtemp(prefix=prefix, dir=root)), None

    # Publish the spool only once it is locked, so a concurrent startup cannot remove it.
    staging = Path(tempfile.mkdtemp(prefix=_STAGING_PREFIX, dir=root))
    directory = staging.with_name(f"{prefix}locked.{staging.name.removeprefix(_STAGING_PREFIX)}")
    lock_fd = None
    try:
        lock_fd = os.open(staging, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        staging.rename(directory)
    except BaseException:
        if lock_fd is not None:
            os.close(lock_fd)
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return directory, lock_fd


class AnalysisJobManager:
    """Own the queue, private spool, and result lifecycle of one API process."""

    def __init__(
        self,
        root: Path,
        processor: Callable,
        *,
        max_workers: int = 1,
        max_pending: int = 4,
        max_per_owner: int = 2,
        max_records: int = 12,
        max_upload_bytes: int = 128 * 1024 * 1024,
        max_result_bytes: int = 256 * 1024 * 1024,
        result_ttl: float = 3600,
        max_result_ttl: int = 86400,
        durable: bool = False,
        sweep_interval: float = 15,
        clock: Callable[[], float] = time.time,
    ):
        if min(
            max_workers, max_per_owner, max_records, max_upload_bytes, max_result_bytes,
            result_ttl, sweep_interval,
        ) <= 0:
            raise ValueError("Job limits and cleanup intervals must be positive.")
        if max_pending < 0:
            raise ValueError("Pending job capacity cannot be negative.")
        if max_result_ttl < MIN_RETENTION_SECONDS or (durable and result_ttl > max_result_ttl):
            raise ValueError("The retention ceiling must cover the default retention and minimum retention.")
        root = Path(root)
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        _scavenge_dead_workers(root)
        self._store = DurableAnalysisStore(root) if durable else None
        if self._store is None:
            self._directory, self._directory_fd = _create_worker_spool(root)
        else:
            self._directory, self._directory_fd = self._store.directory, None
        self._processor = processor
        self._max_workers = max_workers
        self._capacity = max_workers + max_pending
        self._max_per_owner = max_per_owner
        self._max_records = max_records
        self.max_upload_bytes = max_upload_bytes
        self._max_result_bytes = max_result_bytes
        self._result_ttl = result_ttl
        self._max_result_ttl = max_result_ttl
        self._clock = clock
        self._secret = self._store.secret if self._store else secrets.token_bytes(32)
        self._lock = RLock()
        self._jobs: dict[str, _Job] = {}
        self._pending: dict[str, _Job] = {}
        self._running = 0
        self._outcomes = Counter()
        self._duration_seconds_count = 0
        self._duration_seconds_sum = 0.0
        self._queue_delay = [0] * (len(_QUEUE_DELAY_BOUNDS) + 1)
        self._queue_delay_sum = 0.0
        self._closed = False
        self._shutdown_complete = False
        self._storage_failed = False
        self._stop_sweeper = Event()
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="capture-analysis")
        self._sweeper = Thread(target=self._sweep_loop, args=(sweep_interval,), daemon=True)
        if self._store is not None:
            try:
                with self._lock:
                    self._restore_jobs()
                    self._schedule()
            except BaseException:
                self._executor.shutdown(wait=True, cancel_futures=True)
                self._store.close()
                raise
        self._sweeper.start()

    def _check_open(self):
        if self._closed or self._storage_failed:
            raise JobError(503, "Analysis jobs are currently unavailable.")

    def _persist(self, job):
        if self._store is None:
            return
        record = {
            key: getattr(job, key)
            for key in (
                "owner", "filename", "created_at", "updated_at", "state", "stage", "result",
                "error", "expires_at", "upload_complete", "upload_bytes_received", "retention_seconds",
                "deleted", "feed_digest", "submission_id", "submission_source",
            )
        }
        record["feed_snapshots"] = sorted(job.feed_snapshots)
        if job.revision is not None:
            record.update(revision=job.revision, revision_progress=job.revision_progress, revision_lease=job.revision_lease)
        try:
            self._store.save(job.directory, record)
        except OSError as exc:
            self._storage_failed = True
            raise JobError(503, "Analysis storage is currently unavailable.") from exc

    def _update(self, job, **changes):
        if self._store is not None:
            self._persist(replace(job, **changes))
        for key, value in changes.items():
            setattr(job, key, value)

    def _purge_durable(self, job, *, keep=()):
        # A saved manifest can be recovered even if cleanup needs another startup.
        try:
            self._store.purge(job.directory, keep=keep)
        except OSError:
            LOGGER.warning("Could not clean private durable analysis artifacts")
            return False
        return True

    def _restore_jobs(self):
        for directory, record in self._store.load_records():
            record["feed_snapshots"] = set(record["feed_snapshots"])
            job = _Job(id=directory.name, directory=directory, **record)
            if job.state not in ACTIVE | _EXPIRABLE:
                raise RuntimeError("A durable analysis record has an invalid state.")
            self._jobs[job.id] = job
            if (not job.deleted and job.state == "completed" and job.retention_seconds is not None
                    and job.retention_seconds > self._max_result_ttl):
                self._update(job, retention_seconds=self._max_result_ttl,
                             expires_at=job.updated_at + self._max_result_ttl)
        self._reap()

        for job in sorted(self._jobs.values(), key=lambda record: (record.created_at, record.id)):
            if job.deleted or (job.expires_at is not None and job.expires_at <= self._clock()):
                continue
            committed = self._store.committed_path(job.directory)
            if job.state == "completed":
                outputs = [job.directory / f"{job.id}{suffix}" for suffix in RESULT_SUFFIXES]
                if isinstance(job.result, dict) and all(path.is_file() for path in outputs):
                    self._purge_durable(job, keep=(path.name for path in outputs))
                    continue
                self._set_state(job, "failed", result=None, error="The saved analysis evidence is incomplete.")
            elif job.state == "canceling":
                self._set_state(job, "canceled")
            elif job.revision is not None and job.state in {"uploading", "queued", "running"}:
                self._recover_revision(job)
                continue
            elif job.state in {"uploading", "queued", "running"} and committed.is_file():
                size = committed.stat().st_size
                if 0 < size <= self.max_upload_bytes and self._purge_durable(job, keep=(committed.name,)):
                    self._set_state(job, "queued", "recovering", upload_complete=True, upload_bytes_received=size)
                    self._pending[job.id] = job
                    continue
                self._set_state(job, "failed", error="The committed capture could not be recovered.")
            elif job.state == "uploading" and job.submission_id is not None:
                self._set_state(job, "interrupted", "upload_interrupted", error=_UPLOAD_RETRY_MESSAGE)
            elif job.state in ACTIVE:
                self._set_state(job, "failed", error="The capture upload was incomplete. Submit the capture again.")
            self._purge_durable(job)

    def _recover_revision(self, job):
        files = {path.name for path in self._received_segments(job).values()}
        if job.upload_complete:
            files.update(f"{job.id}{suffix}" for suffix in RESULT_SUFFIXES)
            files.add(f"{job.id}.sqlite3-journal")
        if not self._purge_durable(job, keep=files):
            self._set_state(job, "failed", error="The staged revision could not be recovered.", revision_lease=None)
            return
        if job.upload_complete and len(self._received_segments(job)) < len(job.revision["segments"]):
            self._set_state(job, "failed", error="A committed revision segment is missing.", revision_lease=None)
            self._purge_durable(job)
            return
        if job.upload_complete:
            self._set_state(job, "queued", "recovering_revision", revision_lease=None)
            self._pending[job.id] = job
        else:
            self._update(job, upload_bytes_received=sum(path.stat().st_size for path in self._received_segments(job).values()))

    def _sign(self, nonce: str) -> str:
        return hmac.digest(self._secret, nonce.encode("ascii"), "sha256").hex()

    def sign_evidence_cursor(self, payload: bytes) -> bytes:
        return hmac.digest(self._secret, b"netra-evidence-cursor-v1\0" + payload, "sha256")

    def issue_session(self) -> str:
        with self._lock:
            self._check_open()
            nonce = secrets.token_urlsafe(24)
            return f"{nonce}.{self._sign(nonce)}"

    def _owner(self, token: str) -> str:
        if isinstance(token, str) and len(token) == 97:
            nonce, separator, signature = token.partition(".")
            if separator and re.fullmatch(r"[a-zA-Z0-9_-]{32}", nonce):
                if re.fullmatch(r"[0-9a-f]{64}", signature) and hmac.compare_digest(signature, self._sign(nonce)):
                    return nonce
        raise JobError(401, "A valid analysis session is required.")

    def _set_state(self, job, state, stage=None, **changes):
        now = self._clock()
        terminal_transition = state in TERMINAL and job.state not in TERMINAL
        retention = self._result_ttl if state == "completed" else None
        self._update(
            job, state=state, stage=stage if stage is not None else state, updated_at=now,
            expires_at=now + self._result_ttl if state in _EXPIRABLE else None,
            retention_seconds=retention, **changes,
        )
        if terminal_transition:
            self._outcomes[state] += 1

    def observability_snapshot(self):
        """Return process-local queue state and cumulative outcomes without identifiers."""
        with self._lock:
            states = Counter(job.state for job in self._jobs.values() if job.state in ACTIVE)
            available = not (self._closed or self._storage_failed)
            return {
                "available": available,
                "accepting_jobs": (
                    available
                    and states.total() < self._capacity
                    and len(self._jobs) < self._max_records
                ),
                "capacity": self._capacity,
                **{state: states[state] for state in ("uploading", "queued", "running", "canceling")},
                **{f"{state}_total": self._outcomes[state] for state in sorted(TERMINAL)},
                "duration_seconds_count": self._duration_seconds_count,
                "duration_seconds_sum": self._duration_seconds_sum,
                "queue_delay_seconds_buckets": tuple(zip((*_QUEUE_DELAY_BOUNDS, "+Inf"), self._queue_delay)),
                "queue_delay_seconds_sum": self._queue_delay_sum,
            }

    def _snapshot(self, job, *, include_result=True, summary=False):
        status = {
            "id": job.id,
            "filename": job.filename,
            "state": job.state,
            "stage": job.stage,
            "created_at": _iso(job.created_at),
            "updated_at": _iso(job.updated_at),
            "expires_at": _iso(job.expires_at),
        }
        if include_result and job.result is not None:
            status["result"] = self._result_with_recording_matches(job)
        if job.error is not None:
            status["error"] = job.error
        if job.submission_id is not None:
            status["upload_committed"] = job.upload_complete
            if self._store is not None:
                status["submission_id"] = job.submission_id
                status["submission_source"] = job.submission_source
        if self._store is not None or summary:
            status["upload_bytes_received"] = job.upload_bytes_received
            status["retention_seconds"] = job.retention_seconds
        if job.revision is not None:
            status["ingest"] = {
                "segments": len(job.revision["segments"]),
                "received_segments": list(range(len(job.revision["segments"]))) if job.upload_complete
                else list(self._received_segments(job)),
                **(job.revision_progress or {"segments_indexed": 0, "rows_indexed": 0}),
            }
        return status

    def _result_with_recording_matches(self, job):
        result = job.result
        quality = result.get("capture_quality")
        capture = result.get("analysis_manifest", {}).get("capture", {})
        digest = capture.get("sha256")
        if quality is None or not digest:
            return result

        # Resolve matches against the current private history. This also covers
        # simultaneous submissions and avoids retaining links after deletion.
        matches = []
        for candidate in self._jobs.values():
            if (
                candidate.id == job.id or candidate.owner != job.owner
                or candidate.deleted or candidate.state != "completed" or candidate.result is None
            ):
                continue
            candidate_capture = candidate.result.get("analysis_manifest", {}).get("capture", {})
            if candidate_capture.get("sha256") == digest:
                matches.append({"analysis_id": candidate.id, "filename": candidate.filename})
        matches.sort(key=lambda match: match["analysis_id"])
        return {
            **result,
            "capture_quality": {
                **quality,
                "provenance": {**quality["provenance"], "duplicate_recordings": matches},
            },
        }

    def _reap(self):
        if self._storage_failed:
            return
        now = self._clock()
        parents_in_use = {
            job.revision["parent_job_id"] for job in self._jobs.values()
            if job.revision and not job.deleted and (
                job.state in {"queued", "running", "canceling"} or job.state == "uploading"
                and (job.expires_at is None or now < job.expires_at)
            )
        }
        for job in list(self._jobs.values()):
            if not job.deleted and job.expires_at is not None and job.expires_at <= now:
                self._update(job, deleted=True)
            if (job.deleted and not job.readers and job.revision_segment_upload is None
                    and job.id not in parents_in_use and self._remove_directory(job)):
                del self._jobs[job.id]

    @staticmethod
    def _remove_directory(job):
        try:
            shutil.rmtree(job.directory)
        except FileNotFoundError:
            pass
        except OSError:
            LOGGER.warning("Could not remove private analysis artifacts")
            return False
        return True

    def _sweep_loop(self, interval):
        while not self._stop_sweeper.wait(interval):
            with self._lock:
                try:
                    self._reap()
                except JobError:
                    LOGGER.error("Could not persist the expiration of private analysis artifacts")

    def session_owner(self, token: str) -> str:
        """Authenticate a private session for an internal workspace service."""
        return self._owner(token)

    def _owned_job(self, token, job_id):
        return self._job_for_owner(self._owner(token), job_id)

    def _job_for_owner(self, owner, job_id):
        self._check_open()
        self._reap()
        job = self._jobs.get(job_id)
        if job is None or job.deleted or job.owner != owner or (
            job.expires_at is not None and job.expires_at <= self._clock()
        ):
            raise JobError(404, "Analysis job not found or expired.")
        return job

    def reserve(self, token: str, filename: str) -> tuple[str, Path]:
        owner = self._owner(token)
        with self._lock:
            self._reap()
            job = self._reserve_job(owner, filename)
            return job.id, job.upload_path

    def _check_capacity(self, owner, *, new_record=True):
        self._check_open()
        active = [job for job in self._jobs.values() if job.state in ACTIVE]
        if len(active) >= self._capacity or (new_record and len(self._jobs) >= self._max_records):
            raise JobError(429, "Analysis queue is full. Try again later.")
        if sum(job.owner == owner for job in active) >= self._max_per_owner:
            raise JobError(429, "This session has reached its active analysis limit.")

    def _reserve_job(self, owner, filename, **metadata):
        self._check_capacity(owner)
        # Reserve the slot before the caller reads any upload bytes.
        job_id = str(uuid4())
        directory = self._directory / job_id
        directory.mkdir(mode=0o700)
        now = self._clock()
        job = _Job(job_id, owner, filename, directory, now, now, **metadata)
        self._persist(job)
        self._jobs[job_id] = job
        return job

    def _submission_job(self, owner, submission_id):
        now = self._clock()
        return next((
            job for job in self._jobs.values()
            if not job.deleted and job.owner == owner and job.submission_id == submission_id
            and (job.expires_at is None or job.expires_at > now)
        ), None)

    def reserve_submission(self, token, filename, submission_id, *, source):
        """Claim one upload slot or return the previously committed job."""
        if submission_id is None:
            job_id, path = self.reserve(token, filename)
            return job_id, path, None

        owner = self._owner(token)
        with self._lock:
            self._check_open()
            self._reap()
            existing = self._submission_job(owner, submission_id)
            if existing is not None:
                if (existing.filename, existing.submission_source) != (filename, source):
                    raise JobError(409, "This submission already belongs to a different capture.")
                if existing.state == "interrupted":
                    self._check_capacity(owner, new_record=False)
                    if not self._purge_durable(existing):
                        raise JobError(503, "The prior upload could not be cleared. Try again later.")
                    self._set_state(existing, "uploading", error=None, upload_bytes_received=0)
                    return existing.id, existing.upload_path, None
                if not existing.upload_complete:
                    raise JobError(409, "This submission is still uploading. Check its status before retrying.")
                return None, None, self._snapshot(existing)

            job = self._reserve_job(owner, filename, submission_id=submission_id, submission_source=source)
            return job.id, job.upload_path, None

    def get_submission(self, token, submission_id):
        owner = self._owner(token)
        with self._lock:
            self._check_open()
            self._reap()
            job = self._submission_job(owner, submission_id)
            if job is None:
                raise JobError(404, "Analysis submission not found or expired.")
            return self._snapshot(job)

    def reserve_revision(self, token, submission_id, settings):
        owner = self._owner(token)
        if self._store is None:
            raise JobError(503, "Evidence revisions require durable analysis storage.")
        with self._lock:
            self._check_open()
            self._reap()
            existing = self._submission_job(owner, submission_id)
            if existing is not None:
                if existing.revision is None or any(existing.revision[key] != value for key, value in settings.items()):
                    raise JobError(409, "This submission already belongs to a different input.")
                return self._snapshot(existing)

            parent_id = settings["parent_job_id"]
            parent = self._job_for_owner(owner, parent_id) if parent_id is not None else None
            ancestry = {"parent_segments": 0, "parent_snapshot_ref": None, "parent_as_of": None}
            if parent is not None:
                if parent.state != "completed" or parent.revision is None:
                    raise JobError(409, "The parent must be a published evidence revision.")
                previous = parent.result["analysis_manifest"]["evidence_revision"]
                if utc_nanoseconds(settings["as_of"]) <= utc_nanoseconds(previous["as_of"]):
                    raise JobError(422, "A child revision must advance its availability cutoff.")
                inherited = {(row["source_id"], row["sha256"]) for row in previous["segments"]}
                if len(inherited) + len(settings["segments"]) > MAX_REVISION_SEGMENTS:
                    raise JobError(422, "This revision would exceed the cumulative segment limit.")
                if any((row["source_id"], row["sha256"]) in inherited for row in settings["segments"]):
                    raise JobError(409, "The parent already contains one of these source segments.")
                ancestry = {"parent_segments": len(inherited), "parent_snapshot_ref": previous["snapshot_ref"],
                            "parent_as_of": previous["as_of"]}

            job = self._reserve_job(
                owner, settings["filename"], submission_id=submission_id, submission_source="revision",
                revision={**settings, **ancestry}, expires_at=self._clock() + self._result_ttl,
            )
            return self._snapshot(job)

    def _received_segments(self, job):
        return {
            index: path for index in range(len(job.revision["segments"]))
            if (path := segment_path(job.directory, index)).is_file()
        }

    def _revision_job(self, token, job_id):
        job = self._owned_job(token, job_id)
        if job.revision is None:
            raise JobError(404, "Evidence revision not found.")
        return job

    def open_revision_segment(self, token, job_id, index):
        """Reserve at most one incoming segment file per job."""
        with self._lock:
            job = self._revision_job(token, job_id)
            if not 0 <= index < len(job.revision["segments"]):
                raise JobError(404, "This segment is outside the revision manifest.")
            expected = job.revision["segments"][index]
            if job.upload_complete and job.state not in {"failed", "canceled"}:
                return None, expected
            if job.state != "uploading":
                raise JobError(409, "This revision is no longer accepting segments.")
            if segment_path(job.directory, index).is_file():
                return None, expected
            if job.revision_segment_upload is not None:
                raise JobError(409, "A segment is already uploading for this revision.")
            stage = job.directory / f"receiving-{index:03d}.csv"
            job.revision_segment_upload = stage
            return stage, expected

    def finish_revision_segment(self, token, job_id, index, stage, *, valid):
        if stage is None:
            return self.get(token, job_id)
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or job.owner != self._owner(token) or job.revision_segment_upload != stage:
                raise JobError(404, "The revision segment lease is unavailable.")
            try:
                if valid:
                    if job.state != "uploading" or job.deleted:
                        raise JobError(409, "This revision is no longer accepting segments.")
                    target = segment_path(job.directory, index)
                    _sync_file(stage)
                    stage.replace(target)
                    _sync_directory(target.parent)
                    now = self._clock()
                    received = sum(file.stat().st_size for file in self._received_segments(job).values())
                    self._update(job, updated_at=now, expires_at=now + self._result_ttl, upload_bytes_received=received)
                return self._snapshot(job)
            finally:
                job.revision_segment_upload = None
                stage.unlink(missing_ok=True)
                if job.state == "canceling":
                    self._set_state(job, "canceled")
                    self._purge_durable(job)
                self._reap()

    def enqueue_revision(self, token, job_id):
        with self._lock:
            job = self._revision_job(token, job_id)
            if job.upload_complete:
                return self._snapshot(job)
            if job.state != "uploading" or job.revision_segment_upload is not None:
                raise JobError(409, "The revision is not ready to commit.")
            if len(self._received_segments(job)) != len(job.revision["segments"]):
                raise JobError(409, "Upload every declared segment before committing the revision.")
            self._set_state(job, "queued", upload_complete=True)
            self._pending[job.id] = job
            self._schedule()
            return self._snapshot(job)

    def _reusable_feed_jobs(self, owner):
        return (
            job for job in self._jobs.values()
            if not job.deleted and job.owner == owner and job.state in {"uploading", "queued", "running", "completed"}
            and (job.expires_at is None or job.expires_at > self._clock())
        )

    def reserve_feed(self, token, filename, snapshot_id):
        """Reuse a submitted snapshot or reserve a private slot for its copy."""
        owner = self._owner(token)
        with self._lock:
            self._check_open()
            self._reap()
            for job in self._reusable_feed_jobs(owner):
                if snapshot_id in job.feed_snapshots:
                    return None, None, {**self._snapshot(job), "deduplicated": True}
            job = self._reserve_job(owner, filename, feed_snapshots={snapshot_id})
            return job.id, job.upload_path, None

    def enqueue_feed(self, token, job_id, digest):
        """Deduplicate byte-identical feed snapshots within one session."""
        with self._lock:
            job = self._owned_job(token, job_id)
            if job.state != "uploading" or self._closed:
                raise JobError(409, "Analysis is no longer accepting an upload.")
            for existing in self._reusable_feed_jobs(job.owner):
                if existing.id != job_id and existing.feed_digest == digest:
                    self._update(existing, feed_snapshots=existing.feed_snapshots | job.feed_snapshots)
                    self.abort_upload(token, job_id)
                    return {**self._snapshot(existing), "deduplicated": True}
            result = self._enqueue_job(job, feed_digest=digest)
            return {**result, "deduplicated": False}

    def check_upload(self, token: str, job_id: str) -> None:
        with self._lock:
            job = self._owned_job(token, job_id)
            if job.state != "uploading":
                raise JobError(409, "Analysis is no longer accepting an upload.")

    def record_upload(self, token: str, job_id: str, bytes_received: int) -> None:
        with self._lock:
            job = self._owned_job(token, job_id)
            if job.state != "uploading":
                raise JobError(409, "Analysis is no longer accepting an upload.")
            previous = job.upload_bytes_received
            if not previous <= bytes_received <= self.max_upload_bytes:
                raise ValueError("Upload progress must increase within the configured limit.")
            if previous == bytes_received:
                return
            now = self._clock()
            if previous == 0 or now - job.updated_at >= 1 or (
                previous // _UPLOAD_PROGRESS_BYTES != bytes_received // _UPLOAD_PROGRESS_BYTES
            ):
                self._update(job, upload_bytes_received=bytes_received, updated_at=now)
            else:
                job.upload_bytes_received = bytes_received

    def enqueue(self, token: str, job_id: str) -> dict:
        with self._lock:
            return self._enqueue_job(self._owned_job(token, job_id))

    def _enqueue_job(self, job, **changes):
        if job.state != "uploading" or self._closed:
            raise JobError(409, "Analysis is no longer accepting an upload.")
        if not job.upload_path.is_file():
            raise JobError(400, "Capture is empty.")
        size = job.upload_path.stat().st_size
        if size == 0:
            raise JobError(400, "Capture is empty.")
        if size > self.max_upload_bytes:
            raise JobError(413, "Capture exceeds the upload limit.")
        if self._store is not None:
            try:
                self._store.commit_upload(job.upload_path)
            except OSError as exc:
                self._storage_failed = True
                raise JobError(503, "Analysis storage is currently unavailable.") from exc
        self._set_state(job, "queued", upload_complete=True, upload_bytes_received=size, **changes)
        self._pending[job.id] = job
        self._schedule()
        return self._snapshot(job)

    def _schedule(self):
        while not (self._closed or self._storage_failed) and self._pending and self._running < self._max_workers:
            job = self._pending.pop(next(iter(self._pending)))
            self._running += 1
            self._executor.submit(self._work, job)

    def abort_upload(self, token: str, job_id: str) -> None:
        owner = self._owner(token)
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or job.owner != owner or job.deleted:
                return
            if job.state == "uploading" or (job.state == "canceling" and not job.upload_complete):
                if self._store is not None:
                    if self._closed or self._storage_failed:
                        return
                    if job.canceled.is_set():
                        self._set_state(job, "canceled", submission_id=None)
                    elif job.submission_id is not None:
                        self._set_state(job, "interrupted", "upload_interrupted", error=_UPLOAD_RETRY_MESSAGE)
                    else:
                        self._update(job, deleted=True)
                        self._reap()
                        return
                    self._purge_durable(job)
                    return
                job.submission_id = None
                canceled = job.canceled.is_set()
                removed = self._remove_directory(job)
                if canceled or not removed:
                    self._set_state(job, "canceled")
                else:
                    del self._jobs[job_id]

    def _work(self, job):
        start = time.perf_counter()
        lease = secrets.token_hex(16) if job.revision is not None else None

        def checkpoint(stage, *, progress=None):
            with self._lock:
                if job.canceled.is_set() or self._closed or self._storage_failed or job.revision_lease != lease:
                    raise _Canceled()
                if self._store is None or job.state != "running" or job.stage != stage or (
                    progress is not None and progress != job.revision_progress
                ):
                    self._set_state(job, "running", stage, revision_progress=progress or job.revision_progress)

        result = None
        error = None
        try:
            with self._lock:
                wait = max(0.0, self._clock() - job.updated_at)
                if lease is not None:
                    if job.canceled.is_set() or self._closed or self._storage_failed:
                        raise _Canceled()
                    self._update(job, revision_lease=lease)
                checkpoint("starting")
                self._queue_delay[bisect_left(_QUEUE_DELAY_BOUNDS, wait)] += 1
                self._queue_delay_sum += wait
            if job.revision is None:
                upload = self._store.committed_path(job.directory) if self._store else job.upload_path
                result = self._processor(upload, job.filename, job.id, job.directory, checkpoint)
            else:
                parent_id = job.revision["parent_job_id"]
                parent = self._directory / parent_id / f"{parent_id}.sqlite3" if parent_id else None
                result = ingest_revision(job.directory, job.revision, job.owner, job.id, parent, checkpoint)
            if not isinstance(result, dict):
                raise TypeError("A completed analysis must return a results object.")
            files = [job.directory / f"{job.id}{suffix}" for suffix in RESULT_SUFFIXES]
            size = sum(path.stat().st_size for path in files)
            result_limit = MAX_REVISION_RESULT_BYTES if lease is not None else self._max_result_bytes
            if size > result_limit:
                raise JobError(413, "The generated evidence exceeds the job result size limit.")
            if self._store is not None:
                checkpoint("publishing")
                self._store.sync_results(files)
        except _Canceled:
            if self._store is None:
                job.canceled.set()
        except JobError as exc:
            error = exc.detail
        except RevisionDataError as exc:
            error = str(exc)
        except Exception:
            LOGGER.error("Unexpected error during capture analysis")
            error = "Capture analysis failed."

        with self._lock:
            try:
                if self._store is None:
                    self._finish_ephemeral(job, result, error)
                elif not self._storage_failed and (not self._closed or job.canceled.is_set()):
                    self._finish_durable(job, result, error)
            except JobError:
                LOGGER.error("Could not persist final private analysis state")
            finally:
                self._duration_seconds_count += 1
                self._duration_seconds_sum += time.perf_counter() - start
                self._running -= 1
                self._schedule()

    def _finish_ephemeral(self, job, result, error):
        try:
            job.upload_path.unlink(missing_ok=True)
        except OSError:
            LOGGER.warning("Could not remove private capture upload")
            error = "Could not finish storing the capture results."
        if job.canceled.is_set() or self._closed:
            self._remove_directory(job)
            self._set_state(job, "canceled")
        elif error is not None:
            self._remove_directory(job)
            self._set_state(job, "failed", error=error)
        else:
            self._set_state(job, "completed", result=result)

    def _finish_durable(self, job, result, error):
        if job.canceled.is_set():
            self._set_state(job, "canceled", revision_lease=None)
        elif error is not None:
            self._set_state(job, "failed", error=error, revision_lease=None)
        else:
            try:
                self._set_state(job, "completed", result=result, revision_lease=None)
            except (TypeError, ValueError):
                LOGGER.error("Capture results could not be encoded for durable storage")
                self._set_state(job, "failed", error="Could not finish storing the capture results.", revision_lease=None)
        keep = {f"{job.id}{suffix}" for suffix in RESULT_SUFFIXES} if job.state == "completed" else ()
        self._purge_durable(job, keep=keep)

    def get(self, token: str, job_id: str) -> dict:
        with self._lock:
            return self._snapshot(self._owned_job(token, job_id))

    @property
    def durable(self) -> bool:
        return self._store is not None

    def list_jobs(self, token: str) -> dict:
        owner = self._owner(token)
        with self._lock:
            self._check_open()
            self._reap()
            jobs = sorted(
                (job for job in self._jobs.values() if job.owner == owner and not job.deleted),
                key=lambda job: (-job.created_at, job.id),
            )
            return {
                "jobs": [self._snapshot(job, include_result=False, summary=True) for job in jobs],
                "result_ttl_seconds": self._result_ttl,
                "min_retention_seconds": MIN_RETENTION_SECONDS,
                "max_retention_seconds": self._max_result_ttl,
            }

    def set_retention(self, token: str, job_id: str, seconds: int) -> dict:
        with self._lock:
            job = self._owned_job(token, job_id)
            if job.state != "completed":
                raise JobError(409, "Only completed analyses have a result retention setting.")
            if type(seconds) is not int or not MIN_RETENTION_SECONDS <= seconds <= self._max_result_ttl:
                raise JobError(422, f"Retention must be between {MIN_RETENTION_SECONDS} and {self._max_result_ttl} seconds.")
            self._update(job, retention_seconds=seconds, expires_at=job.updated_at + seconds)
            status = self._snapshot(job, include_result=False, summary=True)
            self._reap()
            return status

    def delete_result(self, token: str, job_id: str) -> dict:
        with self._lock:
            job = self._owned_job(token, job_id)
            if job.state not in TERMINAL:
                raise JobError(409, "Stop an active analysis before deleting it.")
            self._update(job, deleted=True)
            self._reap()
            return {"id": job.id, "deleted": True}

    def cancel(self, token: str, job_id: str) -> dict:
        with self._lock:
            job = self._owned_job(token, job_id)
            if job.state not in TERMINAL:
                job.canceled.set()
                parked_revision = job.revision is not None and job.state == "uploading" and job.revision_segment_upload is None
                if self._pending.pop(job.id, None) is not None or job.state == "interrupted" or parked_revision:
                    if self._store is None:
                        self._remove_directory(job)
                        self._set_state(job, "canceled")
                    else:
                        self._set_state(job, "canceled", error=None,
                                        submission_id=job.submission_id if job.upload_complete else None)
                        self._purge_durable(job)
                else:
                    self._set_state(job, "canceling")
            return self._snapshot(job)

    def _result_path(self, job, suffix):
        if suffix not in RESULT_SUFFIXES or job.state != "completed":
            raise JobError(404, "Analysis result is unavailable.")
        path = job.directory / f"{job.id}{suffix}"
        if not path.is_file():
            raise JobError(404, "Analysis result is unavailable.")
        return path

    def result_path(self, token: str, job_id: str, suffix: str) -> Path:
        with self._lock:
            return self._result_path(self._owned_job(token, job_id), suffix)

    def result_file(self, token: str, job_id: str, suffix: str):
        return self._result_file_for_owner(self._owner(token), job_id, suffix)

    def evidence_query_file(self, token: str, job_id: str):
        """Lease the result and its authorization scope in the same lock."""
        return self._result_file_for_owner(self._owner(token), job_id, ".sqlite3", include_scope=True)

    def case_evidence_file(self, source_owner: str, job_id: str):
        """Lease evidence after the case service verifies membership and pin scope."""
        return self._result_file_for_owner(source_owner, job_id, ".sqlite3")

    @contextmanager
    def _result_file_for_owner(self, owner: str, job_id: str, suffix: str, *, include_scope=False):
        with self._lock:
            job = self._job_for_owner(owner, job_id)
            path = self._result_path(job, suffix)
            result = (path, owner, (job.result or {}).get("analysis_manifest", {})) if include_scope else path
            job.readers += 1
        try:
            yield result
        finally:
            with self._lock:
                job.readers -= 1
                try:
                    self._reap()
                except JobError:
                    LOGGER.error("Could not retire an expired private analysis result")
                self._release_durable_store()

    def _release_durable_store(self):
        if self._store is not None and self._shutdown_complete and not any(job.readers for job in self._jobs.values()):
            self._store.close()
            self._jobs.clear()

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._stop_sweeper.set()
            if self._store is None:
                for job in self._jobs.values():
                    job.canceled.set()
            self._pending.clear()
        self._executor.shutdown(wait=True, cancel_futures=True)
        self._sweeper.join()
        with self._lock:
            if self._store is None:
                shutil.rmtree(self._directory, ignore_errors=True)
                if self._directory_fd is not None:
                    os.close(self._directory_fd)
                self._jobs.clear()
            else:
                self._shutdown_complete = True
                self._release_durable_store()
