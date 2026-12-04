"""Private POSIX spool for durable analysis records and published evidence."""

import json
import os
from pathlib import Path
import re
import secrets
import shutil
import tempfile

if os.name == "posix":
    import fcntl


CASEBOOK_FILENAME = "casebook.sqlite3"
_JOB_ID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
_RECORD_NAME = "job.json"
_KEY_NAME = "session.key"
_COMMITTED_UPLOAD = "committed-upload"
_SCHEMA = 1


def _sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _sync_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _replace_file(path, content):
    fd, name = tempfile.mkstemp(prefix=".write-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(content)
            file.flush()
            os.fsync(file.fileno())
        os.replace(name, path)
        _sync_directory(path.parent)
    finally:
        Path(name).unlink(missing_ok=True)


class DurableAnalysisStore:
    """Hold an exclusive lock for the lifetime of a single durable writer."""

    def __init__(self, root):
        if os.name != "posix":
            raise RuntimeError("Durable analysis storage requires POSIX file locking.")
        self.directory = root / "durable-v1"
        self.directory.mkdir(mode=0o700, exist_ok=True)
        _sync_directory(root)
        fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            if os.fstat(fd).st_mode & 0o077:
                raise RuntimeError("The durable analysis directory must be private (mode 0700).")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise RuntimeError("The durable analysis store already has an active writer.") from exc
            self.secret = self._load_secret()
            for path in self.directory.glob(".write-*"):
                path.unlink()
        except BaseException:
            os.close(fd)
            raise
        self._fd = fd

    def _load_secret(self):
        path = self.directory / _KEY_NAME
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            if any(
                child.name == CASEBOOK_FILENAME or _JOB_ID.fullmatch(child.name)
                for child in self.directory.iterdir()
            ):
                raise RuntimeError("The durable analysis signing key is missing.")
            secret = secrets.token_bytes(32)
            _replace_file(path, secret)
            return secret
        with os.fdopen(fd, "rb") as file:
            if os.fstat(file.fileno()).st_mode & 0o077:
                raise RuntimeError("The durable analysis signing key must be private.")
            secret = file.read(33)
        if len(secret) != 32:
            raise RuntimeError("The durable analysis signing key is invalid.")
        return secret

    def load_records(self):
        for directory in sorted(self.directory.iterdir()):
            if not _JOB_ID.fullmatch(directory.name):
                continue
            if not directory.is_dir() or directory.is_symlink():
                raise RuntimeError("A durable analysis identifier does not name a private job directory.")
            try:
                data = json.loads((directory / _RECORD_NAME).read_bytes())
            except FileNotFoundError:
                # A reservation interrupted before its first manifest was never published.
                shutil.rmtree(directory)
                _sync_directory(self.directory)
                continue
            if not isinstance(data, dict) or data.pop("schema", None) != _SCHEMA:
                raise RuntimeError("A durable analysis record has an unsupported schema.")
            yield directory, data

    def save(self, directory, record):
        content = json.dumps({"schema": _SCHEMA, **record}, ensure_ascii=True,
                             allow_nan=False, separators=(",", ":")).encode()
        is_first_save = not (directory / _RECORD_NAME).exists()
        _replace_file(directory / _RECORD_NAME, content)
        if is_first_save:
            _sync_directory(self.directory)

    def committed_path(self, directory):
        return directory / _COMMITTED_UPLOAD

    def commit_upload(self, path):
        _sync_file(path)
        os.replace(path, self.committed_path(path.parent))
        _sync_directory(path.parent)

    def sync_results(self, paths):
        for path in paths:
            _sync_file(path)
        _sync_directory(paths[0].parent)

    def purge(self, directory, *, keep=()):
        retain = {_RECORD_NAME, *keep}
        for path in directory.iterdir():
            if path.name not in retain:
                if path.is_dir() and not path.is_symlink():
                    shutil.rmtree(path)
                else:
                    path.unlink(missing_ok=True)
        _sync_directory(directory)

    def close(self):
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
