"""Copy a stopped deployment's durable state to a verified private backup."""

import argparse
from contextlib import contextmanager, suppress
from hashlib import file_digest
import json
import os
from pathlib import Path
import shutil
import stat
from tempfile import TemporaryDirectory

from .analysis_job_store import _replace_file, _sync_directory, _sync_file


class BackupError(RuntimeError):
    pass


def _relative_store(value):
    path = Path(value)
    if path.is_absolute() or ".." in path.parts or path.name != "durable-v1":
        raise BackupError("The store must name a durable-v1 directory relative to the state root.")
    return path


@contextmanager
def _stopped_store(directory):
    if os.name != "posix":
        raise BackupError("Durable backups require POSIX directory locking.")
    import fcntl

    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise BackupError("Stop the API before backing up its durable state.") from exc
        key = (directory / "session.key").lstat()
        if not stat.S_ISREG(key.st_mode) or key.st_mode & 0o077 or key.st_size != 32:
            raise BackupError("The durable store's signing key is invalid.")
        yield
    finally:
        os.close(fd)


def _tree(root):
    if root.is_symlink() or not root.is_dir():
        raise BackupError("The state root must be a directory.")
    directories, files = [], {}
    for path in sorted(root.rglob("*")):
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            directories.append(path.relative_to(root).as_posix())
        elif stat.S_ISREG(mode):
            with path.open("rb") as source:
                files[path.relative_to(root).as_posix()] = {
                    "bytes": path.stat().st_size, "sha256": file_digest(source, "sha256").hexdigest(),
                }
        else:
            raise BackupError("The state directory contains a link or a special file.")
    return {"directories": directories, "files": files}


def _copy_tree(source, target, index):
    target.mkdir(mode=0o700)
    for directory in index["directories"]:
        (target / directory).mkdir(mode=0o700)
    for filename in index["files"]:
        destination = target / filename
        with (source / filename).open("rb") as original, destination.open("xb") as output:
            os.fchmod(output.fileno(), 0o600)
            shutil.copyfileobj(original, output)
        _sync_file(destination)
    for directory in reversed(index["directories"]):
        _sync_directory(target / directory)
    _sync_directory(target)
    if _tree(target) != index:
        raise BackupError("The copied files differ from the backup inventory.")


def _new_destination(value, source):
    path = Path(value)
    target = path.parent.resolve(strict=True) / path.name
    if target.is_relative_to(source) or target.exists() or target.is_symlink():
        raise BackupError("Choose a fresh destination outside the source directory.")
    return target


def _install(stage, destination):
    destination.mkdir(mode=0o700)
    try:
        stage.rename(destination)
    except OSError:
        with suppress(OSError):
            destination.rmdir()
        raise
    _sync_directory(destination.parent)


def create_backup(source, destination, *, store="results/jobs/durable-v1"):
    source = Path(source).resolve(strict=True)
    store = _relative_store(store)
    destination = _new_destination(destination, source)
    with _stopped_store(source / store), TemporaryDirectory(prefix=".netra-backup-", dir=destination.parent) as temporary:
        stage = Path(temporary) / "backup"
        stage.mkdir(mode=0o700)
        index = _tree(source)
        _copy_tree(source, stage / "data", index)
        manifest = {"version": 1, "store": store.as_posix(), **index}
        _replace_file(stage / "manifest.json", (json.dumps(manifest, indent=2) + "\n").encode())
        _install(stage, destination)
    return manifest


def restore_backup(backup, destination):
    backup = Path(backup).resolve(strict=True)
    destination = _new_destination(destination, backup)
    manifest_path = backup / "manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise BackupError("The backup manifest is unavailable.")
    manifest = json.loads(manifest_path.read_bytes())
    if manifest["version"] != 1:
        raise BackupError("The backup manifest version is unsupported.")
    data = backup / "data"
    index = _tree(data)
    if index != {key: manifest[key] for key in ("directories", "files")}:
        raise BackupError("The backup files differ from the manifest.")
    key = (_relative_store(manifest["store"]) / "session.key").as_posix()
    if index["files"].get(key, {}).get("bytes") != 32:
        raise BackupError("The backup is missing its durable signing key.")
    with TemporaryDirectory(prefix=".netra-restore-", dir=destination.parent) as temporary:
        stage = Path(temporary) / "restored"
        _copy_tree(data, stage, index)
        _install(stage, destination)
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create", help="Back up a stopped deployment into a fresh directory.")
    create.add_argument("state")
    create.add_argument("backup")
    create.add_argument("--store", default="results/jobs/durable-v1")
    restore = commands.add_parser("restore", help="Verify and restore into a fresh state directory.")
    restore.add_argument("backup")
    restore.add_argument("state")
    args = parser.parse_args()
    try:
        manifest = (
            create_backup(args.state, args.backup, store=args.store) if args.command == "create"
            else restore_backup(args.backup, args.state)
        )
    except (BackupError, OSError, ValueError, KeyError, TypeError) as exc:
        parser.exit(1, f"{exc}\n")
    print(f"{len(manifest['files'])} state files verified.")


if __name__ == "__main__":
    main()
