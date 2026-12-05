import os
from pathlib import Path

import pytest

from src.analysis_job_store import DurableAnalysisStore
from src.durable_backup import BackupError, create_backup, restore_backup


@pytest.mark.skipif(os.name != "posix", reason="Durable backups use POSIX locks.")
def test_restore_verifies_snapshot_and_preserves_private_state(tmp_path):
    state = tmp_path / "state"
    jobs = state / "results" / "jobs"
    jobs.mkdir(parents=True)
    backup = tmp_path / "backup"
    store = DurableAnalysisStore(jobs)
    try:
        with pytest.raises(BackupError, match="Stop the API"):
            create_backup(state, backup)
    finally:
        store.close()
    journal = state / "results" / "siem-delivery.sqlite3"
    journal.write_bytes(b"persisted collector receipt")
    saved = create_backup(state, backup)
    result = tmp_path / "restored"
    assert restore_backup(backup, result) == saved
    assert (result / journal.relative_to(state)).read_bytes() == journal.read_bytes()
    reopened = DurableAnalysisStore(result / jobs.relative_to(state))
    try:
        assert reopened.secret == store.secret
    finally:
        reopened.close()
    with pytest.raises(BackupError, match="fresh destination"):
        restore_backup(backup, result)
    bad_result = tmp_path / "corrupted"
    (backup / "data" / journal.relative_to(state)).write_bytes(b"changed receipt")
    with pytest.raises(BackupError, match="differ from the manifest"):
        restore_backup(backup, bad_result)
    assert not bad_result.exists()
