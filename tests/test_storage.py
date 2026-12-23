import json
import os
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from stat import S_IMODE

import pytest

from core.models import (
    Endpoint, Finding, Observation, Service, Session, ToolResult,
)
from core.storage import SQLiteSessionStore


def sample_session(session_id="test-session-1"):
    endpoint = Endpoint(
        url="http://127.0.0.1", scheme="http", host="127.0.0.1",
        port=80, source_tool="whatweb", metadata={"status": 200},
    )
    finding = Finding(
        title="HTTP service", category="network", target="127.0.0.1",
        source_tool="nmap", score=42.5, metadata={"port": 80, "protocol": "tcp"},
    )
    observation = Observation(
        title="HTTP endpoint", category="web", target="127.0.0.1",
        source_tool="whatweb", endpoint=endpoint,
    )
    result = ToolResult(
        tool="nmap", category="recon", target="127.0.0.1",
        started_at="start", finished_at="finish", return_code=0,
        services=[Service(80, "tcp", "open", "http", "Apache")],
        endpoints=[endpoint], observations=[observation], findings=[finding],
    )
    return Session(
        target="127.0.0.1", profile="standard", results=[result],
        notes=["test note"], session_id=session_id,
    )


def test_sqlite_round_trip_restores_nested_models(tmp_path):
    store = SQLiteSessionStore(tmp_path / "history.sqlite3")
    original = sample_session()
    store.save(original)

    restored = store.load(original.session_id)

    assert restored is not None
    assert restored.as_dict() == original.as_dict()
    assert isinstance(restored.results[0].services[0], Service)
    assert isinstance(restored.results[0].endpoints[0], Endpoint)
    assert isinstance(restored.results[0].observations[0], Observation)
    assert isinstance(restored.results[0].observations[0].endpoint, Endpoint)
    assert isinstance(restored.results[0].findings[0], Finding)


def test_history_is_ordered_and_missing_session_returns_none(tmp_path):
    store = SQLiteSessionStore(tmp_path / "history.sqlite3")
    first = sample_session("first")
    second = sample_session("second")
    second.started_at = "9999-01-01T00:00:00+00:00"
    store.save(first)
    store.save(second)

    assert store.count() == 2
    assert store.list_sessions()[0]["session_id"] == "second"
    assert store.load("not-found") is None


def test_save_updates_existing_session(tmp_path):
    store = SQLiteSessionStore(tmp_path / "history.sqlite3")
    session = sample_session()
    store.save(session)
    session.notes.append("updated")
    store.save(session)

    assert store.count() == 1
    assert store.load(session.session_id).notes[-1] == "updated"


def test_normalization_tracking_round_trips_without_duplicating_findings(tmp_path):
    from analysis.normalizer import Normalizer

    store = SQLiteSessionStore(tmp_path / "normalization.sqlite3")
    session = sample_session("normalization-state")
    normalizer = Normalizer()
    result = normalizer.parse(session.results[0])
    first_ids = [finding.finding_id for finding in result.findings]
    store.save(session)

    restored = store.load(session.session_id)
    normalizer.parse(restored.results[0])

    assert [finding.finding_id for finding in restored.results[0].findings] == first_ids
    assert restored.results[0].normalization_generated_ids


def test_storage_round_trips_unpaired_surrogates_as_valid_json(tmp_path):
    malformed_unicode = "\ud800"
    session = sample_session("unicode-session")
    session.results[0].findings[0].evidence = f"scanner evidence {malformed_unicode}"
    store = SQLiteSessionStore(tmp_path / "unicode.sqlite3")

    store.save(session)
    restored = store.load(session.session_id)

    assert restored.results[0].findings[0].evidence == session.results[0].findings[0].evidence


def test_default_session_ids_do_not_overwrite_records_in_the_same_second(tmp_path, monkeypatch):
    class FrozenClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 1, 2, 3, 4, 5, tzinfo=tz)

    monkeypatch.setattr("core.models.datetime", FrozenClock)
    store = SQLiteSessionStore(tmp_path / "history.sqlite3")
    first = Session("first.test", "standard")
    second = Session("second.test", "standard")
    assert first.session_id.startswith("20260102_030405_")
    assert first.session_id != second.session_id
    store.save(first)
    store.save(second)
    assert store.count() == 2
    assert store.load(first.session_id).target == "first.test"
    assert store.load(second.session_id).target == "second.test"


def test_in_memory_store_survives_worker_save_until_closed():
    store = SQLiteSessionStore(":memory:")
    session = sample_session()
    try:
        with ThreadPoolExecutor(max_workers=1) as worker:
            worker.submit(store.save, session).result()
        assert store.count() == 1
        assert store.list_sessions()[0]["session_id"] == session.session_id
        assert store.load(session.session_id).as_dict() == session.as_dict()
    finally:
        store.close()
    store.close()
    with pytest.raises(sqlite3.ProgrammingError, match="closed"):
        store.count()


def test_disk_connections_close_on_success_and_failure(tmp_path, monkeypatch):
    connections = []
    connect = sqlite3.connect

    def record_connection(*args, **kwargs):
        db = connect(*args, **kwargs)
        connections.append(db)
        return db

    monkeypatch.setattr(sqlite3, "connect", record_connection)
    store = SQLiteSessionStore(tmp_path / "history.sqlite3")
    session = sample_session()
    store.save(session)
    store.load(session.session_id)
    session.target = None
    with pytest.raises(sqlite3.IntegrityError):
        store.save(session)
    assert store.count() == 1
    assert connections
    for db in connections:
        with pytest.raises(sqlite3.ProgrammingError, match="closed"):
            db.execute("SELECT 1")


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_only_new_history_files_and_directories_are_private_by_default(tmp_path):
    path = tmp_path / "local" / "data" / "history.sqlite3"
    SQLiteSessionStore(path).save(sample_session())
    for folder in (path.parent, path.parent.parent):
        assert S_IMODE(folder.stat().st_mode) == 0o700
    assert S_IMODE(path.stat().st_mode) == 0o600

    path.parent.chmod(0o750)
    path.chmod(0o640)
    assert SQLiteSessionStore(path).count() == 1
    assert S_IMODE(path.parent.stat().st_mode) == 0o750
    assert S_IMODE(path.stat().st_mode) == 0o640
