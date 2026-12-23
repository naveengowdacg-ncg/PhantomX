"""Live fixture tests never target an existing service, even on localhost."""

import json
from pathlib import Path
import socket
import subprocess
import threading

import pytest

from core.local_checks import CHECKS
from core.scope import TargetScope, TargetScopeError
from main import App
from reporting.comparison import SessionComparison
from reporting.review import SessionReview, export_reports


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: pytest.fail("unexpected DNS"))
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **kw: pytest.fail("unexpected process"))
    backend = App()
    try:
        yield backend
    finally:
        backend.storage.close()
        for handler in list(backend.logger.handlers):
            backend.logger.removeHandler(handler)
            handler.close()


@pytest.mark.parametrize("host", [
    "192.0.2.1", "10.0.0.1", "192.168.1.1", "0.0.0.0", "::", "::ffff:127.0.0.1",
    "localhost.example", "localhost.", "127.1", "127.0.0.1:80", "http://127.0.0.1",
    "::1%eth0", "127.0.0.1/32", "example.test", "127.0.0.1@invalid", "127.0.0.1\n",
])
def test_neither_old_settings_nor_manual_input_can_expand_scope(app, monkeypatch, host):
    monkeypatch.setattr(socket, "socket", lambda *a, **kw: pytest.fail("unexpected socket"))
    app.scope.scope_required = False
    app.scope.authorized_targets = ["0.0.0.0/0", "::/0", "*.test"]
    with pytest.raises(TargetScopeError):
        app.checks.run(host, "demo")
    with pytest.raises(TargetScopeError):
        app.scope.validate(host)
    app.target = host
    app.run_profile("full")
    assert app.storage.count() == 0


@pytest.mark.parametrize("address", [
    "http://127.0.0.1@external.test", "http://external.test@127.0.0.1",
    "http://127.0.0.1/path", "127.0.0.1:0", "127.0.0.1:65536",
    "http://[::1].example.test", "192.0.2.8", "example.test", "[::1]@example.test:80",
])
def test_adapter_gate_remains_closed_without_resolution(address):
    with pytest.raises(TargetScopeError):
        TargetScope(False, []).validate_scan_target(address, require_resolution=False)


def test_url_authorization_remains_local_even_with_legacy_policy():
    with pytest.raises(TargetScopeError):
        TargetScope(False, []).validate_url("https://example.test/path")


def test_live_fixture_uses_only_its_own_socket_and_compares_real_responses(app, monkeypatch):
    bound = []
    original = socket.socket

    class Monitored(original):
        def bind(self, where):
            assert where == ("127.0.0.1", 0)
            super().bind(where)
            bound.append(self.getsockname())

        def connect(self, where):
            assert where == bound[-1]
            return super().connect(where)

    monkeypatch.setattr(socket, "socket", Monitored)
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.invalid")
    app.dispatch("target localhost")
    app.dispatch("scan demo baseline")
    before = app.last_session
    app.dispatch("scan demo protected")
    after = app.last_session
    assert len(bound) == 2
    assert before.target == after.target == "127.0.0.1"
    assert app.storage.count() == 2
    for session in (before, after):
        assert session.results[0].status == "success"
        assert session.results[0].command == []
        assert all(f.score == 0 for f in session.results[0].findings)
    assert len(list(SessionReview(app.reporter, before).matching(profile="remediation"))) == 3
    assert not list(SessionReview(app.reporter, after).matching(profile="remediation"))
    comparison = SessionComparison(app.reporter, app.storage.load(before.session_id), after)
    assert comparison.counts["Changed"] == 3
    assert all(row.before == "Review" and row.after == "Pass" for row in comparison.rows)
    exports = list(export_reports(app.reporter, before, "all"))
    assert len(exports) == 4 and all(path.is_file() and error is None for _, path, error in exports)
    raw = next(app.reporter.dir.glob("summary*.json")).read_text("utf-8")
    assert "127.0.0.1" not in raw
    assert json.loads(raw)["report_summary"]["local_outcomes"]["review"] == 3
    for ext in ("html", "md"):
        assert "3 need review" in next(app.reporter.dir.glob("*." + ext)).read_text("utf-8")


def test_ipv6_lab_when_available(app):
    try:
        with socket.socket(socket.AF_INET6) as sock:
            sock.bind(("::1", 0))
    except OSError:
        pytest.skip("IPv6 loopback unavailable")
    result = app.checks.run("::1", "demo", scenario="protected").results[0]
    assert result.target == "::1" and result.status == "success"
    assert all(f.metadata["verification_status"] == "local_pass" for f in result.findings)


def test_profiles_do_not_launch_external_tools_or_read_archives(app, monkeypatch):
    monkeypatch.setattr(socket, "socket", lambda *a, **kw: pytest.fail("unexpected socket"))
    (app.reporter.dir / "session_private.json").write_text("secret-marker", encoding="utf-8")
    for command in ("scan nmap", "tools add other recon scanner", "scan profile aggressive",
                    "scan demo bad", "scan demo protected extra", "scan policy invalid"):
        app.dispatch(command)
    assert app.storage.count() == 0
    app.dispatch("scan profile privacy")
    assert [run.tool for run in app.last_session.results] == ["privacy", "history"]
    assert "secret-marker" not in json.dumps(app.last_session.as_dict())
    assert app.last_session.results[0].findings[0].metadata["verification_status"] == "local_review"
    app.dispatch("scan policy runtime policy")
    assert [run.tool for run in app.last_session.results] == ["policy", "runtime"]
    app.dispatch("scan")
    assert [run.tool for run in app.last_session.results] == ["policy", "runtime", "privacy", "history"]


def test_scope_policy_diagnostic_and_database_error_are_bounded(app, monkeypatch):
    app.settings["authorized_targets"].append("private.example.test")
    monkeypatch.setattr(app.storage, "quick_check", lambda: False)
    session = app.checks.run("127.0.0.1", "standard", ["policy", "history"])
    assert "private.example.test" not in json.dumps(session.as_dict())
    assert all(run.findings[0].metadata["verification_status"] == "local_review" for run in session.results)


def test_integrity_reports_changed_files_without_content(app, monkeypatch, tmp_path):
    monkeypatch.setattr("core.local_checks._PROJECT", tmp_path)
    monkeypatch.setattr("core.local_checks._SOURCES", ("main.py",))
    path = tmp_path / "main.py"
    path.write_text("private-content", encoding="utf-8")
    app.dispatch("scan integrity")
    first = app.last_session
    assert "private-content" not in json.dumps(first.as_dict())
    path.write_text("different", encoding="utf-8")
    app.dispatch("scan integrity")
    diff = SessionComparison(app.reporter, first, app.last_session)
    assert diff.counts["Changed"] == 1
    assert "evidence" in diff.rows[0].explanation


def test_errors_and_cancellation_preserve_incomplete_coverage(app, monkeypatch):
    def timeout(*args):
        raise TimeoutError("never persist diagnostic text")

    monkeypatch.setattr("core.local_checks._lab_headers", timeout)
    session = app.checks.run("127.0.0.1", "full")
    assert [r.tool for r in session.results] == list(CHECKS)
    assert [r.status for r in session.results] == ["success"] * (len(CHECKS) - 1) + ["timeout"]
    assert "never persist" not in json.dumps(session.as_dict())
    cancel = threading.Event()
    cancel.set()
    session = app.checks.run("127.0.0.1", "full", cancel=cancel)
    assert all(r.status == "cancelled" and not r.findings for r in session.results)


def test_temporary_preset_allows_only_builtin_names_and_never_writes_config(app):
    app.dispatch("preset add study integrity privacy")
    assert app.checks.presets == {"study": ("privacy", "integrity")}
    app.dispatch("preset add study demo")
    app.dispatch("preset add full demo")
    app.dispatch("preset add untrusted custom.exe")
    app.dispatch("preset add ../path policy")
    app.dispatch("preset add invalid demo https://example.test")
    assert app.checks.presets == {"study": ("privacy", "integrity")}
    app.dispatch("scan profile study")
    assert app.last_session.profile == "local-study"
    assert [run.tool for run in app.last_session.results] == ["privacy", "integrity"]
    app.dispatch("preset remove study")
    app.dispatch("scan profile study")
    assert not app.checks.presets
    assert app.storage.count() == 1
    assert not Path("config").exists()
