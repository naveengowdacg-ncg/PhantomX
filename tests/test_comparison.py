"""Synthetic history and reporting tests. These records never launch a scanner."""
import copy
from dataclasses import replace
import json

import pytest

from core.models import Finding, Session, ToolResult
from core.storage import SQLiteSessionStore
from main import App
from reporting.comparison import SessionComparison, previous_sessions
from reporting.health import session_health
from reporting.reporter import Reporter


def session(day, *titles, target="archive.test"):
    findings = [
        Finding(title, "policy", severity="medium", score=51, evidence="example", target=target,
                source_tool="register", recommendation="Record the owner.")
        for title in titles
    ]
    run = ToolResult("register", "review", target, "", "", 0, findings=findings)
    return Session(target, "audit", session_id=f"review-{day}",
                   started_at=f"2026-01-{day:02}T09:00:00Z", results=[run])


def test_comparison_reports_differences_without_mutating_records(tmp_path):
    before = session(1, "Ownership", "Last review", "Legacy policy")
    after = session(2, "Ownership", "Last review", "New policy")
    after.results[0].findings[1].severity = "high"
    after.results[0].findings[1].score = 78
    after.results[0].findings[1].metadata["verification_status"] = "inconclusive"
    frozen = copy.deepcopy((before, after))
    comparison = SessionComparison(Reporter(tmp_path), before, after)
    assert comparison.counts == {
        "New": 1, "Changed": 1, "Repeated": 1, "Not observed": 1, "Uncertain": 0,
    }
    assert "rating" in comparison.rows[1].explanation
    assert "verification" in comparison.rows[1].explanation
    assert "does not prove remediation" in comparison.rows[-1].explanation
    assert (before, after) == frozen


@pytest.mark.parametrize("cause", ["timeout", "skipped", "scope_denied", "different profile", "missing run"])
def test_incomplete_or_changed_coverage_cannot_claim_a_fix_or_new_issue(tmp_path, cause):
    before, after = session(1, "First"), session(2, "Second")
    if cause == "different profile":
        after.profile = "other"
    elif cause == "missing run":
        after.results.clear()
    else:
        after.results[0].status = cause
    comparison = SessionComparison(Reporter(tmp_path), before, after)
    assert comparison.warnings
    assert {row.status for row in comparison.rows} == {"Uncertain"}


def test_colliding_titles_are_uncertain_unless_identity_is_unique(tmp_path):
    before = session(1, "Review", "Review")
    before.results[0].findings[1].evidence = "different"
    after = session(2, "Review")
    comparison = SessionComparison(Reporter(tmp_path), before, after)
    assert comparison.counts["Uncertain"] == 3
    assert not comparison.counts["Repeated"]


def test_comparison_stops_on_wrong_or_reversed_baseline(tmp_path):
    reporter = Reporter(tmp_path)
    now = session(2)
    for baseline in (None, now, session(3), session(1, target="different.test"),
                     replace(session(1), started_at="malformed")):
        with pytest.raises(ValueError):
            SessionComparison(reporter, baseline, now)
    assert not list(tmp_path.iterdir())


def test_recent_history_uses_canonical_ip_and_absolute_time():
    store = SQLiteSessionStore(":memory:")
    try:
        first = session(1, target="2001:db8::1")
        later = session(2, target="2001:db8::1")
        later.started_at = "2026-01-02T11:00:00+04:00"
        now = session(3, target="2001:0db8:0:0:0:0:0:1")
        for item in (first, later, now, session(4), session(5, target="2001:db8::1")):
            store.save(item)
        assert [r["session_id"] for r in previous_sessions(store, now)] == ["review-2", "review-1"]
    finally:
        store.close()


def test_cli_history_selection_and_html_escape_untrusted_text(tmp_path, monkeypatch, capsys):
    app = App.__new__(App)
    app.reporter = Reporter(tmp_path)
    app.storage = SQLiteSessionStore(tmp_path / "test.sqlite3")
    app.storage.save(session(1, "Prior review"))
    current = session(2, "<script>alert(1)</script>")
    current.results[0].stdout = "confidential raw output"
    current.results[0].findings[0].recommendation = "Visit https://alice:password@test.local/?token=secret"
    app.last_session, app.target = current, "unchanged.test"
    monkeypatch.setattr("builtins.input", lambda _: "1")
    assert app.dispatch("compare --html")
    output = capsys.readouterr().out
    html = next(tmp_path.glob("comparison_*.html")).read_text(encoding="utf-8")
    assert "Prior review" in html and "&lt;script&gt;" in html
    assert "Content-Security-Policy" in html and "<script>" not in html
    assert "New 1" in output and "Not observed 1" in output
    for secret in ("confidential raw output", "alice", "password", "token=secret"):
        assert secret not in output and secret not in html
    assert app.last_session is current and app.target == "unchanged.test"
    assert app.storage.count() == 1


def test_health_explains_status_without_raw_diagnostics_in_human_reports(tmp_path, capsys):
    current = session(2)
    current.results = [
        ToolResult("subfinder", "example", "127.0.0.1", "", "", 0, status="skipped",
                   stderr="subfinder domain-based enumeration requires a domain name; secretmarker"),
        ToolResult("nikto", "example", "127.0.0.1", "", "", None, status="timeout",
                   duration_seconds=25.25, stderr="secretmarker"),
        ToolResult("other", "example", "archive.test", "", "", 0, duration_seconds=None),
    ]
    app = App.__new__(App)
    app.last_session = current
    app.reporter = reporter = Reporter(tmp_path)
    assert app.dispatch("health incomplete")
    output = capsys.readouterr().out
    assert "2 of 3" in output and "domain-only" in output and "25.25s" in output
    assert app.dispatch("health nikto")
    filtered = capsys.readouterr().out
    assert "time limit" in filtered and "subfinder" not in filtered
    assert session_health(current)[2].duration == "duration unknown"
    for content in (output, reporter.write_html(current).read_text(encoding="utf-8"),
                    reporter.write_markdown(current).read_text(encoding="utf-8"),
                    reporter.write_pdf(current).read_bytes().decode("latin1")):
        assert "secretmarker" not in content
        assert "time limit" in content and "domain-only" in content
    payload = json.loads(reporter.write_json(current).read_text(encoding="utf-8"))
    assert payload["report_summary"]["run_health"][1]["status"] == "timeout"
    assert payload["results"][1]["stderr"] == "secretmarker"
