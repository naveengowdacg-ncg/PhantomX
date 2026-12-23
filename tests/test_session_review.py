"""Offline review and export tests. No live backend or workspace history is used."""

import json

import pytest

from core.models import Finding, Session, ToolResult
from core.storage import SQLiteSessionStore
from main import App
from reporting.reporter import Reporter
from reporting.review import SessionReview, export_reports


def record(name, *findings, status="success"):
    return ToolResult(
        name, "archive", "archive.test", "start", "end", 0,
        status=status, findings=list(findings),
    )


@pytest.fixture
def session():
    first = Finding(
        "Retention policy", "policy", severity=" HIGH ", score=89,
        source_tool="alpha", metadata={"verification_status": "unverified"},
        recommendation="Check retention. token=hiddenvalue",
    )
    second = Finding(
        "Retention policy", "policy", severity="low", score=10,
        source_tool="beta", metadata={"verification_status": "inconclusive"},
    )
    return Session(
        "archive.test", "profilemarker", session_id="identitymarker",
        started_at="2026-01-01T00:00:00Z",
        results=[
            record("alpha", Finding("Zulu", "policy", severity="low", score=20), first),
            record("beta", second, Finding("Alpha policy", "policy", severity="low", score=20)),
            record("other", Finding("About", "policy", severity="Informational", score=20),
                   status="missing"),
        ],
    )


def offline_app(tmp_path, current):
    # Skip normal startup, which opens the user's logs and database.
    app = App.__new__(App)
    app.reporter = Reporter(tmp_path)
    app.last_session = current
    app.target = "unchanged.test"
    return app


def test_matching_preserves_priority_and_distinguishes_conflicting_evidence(tmp_path, session):
    original = json.dumps(session.as_dict(), sort_keys=True)
    view = SessionReview(Reporter(tmp_path), session)

    assert [row[1] for row in view.rows] == ["Retention policy", "Alpha policy", "Zulu", "About"]
    assert list(view.matching("conflicts")) == [0]
    assert list(view.matching("high", "  BeTa  ")) == [0]
    assert list(view.matching("low", "policy")) == [1]
    assert list(view.matching("info")) == [3]
    assert list(view.matching("conflicts", "zulu")) == []
    details = view.details(0)
    assert "unverified" in details and "inconclusive" in details
    assert "disagree" in details and "hiddenvalue" not in details
    assert view.summary["conflict_count"] == 1
    assert view.summary["grouped_detection_count"] == 1
    assert json.dumps(session.as_dict(), sort_keys=True) == original


def test_review_profiles_have_distinct_disclosure_and_filtering(tmp_path, session, capsys):
    session.results[0].findings[1].evidence = "Recorded observation"
    session.results[1].findings[0].evidence = "Recorded observation"
    app = offline_app(tmp_path, session)
    app.dispatch("review summary")
    counts = capsys.readouterr().out
    assert "Executive summary" in counts and "Coverage is incomplete" in counts
    assert "archive.test" not in counts and "Retention policy" not in counts
    app.dispatch("review remediation shared")
    actions = capsys.readouterr().out
    assert "Showing 1 of 4" in actions and "Check retention." in actions
    assert "Recommended actions" in actions and "Recorded observation" not in actions
    app.dispatch("review evidence shared")
    details = capsys.readouterr().out
    assert "Recorded observation" in details and "Run 2" in details
    assert "Verification states disagree" in details
    assert "hiddenvalue" not in actions + details


def test_each_group_preserves_run_provenance_even_when_ids_repeat(tmp_path):
    item = Finding("Records policy", "policy", finding_id="repeated")
    session = Session("archive.test", "test", results=[
        record("alpha", item), record("ALPHA", item), record("beta", item, status="timeout"),
    ])
    reporter = Reporter(tmp_path)
    view = SessionReview(reporter, session)
    assert list(view.matching("shared")) == [0]
    assert view.rows[0][2:4] == ("alpha, beta", 3)
    assert "Run 3   ·   timeout" in view.details(0)
    assert view.details(0, "remediation").count("Review and validate this finding.") == 1
    payload = json.loads(reporter.write_json(session).read_text(encoding="utf-8"))
    records = payload["report_summary"]["correlation_groups"][0]["detections"]
    assert [(r["run_number"], r["run_status"]) for r in records] == [
        (1, "success"), (2, "success"), (3, "timeout"),
    ]
    html = reporter.write_html(session).read_text(encoding="utf-8")
    assert 'href="#run-3"' in html and 'id="run-3"' in html
    assert "Run 3" in reporter.write_markdown(session).read_text(encoding="utf-8")
    assert b"Run 3" in reporter.write_pdf(session).read_bytes()
    session.results.pop()
    assert not list(SessionReview(reporter, session).matching("shared"))


@pytest.mark.parametrize("score", [True, None, "not numeric", float("nan"), float("inf"), 10**400])
def test_invalid_scores_and_labels_have_no_invented_priority(tmp_path, score):
    finding = Finding("Example", "policy", score=score, severity={"unexpected": "field"})
    run = record("example", finding, status=["untrusted"])
    session = Session("archive.test", "test", results=[run])
    view = SessionReview(Reporter(tmp_path), session)
    assert view.rows[0][0] == "unknown"
    assert view.rows[0][-1] == "n/a"
    assert view.summary["run_counts"] == {"unknown": 1}
    assert view.summary["incomplete_count"] == 1


def test_summary_contains_only_known_counts_and_no_session_fields(tmp_path, session):
    session.results.append(record(
        "toolmarker", Finding("titlemarker", "categorymarker", severity="severitymarker",
                              evidence="evidencemarker"), status="statusmarker",
    ))
    session.notes.append("notemarker")
    path = Reporter(tmp_path).write_summary_json(session)
    assert path.name.startswith("summary_") and "identitymarker" not in path.name
    assert json.loads(path.read_text(encoding="utf-8")) == {
        "schema_version": 1,
        "report_summary": {
            "raw_finding_count": 6, "distinct_report_entry_count": 5,
            "grouped_detection_count": 1, "conflict_count": 1, "multi_source_count": 1,
            "incomplete_count": 2,
            "run_counts": {"success": 2, "unavailable": 1, "unknown": 1},
            "severity_counts": {
                "critical": 0, "high": 1, "medium": 0, "low": 2, "info": 1, "unknown": 1,
            },
        },
    }


def test_all_omits_raw_archive_and_only_explicit_json_preserves_raw_data(tmp_path, session, capsys):
    app = offline_app(tmp_path, session)
    result = session.results[0]
    result.stdout = "stdoutmarker"
    result.stderr = "diagnosticmarker " + "x" * 600
    result.command = ["commandmarker"]
    session.notes.extend([
        "Offline review",
        "Tool alpha finished with status failed: " + result.stderr[:500],
        result.stderr + " for alpha.",
    ])
    finding = result.findings[0]
    finding.evidence = "https://credentialmarker:" + "x" * 2200 + "@archive.test/view?q=hiddenvalue"
    original = json.loads(json.dumps(session.as_dict()))
    assert app.dispatch("report all")
    files = list(tmp_path.iterdir())
    assert len(files) == 4
    assert {path.suffix for path in files} == {".md", ".pdf", ".html", ".json"}
    assert next(tmp_path.glob("*.json")).name.startswith("summary_")
    for path in files:
        data = path.read_bytes()
        for secret in (b"stdoutmarker", b"diagnosticmarker", b"commandmarker",
                       b"credentialmarker", b"hiddenvalue"):
            assert secret not in data, path.name
    assert "Offline review" in next(tmp_path.glob("*.md")).read_text(encoding="utf-8")

    assert app.dispatch("report json")
    assert "sensitive" in capsys.readouterr().out.lower()
    raw = json.loads(next(tmp_path.glob("session_*.json")).read_text(encoding="utf-8"))
    assert raw["results"] == original["results"]
    assert raw["notes"] == original["notes"]


def test_cli_history_choice_does_not_change_active_target(tmp_path, session, monkeypatch, capsys):
    app = offline_app(tmp_path, None)
    app.storage = SQLiteSessionStore(tmp_path / "synthetic.sqlite3")
    session.target = "https://credentialmarker:password@archive.test/path?key=hiddenvalue"
    app.storage.save(session)
    app.storage.save(Session("other.test", "test", started_at="2026-01-02T00:00:00Z"))
    answers = iter(["", "0", "2"])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    for _ in range(2):
        assert app.dispatch("load")
        assert app.last_session is None
    assert app.dispatch("load")
    assert app.last_session.session_id == session.session_id
    assert app.target == "unchanged.test"
    assert app.dispatch("review conflicts BETA")
    text = capsys.readouterr().out
    assert "Showing 1 of 4" in text and "Retention policy" in text
    assert "Zulu" not in text and "credentialmarker" not in text and "hiddenvalue" not in text


def test_cli_results_do_not_print_commands_or_raw_diagnostics(tmp_path, session, capsys):
    app = offline_app(tmp_path, session)
    result = session.results[0]
    result.command = ["commandmarker"]
    result.stdout = "stdoutmarker"
    result.stderr = "diagnosticmarker"
    result.duration_seconds = "unknown"
    result.findings[0].score = None
    result.findings[0].evidence = "\x1b[32mText\x1b[0m\nAuthorization: Bearer hiddenvalue"
    assert app.dispatch("results")
    assert app.dispatch("results alpha")
    text = capsys.readouterr().out
    assert "Text" in text and "n/a" in text
    for secret in ("commandmarker", "stdoutmarker", "diagnosticmarker", "\x1b", "hiddenvalue"):
        assert secret not in text


def test_cli_format_prompt_defaults_to_html_and_rejects_unknown_choices(tmp_path, session, monkeypatch):
    app = offline_app(tmp_path, session)
    answers = iter(["unknown", ""])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    assert app.dispatch("report")
    assert not list(tmp_path.iterdir())
    assert app.dispatch("report")
    assert [path.suffix for path in tmp_path.iterdir()] == [".html"]


def test_failed_publication_keeps_previous_report_and_removes_partial_file(
    tmp_path, session, monkeypatch,
):
    reporter = Reporter(tmp_path)
    path = reporter.write_summary_json(session)
    before = path.read_bytes()
    session.results.clear()

    def reject_replace(source, destination):
        assert source.parent == destination.parent == tmp_path
        assert source.read_bytes() != before
        raise PermissionError("synthetic failure")

    with monkeypatch.context() as patch:
        patch.setattr("reporting.reporter.os.replace", reject_replace)
        [(name, created, error)] = export_reports(reporter, session, "summary")
    assert name == "json" and created is None and isinstance(error, PermissionError)
    assert path.read_bytes() == before
    assert list(tmp_path.iterdir()) == [path]
