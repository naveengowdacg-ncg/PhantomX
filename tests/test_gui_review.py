"""Exercise the real Tk review controls with an isolated, offline backend."""

import json
import time
import tkinter as tk
from tkinter import ttk
from types import SimpleNamespace

import pytest

from core.local_checks import LocalChecks
from core.models import Finding, Session, ToolResult
from core.storage import SQLiteSessionStore
from gui import PhantomXGUI
from reporting.reporter import Reporter


@pytest.fixture(scope="module")
def desktop():
    try:
        root = tk.Tk()
    except tk.TclError as error:
        pytest.skip(f"Tk display unavailable ({error})")
    root.withdraw()
    yield root
    root.destroy()


@pytest.fixture
def window(desktop, tmp_path):
    root = tk.Toplevel(desktop)
    root.withdraw()
    errors = []
    desktop.report_callback_exception = lambda *error: errors.append(error)
    backend = SimpleNamespace(
        settings={"scope_required": True, "allowed_profiles": ["review"], "default_profile": "review"},
        registry=SimpleNamespace(list=lambda: []),
        workflow=SimpleNamespace(PROFILE_SEMANTICS={}),
        tool_preflight=SimpleNamespace(inspect=lambda *args, **kwargs: []),
        reporter=Reporter(tmp_path), storage=SQLiteSessionStore(":memory:"),
    )
    backend.checks = LocalChecks(backend)
    try:
        yield PhantomXGUI(root, backend)
        assert not errors
    finally:
        for timer in root.tk.call("after", "info"):
            root.after_cancel(timer)
        backend.storage.close()
        root.destroy()


def sample():
    findings = [
        Finding("Retention", "policy", severity="high", score=77, source_tool="audit",
                metadata={"verification_status": "reviewed"}),
        Finding("Retention", "policy", severity="high", score=70, source_tool="records",
                metadata={"verification_status": "pending"}),
        Finding("Access review", "policy", severity="low", score=22, source_tool="audit"),
    ]
    result = ToolResult("audit", "policy", "archive.test", "", "", 0, findings=findings,
                        stderr="raw message", duration_seconds=None)
    return Session("archive.test", "review", results=[result])


def children(widget):
    for child in widget.winfo_children():
        yield child
        yield from children(child)


def test_history_search_and_review_preserve_target(window):
    original_target = window.target_var.get()
    session = sample()
    window.backend.storage.save(session)
    window.backend.storage.save(Session("other.test", "review"))
    window.history_button.invoke()
    dialog = next(child for child in window.root.winfo_children() if isinstance(child, tk.Toplevel))
    widgets = list(children(dialog))
    search = next(child for child in widgets if isinstance(child, ttk.Entry))
    search.insert(0, "ARCHIVE")
    table = next(child for child in widgets if isinstance(child, ttk.Treeview))
    assert len(table.get_children()) == 1
    button = next(child for child in widgets
                  if isinstance(child, ttk.Button) and child["text"] == "Open for review")
    button.invoke()
    window.root.update()
    assert window.current_session.session_id == session.session_id
    assert window.target_var.get() == original_target
    assert not window.sidebar.winfo_manager()
    window.focus_button.invoke()
    assert window.sidebar.winfo_manager() == "grid"
    assert window.match_label["text"] == "2 of 2"
    assert "Verification states disagree" in window.details_text.get("1.0", "end")
    window.filter_var.set("Conflicts")
    assert window.match_label["text"] == "1 of 2"
    window.search_var.set("absent")
    assert "No matching findings" in window.details_text.get("1.0", "end")
    window._reset_filters()
    window._sort_findings("title")
    first = window.findings_tree.get_children()[0]
    assert window.findings_tree.set(first, "title") == "Access review"
    window.runs_tree.selection_set(window.runs_tree.get_children()[0])
    window.root.update()
    assert "3 detections" in window.run_details["text"]
    assert "raw message" not in window.run_details["text"]


def test_review_profiles_switch_without_stale_evidence(window):
    session = sample()
    session.results[0].findings.append(Finding("Record", "policy", severity="info"))
    window._populate_session(session)
    window.filter_var.set("Shared")
    assert window.match_label["text"] == "1 of 3"
    window.review_profile.set("Summary")
    window.root.update()
    assert "Executive summary" in window.details_text.get("1.0", "end")
    assert "Retention" not in window.details_text.get("1.0", "end")
    assert window.report_var.get() == "Summary JSON"
    window.review_profile.set("Remediation")
    assert window.match_label["text"] == "2 of 3"
    assert "Recommended actions" in window.details_text.get("1.0", "end")
    window.review_profile.set("Evidence")
    assert window.match_label["text"] == "3 of 3"
    assert "Run 1" in window.details_text.get("1.0", "end")


def test_gui_export_respects_raw_cancel_and_includes_filtered_results(window, tmp_path, monkeypatch):
    window._populate_session(sample())
    window.search_var.set("retention")
    monkeypatch.setattr("gui.messagebox.askyesno", lambda *args, **kwargs: False)
    window.report_var.set("Raw JSON archive")
    window.export_button.invoke()
    assert not window.exporting and not list(tmp_path.iterdir())
    messages = []
    monkeypatch.setattr("gui.messagebox.showinfo", lambda title, body, **kwargs: messages.append(body))
    window.report_var.set("All review formats")
    window.export_button.invoke()
    assert window.exporting
    until = time.monotonic() + 5
    while window.exporting and time.monotonic() < until:
        window.root.update()
        time.sleep(0.01)
    assert not window.exporting and len(messages) == 1
    assert len(list(tmp_path.iterdir())) == 4
    payload = json.loads(next(tmp_path.glob("summary_*.json")).read_text(encoding="utf-8"))
    assert payload["report_summary"]["distinct_report_entry_count"] == 2
    assert window.match_label["text"] == "1 of 2"


def test_comparison_reset_and_filtered_run_numbers(window, tmp_path, monkeypatch):
    earlier = sample()
    earlier.started_at = "2025-01-01T00:00:00Z"
    earlier.results[0].findings.pop()
    window.backend.storage.save(earlier)
    current = sample()
    current.started_at = "2026-01-01T00:00:00Z"
    current.results.append(ToolResult("review", "policy", current.target, "", "", None,
                                     status="timeout", stderr="sensitive diagnostic"))
    window._populate_session(current)
    window.run_filter.set("Incomplete")
    assert window.runs_tree.get_children() == ("2",)
    assert "time limit" in window.run_details["text"]
    assert "sensitive diagnostic" not in window.run_details["text"]
    panel = window.comparison
    window.notebook.select(panel)
    window.root.update()
    assert panel.comparison.counts["Uncertain"] == 1
    panel.kind.set("Uncertain")
    panel.query.set("access")
    assert panel.counter["text"] == "1 of 2"
    assert "Access review" in panel.detail.get("1.0", "end")
    monkeypatch.setattr("comparison_panel.messagebox.showinfo", lambda *args, **kwargs: None)
    panel.export.invoke()
    assert "Retention" in next(tmp_path.glob("comparison_*.html")).read_text(encoding="utf-8")
    window._populate_session(earlier)
    assert panel.comparison is None and not panel.tree.get_children()
    assert panel.export.instate(("disabled",))


def test_loopback_profiles_real_checks_and_comparison(desktop, tmp_path, monkeypatch):
    from main import App

    monkeypatch.chdir(tmp_path)
    root = tk.Toplevel(desktop)
    root.withdraw()
    backend = App()
    panel = PhantomXGUI(root, backend)

    def run():
        panel.start_button.invoke()
        deadline = time.monotonic() + 5
        while panel.run_thread and time.monotonic() < deadline:
            root.update()
            time.sleep(0.01)
        assert panel.run_thread is None
        assert panel.target_entry.instate(("readonly",))
        assert panel.profile_combo.instate(("readonly",))

    try:
        assert set(panel.target_entry["values"]) == {"localhost", "127.0.0.1", "::1"}
        panel.target_var.set("example.test")
        run()
        assert backend.storage.count() == 0
        panel.target_var.set("127.0.0.1")
        panel.profile_var.set("demo")
        panel._profile_changed()
        assert panel._selected_names() == {"demo"}
        run()
        assert panel.review.summary["local_outcomes"]["review"] == 3
        panel.scenario_var.set("protected")
        run()
        assert panel.review.summary["local_outcomes"]["pass"] == 3
        assert backend.storage.count() == 2
        panel.comparison.refresh()
        assert panel.comparison.comparison.counts["Changed"] == 3
        panel.profile_var.set("privacy")
        panel._profile_changed()
        assert panel._selected_names() == {"privacy", "history"}
        assert not panel.lab_options.winfo_manager()
        monkeypatch.setattr("gui.simpledialog.askstring", lambda *a, **kw: "exam")
        panel.preset_button.invoke()
        assert backend.checks.presets["exam"] == ("privacy", "history")
        panel.preset_button.invoke()
        assert "exam" not in backend.checks.presets
    finally:
        for timer in root.tk.call("after", "info"):
            root.after_cancel(timer)
        root.destroy()
        backend.storage.close()
        for handler in list(backend.logger.handlers):
            backend.logger.removeHandler(handler)
            handler.close()
