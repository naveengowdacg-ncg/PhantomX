"""Tkinter desktop interface for the existing PhantomX assessment backend."""

import copy
import json
import os
import queue
import tempfile
import threading
from pathlib import Path
import tkinter as tk
from tkinter import messagebox, ttk

from comparison_panel import ComparisonPanel
from core.models import Session
from core.scope import TargetScope
from core.settings import load_settings
from main import App
from reporting.health import session_health
from reporting.reporter import Reporter
from reporting.review import SessionReview, export_reports, single_line


BASE_DIR = Path(__file__).resolve().parent
SETTINGS_FILE = BASE_DIR / "config" / "settings.json"


def validate_scope_configuration(settings, scope_required, authorized_targets):
    """Normalize scope settings through the backend's existing validator."""
    candidate = dict(settings)
    candidate["scope_required"] = bool(scope_required)
    candidate["authorized_targets"] = list(authorized_targets)
    with tempfile.TemporaryDirectory(prefix="phantomx-scope-") as directory:
        path = Path(directory) / "settings.json"
        path.write_text(json.dumps(candidate, indent=2), encoding="utf-8")
        return load_settings(path)


def build_scope(settings, target, scope_required, authorized_targets):
    """Build a real TargetScope and validate a target against it."""
    validated = validate_scope_configuration(settings, scope_required, authorized_targets)
    scope = TargetScope(validated["scope_required"], validated["authorized_targets"])
    return validated, scope, scope.validate(target)


class SelectedToolRegistry:
    """Apply the GUI's per-run tool selection without changing the saved registry."""

    def __init__(self, tools, selected_names):
        selected_names = set(selected_names)
        self._tools = copy.deepcopy(list(tools))
        for tool in self._tools:
            if isinstance(tool, dict):
                name = tool.get("name")
                tool["enabled"] = isinstance(name, str) and name in selected_names

    def list(self):
        return self._tools


class ObservedAdapterManager:
    """Delegate to real adapters and publish their actual start/finish events."""

    def __init__(self, delegate, event_queue):
        self.delegate = delegate
        self.events = event_queue
        self.counter = 0
        self.lock = threading.Lock()

    def run(self, tool, target, *args, **kwargs):
        with self.lock:
            self.counter += 1
            run_id = str(self.counter)
        name = tool.get("name", "unknown") if isinstance(tool, dict) else "unknown"
        self.events.put(("started", run_id, name, target))
        try:
            result = self.delegate.run(tool, target, *args, **kwargs)
        except Exception as exc:
            self.events.put(("failed", run_id, name, target, str(exc)))
            raise
        self.events.put(("finished", run_id, result))
        return result


class PhantomXGUI:
    """Desktop controls and live views for actual PhantomX assessment sessions."""

    REPORT_FORMATS = {
        "HTML report": "html", "Printable PDF": "pdf", "Markdown": "markdown",
        "Summary JSON": "summary", "All review formats": "all", "Raw JSON archive": "json",
    }

    COLORS = {
        "background": "#0b1220",
        "panel": "#111b2e",
        "field": "#17243a",
        "text": "#e7eef8",
        "muted": "#9cafc7",
        "accent": "#59d7bd",
        "accent_dark": "#153d3a",
        "warning": "#edc16b",
        "danger": "#f17878",
    }

    def __init__(self, root, backend=None):
        self.root = root
        self.backend = backend or App(str(SETTINGS_FILE))
        self.events = queue.Queue()
        self.run_thread = None
        self.current_session = None
        self.review = None
        self.health_rows = []
        self.exporting = False
        self.sort_column = "score"
        self.descending = True
        self.completed_runs = 0
        self.close_when_idle = False
        self.tool_vars = {}
        self.tool_checks = []
        self.tool_status_labels = {}

        self.root.title("PhantomX — Assessment Console")
        self.root.geometry("1280x830")
        self.root.minsize(1060, 700)
        self.root.configure(background=self.COLORS["background"])
        self._style()
        self._build()
        self._refresh_availability()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(100, self._drain_events)

    def _style(self):
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(".", background=self.COLORS["panel"], foreground=self.COLORS["text"], fieldbackground=self.COLORS["field"], font=("Segoe UI", 10))
        style.configure("TFrame", background=self.COLORS["background"])
        style.configure("Panel.TFrame", background=self.COLORS["panel"])
        style.configure("TLabel", background=self.COLORS["panel"], foreground=self.COLORS["text"])
        style.configure("Muted.TLabel", background=self.COLORS["panel"], foreground=self.COLORS["muted"])
        style.configure("Title.TLabel", background=self.COLORS["background"], foreground=self.COLORS["text"], font=("Segoe UI Semibold", 20))
        style.configure("Section.TLabel", background=self.COLORS["panel"], foreground=self.COLORS["accent"], font=("Segoe UI Semibold", 11))
        style.configure("TButton", background=self.COLORS["field"], foreground=self.COLORS["text"], padding=(10, 7))
        style.map("TButton", background=[("active", "#223653"), ("disabled", "#182338")])
        style.configure("Accent.TButton", background=self.COLORS["accent_dark"], foreground=self.COLORS["accent"])
        style.configure("Danger.TButton", background="#48272d", foreground="#ffdada")
        style.configure("TCheckbutton", background=self.COLORS["panel"], foreground=self.COLORS["text"])
        style.configure("TCombobox", fieldbackground=self.COLORS["field"], background=self.COLORS["field"])
        style.map("TCombobox", fieldbackground=[("readonly", self.COLORS["field"])],
                  foreground=[("readonly", self.COLORS["text"])])
        style.configure("TEntry", insertcolor=self.COLORS["accent"], padding=(6, 5))
        style.configure("Treeview", background=self.COLORS["field"], fieldbackground=self.COLORS["field"], foreground=self.COLORS["text"], rowheight=27)
        style.configure("Treeview.Heading", background="#1c2b43", foreground=self.COLORS["muted"], relief="flat")
        style.map("Treeview", background=[("selected", "#24544f")])
        style.configure("TNotebook", background=self.COLORS["background"], borderwidth=0)
        style.configure("TNotebook.Tab", background=self.COLORS["panel"], foreground=self.COLORS["muted"], padding=(14, 8))
        style.map("TNotebook.Tab", background=[("selected", self.COLORS["field"])], foreground=[("selected", self.COLORS["accent"])])
        style.configure("Horizontal.TProgressbar", background=self.COLORS["accent"], troughcolor=self.COLORS["field"])
        for name in ("TButton", "TNotebook", "TNotebook.Tab", "TCombobox", "TEntry", "Treeview", "Horizontal.TProgressbar"):
            style.configure(name, bordercolor="#304661", lightcolor=self.COLORS["field"],
                            darkcolor=self.COLORS["field"], arrowcolor=self.COLORS["text"])
        for name in ("Vertical.TScrollbar", "Horizontal.TScrollbar"):
            style.configure(name, background="#304661", troughcolor=self.COLORS["field"],
                            bordercolor=self.COLORS["panel"], arrowcolor=self.COLORS["muted"],
                            darkcolor="#304661", lightcolor="#304661")
        style.configure("Header.TLabel", background=self.COLORS["background"], foreground=self.COLORS["muted"])

    def _panel(self, parent, **grid_options):
        panel = ttk.Frame(parent, style="Panel.TFrame", padding=14)
        panel.grid(**grid_options)
        return panel

    def _build(self):
        outer = ttk.Frame(self.root, padding=18)
        outer.pack(fill="both", expand=True)

        header = ttk.Frame(outer)
        header.pack(fill="x", pady=(0, 14))
        ttk.Label(header, text="PhantomX", style="Title.TLabel").pack(side="left")
        ttk.Label(header, text="ASSESSMENT WORKSPACE", style="Header.TLabel").pack(side="left", padx=(14, 0), pady=(8, 0))
        self.history_button = ttk.Button(header, text="Saved sessions", command=self._open_history)
        self.history_button.pack(side="right", padx=(14, 0))
        self.focus_button = ttk.Button(header, text="Focus review", state="disabled",
                                       command=lambda: self._focus_review(bool(self.sidebar.winfo_manager())))
        self.focus_button.pack(side="right", padx=(14, 0))
        self.header_status = ttk.Label(header, text="Ready", style="Header.TLabel")
        self.header_status.pack(side="right", pady=(8, 0))

        content = ttk.Frame(outer)
        content.pack(fill="both", expand=True)
        content.columnconfigure(0, weight=0, minsize=370)
        content.columnconfigure(1, weight=1)
        content.rowconfigure(0, weight=1)

        self.sidebar = ttk.Frame(content)
        self.sidebar.grid(row=0, column=0, sticky="nsew", padx=(0, 12))
        self.sidebar.columnconfigure(0, weight=1)
        self.sidebar.rowconfigure(0, weight=1)
        # Keep the footer visible even when the sidebar exceeds the window height.
        viewport = tk.Canvas(self.sidebar, width=1, height=1, highlightthickness=0,
                             background=self.COLORS["background"])
        viewport.grid(row=0, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(self.sidebar, orient="vertical", command=viewport.yview)
        scroll.grid(row=0, column=1, sticky="ns")
        viewport.configure(yscrollcommand=scroll.set)
        left = ttk.Frame(viewport)
        frame_id = viewport.create_window(0, 0, window=left, anchor="nw")
        viewport.bind("<Configure>", lambda event: viewport.itemconfigure(frame_id, width=event.width))
        left.bind("<Configure>", lambda event: viewport.configure(scrollregion=viewport.bbox("all")))
        left.columnconfigure(0, weight=1)
        left.rowconfigure(2, weight=1)

        scope = self._panel(left, row=0, column=0, sticky="ew", pady=(0, 10))
        ttk.Label(scope, text="Scope", style="Section.TLabel").pack(anchor="w", pady=(0, 8))
        ttk.Label(scope, text="Target host or IP").pack(anchor="w")
        self.target_var = tk.StringVar(value="127.0.0.1")
        self.target_entry = ttk.Entry(scope, textvariable=self.target_var)
        self.target_entry.pack(fill="x", pady=(4, 8))
        self.scope_required_var = tk.BooleanVar(value=self.backend.settings["scope_required"])
        self.scope_check = ttk.Checkbutton(scope, text="Require target to match authorized list", variable=self.scope_required_var)
        self.scope_check.pack(anchor="w", pady=(0, 8))
        ttk.Label(scope, text="Hosts, IPs, CIDRs, or *.domain (one per line)", style="Muted.TLabel").pack(anchor="w")
        self.authorized_text = tk.Text(scope, width=30, height=4, wrap="none", background=self.COLORS["field"], foreground=self.COLORS["text"], insertbackground=self.COLORS["accent"], relief="flat", padx=8, pady=7, font=("Consolas", 9))
        self.authorized_text.pack(fill="x", pady=(4, 8))
        self.authorized_text.insert("1.0", "\n".join(self.backend.settings.get("authorized_targets", [])))
        scope_actions = ttk.Frame(scope, style="Panel.TFrame")
        scope_actions.pack(fill="x")
        self.validate_button = ttk.Button(scope_actions, text="Validate", command=self._validate_scope)
        self.validate_button.pack(side="left")
        self.save_scope_button = ttk.Button(scope_actions, text="Save scope", command=self._save_scope)
        self.save_scope_button.pack(side="left", padx=(7, 0))

        profile = self._panel(left, row=1, column=0, sticky="ew", pady=(0, 10))
        ttk.Label(profile, text="Assessment profile", style="Section.TLabel").pack(anchor="w", pady=(0, 8))
        self.profile_var = tk.StringVar(value=self.backend.settings["default_profile"])
        self.profile_combo = ttk.Combobox(profile, textvariable=self.profile_var, state="readonly", values=self.backend.settings["allowed_profiles"])
        self.profile_combo.pack(fill="x")
        self.profile_combo.bind("<<ComboboxSelected>>", self._profile_changed)
        self.profile_description = ttk.Label(profile, text="", style="Muted.TLabel", wraplength=310, justify="left")
        self.profile_description.pack(anchor="w", pady=(7, 0))
        self._profile_changed()

        tools_panel = self._panel(left, row=2, column=0, sticky="nsew", pady=(0, 10))
        tools_panel.columnconfigure(0, weight=1)
        tools_panel.rowconfigure(1, weight=1)
        tool_header = ttk.Frame(tools_panel, style="Panel.TFrame")
        tool_header.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        ttk.Label(tool_header, text="Tools", style="Section.TLabel").pack(side="left")
        self.refresh_button = ttk.Button(tool_header, text="Refresh", command=self._refresh_availability)
        self.refresh_button.pack(side="right")
        self.tools_frame = ttk.Frame(tools_panel, style="Panel.TFrame")
        self.tools_frame.grid(row=1, column=0, sticky="nsew")
        self._build_tool_rows()
        run_panel = self._panel(self.sidebar, row=1, column=0, columnspan=2, sticky="ew", pady=(8, 0))
        self.progress = ttk.Progressbar(run_panel, mode="indeterminate")
        self.progress.pack(fill="x", pady=(0, 8))
        self.start_button = ttk.Button(run_panel, text="Start assessment", style="Accent.TButton", command=self._start_assessment)
        self.start_button.pack(fill="x")
        self.cancel_button = ttk.Button(run_panel, text="Cancel running tools", style="Danger.TButton", command=self._cancel_assessment, state="disabled")
        self.cancel_button.pack(fill="x", pady=(7, 0))
        self.status_label = ttk.Label(run_panel, text="Set an authorized target, then start.", style="Muted.TLabel", wraplength=310, justify="left")
        self.status_label.pack(anchor="w", pady=(9, 0))

        right = ttk.Frame(content)
        right.grid(row=0, column=1, sticky="nsew")
        right.columnconfigure(0, weight=1)
        right.rowconfigure(0, weight=1)
        self.notebook = ttk.Notebook(right)
        self.notebook.grid(row=0, column=0, sticky="nsew")

        findings_page = ttk.Frame(self.notebook, padding=12)
        findings_page.columnconfigure(0, weight=1)
        findings_page.rowconfigure(2, weight=2)
        findings_page.rowconfigure(3, weight=3)
        self.notebook.add(findings_page, text="Findings")

        overview = self._panel(findings_page, row=0, column=0, sticky="ew")
        profiles = ttk.Frame(overview, style="Panel.TFrame")
        profiles.pack(fill="x", pady=(0, 6))
        ttk.Label(profiles, text="Review profile", style="Section.TLabel").pack(side="left")
        self.review_profile = tk.StringVar(value="Evidence")
        self.review_combo = ttk.Combobox(
            profiles, textvariable=self.review_profile, state="readonly", width=15,
            values=tuple(name.title() for name in SessionReview.PROFILES),
        )
        self.review_combo.pack(side="left", padx=(10, 0))
        self.session_label = ttk.Label(overview, text="Open a saved session to review findings.",
                                      style="Section.TLabel", anchor="w", width=1)
        self.session_label.pack(fill="x")
        self.overview_label = ttk.Label(overview, text="Filter by severity or search by finding and source.",
                                       style="Muted.TLabel", anchor="w", width=1)
        self.overview_label.pack(fill="x", pady=(4, 0))
        overview.bind("<Configure>", self._wrap_overview)

        filters = ttk.Frame(findings_page, style="Panel.TFrame", padding=(12, 6, 12, 10))
        self.filters = filters
        filters.grid(row=1, column=0, sticky="ew", pady=(0, 8))
        self.search_var = tk.StringVar()
        self.filter_var = tk.StringVar(value="All")
        ttk.Label(filters, text="Search").pack(side="left")
        self.search_box = ttk.Entry(filters, textvariable=self.search_var, width=12)
        self.search_box.pack(side="left", fill="x", expand=True, padx=(7, 10))
        ttk.Label(filters, text="Show").pack(side="left")
        choices = ("All", *(level.title() for level in Reporter.SEVERITIES), "Shared", "Conflicts")
        ttk.Combobox(filters, values=choices, textvariable=self.filter_var,
                     width=13, state="readonly").pack(side="left", padx=7)
        ttk.Button(filters, text="Reset", command=self._reset_filters).pack(side="left")
        self.match_label = ttk.Label(filters, text="", style="Muted.TLabel", width=14, anchor="e")
        self.match_label.pack(side="right")
        self.findings_tree = self._tree(
            findings_page,
            ("severity", "title", "source", "count", "score"),
            ("Severity", "Finding", "Source", "Detections", "Score"),
            (95, 220, 155, 100, 80),
            2,
        )
        self.findings_tree.configure(height=5)
        self.findings_tree.column("source", stretch=True)
        for name in ("count", "score"):
            self.findings_tree.column(name, anchor="center")
        for level, color in {
            "critical": "#ff8e98", "high": "#ffac80", "medium": "#efce7b",
            "low": self.COLORS["accent"], "info": "#98c8ff", "unknown": self.COLORS["muted"],
        }.items():
            self.findings_tree.tag_configure(level, foreground=color)
        for name in self.findings_tree["columns"]:
            self.findings_tree.heading(name, command=lambda key=name: self._sort_findings(key))
        self.findings_tree.bind("<<TreeviewSelect>>", self._show_finding)
        self.search_var.trace_add("write", self._filter_findings)
        self.filter_var.trace_add("write", self._filter_findings)
        self.review_profile.trace_add("write", self._review_changed)
        self.search_box.bind("<Escape>", lambda event: self._reset_filters())
        detail = ttk.Frame(findings_page, style="Panel.TFrame", padding=10)
        detail.grid(row=3, column=0, sticky="nsew", pady=(10, 0))
        detail.rowconfigure(0, weight=1)
        detail.columnconfigure(0, weight=1)
        self.details_text = tk.Text(
            detail, height=6, width=1, wrap="word", state="disabled", font=("Segoe UI", 10),
            background=self.COLORS["field"], foreground=self.COLORS["text"],
            relief="flat", padx=12, pady=10, spacing3=3,
        )
        self.details_text.tag_configure("heading", foreground=self.COLORS["accent"],
                                        font=("Segoe UI Semibold", 12), spacing3=7)
        self.details_text.grid(row=0, column=0, sticky="nsew")
        detail_scroll = ttk.Scrollbar(detail, orient="vertical", command=self.details_text.yview)
        detail_scroll.grid(row=0, column=1, sticky="ns")
        self.details_text.configure(yscrollcommand=detail_scroll.set)

        runs_page = ttk.Frame(self.notebook, padding=12)
        runs_page.columnconfigure(0, weight=1)
        runs_page.rowconfigure(1, weight=1)
        self.notebook.add(runs_page, text="Tool runs")
        health = self._panel(runs_page, row=0, column=0, sticky="ew", pady=(0, 8))
        ttk.Label(health, text="Run health", style="Section.TLabel").pack(side="left")
        self.run_filter = tk.StringVar(value="All")
        self.health_filter = ttk.Combobox(health, textvariable=self.run_filter, width=18,
                                          state="readonly", values=("All", "Incomplete"))
        self.health_filter.pack(side="left", padx=12)
        self.health_count = ttk.Label(health, text="", style="Muted.TLabel")
        self.health_count.pack(side="right")
        self.runs_tree = self._tree(
            runs_page,
            ("run", "tool", "target", "status", "seconds", "findings"),
            ("Run", "Tool", "Target", "Status", "Duration", "Findings"),
            (60, 140, 220, 120, 90, 90),
            1,
        )
        self.runs_tree.tag_configure("incomplete", foreground=self.COLORS["warning"])
        self.runs_tree.bind("<<TreeviewSelect>>", self._show_run)
        self.run_filter.trace_add("write", self._filter_runs)
        self.run_details = ttk.Label(runs_page, padding=12, anchor="w", justify="left",
                                     text="Select a run to review its outcome.", wraplength=580)
        self.run_details.grid(row=2, column=0, sticky="ew", pady=(10, 0))

        activity_page = ttk.Frame(self.notebook, padding=12)
        activity_page.columnconfigure(0, weight=1)
        activity_page.rowconfigure(0, weight=1)
        self.notebook.add(activity_page, text="Activity")
        self.activity_tree = self._tree(
            activity_page,
            ("tool", "target", "state", "seconds"),
            ("Tool", "Target", "State", "Seconds"),
            (150, 300, 150, 90),
            0,
        )
        self.comparison = ComparisonPanel(self.notebook, self.backend, self._tree)
        self.notebook.add(self.comparison, text="Compare")
        self.notebook.bind("<<NotebookTabChanged>>", self._tab_changed)

        footer = ttk.Frame(outer)
        footer.pack(side="bottom", before=content, fill="x", pady=(12, 0))
        self.report_var = tk.StringVar(value="HTML report")
        self.report_combo = ttk.Combobox(footer, textvariable=self.report_var, state="readonly",
                                        values=tuple(self.REPORT_FORMATS), width=19)
        self.report_combo.pack(side="left")
        self.export_button = ttk.Button(footer, text="Export session", command=self._export_report, state="disabled")
        self.export_button.pack(side="left", padx=(8, 0))
        self.summary_label = ttk.Label(footer, text="No assessment results loaded.", style="Header.TLabel")
        self.summary_label.pack(side="right")
        self.controls = [
            self.target_entry, self.scope_check, self.authorized_text,
            self.validate_button, self.save_scope_button, self.profile_combo,
            self.history_button, self.refresh_button, *self.tool_checks,
        ]

    def _tree(self, parent, columns, headings, widths, row):
        frame = ttk.Frame(parent, style="Panel.TFrame")
        frame.grid(row=row, column=0, sticky="nsew")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        tree = ttk.Treeview(frame, columns=columns, show="headings", selectmode="browse")
        for col, heading, width in zip(columns, headings, widths):
            tree.heading(col, text=heading)
            tree.column(col, width=width, minwidth=60, anchor="w", stretch=col in {"title", "target"})
        tree.grid(row=0, column=0, sticky="nsew")
        vertical = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        vertical.grid(row=0, column=1, sticky="ns")
        horizontal = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
        horizontal.grid(row=1, column=0, sticky="ew")
        def update_bar(bar, start, end):
            if float(start) <= 0 and float(end) >= 1:
                bar.grid_remove()
            else:
                bar.grid()
                bar.set(start, end)

        tree.configure(yscrollcommand=lambda a, b: update_bar(vertical, a, b),
                       xscrollcommand=lambda a, b: update_bar(horizontal, a, b))
        return tree

    def _availability(self):
        tools = []
        for configured in self.backend.registry.list():
            if isinstance(configured, dict):
                item = copy.deepcopy(configured)
                item["enabled"] = True
                tools.append(item)
        result = self.backend.tool_preflight.inspect(
            tools,
            registry_error=getattr(self.backend.registry, "load_error", None),
        )
        return {item["name"]: item for item in result}

    def _build_tool_rows(self):
        availability = self._availability()
        for row, tool in enumerate(self.backend.registry.list()):
            if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                continue
            name = tool["name"]
            variable = tk.BooleanVar(value=bool(tool.get("enabled", True)))
            self.tool_vars[name] = variable
            check = ttk.Checkbutton(self.tools_frame, text=name, variable=variable, command=self._selection_summary)
            check.grid(row=row, column=0, sticky="w", pady=2)
            self.tool_checks.append(check)
            status = availability.get(name, {}).get("status", "unknown")
            label, color = {
                "ready": ("ready", self.COLORS["accent"]),
                "unavailable": ("missing", self.COLORS["warning"]),
            }.get(status, (status, self.COLORS["danger"]))
            shown = ttk.Label(self.tools_frame, text=label, style="Muted.TLabel", foreground=color)
            shown.grid(row=row, column=1, sticky="e", padx=(8, 0))
            self.tool_status_labels[name] = shown
        self.tools_frame.columnconfigure(0, weight=1)

    def _refresh_availability(self):
        for name, label in self.tool_status_labels.items():
            item = self._availability().get(name)
            if item is None:
                label.configure(text="unknown", foreground=self.COLORS["muted"])
            elif item["status"] == "ready":
                label.configure(text="ready", foreground=self.COLORS["accent"])
            elif item["status"] == "unavailable":
                label.configure(text="missing", foreground=self.COLORS["warning"])
            else:
                label.configure(text=item["status"], foreground=self.COLORS["danger"])
        self._set_status("Tool availability refreshed from configured executables.", "muted")

    def _profile_changed(self, _event=None):
        self.profile_description.configure(
            text=self.backend.workflow.PROFILE_SEMANTICS.get(
                self.profile_var.get(),
                "Run the selected tools.",
            )
        )

    def _selection_summary(self):
        count = len(self._selected_names())
        self.summary_label.configure(text="{} tool{} selected".format(count, "" if count == 1 else "s"))

    def _selected_names(self):
        return {name for name, variable in self.tool_vars.items() if variable.get()}
    def _scope_values(self, require_target):
        lines = self.authorized_text.get("1.0", "end-1c").splitlines()
        entries = [line.strip() for line in lines if line.strip()]
        settings = validate_scope_configuration(
            self.backend.settings,
            self.scope_required_var.get(),
            entries,
        )
        scope = TargetScope(settings["scope_required"], settings["authorized_targets"])
        text = self.target_var.get().strip()
        target = None
        addresses = ()
        if require_target or text:
            if not text:
                raise ValueError("Enter a target host or IP address.")
            target = scope.validate(text)
            addresses = scope.resolve_and_validate(target)
        return settings, scope, target, addresses

    def _apply_scope(self, require_target):
        settings, scope, target, addresses = self._scope_values(require_target)
        self.backend.settings.update(settings)
        self.backend.scope = scope
        self.backend.executor.scope = scope
        self.backend.workflow.scope = scope
        if target:
            self.target_var.set(target)
            self.backend.target = target
        return settings, scope, target, addresses

    def _validate_scope(self):
        try:
            _settings, _scope, target, addresses = self._apply_scope(True)
        except Exception as exc:
            self._set_status("Scope rejected: {}".format(exc), "danger")
            return
        self._set_status(
            "Scope valid for {}. Resolved addresses: {}".format(target, ", ".join(addresses)),
            "success",
        )

    def _save_scope(self):
        temporary = None
        try:
            settings, scope, target, addresses = self._scope_values(False)
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                prefix="settings-",
                suffix=".tmp",
                dir=str(SETTINGS_FILE.parent),
                delete=False,
            ) as handle:
                temporary = Path(handle.name)
                json.dump(settings, handle, indent=2)
                handle.write("\n")
            os.replace(temporary, SETTINGS_FILE)
            self.backend.settings.update(settings)
            self.backend.scope = scope
            self.backend.executor.scope = scope
            self.backend.workflow.scope = scope
            if target:
                self.backend.target = target
            self._set_status("Saved scope settings to {}.".format(SETTINGS_FILE), "success")
        except Exception as exc:
            self._set_status("Could not save scope: {}".format(exc), "danger")
        finally:
            if temporary is not None and temporary.exists():
                temporary.unlink()

    def _set_controls_enabled(self, enabled):
        state = "normal" if enabled else "disabled"
        for widget in self.controls:
            widget.configure(state=state)
        self.profile_combo.configure(state="readonly" if enabled else "disabled")
        self.refresh_button.configure(state=state)
        self.start_button.configure(state=state)
        self.focus_button.configure(state="normal" if enabled and self.current_session else "disabled")
        self.export_button.configure(
            state="normal" if enabled and self.current_session else "disabled"
        )

    def _start_assessment(self):
        if self.run_thread and self.run_thread.is_alive():
            return
        profile = self.profile_var.get().strip()
        if profile not in self.backend.settings["allowed_profiles"]:
            self._set_status("That profile is not enabled in settings.", "danger")
            return
        try:
            _settings, _scope, target, addresses = self._apply_scope(True)
        except Exception as exc:
            self._set_status("Assessment not started: {}".format(exc), "danger")
            return
        selected = self._selected_names()
        if not selected:
            self._set_status("Select at least one tool to run.", "warning")
            return

        session = Session(target, profile)
        workflow = self.backend.workflow
        original_registry = workflow.registry
        original_manager = workflow.adapter_manager
        original_spinner = workflow._show_loading
        workflow.registry = SelectedToolRegistry(original_registry.list(), selected)
        workflow.adapter_manager = ObservedAdapterManager(original_manager, self.events)
        workflow._show_loading = lambda _message, stop_event: stop_event.wait()
        self.completed_runs = 0
        for item in self.activity_tree.get_children():
            self.activity_tree.delete(item)
        self._set_controls_enabled(False)
        self.cancel_button.configure(state="disabled")
        self.progress.start(12)
        self.header_status.configure(text="Assessment running")
        self._set_status(
            "Starting {} profile for {} ({}).".format(profile, target, ", ".join(addresses)),
            "muted",
        )

        def run_workflow():
            error = None
            save_error = None
            try:
                workflow.run(session)
                try:
                    self.backend.storage.save(session)
                except Exception as exc:
                    save_error = exc
                self.backend.last_session = session
                self.backend.target = session.target
            except Exception as exc:
                error = exc
            finally:
                workflow.registry = original_registry
                workflow.adapter_manager = original_manager
                workflow._show_loading = original_spinner
            self.events.put(("complete", session, error, save_error))

        self.run_thread = threading.Thread(
            target=run_workflow,
            name="phantomx-workflow",
            daemon=True,
        )
        self.run_thread.start()

    def _cancel_assessment(self):
        if self.run_thread and self.run_thread.is_alive():
            self.backend.workflow.cancel()
            self.cancel_button.configure(state="disabled")
            self._set_status(
                "Cancellation requested; waiting for active scanner processes to stop.",
                "warning",
            )

    def _drain_events(self):
        try:
            while True:
                event = self.events.get_nowait()
                if event[0] == "exported":
                    self._export_finished(event[1])
                elif event[0] == "started":
                    _kind, run_id, name, target = event
                    self.activity_tree.insert(
                        "",
                        "end",
                        iid=run_id,
                        values=(name, target, "running", "—"),
                    )
                    self.cancel_button.configure(state="normal")
                    self._set_status("Running {} against {}.".format(name, target), "muted")
                elif event[0] == "finished":
                    _kind, run_id, result = event
                    self.completed_runs += 1
                    if self.activity_tree.exists(run_id):
                        self.activity_tree.item(
                            run_id,
                            values=(
                                result.tool,
                                result.target,
                                result.status,
                                "{:.2f}".format(result.duration_seconds),
                            ),
                        )
                    self._set_status(
                        "{} finished with {}. {} tool run(s) complete.".format(
                            result.tool,
                            result.status,
                            self.completed_runs,
                        ),
                        "muted",
                    )
                elif event[0] == "failed":
                    _kind, run_id, name, target, error = event
                    if self.activity_tree.exists(run_id):
                        self.activity_tree.item(
                            run_id,
                            values=(name, target, "error: {}".format(error), "—"),
                        )
                elif event[0] == "complete":
                    _kind, session, error, save_error = event
                    self._assessment_finished(session, error, save_error)
        except queue.Empty:
            pass
        try:
            if self.root.winfo_exists():
                self.root.after(100, self._drain_events)
        except tk.TclError:
            pass

    def _assessment_finished(self, session, error, save_error):
        self.run_thread = None
        self.progress.stop()
        self._set_controls_enabled(True)
        self.cancel_button.configure(state="disabled")
        if self.close_when_idle:
            self.root.destroy()
            return
        if error is not None:
            self.header_status.configure(text="Assessment error")
            self._set_status("{}: {}".format(type(error).__name__, error), "danger")
            return

        self.header_status.configure(text="Assessment complete")
        self._populate_session(session)
        finding_count = self.review.summary["raw_finding_count"]
        if save_error:
            self._set_status(
                "Assessment finished; history save failed: {}".format(save_error),
                "warning",
            )
        else:
            self._set_status(
                "Assessment complete for {}. {} findings recorded.".format(
                    session.target,
                    finding_count,
                ),
                "success",
            )

    def _wrap_overview(self, event):
        width = max(200, event.width - 36)
        self.session_label.configure(wraplength=width)
        self.overview_label.configure(wraplength=width)

    def _focus_review(self, focused):
        self.sidebar.master.columnconfigure(0, minsize=0 if focused else 370)
        if focused:
            self.sidebar.grid_remove()
        else:
            self.sidebar.grid()
        self.focus_button.configure(text="Show setup" if focused else "Focus review")

    def _open_history(self):
        if self.run_thread or self.exporting:
            return
        try:
            sessions = self.backend.storage.list_sessions(500)
        except Exception as error:
            self._set_status(f"Could not open history. {single_line(error)}", "danger")
            return
        if not sessions:
            self._set_status("There are no saved sessions yet.", "muted")
            return
        window = tk.Toplevel(self.root)
        window.title("Saved sessions")
        window.transient(self.root)
        window.geometry("900x470")
        window.minsize(620, 320)
        panel = self._panel(window, row=0, column=0, sticky="nsew")
        window.rowconfigure(0, weight=1)
        window.columnconfigure(0, weight=1)
        panel.columnconfigure(0, weight=1)
        panel.rowconfigure(2, weight=1)
        ttk.Label(panel, text="Find a session by target, profile, date or ID",
                  style="Section.TLabel").grid(row=0, column=0, sticky="w")
        query = tk.StringVar()
        search = ttk.Entry(panel, textvariable=query)
        search.grid(row=1, column=0, sticky="ew", pady=(8, 12))
        table = self._tree(panel, ("date", "target", "profile", "session"),
                           ("Started", "Target", "Profile", "Session ID"), (185, 170, 120, 275), 2)
        actions = ttk.Frame(panel, style="Panel.TFrame")
        actions.grid(row=3, column=0, sticky="ew", pady=(12, 0))
        count = ttk.Label(actions, style="Muted.TLabel")
        count.pack(side="left")
        rows = [
            tuple(single_line(item[key]) for key in ("started_at", "target", "profile", "session_id"))
            for item in sessions
        ]

        def refresh(*_):
            table.delete(*table.get_children())
            needle = query.get().strip().casefold()
            for index, row in enumerate(rows):
                if needle in " ".join(row).casefold():
                    table.insert("", "end", iid=str(index), values=row)
            visible = table.get_children()
            count.configure(text=f"{len(visible)} of {len(rows)} recent sessions")
            if visible:
                table.selection_set(visible[0])
                table.focus(visible[0])
            open_button.configure(state="normal" if visible else "disabled")

        def load(*_):
            selected = table.selection()
            if not selected:
                return
            try:
                session = self.backend.storage.load(sessions[int(selected[0])]["session_id"])
                if session is None:
                    raise ValueError("The selected session is no longer available.")
                self._populate_session(session)
            except Exception as error:
                messagebox.showerror("Could not open session", single_line(error), parent=window)
                return
            self.activity_tree.delete(*self.activity_tree.get_children())
            self._focus_review(True)
            self.header_status.configure(text="Saved session")
            self._set_status("Reviewing saved results. Target and scope are unchanged.", "success")
            window.destroy()

        open_button = ttk.Button(actions, text="Open for review", style="Accent.TButton", command=load)
        open_button.pack(side="right")
        ttk.Button(actions, text="Cancel", command=window.destroy).pack(side="right", padx=10)
        query.trace_add("write", refresh)
        table.bind("<Double-1>", load)
        window.bind("<Return>", load)
        window.bind("<Escape>", lambda event: window.destroy())
        refresh()
        window.grab_set()
        search.focus_set()

    def _populate_session(self, session):
        review = SessionReview(self.backend.reporter, session)
        self.current_session = session
        self.review = review
        self.comparison.reset(session)
        self.health_rows = session_health(session)
        self.health_filter.configure(values=("All", "Incomplete", *review.summary["run_counts"]))
        self.run_filter.set("All")
        self.findings_tree.selection_remove(*self.findings_tree.selection())
        self._review_changed()
        self.focus_button.configure(state="normal")
        self.export_button.configure(state="normal")
        self.notebook.select(0)

    def _tab_changed(self, _event=None):
        if self.notebook.select() == str(self.comparison):
            self.comparison.refresh()

    def _filter_runs(self, *_):
        self.runs_tree.delete(*self.runs_tree.get_children())
        for health in self.health_rows:
            if not health.matches(self.run_filter.get().lower()):
                continue
            run = self.current_session.results[health.number - 1]
            self.runs_tree.insert("", "end", iid=str(health.number), values=(
                health.number, health.source, single_line(run.target), health.status,
                health.duration, health.findings,
            ), tags=() if health.status == "success" else ("incomplete",))
        visible = self.runs_tree.get_children()
        self.health_count.configure(text=f"{len(visible)} of {len(self.health_rows)} runs")
        if visible:
            self.runs_tree.selection_set(visible[0])
            self._show_run()
        else:
            self.run_details.configure(text="No matching runs." if self.health_rows else "No run records.")

    def _review_changed(self, *_):
        if self.review is None:
            return
        session = self.current_session
        profile = self.review_profile.get()
        tree_panel = self.findings_tree.master
        page = tree_panel.master
        if profile == "Summary":
            self.filters.grid_remove()
            tree_panel.grid_remove()
            page.rowconfigure(2, weight=0)
            self.session_label.configure(text="Whole session")
            self.overview_label.configure(text="The summary shows counts and coverage without individual records.")
            self.summary_label.configure(text="Summary JSON exports counts only.")
            self.report_var.set("Summary JSON")
            self._set_details(self.review.executive_summary())
            return
        page.rowconfigure(2, weight=2)
        tree_panel.grid()
        self.filters.grid()
        self.session_label.configure(
            text=f"{single_line(session.target)}   ·   {single_line(session.profile)}   ·   {single_line(session.started_at)}"
        )
        self.overview_label.configure(text=self.review.overview())
        self.summary_label.configure(text=f"Session   {single_line(session.session_id)}")
        self._reset_filters()

    def _reset_filters(self):
        self.sort_column = "score"
        self.descending = True
        self.search_var.set("")
        self.filter_var.set("All")

    def _sort_findings(self, column):
        self.descending = not self.descending if self.sort_column == column else column in ("count", "score")
        self.sort_column = column
        self._filter_findings()

    def _filter_findings(self, *_):
        if self.review is None or self.review_profile.get() == "Summary":
            return
        tree = self.findings_tree
        selected = tree.selection()
        tree.delete(*tree.get_children())
        columns = tree["columns"]
        position = columns.index(self.sort_column)
        labels = ("Severity", "Finding", "Source", "Detections", "Score")
        for name, label in zip(columns, labels):
            arrow = (" ↓" if self.descending else " ↑") if name == self.sort_column else ""
            tree.heading(name, text=label + arrow)

        def sort_key(index):
            value = self.review.rows[index][position]
            if self.sort_column == "score":
                return Reporter._numeric(self.review.entries[index]["finding"].score, -1)
            if self.sort_column == "severity":
                return Reporter.SEVERITIES.index(value)
            return value.casefold() if isinstance(value, str) else value

        matches = self.review.matching(
            self.filter_var.get().lower(), self.search_var.get(), self.review_profile.get().lower()
        )
        visible = sorted(matches, key=sort_key, reverse=self.descending)
        for index in visible:
            row = self.review.rows[index]
            tree.insert("", "end", iid=str(index), values=row, tags=(row[0],))
        self.match_label.configure(text=f"{len(visible)} of {len(self.review.rows)}")
        if visible:
            current = selected[0] if selected and tree.exists(selected[0]) else str(visible[0])
            tree.selection_set(current)
            tree.see(current)
            self._show_finding()
        else:
            if not self.review.rows:
                self._set_details("No findings recorded. Check Tool runs for incomplete results.")
            elif self.review_profile.get() == "Remediation":
                self._set_details("No matching actions. Switch to Evidence to include informational records.")
            else:
                self._set_details("No matching findings. Try resetting the filters.")

    def _show_finding(self, _event=None):
        selected = self.findings_tree.selection()
        if selected and self.review is not None:
            self._set_details(self.review.details(int(selected[0]), self.review_profile.get().lower()))

    def _show_run(self, _event=None):
        selection = self.runs_tree.selection()
        if not selection or self.current_session is None:
            return
        index = int(selection[0]) - 1
        result = self.current_session.results[index]
        health = self.health_rows[index]
        self.run_details.configure(text=(
            f"Run {health.number}   ·   {health.source}   ·   {health.status}   ·   "
            f"Return code {single_line(result.return_code) if result.return_code is not None else 'unavailable'}\n"
            f"{health.explanation}\n"
            f"{len(result.services)} services   ·   {len(result.endpoints)} endpoints   ·   "
            f"{len(result.observations)} observations   ·   {health.findings} "
            f"{'detection' if health.findings == 1 else 'detections'}\n"
            "Captured output and diagnostics are available in the raw JSON archive."
        ))

    def _set_details(self, text):
        self.details_text.configure(state="normal")
        self.details_text.delete("1.0", "end")
        self.details_text.insert("1.0", text)
        self.details_text.tag_add("heading", "1.0", "1.end")
        self.details_text.yview_moveto(0)
        self.details_text.configure(state="disabled")

    def _export_report(self):
        if self.current_session is None or self.exporting or self.run_thread:
            return
        mode = self.REPORT_FORMATS[self.report_var.get()]
        if mode == "json" and not messagebox.askyesno(
            "Export raw session?",
            "This file includes unredacted evidence, command lines and captured output. "
            "Use Summary JSON for counts only.\n\nCreate the raw archive?",
            default="no", parent=self.root,
        ):
            return
        self.exporting = True
        self._set_controls_enabled(False)
        self.report_combo.configure(state="disabled")
        self.progress.start(12)
        self._set_status("Exporting the entire session, including filtered findings.")

        def export():
            outcomes = list(export_reports(self.backend.reporter, self.current_session, mode))
            self.events.put(("exported", outcomes))

        threading.Thread(target=export, name="phantomx-export", daemon=True).start()

    def _export_finished(self, outcomes):
        self.exporting = False
        self.progress.stop()
        self._set_controls_enabled(True)
        self.report_combo.configure(state="readonly")
        if self.close_when_idle:
            self.root.destroy()
            return
        paths = [str(path.resolve()) for _, path, error in outcomes if error is None]
        errors = [f"{name} — {single_line(error)}" for name, _, error in outcomes if error is not None]
        message = f"Exported {len(paths)} file(s)."
        self._set_status(message, "warning" if errors else "success")
        show = messagebox.showwarning if errors else messagebox.showinfo
        show("Session export", "\n\n".join([message, *paths, *errors]), parent=self.root)

    def _set_status(self, message, level="muted"):
        color = {
            "success": self.COLORS["accent"],
            "warning": self.COLORS["warning"],
            "danger": self.COLORS["danger"],
            "muted": self.COLORS["muted"],
        }.get(level, self.COLORS["muted"])
        self.status_label.configure(text=message, foreground=color)

    def _on_close(self):
        if self.exporting:
            self.close_when_idle = True
            self._set_status("Finishing the report export before closing.")
            return
        if self.run_thread and self.run_thread.is_alive():
            close = messagebox.askyesno(
                "Assessment in progress",
                "Cancel active scanner processes and close after they stop?",
                parent=self.root,
            )
            if not close:
                return
            self.close_when_idle = True
            self.backend.workflow.cancel()
            self.cancel_button.configure(state="disabled")
            self._set_status("Waiting for scanner processes to stop.", "warning")
            return
        self.root.destroy()


def main():
    os.chdir(BASE_DIR)
    root = tk.Tk()
    PhantomXGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
