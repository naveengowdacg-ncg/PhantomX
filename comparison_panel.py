"""Tk controls for inspecting historical changes in saved assessment results."""

import tkinter as tk
from tkinter import ttk, messagebox

from reporting.comparison import SessionComparison, previous_sessions
from reporting.review import single_line


class ComparisonPanel(ttk.Frame):
    def __init__(self, notebook, backend, make_tree):
        super().__init__(notebook, padding=12)
        self.backend = backend
        self.current = self.comparison = None
        self.candidates = []
        self.columnconfigure(0, weight=1)
        self.rowconfigure(2, weight=1)
        header = ttk.Frame(self, style="Panel.TFrame", padding=12)
        header.grid(row=0, column=0, sticky="ew")
        header.columnconfigure(1, weight=1)
        ttk.Label(header, text="Baseline", style="Section.TLabel").grid(row=0, column=0, padx=(0, 10))
        self.baseline = ttk.Combobox(header, width=20, state="disabled")
        self.baseline.grid(row=0, column=1, sticky="ew")
        self.baseline.bind("<<ComboboxSelected>>", self.compare)
        self.export = ttk.Button(header, text="Export comparison", command=self.save, state="disabled")
        self.export.grid(row=0, column=2, padx=(10, 0))
        self.overview = ttk.Label(header, text="Open a saved session to compare its findings.",
                                  style="Muted.TLabel", justify="left", width=1)
        self.overview.grid(row=1, column=0, columnspan=3, sticky="ew", pady=(10, 0))
        controls = ttk.Frame(self, style="Panel.TFrame", padding=(12, 4, 12, 12))
        controls.grid(row=1, column=0, sticky="ew", pady=(0, 8))
        self.kind = tk.StringVar(self, "All")
        self.query = tk.StringVar(self)
        ttk.Label(controls, text="Show").pack(side="left")
        ttk.Combobox(controls, values=("All", *SessionComparison.LABELS),
                     textvariable=self.kind, state="readonly", width=16).pack(side="left", padx=10)
        ttk.Label(controls, text="Search").pack(side="left")
        ttk.Entry(controls, textvariable=self.query, width=12).pack(side="left", padx=10, fill="x", expand=True)
        self.counter = ttk.Label(controls, style="Muted.TLabel")
        self.counter.pack(side="right")
        self.tree = make_tree(self, ("change", "title", "before", "after"),
                              ("Change", "Finding", "Baseline", "Current"), (122, 240, 132, 132), 2)
        self.tree.configure(height=6)
        for tag, color in zip(SessionComparison.LABELS, ("#ffae80", "#efce7b", "#98c8ff", "#9cafc7", "#ff8e98")):
            self.tree.tag_configure(tag, foreground=color)
        self.tree.bind("<<TreeviewSelect>>", self.select)
        self.detail = tk.Text(self, height=6, width=1, state="disabled", wrap="word",
                              font=("Segoe UI", 10), padx=12, pady=10, relief="flat",
                              background="#17243a", foreground="#e7eef8", spacing3=4)
        self.detail.grid(row=3, column=0, sticky="ew", pady=(10, 0))
        self.query.trace_add("write", self.filter_rows)
        self.kind.trace_add("write", self.filter_rows)
        self.bind("<Configure>", lambda e: self.overview.configure(wraplength=max(220, e.width - 70)))

    def show_text(self, text):
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", text)
        self.detail.configure(state="disabled")
        self.detail.yview_moveto(0)

    def reset(self, session):
        self.current = session
        self.candidates = []
        self.baseline.set("")
        self.baseline.configure(values=(), state="disabled")
        self.clear()
        self.overview.configure(text="Select an earlier session for the same target.")

    def clear(self):
        self.comparison = None
        self.export.configure(state="disabled")
        self.tree.delete(*self.tree.get_children())
        self.query.set("")
        self.kind.set("All")
        self.counter.configure(text="")
        self.show_text("")

    def refresh(self):
        if self.current is None or self.candidates:
            return
        try:
            self.candidates = previous_sessions(self.backend.storage, self.current)
        except Exception as error:
            self.overview.configure(text=f"History unavailable. {single_line(error)}")
            return
        if not self.candidates:
            self.overview.configure(text="No earlier session for this target in the latest 500 records.")
            return
        labels = [
            f"{single_line(item['started_at'])}   ·   {single_line(item['profile'])}   ·   "
            f"{single_line(item['session_id'])}" for item in self.candidates
        ]
        self.baseline.configure(values=labels, state="readonly")
        self.baseline.current(0)
        self.compare()

    def compare(self, _event=None):
        self.clear()
        index = self.baseline.current()
        if index < 0:
            return
        try:
            earlier = self.backend.storage.load(self.candidates[index]["session_id"])
            comparison = SessionComparison(self.backend.reporter, earlier, self.current)
        except Exception as error:
            self.overview.configure(text=f"Could not compare sessions. {single_line(error)}")
            return
        self.comparison = comparison
        self.overview.configure(text="\n".join([
            f"{comparison.target}   ·   Current session {comparison.dates[1]}",
            comparison.overview(), *comparison.warnings,
        ]))
        self.export.configure(state="normal")
        self.filter_rows()

    def filter_rows(self, *_):
        if not self.comparison:
            return
        self.tree.delete(*self.tree.get_children())
        query = self.query.get().casefold().strip()
        for index, row in enumerate(self.comparison.rows):
            if self.kind.get() not in ("All", row.status) or query not in row.title.casefold():
                continue
            self.tree.insert("", "end", iid=str(index), tags=(row.status,),
                             values=(row.status, row.title, row.before, row.after))
        rows = self.tree.get_children()
        self.counter.configure(text=f"{len(rows)} of {len(self.comparison.rows)}")
        if rows:
            self.tree.selection_set(rows[0])
            self.select()
        else:
            self.show_text("No matching findings." if self.comparison.rows else
                           "Neither session contains recorded findings.")

    def select(self, _event=None):
        selection = self.tree.selection()
        if selection and self.comparison:
            row = self.comparison.rows[int(selection[0])]
            self.show_text(f"{row.title}\n{row.explanation}\n\n{row.action}")

    def save(self):
        if not self.comparison:
            return
        try:
            path = self.comparison.export_html(self.backend.reporter)
        except Exception as error:
            messagebox.showerror("Export failed", single_line(error), parent=self)
            return
        messagebox.showinfo("Comparison saved", f"All comparison rows were saved to\n{path.resolve()}", parent=self)
