"""Read-only comparison of two completed reviews of the same target."""
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_address

from reporting.health import status_name
from reporting.reporter import Reporter
from reporting.review import SessionReview, single_line


def _target(value):
    value = str(value or "").strip()
    try:
        return ip_address(value).compressed
    except ValueError:
        # Don't case-fold paths or other opaque legacy identifiers.
        return value if "/" in value else value.rstrip(".").casefold()


def _time(value):
    try:
        stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return stamp.astimezone(timezone.utc) if stamp.tzinfo else None
    except (ValueError, OverflowError):
        return None


def previous_sessions(store, current):
    """Offer only comparable, earlier sessions. No raw payloads are loaded here."""
    current_time = _time(current.started_at)
    target = _target(current.target)
    if not current_time or not target:
        return []
    candidates = []
    for item in store.list_sessions(500):
        stamp = _time(item["started_at"])
        if (stamp and stamp < current_time and item["session_id"] != current.session_id
                and _target(item["target"]) == target):
            candidates.append(item)
    return sorted(candidates, key=lambda item: _time(item["started_at"]), reverse=True)


@dataclass(frozen=True)
class Change:
    status: str
    title: str
    before: str
    after: str
    explanation: str
    action: str


def _identities(entry):
    # Compare recorded labels, not volatile IDs or raw evidence. Preserve the
    # case of endpoint paths. Multiple possible matches require manual review.
    for item in entry["detections"]:
        title = item["title"]
        if not isinstance(title, str) or not title.strip():
            continue
        yield (
            _target(item["target"]),
            str(item["category"]).strip().casefold(),
            " ".join(title.casefold().split()),
            tuple(sorted(item["identifiers"].items())),
            tuple(sorted(item["endpoints"].items())),
            item["metadata"].get("port"), item["metadata"].get("protocol"),
        )


def _index(view):
    by_identity = defaultdict(set)
    for index, entry in enumerate(view.entries):
        for key in _identities(entry):
            # Two candidates already establish ambiguity. Retaining every
            # duplicate here can make comparisons quadratic on large histories.
            if len(by_identity[key]) < 2:
                by_identity[key].add(index)
    return by_identity


def _matches(view, other_index):
    return [
        {index for key in _identities(entry) for index in other_index.get(key, ())}
        for entry in view.entries
    ]


def _rating(view, index):
    local = Reporter.local_outcome(view.entries[index])
    if local:
        return local.title()
    level, _, _, _, score = view.rows[index]
    return f"{level.title()} · {score}"


def _differences(before, after):
    def states(entry):
        return sorted((str(d["source"]).casefold(), str(d["verification_status"] or "").strip().casefold(),
                       status_name(d["run_status"])) for d in entry["detections"])

    if states(before) != states(after):
        yield "source, verification or run status"
    for field, label in (("recommendation", "recommendation"), ("evidence", "evidence")):
        if {single_line(d[field]) for d in before["detections"]} != {
            single_line(d[field]) for d in after["detections"]
        }:
            yield label


class SessionComparison:
    LABELS = ("New", "Changed", "Repeated", "Not observed", "Uncertain")

    def __init__(self, reporter, baseline, current):
        if not baseline:
            raise ValueError("The selected baseline is no longer available.")
        if baseline.session_id == current.session_id:
            raise ValueError("Choose a different session as the baseline.")
        if not _target(current.target) or _target(baseline.target) != _target(current.target):
            raise ValueError("Only sessions for the same target can be compared.")
        start, end = _time(baseline.started_at), _time(current.started_at)
        if not start or not end or start >= end:
            raise ValueError("Choose an earlier baseline with a time zone in its timestamp.")
        self.target = single_line(current.target)
        self.dates = (single_line(baseline.started_at), single_line(current.started_at))
        self.session_ids = (baseline.session_id, current.session_id)
        old, new = SessionReview(reporter, baseline), SessionReview(reporter, current)
        self.totals = (len(old.entries), len(new.entries))
        self.warnings = []
        if baseline.profile != current.profile:
            self.warnings.append("The recorded profiles differ.")

        def coverage(session):
            return Counter((str(run.tool).strip().casefold(), _target(run.target)) for run in session.results)

        if coverage(baseline) != coverage(current):
            self.warnings.append("The sources, run counts or recorded targets differ.")
        for label, view in (("Baseline", old), ("Current session", new)):
            if not view.summary["run_counts"]:
                self.warnings.append(f"{label} has no run records.")
            elif view.summary["incomplete_count"]:
                self.warnings.append(f"{label} has incomplete runs.")

        forward = _matches(old, _index(new))
        backward = _matches(new, _index(old))
        self.rows = []
        paired = set()
        for index, candidates in enumerate(backward):
            entry = new.entries[index]
            before = "—"
            after = _rating(new, index)
            previous = next(iter(candidates)) if len(candidates) == 1 else None
            if previous is not None and forward[previous] == {index}:
                paired.add(previous)
                before = _rating(old, previous)
                differences = list(_differences(old.entries[previous], entry))
                if before != after:
                    differences.insert(0, "rating")
                if differences:
                    status = "Changed"
                    explanation = "Changes in " + ", ".join(differences) + "."
                else:
                    status = "Repeated"
                    explanation = "The same recorded finding appears in both sessions."
            elif candidates or not any(_identities(entry)):
                status = "Uncertain"
                explanation = "The current record lacks a unique match. Review both sessions."
            elif self.warnings:
                status = "Uncertain"
                explanation = "Visible only in the current session. Coverage differs or is incomplete."
            else:
                status = "New"
                explanation = "First observed in the current session of this pair."
            self.rows.append(Change(status, new.rows[index][1], before, after, explanation,
                                    single_line(entry["finding"].recommendation or "Review this finding.")))
        for index, candidates in enumerate(forward):
            if index in paired:
                continue
            ambiguous = bool(candidates) or not any(_identities(old.entries[index]))
            status = "Uncertain" if self.warnings or ambiguous else "Not observed"
            explanation = ("The baseline record lacks a unique match." if ambiguous else
                           "Only the baseline contains this finding. Its absence does not prove remediation.")
            self.rows.append(Change(status, old.rows[index][1], _rating(old, index), "—",
                                    explanation, "Check the evidence before closing the issue."))
        self.rows.sort(key=lambda row: self.LABELS.index(row.status))
        counts = Counter(row.status for row in self.rows)
        self.counts = {label: counts[label] for label in self.LABELS}

    def overview(self):
        return "   ·   ".join(f"{label} {count}" for label, count in self.counts.items())

    def lines(self):
        yield f"{self.target}   ·   {self.dates[0]} to {self.dates[1]}"
        yield f"Distinct findings   {self.totals[0]} to {self.totals[1]}"
        yield self.overview()
        yield from self.warnings
        for row in self.rows:
            yield f"\n{row.status}   {row.title}   ({row.before} to {row.after})"
            yield f"    {row.explanation}"
            yield f"    {row.action}"

    def export_html(self, reporter):
        from reporting.html_report import render_comparison
        ids = [reporter._filename_id(value).rsplit("-", 1)[-1] for value in self.session_ids]
        path = reporter.dir / f"comparison_{ids[0]}_{ids[1]}.html"
        return reporter._publish(path, render_comparison(reporter, self))
