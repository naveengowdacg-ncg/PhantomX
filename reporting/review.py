"""Shared, read-only presentation of a completed session for the CLI and Tk."""

from core.privacy import redact_text
from reporting.reporter import Reporter


def single_line(value):
    return " ".join(redact_text(value).split())


class SessionReview:
    """Build the groups once so filters never reprocess the session."""

    PROFILES = ("summary", "remediation", "evidence")

    def __init__(self, reporter, session):
        self.entries = reporter._correlated_findings(session)
        self.summary = reporter.summary(session, self.entries)
        self.rows = []
        for entry in self.entries:
            finding = entry["finding"]
            self.rows.append((
                reporter.severity_name(finding.severity),
                single_line(finding.title),
                single_line(", ".join(entry["sources"]) or "unknown"),
                entry["count"],
                reporter.score_label(finding.score),
            ))

    def matching(self, severity="all", query="", profile="evidence"):
        query = query.strip().casefold()
        for index, (level, title, sources, _, _) in enumerate(self.rows):
            if profile == "remediation" and level == "info":
                entry = self.entries[index]
                needs_review = any(d["verification_status"] == "local_review" for d in entry["detections"])
                if not needs_review and not entry["verification_conflict"]:
                    continue
            if severity in ("pass", "review", "recorded"):
                if Reporter.local_outcome(self.entries[index]) != severity:
                    continue
            elif severity == "shared":
                if not self.entries[index]["shared"]:
                    continue
            elif severity == "conflicts":
                if not self.entries[index]["verification_conflict"]:
                    continue
            elif severity not in ("all", level):
                continue
            if query and query not in title.casefold() and query not in sources.casefold():
                continue
            yield index

    def overview(self):
        summary = self.summary
        runs = sum(summary["run_counts"].values())
        coverage = f"{summary['incomplete_count']} of {runs} runs incomplete" if runs else "No runs recorded"
        if summary.get("local_outcomes"):
            return f"{Reporter.local_summary(summary)}   ·   {coverage}"
        return (
            f"Distinct findings {len(self.rows)}   ·   Detections {summary['raw_finding_count']}"
            f"   ·   Shared {summary['multi_source_count']}   ·   Conflicts {summary['conflict_count']}   ·   {coverage}"
        )

    def executive_summary(self):
        counts = self.summary["severity_counts"]
        outcomes = self.summary["run_counts"]
        lines = [
            "Executive summary",
            self.overview(),
            "",
            "Distinct findings by severity",
            *(f"{name.title():<18} {count}" for name, count in counts.items()),
            "",
            "Run outcomes",
            *(f"{name.replace('_', ' ').title():<18} {count}" for name, count in outcomes.items()),
        ]
        if not outcomes:
            lines.append("No records are available to assess coverage.")
        elif self.summary["incomplete_count"]:
            lines.append("Coverage is incomplete. Review run outcomes before drawing conclusions.")
        if self.summary["conflict_count"]:
            lines.append("Review conflicting verification states in the evidence profile.")
        return "\n".join(lines)

    def details(self, index, profile="evidence"):
        if profile == "summary":
            return self.executive_summary()
        entry = self.entries[index]
        finding = entry["finding"]
        level, title, sources, count, score = self.rows[index]
        state = Reporter.local_outcome(entry)
        if state:
            title = f"[{state.upper()}]  {title}"
        lines = [
            title,
            f"{level.upper()}   ·   Score {score}/100   ·   {single_line(finding.category)}",
            f"{count} {'detection' if count == 1 else 'detections'} from {sources}",
        ]
        if entry["verification_conflict"]:
            lines.append("Verification states disagree. Review the individual records.")
        if profile == "remediation":
            actions = {}
            for detection in entry["detections"]:
                if detection["recommendation"]:
                    text = single_line(detection["recommendation"])
                    actions.setdefault(text, set()).add(single_line(detection["source"]))
            lines.extend(["", "Recommended actions"])
            for number, (action, tools) in enumerate(actions.items(), 1):
                lines.append(f"{number}. {action}  ({', '.join(sorted(tools))})")
            if not actions:
                lines.append("No recommendation recorded.")
            return "\n".join(lines)
        if state and count == 1:
            return "\n".join([title, redact_text(finding.evidence), "",
                              "Recommendation", redact_text(finding.recommendation)])
        lines.extend([
            "", "Recommendation", redact_text(finding.recommendation or "No recommendation recorded."),
            "", "Score breakdown", redact_text(Reporter._score_breakdown_text(finding)),
        ])
        for number, detection in enumerate(entry["detections"], 1):
            lines += [
                "", f"Detection {number}   ·   {single_line(detection['source'])}",
                f"Run {detection['run_number']}   ·   {single_line(detection['run_status'])}",
                single_line(detection["title"]),
                f"Target   {single_line(detection['target'])}",
                f"Scanner severity   {single_line(detection['scanner_severity'] or 'not recorded')}",
                f"Verification   {single_line(detection['verification_status'] or 'not recorded')}",
            ]
            if detection["recommendation"] and detection["recommendation"] != finding.recommendation:
                lines.append(redact_text(detection["recommendation"]))
            evidence = detection["evidence"] or "No evidence recorded."
            lines.append(evidence[:2000] + (" [truncated]" if len(evidence) > 2000 else ""))
        return "\n".join(lines)


FORMATS = ("html", "pdf", "markdown", "summary", "all", "json")


def export_reports(reporter, session, mode):
    """Yield each outcome independently. Raw session export requires explicit selection."""
    if mode not in FORMATS:
        raise ValueError("Unknown report format.")
    formats = ("summary", "markdown", "html", "pdf") if mode == "all" else (mode,)
    for choice in formats:
        name = "json" if choice == "summary" else choice
        try:
            method = "write_summary_json" if choice == "summary" else f"write_{choice}"
            path = getattr(reporter, method)(session)
        except Exception as error:
            yield name, None, error
        else:
            yield name, path, None
