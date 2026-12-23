"""Interpret recorded outcomes without executing tools or displaying diagnostics."""

from dataclasses import dataclass
import math

from core.privacy import redact_text


@dataclass(frozen=True)
class RunHealth:
    number: int
    source: str
    status: str
    duration: str
    explanation: str
    findings: int

    def matches(self, selection):
        if selection == "incomplete":
            return self.status != "success"
        return selection in ("all", self.status)

    def line(self):
        return (
            f"Run {self.number}  {self.source}  ·  {self.status}  ·  {self.duration}"
            f"  ·  Detections {self.findings}\n    {self.explanation}"
        )


_MESSAGES = {
    "success": "The run completed. Its results still require review.",
    "timeout": "The time limit expired. Any recorded results may be partial.",
    "cancelled": "The run was cancelled. Any recorded results may be partial.",
    "skipped": "This check did not run. There is no conclusion for this source.",
    "scope_denied": "The authorization policy prevented this check.",
    "unavailable": "The source was unavailable. No results were collected.",
    "misconfigured": "Configuration validation failed. No result is available.",
    "parse_error": "Processing failed. The saved findings may omit evidence.",
    "scoring_error": "Scoring failed. Review the evidence before relying on the ranking.",
    "output_limited": "Output capture reached its limit. Some evidence is missing.",
    "failed": "The run reported a failure. Its results may be incomplete.",
    "error": "The run encountered an error. Its results may be incomplete.",
    "unknown": "The saved status is unrecognized. Coverage is uncertain.",
}


def status_name(value):
    status = str(value).strip().lower()
    if status == "missing":
        return "unavailable"
    return status if status in _MESSAGES else "unknown"


def run_health(number, run):
    status = status_name(run.status)
    explanation = _MESSAGES[status]
    if status == "skipped" and "domain-based enumeration requires a domain name" in str(run.stderr):
        explanation = "This domain-only check was skipped for an IP address or localhost."
    elif status == "success" and not run.findings:
        explanation = "The run completed without recorded findings. This alone does not establish safety."
    seconds = run.duration_seconds
    duration = "duration unknown"
    if type(seconds) in (int, float) and 0 <= seconds < 1e12 and math.isfinite(seconds):
        duration = f"{seconds:.2f}s"
    source = " ".join(redact_text(run.tool).split()) or "Unknown source"
    return RunHealth(number, source, status, duration, explanation, len(run.findings))


def session_health(session):
    return [run_health(i, run) for i, run in enumerate(session.results, 1)]
