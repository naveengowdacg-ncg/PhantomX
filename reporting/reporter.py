import json
import hashlib
import math
import re
import os
import tempfile
from collections import Counter, defaultdict, deque
import unicodedata
from pathlib import Path
from html import escape

from core.privacy import redact_text, safe_endpoint
from reporting.health import run_health, status_name
from reporting.html_report import render_html
from reporting.pdf_report import pdf_report_lines, render_pdf
from analysis.correlation import CorrelationEngine
from analysis.asset_intelligence import AssetIntelligenceBuilder


class Reporter:
    _redact_urls = staticmethod(redact_text)
    _safe_endpoint = staticmethod(safe_endpoint)
    SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
    _MAX_FILENAME_ID = 160
    VERIFICATION_FIELDS = {
        "verification_status": "Verification status",
        "remote_exposure": "Remote exposure",
        "access_control": "Access control",
        "exposure_scope": "Exposure scope",
    }

    def __init__(self, reports_dir="reports"):
        self.dir = Path(reports_dir)
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    @staticmethod
    def _publish(path, content):
        """Publish a complete file or leave the previous report intact."""
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb", dir=path.parent, prefix=".export-", delete=False
            ) as handle:
                temporary = Path(handle.name)
                handle.write(content if isinstance(content, bytes) else content.encode("utf-8"))
            os.replace(temporary, path)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
        return path

    @classmethod
    def severity_name(cls, value):
        name = str(value).strip().lower()
        if name == "informational":
            return "info"
        return name if name in cls.SEVERITIES else "unknown"

    @staticmethod
    def local_outcome(entry):
        """Only fixed labels from built-in checks may enter aggregate exports."""
        metadata = entry["finding"].metadata
        status = metadata.get("verification_status") if isinstance(metadata, dict) else None
        if status in ("local_review", "local_pass", "local_recorded"):
            return status[6:]
        return ""

    @staticmethod
    def local_summary(summary):
        counts = summary.get("local_outcomes", {})
        if not counts:
            return ""
        return (f"Local results  /  {counts['review']} need review  /  "
                f"{counts['pass']} passed  /  {counts['recorded']} recorded")

    @classmethod
    def summary(cls, session, entries):
        """Only controlled labels and aggregate counts may enter summary JSON."""
        levels = dict.fromkeys(cls.SEVERITIES, 0)
        for entry in entries:
            levels[cls.severity_name(entry["finding"].severity)] += 1
        statuses = Counter(status_name(run.status) for run in session.results)
        raw = sum(len(run.findings) for run in session.results)
        local = Counter(cls.local_outcome(entry) for entry in entries)
        local.pop("", None)
        summary = {
            "raw_finding_count": raw,
            "distinct_report_entry_count": len(entries),
            "grouped_detection_count": raw - len(entries),
            "severity_counts": levels,
            "run_counts": dict(sorted(statuses.items())),
            "incomplete_count": len(session.results) - statuses["success"],
            "conflict_count": sum(entry["verification_conflict"] for entry in entries),
            "multi_source_count": sum(entry["shared"] for entry in entries),
        }

        if local:
            summary["local_outcomes"] = {key: local[key] for key in ("pass", "review", "recorded")}
        return summary

    @staticmethod
    def review_notes(session):
        # Older sessions can contain copies of truncated diagnostics. The cutoff
        # can remove URL delimiters, so do not attempt to display those copies.
        diagnostics = tuple(str(run.stderr)[:500] for run in session.results if run.stderr)
        notes = []
        for value in session.notes:
            note = str(value)
            if note.startswith("Tool ") and " finished with status " in note:
                continue
            if diagnostics and note.startswith(diagnostics):
                continue
            notes.append(redact_text(note))
        return notes

    @staticmethod
    def _display(value, missing="not provided"):
        return missing if value is None else str(value)

    @staticmethod
    def _numeric(value, default=0.0):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return default
        try:
            return float(value) if math.isfinite(value) else default
        except OverflowError:
            return default

    @classmethod
    def score_label(cls, value):
        score = cls._numeric(value, None)
        return f"{score:.1f}" if score is not None else "n/a"

    @classmethod
    def _filename_id(cls, session_id):
        """Keep user supplied session IDs inside the configured report folder."""
        original = str(session_id)
        safe_basis = cls._redact_urls(original)
        safe_id = re.sub(r"[^A-Za-z0-9._-]+", "_", safe_basis).strip("._")
        safe_id = safe_id or "session"
        digest = hashlib.sha256(
            original.encode("utf-8", errors="surrogatepass")
        ).hexdigest()[:32]
        prefix_length = cls._MAX_FILENAME_ID - len(digest) - 1
        prefix = safe_id[:prefix_length].rstrip("._") or "session"
        return f"{prefix}-{digest}"

    @staticmethod
    def _markdown(value):
        """Escape untrusted plain text for a Markdown report line."""
        text = Reporter._redact_urls(value).replace(chr(13) + chr(10), chr(10))
        text = text.replace(chr(13), chr(10)).replace(chr(10), " ")
        text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        markdown_special = chr(92) + chr(96) + "*_{}[]()#+-!|~"
        return "".join(chr(92) + char if char in markdown_special else char for char in text)

    @staticmethod
    def _code(value):
        """Wrap untrusted text in a code span with a safe delimiter length."""
        marker = chr(96)
        text = Reporter._redact_urls(value).replace(chr(13) + chr(10), chr(10))
        text = text.replace(chr(13), chr(10)).replace(chr(10), " ")
        runs = re.findall(re.escape(marker) + r"+", text)
        delimiter = marker * (max((len(run) for run in runs), default=0) + 1)
        if not text:
            return marker + chr(32) + marker
        padding = " " if (
            text[0].isspace() or text[-1].isspace()
            or text.startswith(marker) or text.endswith(marker)
        ) else ""
        return f"{delimiter}{padding}{text}{padding}{delimiter}"

    @classmethod
    def _html(cls, value):
        return escape(cls._redact_urls(value), quote=True)

    def _correlated_findings(self, session):
        """Return one report entry per conservative correlation group."""
        # A saved finding ID can be missing or duplicated. Match each object
        # occurrence back to its parent run without changing the stored record.
        origins = defaultdict(deque)
        raw_findings = []
        for run_number, run in enumerate(session.results, 1):
            for finding in run.findings:
                raw_findings.append(finding)
                origins[id(finding)].append((run_number, run))
        groups = CorrelationEngine().correlate(raw_findings)
        entries = []

        for group in groups:
            # Keep the highest-risk finding as the representative while
            # retaining the group sources and unique evidence in the report.
            representative = max(
                group.findings,
                key=lambda finding: (
                    self._numeric(finding.score, -1),
                    self._numeric(finding.confidence),
                ),
            )
            detections = [
                self._detection_record(finding, session.target, *origins[id(finding)].popleft())
                for finding in group.findings
            ]
            evidence = list(dict.fromkeys(
                item["evidence"].strip() for item in detections if item["evidence"].strip()
            ))
            sources = {}
            for detection in detections:
                name = detection["source"]
                if name.casefold() != "unknown":
                    sources.setdefault(name.casefold(), name)
            verification = [
                {
                    "source": detection["source"],
                    "finding_id": detection["finding_id"],
                    "status": detection["verification_status"],
                    "details": detection["verification_details"],
                }
                for detection in detections
            ]
            explicit_statuses = {
                member["status"] for member in verification
                if member["status"] is not None
            }
            entries.append({
                "finding": representative,
                "sources": sorted(sources.values(), key=str.casefold),
                "shared": len(sources) > 1,
                "count": len(group.findings),
                "confidence": group.confidence,
                "evidence": evidence,
                "verification": verification,
                "detections": detections,
                "verification_conflict": len(explicit_statuses) > 1,
            })

        return sorted(
            entries,
            key=lambda entry: (
                -self._numeric(entry["finding"].score, -1),
                self.SEVERITIES.index(self.severity_name(entry["finding"].severity)),
                str(entry["finding"].title).casefold(),
            ),
        )

    def _asset_graph(self, session):
        # Rebuild for exports so edits/restored legacy sessions cannot expose a
        # stale graph. The builder does not mutate the source session.
        try:
            return AssetIntelligenceBuilder().build(session)
        except (TypeError, ValueError, OverflowError, RecursionError):
            # A malformed legacy record should not hide the review or raw data.
            return {"summary": {"unavailable": True}}

    def _asset_surface_lines(self, graph):
        if graph.get("summary", {}).get("unavailable"):
            return ["Asset summary unavailable. Some saved records could not be read."]
        summary = graph.get("summary", {}) if isinstance(graph, dict) else {}
        assets = graph.get("assets", []) if isinstance(graph, dict) else []
        relationships = graph.get("relationships", []) if isinstance(graph, dict) else []
        findings = graph.get("findings", []) if isinstance(graph, dict) else []
        coverage = graph.get("coverage", {}) if isinstance(graph, dict) else {}
        names = {
            item.get("asset_id"): item.get("display_name", item.get("asset_id", "unknown"))
            for item in assets if isinstance(item, dict)
        }
        names.update({
            item.get("finding_ref"): item.get("title", item.get("finding_ref", "finding"))
            for item in findings if isinstance(item, dict)
        })
        type_counts = summary.get("assets_by_type", {})
        status_counts = coverage.get("status_counts", {})
        verification_counts = summary.get("findings_by_verification_status", {})
        lines = [
            f"Assets: {summary.get('asset_count', len(assets))}; relationships: {summary.get('relationship_count', len(relationships))}; "
            f"findings linked to assets: {summary.get('findings_with_assets', 0)}/{summary.get('finding_count', len(findings))}",
            "Asset types: " + (", ".join(f"{key}={value}" for key, value in sorted(type_counts.items())) or "none"),
            "Tool coverage: " + (", ".join(f"{key}={value}" for key, value in sorted(status_counts.items())) or "no results"),
            "Finding verification states: " + (", ".join(f"{key}={value}" for key, value in sorted(verification_counts.items())) or "none"),
        ]
        for asset in assets[:50]:
            if not isinstance(asset, dict):
                continue
            sources = sorted({
                proof.get("source_tool", "unknown")
                for proof in asset.get("provenance", [])
                if isinstance(proof, dict)
            })
            details = []
            attributes = asset.get("attributes", {})
            if asset.get("type") == "service" and isinstance(attributes, dict):
                service_names = attributes.get("service_names", [])
                versions = attributes.get("versions", [])
                if service_names:
                    details.append("service=" + ", ".join(str(value) for value in service_names))
                if versions:
                    details.append("version=" + ", ".join(str(value) for value in versions))
                if attributes.get("state"):
                    details.append("state=" + str(attributes["state"]))
            if asset.get("type") in {"domain", "ip"} and isinstance(attributes, dict):
                roles = list(attributes.get("discovery_role", [])) if isinstance(
                    attributes.get("discovery_role"), list
                ) else [attributes.get("discovery_role")]
                variants = asset.get("attribute_variants", {})
                if isinstance(variants, dict):
                    roles.extend(variants.get("discovery_role", []))
                roles = sorted({str(value) for value in roles if value})
                if roles:
                    details.append("roles=" + ", ".join(roles))
            suffix = "; " + "; ".join(details) if details else ""
            lines.append(
                f"Asset {asset.get('type', 'unknown')}: {asset.get('display_name', 'unknown')}"
                f"{suffix} [sources: {', '.join(sources) or 'unknown'}]"
            )
        if len(assets) > 50:
            lines.append(f"Additional assets in JSON: {len(assets) - 50}")
        for relation in relationships[:75]:
            if not isinstance(relation, dict):
                continue
            sources = sorted({
                proof.get("source_tool", "unknown")
                for proof in relation.get("provenance", [])
                if isinstance(proof, dict)
            })
            lines.append(
                f"Relationship {names.get(relation.get('source_id'), relation.get('source_id', 'unknown'))} "
                f"- {relation.get('relationship', 'related_to')} -> "
                f"{names.get(relation.get('target_id'), relation.get('target_id', 'unknown'))} "
                f"[sources: {', '.join(sources) or 'unknown'}]"
            )
        if len(relationships) > 75:
            lines.append(f"Additional relationships in JSON: {len(relationships) - 75}")
        return lines

    def _verification_details(self, finding):
        """Return available verification metadata for a finding."""
        metadata = getattr(finding, "metadata", None) or {}

        if not isinstance(metadata, dict):
            return []

        return [
            (label, str(metadata[key]))
            for key, label in self.VERIFICATION_FIELDS.items()
            if metadata.get(key) is not None
        ]

    def _detection_record(self, finding, default_target, run_number, run):
        """Project only report-safe, useful fields from one raw detection."""
        metadata = finding.metadata if isinstance(finding.metadata, dict) else {}
        endpoint_fields = ("matched_at", "url", "endpoint", "endpoint_url", "path")
        identifier_fields = ("template_id", "cve", "cve_id", "vulnerability_id")
        context_fields = (
            "port", "protocol", "service", "version", "hostname",
            "http_status", "status_code",
        )

        def scalar_fields(names):
            values = {}
            for key in names:
                value = metadata.get(key)
                if isinstance(value, (str, int, float, bool)) and str(value).strip():
                    values[key] = self._safe_endpoint(value) if key in endpoint_fields else str(value)
            return values

        status = metadata.get("verification_status")
        source = next((
            name.strip() for name in (finding.source_tool, run.tool)
            if isinstance(name, str) and name.strip()
        ), "unknown")
        return {
            "source": source,
            "run_number": run_number,
            "run_status": run.status,
            "finding_id": finding.finding_id,
            "title": finding.title,
            "category": finding.category,
            "severity": finding.severity,
            "score": finding.score,
            "scanner_severity": finding.scanner_severity,
            "target": self._safe_endpoint(finding.target or run.target or default_target) or "not provided",
            "endpoints": scalar_fields(endpoint_fields),
            "identifiers": scalar_fields(identifier_fields),
            "metadata": scalar_fields(context_fields),
            "recommendation": finding.recommendation,
            "evidence": redact_text(self._display(finding.evidence, missing="")),
            "verification_status": None if status is None else str(status),
            "verification_details": [
                item for item in self._verification_details(finding)
                if item[0] != "Verification status"
            ],
        }

    @staticmethod
    def _score_breakdown_text(finding):
        breakdown = finding.score_breakdown if isinstance(finding.score_breakdown, dict) else {}
        normalized = breakdown.get("normalized_inputs", {})
        contributions = breakdown.get("contributions", {})
        if not isinstance(normalized, dict) or not isinstance(contributions, dict) or not contributions:
            return (
                "Observations are informational and are not risk-scored."
                if breakdown.get("method") == "observation"
                else "Not available"
            )
        parts = [
            f"{name}: input {normalized.get(name, 'not available')}, contribution {value}"
            for name, value in contributions.items()
        ]
        interpretation = breakdown.get("confidence_interpretation")
        if interpretation:
            parts.append(f"confidence handling: {interpretation}")
        return "; ".join(parts)

    def write_summary_json(self, session):
        entries = self._correlated_findings(session)
        data = {"schema_version": 1, "report_summary": self.summary(session, entries)}
        # Avoid including even a user-selected session ID in this filename.
        digest = self._filename_id(session.session_id).rsplit("-", 1)[-1]
        path = self.dir / f"summary_{digest}.json"
        return self._publish(path, json.dumps(data, indent=2, allow_nan=False))

    def write_json(self, session):
        """Full-fidelity archive. Contains unredacted data and raw process output."""
        p = self.dir / f"session_{self._filename_id(session.session_id)}.json"
        entries = self._correlated_findings(session)
        data = session.as_dict()
        asset_graph = self._asset_graph(session)
        data["asset_intelligence"] = asset_graph
        data["report_summary"] = {
            "attack_surface": asset_graph["summary"],
            **self.summary(session, entries),
            "run_health": [
                vars(run_health(i, run)) for i, run in enumerate(session.results, 1)
            ],
            "correlation_groups": [
                {
                    "representative_finding_id": entry["finding"].finding_id,
                    "source_tools": entry["sources"],
                    "detection_count": entry["count"],
                    "detections": [
                        {key: item[key] for key in ("finding_id", "source", "run_number", "run_status")}
                        for item in entry["detections"]
                    ],
                    "correlation_confidence": entry["confidence"],
                    "verification_statuses": [
                        {
                            "source_tool": member["source"],
                            "status": member["status"],
                        }
                        for member in entry["verification"]
                        if member["status"] is not None
                    ],
                    "verification_conflict": entry["verification_conflict"],
                }
                for entry in entries
            ],
        }
        return self._publish(p, json.dumps(data, indent=2, ensure_ascii=True, allow_nan=False))

    def write_markdown(self, session):
        entries = self._correlated_findings(session)
        asset_graph = self._asset_graph(session)
        summary = self.summary(session, entries)
        raw_count = summary["raw_finding_count"]
        duplicate_count = summary["grouped_detection_count"]

        lines = [
            "# Security Assessment Report\n",
            f"- Target: {self._code(session.target)}",
            f"- Profile: {self._code(session.profile)}",
            f"- Started: {self._code(session.started_at)}",
            f"- Session: {self._code(session.session_id)}",
            f"- Raw findings: **{raw_count}**",
            f"- Distinct correlated findings: **{len(entries)}**",
            f"- Related duplicate detections grouped: **{duplicate_count}**",
            "",
            "## Review summary",
            "",
            "| Critical | High | Medium | Low | Info | Unknown |",
            "|---:|---:|---:|---:|---:|---:|",
            "| " + " | ".join(str(n) for n in summary["severity_counts"].values()) + " |",
            "",
            f"- Verification conflicts: **{summary['conflict_count']}**",
            f"- Findings from multiple sources: **{summary['multi_source_count']}**",
            *([f"- **{self.local_summary(summary)}**"] if summary.get("local_outcomes") else []),
            f"- Incomplete runs: **{summary['incomplete_count']} of {len(session.results)}**",
            "",
            "> PhantomX scores indicate review priority. Scanner severity is shown separately when available.",
            "> Correlation confidence is a fixed record-match indicator, not a calibrated probability or independent verification.",
            "",
        ]
        if not session.results:
            lines.append("> Coverage is unknown because this session has no run records.")
        elif summary["incomplete_count"]:
            lines.append("> Coverage is incomplete. Review the run history before drawing conclusions.")

        lines += ["", "## Prioritized Findings", ""]

        if not entries:
            lines.append(
                "No normalized findings were produced. "
                "Review raw tool output and validate coverage."
            )

        for number, entry in enumerate(entries, 1):
            finding = entry["finding"]
            source_text = ", ".join(entry["sources"]) or "unknown"
            scanner_severity = self._code(finding.scanner_severity or "not provided")
            score_detail = self._markdown(self._score_breakdown_text(finding))
            lines.append("")
            lines += [
                f"### {number:02d} · {self.severity_name(finding.severity).upper()} — {self._markdown(finding.title)}",
                f"- PhantomX risk score: **{self.score_label(finding.score)}/100**",
                f"- Representative recommendation: {self._markdown(finding.recommendation)}",
                f"- Scanner severity: {scanner_severity}",
                f"- Source tools: {self._code(source_text)}",
                f"- Correlated detections: **{entry['count']}**",
                f"- Correlation confidence: **{entry['confidence']:.2f}**",
                f"- Category: {self._code(finding.category)}",
                f"- Score breakdown contributions: {score_detail}",
            ]

            if entry["evidence"]:
                lines.append("- Evidence:")
                for text in entry["evidence"][:5]:
                    shown = text[:800]
                    truncation = " [truncated for report; full evidence is in JSON]" if len(text) > 800 else ""
                    lines.append(f"  - {self._markdown(shown)}{truncation}")
            else:
                lines.append("- Evidence: Not provided")

            lines += ["", "**Individual detections**"]
            if entry["verification_conflict"]:
                lines.append("- Conflicting verification states were reported by related detections.")
            for index, detection in enumerate(entry["detections"], start=1):
                status = detection["verification_status"]
                status = status if status is not None else "not provided"
                lines += [
                    f"**Detection {index}: {self._markdown(detection['title'])}**",
                    f"- Source: {self._code(detection['source'])}",
                    f"- Run {detection['run_number']}: {self._code(detection['run_status'])}",
                    f"- Finding ID: {self._code(detection['finding_id'])}",
                    f"- Category and PhantomX severity: {self._markdown(detection['category'])} / {self._markdown(detection['severity'])}",
                    f"- PhantomX risk score: {self._code(self.score_label(detection['score']))}/100",
                    f"- Target: {self._code(detection['target'])}",
                    f"- Scanner severity: {self._code(detection['scanner_severity'] or 'not provided')}",
                    f"- Verification status {self._code(status)}",
                    f"- Recommendation: {self._markdown(detection['recommendation'])}",
                ]
                if detection["endpoints"]:
                    endpoint_text = "; ".join(
                        f"{self._markdown(key)}: {self._code(value)}"
                        for key, value in detection["endpoints"].items()
                    )
                    lines.append(f"- Endpoint details: {endpoint_text}")
                if detection["identifiers"]:
                    identifier_text = "; ".join(
                        f"{self._markdown(key)}: {self._code(value)}"
                        for key, value in detection["identifiers"].items()
                    )
                    lines.append(f"- Vulnerability/template identifiers: {identifier_text}")
                if detection["metadata"]:
                    metadata_text = "; ".join(
                        f"{self._markdown(key)}: {self._code(value)}"
                        for key, value in detection["metadata"].items()
                    )
                    lines.append(f"- Selected metadata: {metadata_text}")
                if detection["verification_details"]:
                    for label, value in detection["verification_details"]:
                        lines.append(f"- {self._markdown(label)}: {self._code(value)}")
                if detection["evidence"]:
                    shown = detection["evidence"][:800]
                    truncation = (
                        " [truncated for report; full evidence is in JSON]"
                        if len(detection["evidence"]) > 800
                        else ""
                    )
                    lines.append(f"- Detection evidence: {self._markdown(shown)}{truncation}")
                else:
                    lines.append("- Detection evidence: Not provided")
                lines.append("")

        lines += ["", "## Tool Execution", ""]
        for index, result in enumerate(session.results, 1):
            health = run_health(index, result)
            lines.append(
                f"- Run {index} · **{self._markdown(health.source)}** — {self._code(health.status)}, "
                f"{health.duration}, findings: {health.findings}. {health.explanation}"
            )
        if not session.results:
            lines.append("No runs recorded.")
        lines.extend(["", "## Attack Surface", ""])
        lines.extend(f"- {self._markdown(line)}" for line in self._asset_surface_lines(asset_graph))
        lines.extend(["", "## Workflow Notes", ""])
        for note in self.review_notes(session) or ["No additional workflow notes."]:
            lines.append(f"- {self._markdown(note)}")

        p = self.dir / f"report_{self._filename_id(session.session_id)}.md"
        return self._publish(p, "\n".join(lines))

    def _html_detections(self, detections, verification_conflict):
        items = []
        if verification_conflict:
            items.append("<li><strong>Conflicting verification states reported.</strong></li>")

        def field(label, value):
            return (
                f"<li><strong>{self._html(label)}:</strong> "
                f"{self._html(value)}</li>"
            )

        for index, detection in enumerate(detections, start=1):
            run_number = detection["run_number"]
            details = [
                f'<li><a href="#run-{run_number}">Run {run_number}</a>'
                f' &middot; {self._html(detection["run_status"])}</li>',
                field("Finding ID", detection["finding_id"]),
                field("Category", detection["category"]),
                field("PhantomX risk score", self.score_label(detection["score"])),
                field("Target", detection["target"]),
                field(
                    "Scanner severity",
                    detection["scanner_severity"] or "not provided",
                ),
                field(
                    "Verification status",
                    detection["verification_status"]
                    if detection["verification_status"] is not None
                    else "not provided",
                ),
                field("Recommendation", detection["recommendation"]),
            ]
            details.extend(
                field(f"Endpoint {key}", value)
                for key, value in detection["endpoints"].items()
            )
            details.extend(
                field(f"Identifier {key}", value)
                for key, value in detection["identifiers"].items()
            )
            details.extend(
                field(f"Metadata {key}", value)
                for key, value in detection["metadata"].items()
            )
            details.extend(
                field(label, value)
                for label, value in detection["verification_details"]
            )
            if detection["evidence"]:
                evidence = detection["evidence"]
                suffix = (
                    " [truncated for report; full evidence is in JSON]"
                    if len(evidence) > 500
                    else ""
                )
                details.append(field("Evidence", evidence[:500] + suffix))
            else:
                details.append(field("Evidence", "Not provided"))

            items.append(
                "<li><strong>"
                f"Detection {index}: {self._html(detection['source'])} — "
                f"{self._html(detection['title'])}"
                "</strong><ul>" + "".join(details) + "</ul></li>"
            )
        return "<ul>" + "".join(items) + "</ul>"

    def write_html(self, session):
        entries = self._correlated_findings(session)
        html = render_html(self, session, entries, self.summary(session, entries))
        path = self.dir / f"report_{self._filename_id(session.session_id)}.html"
        return self._publish(path, html)

    @classmethod
    def _pdf_plain_text(cls, value):
        """Make a bounded, redacted string safe for a built-in PDF font."""
        text = cls._redact_urls(value)
        text = " ".join(text.split())
        text = unicodedata.normalize("NFKD", text)
        text = "".join(char for char in text if not unicodedata.combining(char))
        text = text.translate(str.maketrans({
            "\u2013": "-", "\u2014": "-",
            "\u2018": "'", "\u2019": "'",
            "\u201c": '"', "\u201d": '"',
            "\u2026": "...", "\u2022": "*",
        }))
        return text.encode(
            "ascii", errors="replace"
        ).decode("ascii")

    def _pdf_report_lines(self, session):
        entries = self._correlated_findings(session)
        return pdf_report_lines(self, session, entries, self.summary(session, entries))

    def write_pdf(self, session):
        entries = self._correlated_findings(session)
        content = render_pdf(self, session, entries, self.summary(session, entries))
        path = self.dir / f"report_{self._filename_id(session.session_id)}.pdf"
        return self._publish(path, content)
