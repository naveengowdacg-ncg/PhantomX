"""Paginated, dependency-free PDF presentation of saved assessment records."""

from reporting.health import run_health

_NAVY = "0.06 0.17 0.25"
_TEAL = "0.00 0.43 0.39"
_MUTED = "0.29 0.38 0.46"
_LINE = "0.84 0.88 0.90"
_SEVERITY = {
    "critical": "0.62 0.09 0.25",
    "high": "0.74 0.25 0.06",
    "medium": "0.53 0.36 0.02",
    "low": "0.00 0.45 0.39",
    "info": "0.14 0.36 0.62",
    "unknown": "0.36 0.38 0.45",
}
_LEFT, _WIDTH, _BOTTOM = 42, 511, 785   # A4, measured from the top

# Maximum of Helvetica and Helvetica-Bold advances, in 1/1000 em (ASCII 32-126).
# Counting characters alone lets wide strings such as WWW run off the page.
_ADVANCES = (
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278,
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611,
    1015, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778,
    667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556,
    333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611,
    611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584,
)


def _wrap(text, size, width):
    start = 0
    while start < len(text):
        advance = 0
        space = None
        for end in range(start, len(text)):
            advance += _ADVANCES[ord(text[end]) - 32] * size
            if text[end] == " ":
                space = end
            if advance > width * 1000:
                end = space or end
                break
        else:
            end = len(text)
        yield text[start:end]
        start = end + int(text[end:end + 1] == " ")


class _Layout:
    def __init__(self, reporter):
        self.reporter = reporter
        self.lines = []
        self.pages = []
        self.context = "Overview"
        self.new_page()

    def clean(self, value):
        text = self.reporter._pdf_plain_text(value)
        return "".join(c if " " <= c <= "~" else "?" for c in text)

    def rect(self, x, y, width, height, color):
        self.pages[-1].append(f"{color} rg {x} {842-y-height} {width} {height} re f")

    def label(self, x, y, text, size, color, bold=False):
        literal = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        font = "F2" if bold else "F1"
        self.pages[-1].append(
            f"{color} rg BT /{font} {size} Tf {x} {842-y} Td ({literal}) Tj ET"
        )

    def new_page(self):
        self.pages.append([])
        self.rect(0, 0, 595, 50, _NAVY)
        self.rect(_LEFT, 17, 4, 16, "0.19 0.82 0.72")
        self.label(54, 30, "PhantomX", 15, "1 1 1", True)
        self.label(145, 29, "SECURITY ASSESSMENT", 9, "0.75 0.85 0.92")
        self.label(482, 29, "CONFIDENTIAL", 9, "0.75 0.85 0.92", True)
        self.rect(_LEFT, 800, _WIDTH, 1, _LINE)
        self.label(_LEFT, 818, "PhantomX   /   Assessment report", 9, _MUTED)
        self.y = 70
        if len(self.pages) > 1 and self.context:
            self.label(_LEFT, 78, self.context.upper() + "    /    CONTINUED", 9, _TEAL, True)
            self.y += 23

    def reserve(self, height):
        if self.y + height > _BOTTOM:
            self.new_page()

    def paragraph(self, value, size=10, color=_NAVY, bold=False, indent=0, gap=4, key=""):
        text = self.clean(value)
        if key:
            self.reserve(size + 4)
            self.label(_LEFT + indent, self.y + size, key, 9, color, True)
            indent = 94
        self.lines.append(f"{key}  {text}" if key else text)
        for line in _wrap(text, size, _WIDTH - indent):
            self.reserve(size + 4)
            self.label(_LEFT + indent, self.y + size, line, size, color, bold)
            self.y += size + 4
        self.y += gap

    def section(self, title, reserve=72):
        self.context = None
        self.reserve(reserve)
        self.context = title
        self.y += 10
        self.rect(_LEFT, self.y, _WIDTH, 1, _LINE)
        self.y += 10
        self.paragraph(title, 16, _NAVY, True, gap=9)

    def overview(self, session, entries, summary):
        self.paragraph("Assessment overview", 23, _NAVY, True, gap=10)
        self.paragraph(session.target, 13, _TEAL, True)
        self.paragraph(f"Profile  {session.profile}    |    Started  {session.started_at}", 10, _MUTED)
        self.paragraph(f"Session  {session.session_id}", 10, _MUTED, gap=14)
        metrics = (
            ("Distinct findings", summary["distinct_report_entry_count"]),
            ("Raw detections", summary["raw_finding_count"]),
            ("Incomplete runs", summary["incomplete_count"]),
            ("Verification conflicts", summary["conflict_count"]),
        )
        self.reserve(130)
        self.rect(_LEFT, self.y, _WIDTH, 61, "0.93 0.96 0.97")
        for i, (name, value) in enumerate(metrics):
            x = _LEFT + 12 + 127 * i
            self.label(x, self.y + 19, name, 9, _MUTED, True)
            self.label(x, self.y + 46, str(value), 21, _NAVY, True)
            self.lines.append(f"{name}  {value}")
        self.y += 77
        counts = summary["severity_counts"]
        self.paragraph("FINDINGS BY SEVERITY", 9, _TEAL, True)
        self.rect(_LEFT, self.y, _WIDTH, 6, _LINE)
        offset = total = 0
        for i, (name, color) in enumerate(_SEVERITY.items()):
            count = counts.get(name, 0)
            total += count
            end = round(_WIDTH * total / max(1, len(entries)))
            self.rect(_LEFT + offset, self.y, end - offset, 6, color)
            offset = end
            text = f"{name.title()}  {count}"
            self.label(_LEFT + 85 * i, self.y + 23, text, 9, color, True)
            self.lines.append(text)
        self.y += 36
        if not session.results:
            self.paragraph("No run records are available. Coverage is unknown.", color=_SEVERITY["medium"], bold=True)
        elif summary["incomplete_count"]:
            self.paragraph("Coverage is incomplete. Check run history for gaps before closing this review.",
                           color=_SEVERITY["medium"], bold=True)
        if summary.get("local_outcomes"):
            self.paragraph(self.reporter.local_summary(summary), 11, _TEAL, True)
            return
        self.paragraph(f"Findings from multiple sources  {summary['multi_source_count']}  |  "
                       "Record matches do not independently verify a finding.", 10, _MUTED)

    def finding(self, number, entry):
        finding = entry["finding"]
        severity = self.reporter.severity_name(finding.severity)
        color = _SEVERITY[severity]
        self.context = None
        self.reserve(100)
        self.context = f"Finding {number:02d}"
        self.rect(_LEFT, self.y + 2, 4, 11, color)
        score = self.reporter.score_label(finding.score)
        formatted = score if score == "n/a" else f"{score} of 100"
        local = self.reporter.local_outcome(entry)
        heading = local.upper() if local else f"{severity.upper()}    |    Score {formatted}"
        self.paragraph(f"{number:02d}   /   {heading}",
                       10, color, True, indent=10, gap=3)
        self.paragraph(finding.title, 14, _NAVY, True)
        sources = ", ".join(entry["sources"]) or "unknown"
        details = f"{finding.category}  |  {sources}"
        if entry["count"] > 1:
            details += f"  |  Detections {entry['count']}  |  Match indicator {entry['confidence']:.2f}"
        self.paragraph(details, 9, _MUTED)
        if entry["verification_conflict"]:
            self.paragraph("Conflicting verification states require review.", 10, _SEVERITY["high"], True)
        self.paragraph(finding.recommendation or "Not recorded", color=_TEAL, key="Recommendation")
        if finding.score_breakdown:
            self.paragraph(self.reporter._score_breakdown_text(finding), 9, _MUTED, key="Score breakdown")
        for i, detection in enumerate(entry["detections"], 1):
            self.reserve(48)
            self.y += 4
            self.paragraph(f"Detection {i}   /   {detection['source']}   /   "
                           f"Run {detection['run_number']}  {detection['run_status']}   /   Verification  "
                           f"{detection['verification_status'] or 'not recorded'}", 10, _NAVY, True, indent=12)
            if entry["count"] > 1:
                self.paragraph(f"{detection['title']}  |  {detection['category']}  |  {detection['severity']}"
                               f"  |  Score {self.reporter.score_label(detection['score'])}", indent=12)
                if detection["recommendation"] and detection["recommendation"] != finding.recommendation:
                    self.paragraph(detection["recommendation"], color=_TEAL, indent=12, key="Action")
            self.paragraph(f"Target  {detection['target']}  |  Scanner severity  "
                           f"{detection['scanner_severity'] or 'not recorded'}", 9, _MUTED, indent=12)
            self.paragraph(f"Record ID  {detection['finding_id']}", 9, _MUTED, indent=12)
            details = list(detection["verification_details"])
            for field in ("endpoints", "identifiers", "metadata"):
                details.extend(detection[field].items())
            if details:
                self.paragraph("  |  ".join(f"{key}  {value}" for key, value in details), 9, _MUTED, indent=12)
            # Redact the entire value before clipping. A cut through URL userinfo
            # otherwise loses the @ delimiter that identifies the credentials.
            evidence = self.clean(detection["evidence"]) or "Not recorded"
            if len(evidence) > 800:
                evidence = evidence[:800] + " [truncated]"
            self.paragraph(evidence, indent=12, key="Evidence")
        self.y += 13


def _layout(reporter, session, entries, summary):
    doc = _Layout(reporter)
    doc.overview(session, entries, summary)
    doc.section("Findings for review", reserve=155)
    if not entries:
        doc.paragraph("No normalized findings were recorded.")
    for index, entry in enumerate(entries, 1):
        doc.finding(index, entry)
    doc.section("Run history")
    if not session.results:
        doc.paragraph("No runs recorded.")
    for number, run in enumerate(session.results, 1):
        health = run_health(number, run)
        code = run.return_code if run.return_code is not None else "unavailable"
        doc.reserve(42)
        doc.paragraph(f"Run {number}  |  {health.source}  |  {health.status}  |  {health.duration}  |  Return code {code}"
                      f"  |  Findings {len(run.findings)}")
        if health.status != "success" or not run.findings:
            doc.paragraph(health.explanation, 9, _MUTED, indent=12)
    notes = reporter.review_notes(session)
    if notes:
        doc.section("Workflow notes")
        for note in notes:
            doc.paragraph(note)
    doc.section("Asset inventory")
    for line in reporter._asset_surface_lines(reporter._asset_graph(session)):
        doc.paragraph(line, 9)
    return doc


def pdf_report_lines(reporter, session, entries, summary):
    """Return unwrapped, display-safe lines for plain-text consumers."""
    return _layout(reporter, session, entries, summary).lines


def render_pdf(reporter, session, entries, summary):
    """Encode one uncompressed PDF content stream per page, using standard fonts."""
    pages = _layout(reporter, session, entries, summary).pages
    kids = " ".join(f"{5 + i * 2} 0 R" for i in range(len(pages)))
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        f"<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>".encode("ascii"),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
    ]
    for index, commands in enumerate(pages, 1):
        commands.append(f"{_MUTED} rg BT /F1 9 Tf 465 24 Td (Page {index} of {len(pages)}) Tj ET")
        stream = "\n".join(commands).encode("ascii")
        objects.append((
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            "/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
            f"/Contents {len(objects) + 2} 0 R >>"
        ).encode("ascii"))
        objects.append(f"<< /Length {len(stream)} >>\nstream\n".encode("ascii") + stream + b"\nendstream")

    output = bytearray(b"%PDF-1.4\n%PhantomX\n")
    offsets = []
    for number, obj in enumerate(objects, 1):
        offsets.append(len(output))
        output.extend(f"{number} 0 obj\n".encode("ascii") + obj + b"\nendobj\n")
    xref_offset = len(output)
    output.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets:
        output.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    output.extend((
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
        f"startxref\n{xref_offset}\n%%EOF\n"
    ).encode("ascii"))
    return bytes(output)
