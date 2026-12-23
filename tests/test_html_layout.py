"""Offline report checks using only in-memory records and temporary output."""

from base64 import b64encode
from hashlib import sha256
from html.parser import HTMLParser

from core.models import Finding, Session, ToolResult
from reporting.reporter import Reporter


class ReportMarkup(HTMLParser):
    def __init__(self, source):
        super().__init__()
        self.elements = []
        self.feed(source)
        self.close()

    def handle_starttag(self, tag, attrs):
        self.elements.append((tag, dict(attrs)))

    def attrs(self, tag):
        return [attrs for name, attrs in self.elements if name == tag]


def test_html_csp_has_only_report_css_and_no_external_references(tmp_path):
    payload = '<img src="https://invalid.test" onerror="alert(1)">'
    finding = Finding(
        title=payload, category="observation", severity='"><script>0</script>',
        recommendation=payload, evidence=payload, source_tool="example",
    )
    run = ToolResult(
        "example", "observation", "https://sample.test/?access_token=marker-123",
        "", "", 1, status="failed", findings=[finding],
        stdout="raw-output-marker", stderr="raw-error-marker", command=["raw-command-marker"],
    )
    session = Session(
        "sample.test", "review", results=[run],
        notes=[run.stderr, "reviewed-note-marker", "Tool example finished with status failed: internal-note-marker"],
    )
    source = Reporter(tmp_path).write_html(session).read_text(encoding="utf-8")
    document = ReportMarkup(source)
    assert "&lt;img" in source and "Incomplete coverage" in source
    assert "reviewed-note-marker" in source
    for sensitive in ("marker-123", "internal-note-marker", "raw-output-marker",
                      "raw-error-marker", "raw-command-marker"):
        assert sensitive not in source
    for tag, attrs in document.elements:
        assert tag not in ("script", "img", "link", "iframe", "object", "embed", "form")
        assert not any(name.startswith("on") for name in attrs)
        if "href" in attrs:
            assert attrs["href"].startswith("#")
    policy = next(
        meta["content"] for meta in document.attrs("meta")
        if meta.get("http-equiv") == "Content-Security-Policy"
    )
    css = source.split("<style>")[1].split("</style>")[0]
    digest = b64encode(sha256(css.encode()).digest()).decode("ascii")
    assert "default-src 'none'" in policy and "unsafe-inline" not in policy
    assert f"style-src 'sha256-{digest}'" in policy


def test_severity_links_point_to_first_matching_finding(tmp_path):
    findings = [
        Finding(title, "configuration", score=score, severity=severity)
        for title, score, severity in (
            ("First", 89, "high"), ("Second", 74, "high"), ("Third", 10, "low"),
        )
    ]
    run = ToolResult("example", "configuration", "sample.test", "", "", 0, findings=findings)
    session = Session("sample.test", "review", results=[run])
    source = Reporter(tmp_path).write_html(session).read_text(encoding="utf-8")
    document = ReportMarkup(source)
    ids = [attrs["id"] for _, attrs in document.elements if "id" in attrs]
    assert len(set(ids)) == len(ids)
    destinations = [attrs["href"] for attrs in document.attrs("a")]
    assert all(href[1:] in ids for href in destinations)
    assert [href for href in destinations if href.startswith("#finding-")] == [
        "#finding-1", "#finding-3",
    ]
    assert [(part["class"], part["width"]) for part in document.attrs("rect")] == [
        ("high", "2"), ("low", "1"),
    ]
    assert len(document.attrs("article")) == 3
    assert len([attrs for attrs in document.attrs("details") if attrs.get("class") == "evidence"]) == 3


def test_empty_html_distinguishes_absence_of_records_from_success(tmp_path):
    path = Reporter(tmp_path).write_html(Session("sample.test", "review"))
    source = path.read_text(encoding="utf-8")
    assert "No normalized findings" in source
    assert "No runs were recorded" in source
    assert "#finding-" not in source and "<svg" not in source
