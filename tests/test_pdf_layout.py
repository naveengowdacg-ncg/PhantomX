from core.models import Finding, Session, ToolResult
from reporting.pdf_report import _wrap
from reporting.reporter import Reporter


def test_pdf_keeps_evidence_separate_from_diagnostics_and_redacts_before_clipping(tmp_path):
    evidence = "x" * 774 + " https://alice:hidden-value@review.example/check?key=private-value"
    finding = Finding(
        "Quarterly review (open)", "policy", severity="high", score=73.5,
        recommendation="Record the approval.", evidence=evidence,
    )
    run = ToolResult(
        "audit", "policy", "review.example", "", "", None,
        stdout="raw-output", stderr="confidential-diagnostic", status="timeout",
        findings=[finding],
    )
    session = Session("review.example", "offline", results=[run], notes=[
        "Tool audit finished with status timeout. confidential-diagnostic",
        "Review pending.",
    ])
    data = Reporter(tmp_path).write_pdf(session).read_bytes()
    assert b"Coverage is incomplete" in data
    assert b"Review pending." in data
    assert b"Record the approval." in data
    assert b"Quarterly review \\(open\\)" in data
    for value in (b"raw-output", b"confidential-diagnostic", b"alice", b"hidden-value", b"private-value"):
        assert value not in data
    assert finding.evidence == evidence


def test_pdf_wraps_wide_tokens_and_preserves_cross_references_on_every_page(tmp_path):
    title = "W" * 3000
    lines = list(_wrap(title, 14, 511))
    assert "".join(lines) == title
    assert max(map(len, lines)) <= 38

    run = ToolResult("audit", "policy", "review.example", "", "", 0,
                     findings=[Finding(title, "policy", score=None)])
    data = Reporter(tmp_path).write_pdf(Session("review.example", "offline", results=[run])).read_bytes()
    assert b"Score n/a" in data
    assert b"FINDING 01    /    CONTINUED" in data
    count = data.count(b"/Type /Page ")
    assert count > 1
    for index in range(1, count + 1):
        assert f"(Page {index} of {count})".encode() in data
    start = int(data.rsplit(b"startxref\n", 1)[1].splitlines()[0])
    xref = data[start:].splitlines()
    assert xref[0] == b"xref"
    object_count = int(xref[1].split()[1]) - 1
    for number, row in enumerate(xref[3:3 + object_count], 1):
        assert data.startswith(f"{number} 0 obj\n".encode(), int(row[:10]))
