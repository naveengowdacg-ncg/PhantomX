"""Standalone HTML for reviewing saved assessments without external resources."""

from base64 import b64encode
from hashlib import sha256
from reporting.health import run_health


_CSS = """
* { box-sizing: border-box }
:root { --ink: #102b41; --muted: #496176; --teal: #006d63; --line: #d5e0e6 }
body {
  margin: 0; color: var(--ink); background: #f3f7f9; overflow-wrap: anywhere;
  font: 1rem/1.55 system-ui, sans-serif; font-variant-numeric: tabular-nums;
}
main, .bar, footer { width: min(66rem, 92%); margin: auto }
header { background: var(--ink); color: white; border-top: 5px solid #23c7b1 }
.bar, nav, .row, .meta { display: flex; align-items: center; flex-wrap: wrap; gap: .6rem 1.3rem }
.bar, .row { justify-content: space-between }
.bar { padding: 1rem 0 }
.brand { font-size: 1.3rem; letter-spacing: -.04em; font-weight: 800 }
.brand span { color: #56e0ce }
a { color: var(--teal); text-underline-offset: .2em }
nav a { color: #e1eff5; font-size: .93rem }
a:hover, summary:hover { text-decoration-thickness: 2px }
:focus-visible { outline: 3px solid #d47b0f; outline-offset: 4px }
h1, h2, h3, p, dl, ul { margin: 0 }
h1, h2, h3 { line-height: 1.25; letter-spacing: -.025em }
h1 { font-size: clamp(1.8rem, 5vw, 2.8rem); margin: .35rem 0 1rem }
h2 { font-size: 1.5rem }
h3 { font-size: 1.2rem; margin: .65rem 0 .35rem }
.eyebrow, dt, th, .level {
  font-size: .76rem; font-weight: 700; letter-spacing: .065em; text-transform: uppercase;
}
.eyebrow { color: var(--teal) }
.muted, dt, th, footer { color: var(--muted) }
.muted, .meta, footer, .evidence { font-size: .92rem }
.intro { padding: 2.2rem 0 1.4rem }
.meta { align-items: flex-start }
dd { margin: .15rem 0 0 }
.panel { background: white; padding: clamp(1rem, 3vw, 1.65rem); border: 1px solid var(--line); border-radius: .8rem }
.totals, .key { display: grid; gap: .85rem; grid-template-columns: repeat(4, minmax(0, 1fr)) }
.totals dd { font-size: 1.9rem; font-weight: 700; line-height: 1.2 }
.key { grid-template-columns: repeat(auto-fit, minmax(7rem, 1fr)); list-style: none; padding: 0 }
.key li, .level { color: var(--tone) }
.key a { color: inherit }
.key b { margin-right: .35rem }
.critical { --tone: #9e1741 } .high { --tone: #bc410e } .medium { --tone: #885c04 }
.low { --tone: #007363 } .info { --tone: #245d9d } .unknown { --tone: #5b6174 }
svg { width: 100%; height: .7rem; border-radius: .35rem; margin: 1.25rem 0 .5rem }
rect { fill: var(--tone) }
.notice { padding: .75rem 1rem; background: #fff4d8; color: #754404; border-left: 4px solid #ce7308 }
.notice, article, details, section > p { margin-top: .85rem }
section { margin-top: 2rem; scroll-margin-top: 1rem }
section > .row { margin-bottom: .75rem }
article { scroll-margin-top: 1rem }
article:target, tr:target { outline: 3px solid var(--teal) }
.action { margin-top: .8rem; padding: .75rem 1rem; background: #edf8f6; border-left: 4px solid var(--teal) }
summary { cursor: pointer; color: var(--teal); font-weight: 650; text-decoration: underline; text-underline-offset: .2em }
.evidence { border-top: 1px solid var(--line); padding-top: .85rem }
.evidence p, .evidence > ul > li { margin-top: .8rem }
.evidence > ul { padding: 0; list-style: none }
ul { padding-left: 1.25rem }
li + li { margin-top: .3rem }
.key li { margin: 0 }
table { width: 100%; border-collapse: collapse; table-layout: fixed }
th, td { text-align: left; padding: .55rem .3rem; vertical-align: top }
td { border-top: 1px solid var(--line) }
th:first-child { width: 50% }
td:last-child, th:last-child { text-align: right }
footer { padding: 2rem 0 }
@media screen and (max-width: 39rem) {
  .totals, .key { grid-template-columns: repeat(2, minmax(0, 1fr)) }
  nav { gap: 1rem }
  th:first-child { width: 40% }
  table { font-size: .9rem }
}
@media print {
  @page { margin: 14mm }
  :root { font-size: 10.5pt }
  body { background: white; line-height: 1.4; orphans: 3; widows: 3 }
  main, .bar, footer { width: 100% }
  header, .brand span { background: white; color: var(--ink) }
  nav, .top, summary::marker { display: none }
  .intro, .bar, footer { padding: .5rem 0 }
  section { margin-top: 1rem }
  .panel { padding: .8rem; border-radius: 0; box-decoration-break: clone }
  article:target { outline: none }
  h1 { font-size: 1.75rem }
  .key { grid-template-columns: repeat(3, 1fr) }
  h2, h3, summary, .row { break-after: avoid }
  tr, .action, .notice, .intro, .intro + .panel, .evidence > ul > li { break-inside: avoid }
  details > * { display: block }
  details::details-content { display: block; content-visibility: visible }
  summary, a { color: var(--ink); text-decoration: none }
}
"""

_STYLE_HASH = b64encode(sha256(_CSS.encode()).digest()).decode("ascii")
_POLICY = (
    "default-src 'none'; style-src 'sha256-" + _STYLE_HASH + "'; base-uri 'none'; form-action 'none'"
)


def render_comparison(reporter, comparison):
    """Keep comparison exports separate from the full session archives."""
    html = reporter._html
    links, sections = [], []
    for index, (label, count) in enumerate(comparison.counts.items()):
        text = f"{html(label)} ({count})"
        if not count:
            links.append(f'<span class="muted">{text}</span>')
            continue
        links.append(f'<a href="#group-{index}">{text}</a>')
        cards = []
        for row in comparison.rows:
            if row.status != label:
                continue
            cards.append(f"""
<article class="panel">
  <div class="row"><span class="eyebrow">{html(label)}</span>
    <span>Baseline &nbsp; {html(row.before)} &nbsp; &rarr; &nbsp; Current &nbsp; <b>{html(row.after)}</b></span></div>
  <h3>{html(row.title)}</h3>
  <p class="muted">{html(row.explanation)}</p>
  <p class="action"><strong>Review action</strong><br>{html(row.action)}</p>
</article>""")
        sections.append(f"""
<section id="group-{index}"><div class="row"><h2>{text}</h2>
<a href="#overview" class="top">Back to overview</a></div>{''.join(cards)}</section>""")
    warnings = " ".join(html(message) for message in comparison.warnings)
    notice = f'<p class="notice">{warnings}</p>' if warnings else ""
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{_POLICY}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PhantomX · Session comparison</title><style>{_CSS}</style></head>
<body><header id="overview"><div class="bar">
<div class="brand">Phantom<span>X</span></div>Confidential &middot; Session comparison
</div></header><main>
<div class="intro"><p class="eyebrow">Finding history</p><h1>{html(comparison.target)}</h1>
<dl class="meta"><div><dt>Baseline</dt><dd>{html(comparison.dates[0])}</dd></div>
<div><dt>Current</dt><dd>{html(comparison.dates[1])}</dd></div></dl></div>
<div class="panel"><h2>Distinct findings &nbsp; {comparison.totals[0]} &rarr; {comparison.totals[1]}</h2>
<p class="muted">Matching uses saved records. A missing finding alone cannot confirm a fix.</p>
{notice}<section class="meta" aria-label="Changes by category">{''.join(links)}</section></div>
{''.join(sections) or '<p>Neither session contains recorded findings.</p>'}
</main><footer>Confidential &middot; Review this comparison before sharing.</footer></body></html>"""


def _distribution(counts, first_by_level, total):
    if not total:
        return ""
    parts = []
    labels = []
    offset = 0
    for level, count in counts.items():
        name = level.capitalize()
        if count:
            parts.append(f'<rect class="{level}" x="{offset}" width="{count}" height="1"/>')
            offset += count
            name = f'<a href="#finding-{first_by_level[level]}">{name}</a>'
        labels.append(f'<li class="{level}"><b>{count}</b> {name}</li>')
    return (
        f'<svg role="presentation" viewBox="0 0 {total} 1" preserveAspectRatio="none">'
        + "".join(parts) + '</svg><ul class="key" aria-label="Distinct findings by severity">'
        + "".join(labels) + "</ul>"
    )


def _finding(reporter, entry, number, level):
    html = reporter._html
    finding = entry["finding"]
    sources = ", ".join(entry["sources"]) or "unknown"
    score = reporter.score_label(finding.score)
    score_suffix = "" if score == "n/a" else " / 100"
    local = reporter.local_outcome(entry)
    result = f'<span class="muted">Risk score &nbsp; <strong>{html(score)}</strong>{score_suffix}</span>'
    if local:
        result = f'<span class="muted">Local check &nbsp; <strong>{local.upper()}</strong></span>'
    count = entry["count"]
    conflict = (
        '<p class="notice">Sources disagree on verification. Review each detection.</p>'
        if entry["verification_conflict"] else ""
    )
    records = reporter._html_detections(entry["detections"], entry["verification_conflict"])
    return f"""
<article id="finding-{number}" class="panel">
  <div class="row">
    <span class="level {level}">#{number:02} &nbsp; {level}</span>
    {result}
  </div>
  <h3>{html(finding.title)}</h3>
  <p class="muted">{html(finding.category)} &middot; Sources &nbsp; {html(sources)}</p>
  {conflict}
  <p class="action"><strong>Recommendation</strong><br>{html(finding.recommendation or 'No recommendation recorded.')}</p>
  <details class="evidence">
    <summary>Evidence and scoring &middot; {count} {'detection' if count == 1 else 'detections'}</summary>
    <p><strong>Score breakdown</strong> &nbsp; {html(reporter._score_breakdown_text(finding))}</p>
    <p><strong>Correlation Confidence</strong> &nbsp; {entry['confidence']:.2f}</p>
    {records}
  </details>
</article>"""


def _coverage(reporter, results):
    if not results:
        return "<p>No runs were recorded.</p>"
    html = reporter._html
    rows = []
    for number, run in enumerate(results, 1):
        health = run_health(number, run)
        rows.append(
            f'<tr id="run-{number}"><td><b>{number:02} &middot; {html(health.source)}</b>'
            f'<br><span class="muted">{html(run.target)}</span>'
            f'<br>{html(health.explanation)}</td>'
            f'<td>{html(health.status)}<br><span class="muted">{html(health.duration)}</span></td>'
            f'<td>{health.findings}</td></tr>'
        )
    return (
        '<table aria-label="Run coverage"><thead><tr><th scope="col">Source and target</th>'
        '<th scope="col">Status</th><th scope="col">Findings</th></tr></thead>'
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def render_html(reporter, session, entries, summary):
    """Keep all session data in escaped text nodes and generate local link IDs."""
    html = reporter._html
    first_by_level = {}
    cards = []
    for index, entry in enumerate(entries, start=1):
        level = reporter.severity_name(entry["finding"].severity)
        first_by_level.setdefault(level, index)
        cards.append(_finding(reporter, entry, index, level))
    distribution = _distribution(summary["severity_counts"], first_by_level, len(entries))
    warning = ""
    if summary["incomplete_count"]:
        warning = (
            f'<p class="notice"><strong>Incomplete coverage</strong> &middot; '
            f'{summary["incomplete_count"]} of {len(session.results)} runs did not finish successfully. '
            '<a href="#coverage">Review run status</a> before interpreting findings.</p>'
        )
    if summary.get("local_outcomes"):
        distribution = f'<p class="action"><strong>{reporter.local_summary(summary)}</strong></p>'
        findings = "".join(cards)
    elif cards:
        findings = (
            f'<p class="muted">Findings from multiple sources &middot; <b>{summary["multi_source_count"]}</b><br>'
            'Scores indicate review priority. Source ratings may differ. '
            'Correlation confidence describes a heuristic record match, not independent verification.</p>'
            + "".join(cards)
        )
    else:
        findings = '<p class="panel">No normalized findings were recorded. This does not establish that the target is secure.</p>'

    def bullet_list(values):
        return "<ul>" + "".join(f"<li>{html(value)}</li>" for value in values) + "</ul>"

    lines = reporter._asset_surface_lines(reporter._asset_graph(session))
    assets = bullet_list(lines[:4])
    if len(lines) > 4:
        assets += f"<details><summary>Assets and relationships</summary>{bullet_list(lines[4:])}</details>"
    review_notes = reporter.review_notes(session)
    notes = bullet_list(review_notes) if review_notes else "<p>No additional workflow notes.</p>"
    top = '<a class="top muted" href="#overview">Back to overview</a>'
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{_POLICY}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PhantomX · Security assessment</title>
<style>{_CSS}</style>
</head>
<body>
<header id="overview">
  <div class="bar">
    <div class="brand">Phantom<span>X</span></div>
    <nav aria-label="Report sections"><a href="#findings">Findings</a><a href="#coverage">Coverage</a>
      <a href="#assets">Assets</a><a href="#notes">Notes</a></nav>
  </div>
</header>
<main>
  <div class="intro">
    <p class="eyebrow">Security assessment &nbsp; / &nbsp; Confidential</p>
    <h1>{html(session.target)}</h1>
    <dl class="meta">
      <div><dt>Profile</dt><dd>{html(session.profile)}</dd></div>
      <div><dt>Started</dt><dd>{html(session.started_at)}</dd></div>
      <div><dt>Session</dt><dd>{html(session.session_id)}</dd></div>
    </dl>
  </div>
  <div class="panel">
    <dl class="totals">
      <div><dt>Distinct findings</dt><dd>{len(entries)}</dd></div>
      <div><dt>Raw findings</dt><dd>{summary['raw_finding_count']}</dd></div>
      <div><dt>Grouped duplicates</dt><dd>{summary['grouped_detection_count']}</dd></div>
      <div><dt>Verification conflicts</dt><dd>{summary['conflict_count']}</dd></div>
    </dl>
    {distribution}
    {warning}
  </div>
  <section id="findings">
    <div class="row"><h2>Prioritized findings</h2>{top}</div>
    {findings}
  </section>
  <section id="coverage">
    <div class="row"><h2>Run coverage</h2>{top}</div>
    <div class="panel">{_coverage(reporter, session.results)}</div>
  </section>
  <section id="assets">
    <div class="row"><h2>Asset summary</h2>{top}</div>
    <div class="panel">{assets}</div>
  </section>
  <section id="notes">
    <div class="row"><h2>Workflow notes</h2>{top}</div>
    <div class="panel">{notes}</div>
  </section>
</main>
<footer>Confidential &middot; This report contains assessment data. Review it before sharing.</footer>
</body>
</html>
"""
