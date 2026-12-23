# PhantomX architecture

## Live checks and data flow

The GUI and CLI submit built-in names to `core.local_checks.LocalChecks`.
The runner validates the loopback address and the permitted selection every
time. Temporary presets contain only built-in names and live in memory.
External commands, arbitrary ports and URLs have no role in this workflow.

`LoopbackScope` restricts live input to three literal names. `localhost` maps
to numeric IPv4 loopback without DNS. Only the HTTP lab creates sockets.
It binds an ephemeral loopback port, connects a client to that address,
checks the accepted peer against its own client and exchanges a fixed HEAD
request and response. Context managers release sockets on success or failure.
The protected and baseline variants share the same check identities so a
comparison shows the change in measured outcomes.

Each check creates a `ToolResult`. The normalizer, risk engine and correlation
step produce the same session format as earlier releases. Local observations
use the states `local_review`, `local_pass` and `local_recorded`. An execution
failure is recorded separately from those states. Review and reports use
the recorded evidence without repeating checks.

## Compatibility

The former scanner workflow, registry and adapters remain as library code
for legacy data and regression tests. Their target gates reject off-machine
addresses. The local application does not invoke their scanner execution
methods. The former SSH integration entry point exits without connecting.
The loopback gate applies inside PhantomX. It cannot sandbox third-party code.

## Main packages

- `core.scope`: target syntax, allowlist, CIDR and wildcard checks, and normalized
  HTTP(S) endpoint validation.
- `core.workflow`: profile selection, discovery concurrency, scope-checked
  enrichment, adaptive follow-up, result capture, and correlation annotations.
- `core.tool_registry` / `core.preflight`: persistent tool configuration and
  read-only executable/file/schema checks.
- `core.executor` / `core.process_utils`: safe subprocess execution, timeouts,
  partial output, bounded retries, decoding, and process outcome status.
- `modules/*`: specialized parsers; auxiliary tools use one target-aware adapter.
- `analysis.normalizer`: stable conversion into common `Finding`/`Observation`
  records with persisted provenance for idempotent normalization.
- `analysis.scoring`: unchanged weighted risk model: impact 0.35, exploitability
  0.30, confidence 0.25, exposure 0.10. Thresholds remain critical >=85, high
  >=65, medium >=40, low >=20, otherwise info. Observations score 0/info.
- `analysis.correlation`: conservative grouping; a fixed 0.70 record-match
  indicator for groups with multiple records and 0.00 for singletons. It is not a
  probability or proof of independent verification.
- `core.storage` saves full sessions in SQLite and restores nested records.
- `reporting.review.SessionReview` builds a read-only view for the CLI and GUI.
  It groups detections once per view and filters by severity, verification
  conflicts, title or source. Loading a saved session leaves the active target
  and scope unchanged.
- `reporting.review.export_reports` passes the full session to each writer.
  The `all` option writes counts-only JSON, Markdown, HTML and PDF independently.
  Only the explicit `json` option requests a raw archive.
- `reporting.reporter` computes shared counts, delegates HTML and PDF rendering
  to `reporting.html_report` and `reporting.pdf_report`, and publishes each
  completed file by renaming a temporary file in the destination directory.
  Filenames use a stable hash suffix to distinguish similar session IDs.
  JSON writers reject non-finite numbers.

## Asset intelligence projection

After finding correlation, AssetIntelligenceBuilder derives a versioned graph
from captured session data without making network requests. It assigns
deterministic IDs to normalized domain/IP, DNS record, service, endpoint,
technology, and resource assets. Relationships connect discovery, DNS
resolution, exposed services, served endpoints, technology fingerprints, and
finding references. Each asset and edge retains source, timestamp, and an
evidence reference.

Finding references preserve scanner source, raw verification status, severity,
risk score, confidence, exposure, score breakdown, recommendation, and evidence
reference. A stable cross-session fingerprint is produced only when a
CVE/template identifier is present; the original finding ID and record remain
unchanged. Findings with only an assessment-target fallback are marked as
assessment context rather than asserted affected assets.

The graph is stored inside the existing session JSON payload, so the SQLite
schema does not change. Older payloads load with an empty graph. Detailed reports
rebuild it from saved results. Raw JSON includes the full graph. Human-readable
reports list up to 50 assets and 75 relationships. Summary JSON omits the graph.
Endpoint identity excludes credentials, query strings, and fragments while
preserving the path. DNS parsing currently recognizes structured
A, AAAA, and CNAME records and the equivalent bracketed text rows. The graph does
not establish verification, pin DNS, validate redirects, or compare sessions.
