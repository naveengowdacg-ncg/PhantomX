# PhantomX | Local defensive checks and assessment review

PhantomX checks its own installation, runs a live HTTP exercise on this computer
and compares saved assessments. It includes a desktop dashboard and an interactive
terminal. The local edition runs entirely in Python. No scanner installation, SSH
connection, administrator privileges or API keys are required.

## Quick start

From the project directory, use Python 3.10 or newer. For the desktop app,
Python must include Tk.

```text
python gui.py
```

For the terminal run `python main.py`. At the `phantomx>` prompt, try the following.

```text
scan
scan demo baseline
review remediation
scan demo protected
compare --html
report all
```

When prompted by `compare`, select the earlier **local-demo** session. The baseline
fixture omits three headers. The protected fixture sets them. Each row should change
from **Review** to **Pass**. The comparison is a separate HTML file. `report all`
exports the current session. This exercise changes no installed application.

## Live profiles

| Profile | What runs |
| --- | --- |
| `standard` | Check target settings, process privileges, archive retention and SQLite consistency |
| `privacy` | Count raw session archives and check the history database |
| `demo` | Send one HTTP HEAD request to a temporary loopback fixture |
| `full` | Run all checks including project fingerprints and the HTTP exercise |

`scan` uses the configured default. `scan profile privacy` runs a named profile.
`tools list` shows check names. `scan policy history` runs just those two checks.
For a custom group that lasts until exit, enter the following.

```text
preset add exam privacy history integrity
scan profile exam
preset remove exam
```

The preset holds check names only. Completed results retain their profile name in
local history. The desktop supports the same temporary groups under **Save preset**.

- **Policy** flags broad legacy settings. The live target gate always applies.
- **Runtime** checks whether this process has elevated privileges.
- **Privacy** counts regular `session_*.json` files in the report directory without
  reading their contents. POSIX also checks the report directory and SQLite file
  permissions. Windows ACLs are outside this check.
- **History** runs a SQLite quick consistency check. It cannot establish whether
  every saved observation is accurate.
- **Integrity** records SHA-256 fingerprints of five program files. Compare with a
  trusted earlier run to see changes. A change alone does not establish tampering.
- **Demo** checks Cache-Control, X-Content-Type-Options and Referrer-Policy in
  the temporary lab. It exercises the response parser and review pipeline.

**Review** indicates an item worth checking. **Pass** applies to that one check.
**Recorded** means a measurement is available for comparison. These observations
have informational severity and zero risk score. `health incomplete` lists checks
that could not finish. Cancellation takes effect between checks.

## Local boundary

The only accepted targets are `127.0.0.1`, `localhost` and `::1`. Use `target ::1`
for IPv6. PhantomX pins `localhost` to `127.0.0.1` without DNS. The HTTP exercise
binds an OS-assigned port on the chosen loopback address, contacts only that socket,
and closes it before recording the outcome. It accepts no user port, URL, redirect
or proxy. Other checks need no network sockets. Use local paths for storage.

`config/settings.json` controls the default profile, permitted profiles, optional
additional target restrictions and report directory. Historical settings can be
read, but disabling `scope_required`, adding a LAN or a wildcard, and loading an old
session cannot enable external targets. Older installations should use the four
local profile names above. The CLI and GUI do not dispatch executable tools or SSH.
`preflight` is a read-only inventory of legacy scanner configuration.
The legacy parsers and offline review still support earlier sessions.

## Development

Install `pytest` separately. Run `python -m pytest -q` and `python -m compileall -q .`.
The live HTTP tests create their own short-lived loopback fixtures.

## Correlation and prioritization

PhantomX correlates findings conservatively using vulnerability identifiers, recognized
service-discovery evidence, and specific endpoint/title identity. A shared port or broad
category alone is not enough to merge unrelated findings. Tool-level results remain
available for auditability; Markdown and HTML reports show a representative group
summary plus inspectable per-detection details, contributing source tools, distinct
evidence, and how many detections were grouped.
Correlation confidence is a fixed record-match indicator, not a calibrated probability. For compatibility, every group with multiple records is assigned 0.70 and an unmatched record is assigned 0.00. The value does not rank correlation-key classes, estimate vulnerability confidence, or contribute to the PhantomX risk score. Repeated records from one scanner do not increase it, and source count does not imply independent verification. Reports list the verification metadata available for each grouped detection and call out differing reported states; missing metadata is not inferred.

The **PhantomX risk score** is calculated using the configured weighted risk model and
severity thresholds. **Scanner severity** is retained separately when the source scanner
provides it, so differences between the two are visible rather than silently overwritten.
The historical risk weights and thresholds remain unchanged.

Open services and technology fingerprints are represented as zero-risk
observations; a listening port or product banner is not a confirmed vulnerability.
Nuclei and Nikto detections carry an explicit `scanner_match_unverified` state.
For Nikto, exit code 1 is accepted only when stdout contains a complete scan summary
(`host(s) tested`, `item(s) reported on remote host`, and `End Time`) and stderr
is empty. In the observed local run, Nikto reported 15 raw items and PhantomX
normalized 14 actionable lines because progress and summary rows are excluded.
Missing headers and ETag inode disclosures remain scanner observations; reported
`/server-status`, arbitrary-file-read patterns, PHP backdoor signatures, and
router command-execution signatures require independent validation before being
described as vulnerabilities.

The score formula is `10 × (0.35 × impact + 0.30 × exploitability + 0.25 × confidence + 0.10 × exposure)`.
Impact, exploitability, exposure, and normalized confidence use a 0–10 scale. For
compatibility, confidence from 0 through 1 is interpreted as a fraction and multiplied
by 10; values above 1 through 10 are already on the 0–10 scale. Inputs outside their
valid finite numeric ranges are rejected instead of clamped. Each scored finding stores
its normalized inputs, weights, contribution breakdown, final score, and severity.
Observations always remain score `0` / `info`. A score describes PhantomX
prioritization; it does not establish independent verification or exploitability.

Open the HTML report offline and expand **Evidence and scoring** to inspect
individual detections. Human-readable reports mark shortened evidence. The PDF
uses built-in fonts and substitutes unsupported characters.

Scanner process output remains available when parsing fails. Such results use the
`parse_error` status and include a parser diagnostic alongside captured stdout and
stderr. Nuclei JSONL rows with unexpected JSON shapes are skipped safely while the raw
process output remains in the result. Saved tool results retain enough normalization
state to refresh derived findings without duplicating them after reload.

## Asset intelligence graph

Each completed workflow now derives a versioned asset graph from captured tool
results. Stable identities represent domains, IP addresses, services, HTTP
endpoints, technologies, DNS A/AAAA/CNAME records, discovered resources, and
finding references. Relationships include discovery, DNS resolution, exposed
services, served endpoints, technology fingerprints, resources, and finding
associations. Asset and relationship records retain source tool, observation
time, and an evidence reference; identified CVE/template findings also receive
a stable fingerprint while retaining their original finding ID and scanner
provenance.

The graph is part of the session payload and survives SQLite save/load. Older
sessions without the graph continue to load. Detailed reports derive a fresh
projection from saved results. The raw JSON archive contains the complete graph.
Markdown, HTML and PDF use the same graph summary and bounded human-readable asset and
relationship lists. Endpoint identity keeps its path and excludes URL userinfo,
query strings, and fragments; raw scanner evidence remains in the machine-readable
session. Findings without a defensible asset link remain in the graph as
assessment-context records rather than being asserted to affect the root asset.

The projection makes no network requests. DNS relationships come from previously
recorded results.

## Assessment history

To review saved results offline, enter `load` in the CLI and choose a session
by number, or enter `load <session_id>`.
`history` lists the 20 most recent sessions by default. Use `history 500` for a longer
list. Loading a session leaves the active target and scope unchanged.

Use `review` for grouped findings, `review high` for one severity, or `review conflicts`
for groups whose verification states disagree. Append text to search titles and
sources, as in `review all certificate`. Filters affect only the view. All exports
cover the entire loaded session.

### Offline review profiles

| Command | What you see |
| --- | --- |
| `review summary` | Severity totals, conflicts and run outcomes without individual records |
| `review remediation` | Recommendations grouped by source, excluding informational findings unless their verification states conflict |
| `review evidence` | Individual records, original run numbers and outcomes, verification states and scoring |

Use `review evidence shared` to see findings reported by two or more named
sources. Repeated detections from one source count once toward that threshold.
The run numbers correspond to **Tool runs** in the GUI. In HTML, expand a
finding and follow a run link to check its outcome. Source agreement alone
does not confirm a finding. These review profiles only read the current session.

### Check coverage and compare saved sessions

Load the later session first. These commands use only recorded results.

| Command | What it shows |
| --- | --- |
| `health` | Every saved run, its duration, outcome and interpretation |
| `health incomplete` | Runs without a successful result, including skips and timeouts |
| `health timeout` or `health <source>` | One status or source, with original run numbers |
| `compare` | A numbered choice of earlier sessions for the same target |
| `compare <earlier_session_id> --html` | A comparison in the terminal and a standalone HTML file |

The picker searches the 500 most recent sessions. A baseline ID can also
select an older record. Both sessions need timestamps with time zones.
Comparisons leave the loaded session, active target and scope unchanged.

The comparison matches records by title, category, target and available
identifiers and endpoint details. **Repeated** means the reviewed fields
match. **Changed** identifies differences in ratings, sources, evidence,
recommendations, verification or run status. **New** and **Not observed**
refer only to this pair of sessions. A missing finding does not establish
that an issue was fixed. Ambiguous matches and one-sided observations with
different or incomplete coverage are marked **Uncertain**. The comparison
may still contain sensitive titles and recommendations.

### Export options

Enter `report` to choose a format (default HTML), or use a command below.
The [desktop GUI](docs/GUI.md) offers the same exports.

| Command | Files written to `reports_dir` (default `reports/`) |
| --- | --- |
| `report all` | HTML, PDF, Markdown and counts-only summary JSON |
| `report html`, `report pdf`, `report markdown` | One human-readable report |
| `report summary` | `summary_*.json` with finding, severity, conflict and run counts |
| `report json` | `session_*.json` with the full unredacted session, including commands and captured output |

**Keep the SQLite history and raw archives confidential.** PhantomX stores
`data/phantomx.sqlite3` and raw JSON in plaintext. Keep these files out of
version control. Human-readable reports mask
common secrets but can still include sensitive targets, paths and evidence.
Review files before sharing them.

See the [GUI guide](docs/GUI.md), [architecture](docs/ARCHITECTURE.md)
and [troubleshooting guide](docs/TROUBLESHOOTING.md).
