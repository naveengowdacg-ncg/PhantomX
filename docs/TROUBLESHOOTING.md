# PhantomX troubleshooting

## Startup and Python

Run commands from the repository root so `config/settings.json` and
`config/tools.json` resolve correctly. Create and activate a virtual environment
before installing requirements:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python main.py
```

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python main.py
```

Python 3.10 or newer is required. No third-party Python runtime packages are
currently required. Install `pytest` separately to run the test suite. Scanner
programs are independent executables.

Windows validation is performed with the Python version reported by the current
project run; verify the same minimum version on Kali before submission. There is no
configured Ruff or mypy job in the repository.

## Target rejected

Use a hostname or IP without a URL path, shell characters, credentials, or
whitespace. By default only `127.0.0.1`, `localhost`, and `::1` are authorized.
Add other hosts, CIDRs, or wildcard DNS suffixes to `authorized_targets` only
when authorized to assess them. Keep `scope_required` enabled.

For an active scan, each resolved IP address must also match an authorized IP or
CIDR. If a configured hostname resolves outside that address scope, add only the
authorized address/network or use the correct lab DNS configuration. PhantomX does
not pin the checked resolution into third-party scanner processes.

## Tool unavailable or misconfigured

Run `preflight`. It only checks registry structure, executable lookup, and
required files; it does not invoke scanners. Install the missing system tool or
correct its `executable`, `args`, `timeout`, and `required_files` fields in
`config/tools.json`. Gobuster's default wordlist path is Kali-specific. `profile_modes`
and `profile_args` are optional and validated by preflight.

## Unexpected process status

Use `results <tool>` to inspect status, return code, duration and recorded findings.
The raw JSON archive includes captured stdout and stderr.
A nonzero code is not automatically a scan failure or success.
Nikto code 1 is accepted only when its output contains the completion summary
and stderr is empty; its reported item count may differ from normalized findings
because summary/progress lines are not findings. Timed-out results preserve
partial output. Retries default to zero; process-launch retries and explicitly
configured timeout retries are limited to three.

Captured stdout and stderr are each capped at 1 MiB by default. `output_limited`
means retained output is incomplete. Press Ctrl+C during a workflow to request
cancellation; PhantomX preserves captured output and attempts to stop scanner child
processes. A tool timeout must be between 1 and 3,600 seconds.

## No downstream web scan

Downstream work requires successful discovery and a valid HTTP(S) endpoint. The
endpoint host is checked against the allowlist again. `passive` intentionally
does not probe discovered endpoints; `stealth` performs only a single-target
HTTPX metadata check and never launches web follow-up. `standard`, `full`, and
`aggressive` have broader selection as documented in the README.

## Reports and session history

- **Skipped or timed out?** Use `health incomplete` to distinguish the two.
  A skipped run provides no conclusion. Domain-only checks can record an
  expected skip on IP addresses or localhost. A timeout means the run hit
  its time limit. Its recorded output may be partial and the status alone
  does not establish the cause.
- **Earlier session missing from Compare?** The baseline must be strictly
  earlier, have a timestamp with a time zone and refer to the same target.
  The picker checks the latest 500 records. Use `compare <earlier_session_id>`
  to select a specific older baseline.
- **Session missing from the list?** Check that you started in the project
  directory containing `data/phantomx.sqlite3`. The CLI shows 20 sessions by
  default. `history 500` and the GUI show up to 500. Use `load <session_id>` for
  older records. Loading leaves the active target unchanged.
- **No findings visible?** Clear filters with **Reset** or enter `review all`.
  Check **Tool runs** for incomplete results. Filters and selections apply only
  to the view, so exported counts can exceed the number of visible rows.
- **JSON contains only counts?** `report all` writes summary JSON alongside
  HTML, PDF and Markdown. Only `report json` or **Raw JSON archive** exports
  unredacted evidence, commands and captured output. Treat both the archive
  and SQLite history as sensitive plaintext.
- **A format failed?** Check the error for that file. Other formats still run.
  Check write access to `reports_dir` and close any application locking the file.
  A failed replacement can leave a previous export in place.

## Logs

Execution diagnostics are written to `reports/execution.log`. Review the
per-tool raw output and status before treating any scanner match as a confirmed
vulnerability. Reports and logs can contain sensitive assessment details; protect
the reports directory accordingly.
