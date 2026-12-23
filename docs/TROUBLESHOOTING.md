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

Use `127.0.0.1`, `localhost` or `::1` without a port or URL. A LAN address
belongs outside this application. The additional scope list can restrict
these choices. For `localhost`, include both `localhost` and `127.0.0.1`.
There is no DNS lookup or switch for enabling remote targets.

## Check unavailable

- If no profile appears, verify that `allowed_profiles` includes at least one
  of `standard`, `privacy`, `demo` or `full` and includes `default_profile`.
- If the IPv6 fixture cannot bind, select `127.0.0.1`. The HTTP exercise
  requires permission to create two sockets on loopback. The standard
  profile and saved-session review remain available without sockets.
- Use `health incomplete` for missing coverage. A successful run can still
  contain items marked Review. Choose a matching earlier profile for comparisons.
- A missing, linked or unreadable program file leaves the fingerprint run
  incomplete. Check that the project directory contains the original files.
- `preflight` reports legacy tool availability. External executables have no
  role in the local profiles. Older sessions may contain skipped or timed-out
  runs. Their saved statuses remain available for review.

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
