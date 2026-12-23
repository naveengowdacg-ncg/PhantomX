# PhantomX desktop GUI

## Start

From the PhantomX project folder, run:

~~~powershell
python gui.py
~~~

The GUI uses the existing PhantomX application, workflow, tool registry, scope validation, result models, and reporter. Findings come from actual scanner runs; the interface does not insert sample scan results.

## Workflow

1. Enter a hostname or IP address as the target.
2. Add the host/IP/CIDR entries that authorize the scan. Scope-required is enabled by default. Validate the target before starting.
3. Save the authorized scope to config/settings.json when it should persist for later runs.
4. Choose a scan profile and the tools for this run. The tool panel shows local availability from PATH and required input files.
5. Start the run. Progress and per-tool status update while the backend runs. Cancel stops the active workflow.

Tool availability is checked on the computer running the GUI. Installing Linux scanners inside Kali does not make them available to a Windows GUI process. To run the GUI on Windows, install the selected Windows-compatible tools there or add a supported remote runtime before treating Kali tools as available.

## Review saved results offline

Choose **Saved sessions** to search the 500 most recent sessions by target,
profile, date or ID. Select a row and choose **Open for review**, press Enter
or double-click. The active target and scope stay unchanged. **Focus review**
hides the setup panel. **Show setup** restores it.

In **Findings**, choose a **Review profile**. **Summary** shows totals and run
outcomes and selects Summary JSON as the export format. **Remediation** groups
recommendations by source and hides informational findings unless their verification
states conflict. **Evidence** includes every group and its individual detections.

Search titles and sources, then use **Show** to select a severity, **Shared**
for matches across multiple sources or **Conflicts** for different verification
states. Click a column heading to sort. **Reset** clears both filters
and restores descending score order. Select a finding to read its recommendation,
score breakdown and evidence by source. In **Tool runs**, use the run number to check
its status, return code and record counts.

## Compare history

Open the later session and select **Compare**. The newest earlier session
for that target is selected automatically. Use **Baseline** to change it.
Filter by change type, search titles and select a row to read the reason
and recommended action. **Export comparison** saves all rows as a separate
HTML report. The footer's **Export session** still applies to the loaded
session only.

Use **Tool runs** to check gaps in coverage. The **Incomplete** filter
includes skipped, unavailable and timed-out runs. Select a row for an
explanation of the recorded status. Run numbers stay the same when filtering.

## Export the entire session

Select a format and choose **Export session**. Filtering, sorting and selecting
rows affect only the display. **All review formats** creates HTML, PDF, Markdown
and **Summary JSON** (counts only). The completion dialog lists paths and errors.

**Raw JSON archive** requires confirmation and writes plaintext commands, captured
output and unredacted evidence. Keep it restricted. Check human-readable reports
for sensitive details before sharing.
