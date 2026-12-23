# PhantomX desktop GUI

## Start

From the PhantomX project folder, run:

~~~powershell
python gui.py
~~~

Choose **Loopback only** and select `127.0.0.1`, `localhost` or `::1`.
The local edition has no remote-target or external scanner controls.

## Check this computer

1. Pick **standard**, **privacy**, **full** or **demo**. Changing profiles
   resets the selected checks.
2. Select individual checks for this run. **Save preset** remembers the
   selection until the window closes. Choose a saved preset and click
   **Remove** to forget it. **Reset** restores the selected profile.
3. Click **Run local checks**. **Activity** tracks progress. Cancel stops
   after the current check. **Tool runs** identifies incomplete results.
4. In **Findings**, filter by **Review**, **Pass** or **Recorded**.
   Select **Remediation** to see actions for flagged checks.

## Demonstrate a change

Select **demo** and run **baseline**. Change **Lab setup** to **protected**
and run again. Open **Compare**. Three rows should change from Review to
Pass. Both runs use a temporary HTTP fixture on this computer. The exercise
does not modify other services.

## Review saved results offline

Choose **Saved sessions** to search the 500 most recent sessions by target,
profile, date or ID. Select a row and choose **Open for review**, press Enter
or double-click. The active target and scope stay unchanged. **Focus review**
hides the setup panel. **Show setup** restores it.

In **Findings**, choose a **Review profile**. **Summary** shows totals and run
outcomes and selects Summary JSON as the export format. **Remediation** groups
recommendations by source. It includes flagged local checks, scored issues and
verification conflicts. **Evidence** includes every group and its individual detections.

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
