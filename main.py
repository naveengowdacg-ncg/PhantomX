import shlex

from core.adapter_manager import AdapterManager
from core.executor import ToolExecutor
from core.logger import get_logger
from core.local_checks import CHECKS, PROFILES, LocalChecks, available_profiles, default_profile
from core.tool_registry import ToolRegistry
from core.preflight import ToolPreflight
from core.workflow import WorkflowEngine

from analysis.normalizer import Normalizer
from analysis.scoring import RiskEngine

from core.privacy import redact_text
from reporting.comparison import SessionComparison, previous_sessions
from reporting.health import session_health
from reporting.reporter import Reporter
from reporting.review import FORMATS, SessionReview, export_reports, single_line
from core.settings import load_settings
from core.scope import LoopbackScope, TargetScopeError, require_loopback
from core.storage import SQLiteSessionStore


BANNER = r"""
==============================================================
 PhantomX    /    Local defensive checks and saved assessments
==============================================================
 Type 'help' for commands. Live checks stay on this computer.
"""


def _print_record(value):
    """Render saved values without passing terminal control sequences through."""
    print(redact_text(value))


class App:
    def __init__(self, settings_path="config/settings.json"):
        self.settings = load_settings(settings_path)
        self.scope = LoopbackScope(
            scope_required=self.settings["scope_required"],
            authorized_targets=self.settings["authorized_targets"],
        )
        self.registry = ToolRegistry(create=False)
        self.tool_preflight = ToolPreflight()
        self.logger = get_logger(self.settings["reports_dir"])
        self.executor = ToolExecutor(self.logger, scope=self.scope)
        self.adapter_manager = AdapterManager(scope=self.scope)
        self.normalizer = Normalizer()
        self.risk = RiskEngine()

        self.workflow = WorkflowEngine(
            self.registry,
            self.executor,
            self.adapter_manager,
            self.normalizer,
            self.risk,
            self.logger,
            max_workers=self.settings["max_workers"],
            scope=self.scope,
        )

        self.reporter = Reporter(
            reports_dir=self.settings["reports_dir"]
        )

        self.storage = SQLiteSessionStore("data/phantomx.sqlite3")
        self.target = "127.0.0.1"
        self.last_session = None
        self.checks = LocalChecks(self)

    def print_tools(self):
        allowed = available_profiles(self.settings)
        print("Local checks")
        for name, label in CHECKS.items():
            profiles = [key for key in allowed if name in PROFILES[key]]
            if profiles:
                print(f"  {name:<10} {label:<24} {', '.join(profiles)}")
        for name, checks in self.checks.presets.items():
            print(f"  Temporary preset {name}  ·  {', '.join(checks)}")

    def preflight_tools(self):
        """Display read-only readiness checks for enabled external tools."""
        results = self.tool_preflight.inspect(
            self.registry.list(),
            registry_error=getattr(self.registry, "load_error", None),
        )
        if not results:
            print("No enabled tools are configured.")
            return
        print("\nLEGACY TOOL PREFLIGHT (inventory only, external execution disabled)")
        for result in results:
            print(
                f"[{result['status'].upper()}] {result['name']}: "
                f"{result['message']}"
            )

    def status(self):
        _print_record("\n" + "=" * 60)
        _print_record("PHANTOMX STATUS")
        _print_record("=" * 60)

        if not self.last_session:
            _print_record("Target       : Not scanned")
            _print_record("Last tool    : None")
            _print_record("Last status  : None")
            _print_record("Services     : 0")
            _print_record("Findings     : 0")
            _print_record("Correlation  : 0 groups")
            _print_record("=" * 60)
            return

        session = self.last_session

        total_services = sum(
            len(result.services)
            for result in session.results
        )

        total_findings = sum(
            len(result.findings)
            for result in session.results
        )

        _print_record(f"Session      : {session.session_id}")
        _print_record(f"Target       : {session.target}")
        _print_record(f"Profile      : {session.profile}")

        if session.results:
            last_result = session.results[-1]

            _print_record(f"Last tool    : {last_result.tool}")
            _print_record(f"Last status  : {last_result.status}")

        _print_record(f"Tools run    : {len(session.results)}")
        _print_record(f"Services     : {total_services}")
        _print_record(f"Findings     : {total_findings}")

        _print_record("=" * 60)

    def results(self, tool_name=None):
        if not self.last_session:
            _print_record("\nNo results loaded. Use history to find a saved session.")
            return

        if tool_name:
            self.detailed_results(tool_name)
            return

        _print_record("\n" + "=" * 60)
        _print_record("PHANTOMX RESULTS")
        _print_record("=" * 60)

        for result in self.last_session.results:

            _print_record(
                f"\nTool: {result.tool}"
                f"\nStatus: {result.status}"
                f"\nTarget: {result.target}"
            )

            if result.services:
                _print_record("\nServices:")

                for service in result.services:
                    _print_record(
                        f"  {service.port}/{service.protocol} "
                        f"{str(service.state):<8} "
                        f"{str(service.service):<15} "
                        f"{service.version}"
                    )

            if result.endpoints:
                _print_record("\nEndpoints:")

                for endpoint in result.endpoints:
                    _print_record(
                        f"  {endpoint.url}"
                        f" | Source: {endpoint.source_tool}"
                        f" | Port: {endpoint.port}"
                    )

            if result.observations:
                _print_record("\nObservations:")

                for observation in result.observations:
                    endpoint_url = (
                        observation.endpoint.url
                        if observation.endpoint
                        else "N/A"
                    )

                    _print_record(
                        f"  {observation.title}"
                        f" | Source: {observation.source_tool}"
                        f" | Endpoint: {endpoint_url}"
                    )

                    if observation.evidence:
                        _print_record(
                            f"    Evidence: {observation.evidence}"
                        )

            if result.findings:
                _print_record("\nFindings:")

                for finding in result.findings:
                    scanner_severity = (
                        f" | Scanner: "
                        f"{str(finding.scanner_severity).upper()}"
                        if finding.scanner_severity
                        else ""
                    )

                    _print_record(
                        f"  [{Reporter.severity_name(finding.severity).upper():<8}] "
                        f"{finding.title}"
                        f"{scanner_severity}"
                        f" | Score: {Reporter.score_label(finding.score)}"
                    )

        _print_record("\n" + "=" * 60)

    def detailed_results(self, tool_name):
        tool_name = tool_name.lower()

        matching_results = [
            result
            for result in self.last_session.results
            if str(result.tool).lower() == tool_name
        ]

        if not matching_results:
            _print_record(
                f"\nNo results found for tool: {tool_name}"
            )
            return

        _print_record("\n" + "=" * 70)
        _print_record(
            f"PHANTOMX DETAILED RESULTS — "
            f"{tool_name.upper()}"
        )
        _print_record("=" * 70)

        for result in matching_results:

            _print_record(f"\nTool          : {result.tool}")
            _print_record(f"Status        : {result.status}")
            _print_record(f"Target        : {result.target}")
            _print_record(f"Return code   : {result.return_code}")
            _print_record(
                f"Duration      : "
                f"{Reporter._numeric(result.duration_seconds):.3f}s"
            )

            if result.services:
                _print_record("\n--- SERVICES ---")

                for service in result.services:
                    _print_record(
                        f"  {service.port}/{service.protocol} "
                        f"{str(service.state):<8} "
                        f"{str(service.service):<15} "
                        f"{service.version}"
                    )

            if result.endpoints:
                _print_record("\n--- ENDPOINTS ---")

                for endpoint in result.endpoints:
                    _print_record(f"  URL       : {endpoint.url}")
                    _print_record(
                        f"  Source    : "
                        f"{endpoint.source_tool}"
                    )
                    _print_record(f"  Host      : {endpoint.host}")
                    _print_record(f"  Port      : {endpoint.port}")

            if result.observations:
                _print_record("\n--- OBSERVATIONS ---")

                for observation in result.observations:
                    _print_record(
                        f"\n  Title      : "
                        f"{observation.title}"
                    )
                    _print_record(
                        f"  Category   : "
                        f"{observation.category}"
                    )
                    _print_record(
                        f"  Source     : "
                        f"{observation.source_tool}"
                    )
                    _print_record(
                        f"  Confidence : "
                        f"{observation.confidence}"
                    )

                    if observation.evidence:
                        _print_record(
                            f"  Evidence   : "
                            f"{observation.evidence}"
                        )

            if result.findings:
                _print_record("\n--- FINDINGS ---")

                for finding in result.findings:

                    _print_record(
                        f"\n  Title              : "
                        f"{finding.title}"
                    )
                    _print_record(
                        f"  Category           : "
                        f"{finding.category}"
                    )
                    _print_record(
                        f"  PhantomX Severity  : "
                        f"{Reporter.severity_name(finding.severity).upper()}"
                    )

                    if finding.scanner_severity:
                        _print_record(
                            f"  Scanner Severity   : "
                            f"{str(finding.scanner_severity).upper()}"
                        )

                    _print_record(
                        f"  Risk Score         : "
                        f"{Reporter.score_label(finding.score)}"
                    )
                    _print_record(
                        f"  Confidence         : "
                        f"{finding.confidence}"
                    )
                    _print_record(
                        f"  Source             : "
                        f"{finding.source_tool}"
                    )

                    if finding.evidence:
                        _print_record(
                            f"  Evidence           : "
                            f"{finding.evidence}"
                        )

                    if finding.recommendation:
                        _print_record(
                            f"  Recommendation     : "
                            f"{finding.recommendation}"
                        )

            if result.stdout or result.stderr or result.command:
                print("\nCaptured output and commands are available in the raw JSON archive.")

        print("\n" + "=" * 70)

    def review(self, args):
        if self.last_session is None:
            print("No session loaded. Use history and load to review saved results.")
            return
        profile = None
        if args and args[0].lower() in SessionReview.PROFILES:
            profile, args = args[0].lower(), args[1:]
        view = SessionReview(self.reporter, self.last_session)
        if profile == "summary":
            if args:
                print("The summary covers the whole session. Use 'review summary' without filters.")
                return
            print(view.executive_summary())
            return
        if args and args[0].lower() in ("all", "shared", "conflicts", "pass", "review", "recorded", *Reporter.SEVERITIES):
            severity, args = args[0].lower(), args[1:]
        else:
            severity = "all"
        print(f"\nReview for {single_line(self.last_session.target)}")
        print(view.overview())
        matches = list(view.matching(severity, " ".join(args), profile))
        print(f"Showing {len(matches)} of {len(view.rows)} findings")
        for index in matches:
            if profile:
                print(f"\n{index + 1:02}  {view.details(index, profile)}")
                continue
            level, title, sources, count, score = view.rows[index]
            entry = view.entries[index]
            label = Reporter.local_outcome(entry) or level
            print(f"\n{index + 1:02}  {label.upper():<8}  {score:>5}  {title}")
            print(f"    {sources}  ({count} {'detection' if count == 1 else 'detections'})")
            if entry["verification_conflict"]:
                print("    Verification states disagree.")
            print("    " + single_line(entry["finding"].recommendation or "No recommendation recorded."))

    def health(self, args):
        if not self.last_session:
            print("Use load to open a session first.")
            return
        selection = " ".join(args).strip().casefold() or "all"
        runs = session_health(self.last_session)
        matching = [run for run in runs if run.matches(selection) or run.source.casefold() == selection]
        print(f"Run health   ·   Showing {len(matching)} of {len(runs)} recorded runs")
        if not runs:
            print("Coverage is unknown because there are no run records.")
        for run in matching:
            print(run.line())

    def compare(self, args):
        if not self.last_session:
            print("Use load to open the current session first.")
            return
        export = "--html" in args
        ids = [item for item in args if item != "--html"]
        if len(ids) > 1:
            print("Usage: compare [earlier_session_id] [--html]")
            return
        try:
            if ids:
                earlier_id = ids[0]
            else:
                candidates = previous_sessions(self.storage, self.last_session)
                if not candidates:
                    print("No earlier session for this target in recent history. You can specify a baseline ID.")
                    return
                for index, item in enumerate(candidates, 1):
                    print(f"{index:>3}  {single_line(item['started_at'])}  "
                          f"{single_line(item['profile'])}  {single_line(item['session_id'])}")
                answer = input("Earlier session number (Enter to cancel) > ").strip()
                if not answer:
                    return
                if not answer.isdecimal() or not 1 <= int(answer) <= len(candidates):
                    print("Choose a number from the list.")
                    return
                earlier_id = candidates[int(answer) - 1]["session_id"]
            comparison = SessionComparison(self.reporter, self.storage.load(earlier_id), self.last_session)
            for line in comparison.lines():
                print(line)
            if export:
                print(f"Created: {comparison.export_html(self.reporter)}")
        except (KeyboardInterrupt, EOFError):
            return
        except Exception as error:
            _print_record(f"Could not compare sessions. {error}")

    def help(self):
        print("""
Local checks
  target <127.0.0.1|localhost|::1>           Choose this computer (default 127.0.0.1)
  tools list                                 Show built-in checks and available profiles
  preset add <name> <check> [check ...]      Remember checks until exit
  preset remove <name>                       Forget a temporary preset
  scan                                       Run the default local profile
  scan profile <standard|privacy|demo|full>  Choose a profile
  scan <check> [check ...]                   Choose checks for one run
  scan demo [baseline|protected]             Exercise the built-in HTTP service
  preflight                                  Inspect legacy tools without launching them

Reports
  review [severity|shared|conflicts|all] [text]  Filter grouped findings by title or source
  review summary                             Session counts and coverage
  review remediation [severity] [text]       Recommended actions by source
  review evidence [severity|shared|conflicts] [text]  Scoring and per-source evidence
  health [incomplete|status|source]           Explain outcomes in a saved session
  compare [earlier_session_id] [--html]       Compare an earlier session with the loaded one
  report                                     Choose an export format
  report html|pdf|markdown|summary|all        Write review reports (summary is counts-only JSON)
  report json                                Write a raw JSON archive including captured output
  history [limit]                            List saved assessments
  load [session_id]                          Open a saved session or choose from recent history
  status                                     Show current PhantomX status
  results                                    Show consolidated findings
  results <tool>                             Show detailed results for a tool
  help
  exit

Examples
  scan policy runtime
  scan demo baseline
  scan demo protected
  compare --html
  report all
""")

    def _validated_target(self):
        """Revalidate the current target immediately before any scan."""
        if not self.target:
            print("Set a target first.")
            return None
        try:
            return self.scope.validate(require_loopback(self.target))
        except TargetScopeError as exc:
            print(f"Target rejected: {exc}")
            return None

    def persist_session(self, session):
        """Save a completed session without losing live results on DB errors."""
        try:
            self.storage.save(session)
            print(f"[+] Assessment saved: {session.session_id}")
        except Exception as exc:
            self.logger.exception("Failed to persist assessment session")
            _print_record(f"[!] Could not save assessment history: {exc}")

    def show_history(self, limit=20):
        try:
            sessions = self.storage.list_sessions(limit)
        except Exception as exc:
            _print_record(f"Could not read assessment history: {exc}")
            return
        if not sessions:
            print("No saved assessments yet.")
            return
        print("\nSAVED ASSESSMENTS")
        print("-" * 92)
        print(f"  #  {'SESSION ID':<30} {'TARGET':<20} {'PROFILE':<16} STARTED AT")
        for index, item in enumerate(sessions, 1):
            print(
                f"{index:>3}  {single_line(item['session_id']):<30} {single_line(item['target']):<20} "
                f"{single_line(item['profile']):<16} {single_line(item['started_at'])}"
            )
        return sessions

    def choose_session(self):
        sessions = self.show_history()
        if not sessions:
            return
        try:
            answer = input("Session number (Enter to cancel) > ").strip()
            if not answer:
                return
            index = int(answer)
            if not 1 <= index <= len(sessions):
                raise ValueError
        except (EOFError, KeyboardInterrupt):
            return
        except ValueError:
            print("Choose a number from the list.")
            return
        self.load_saved_session(sessions[index - 1]["session_id"])

    def load_saved_session(self, session_id):
        try:
            session = self.storage.load(session_id)
        except Exception as exc:
            _print_record(f"Could not load saved assessment: {exc}")
            return
        if session is None:
            _print_record(f"Assessment not found: {session_id}")
            return
        self.last_session = session
        _print_record(
            f"Loaded assessment {session.session_id} "
            f"({session.target}, profile={session.profile}, "
            f"results={len(session.results)}). Active target unchanged."
        )

    def process_result(self, result):
        """Keep captured records even if normalization or scoring fails."""
        name = result.tool
        try:
            self.normalizer.parse(result)
        except Exception as exc:
            result.status = "parse_error"
            result.stderr = "\n".join(
                item for item in (result.stderr, f"Normalization failed: {exc}") if item
            )
            self.logger.exception("Direct scan normalization for %s failed: %s", name, exc)
        else:
            try:
                result.findings = self.risk.score_all(result.findings)
            except Exception as exc:
                result.status = "scoring_error"
                result.stderr = "\n".join(
                    item for item in (result.stderr, f"Finding scoring failed: {exc}") if item
                )
                self.logger.exception("Direct scan scoring for %s failed: %s", name, exc)

    def run_profile(self, profile="default", selected=None, scenario="baseline"):
        target = self._validated_target()
        if target is None:
            return
        if profile == "default":
            profile = default_profile(self.settings)
        try:
            session = self.checks.run(target, profile, selected, scenario)
        except ValueError as exc:
            _print_record(exc)
            self.print_tools()
            return
        self.last_session = session
        self.persist_session(session)
        for run in session.results:
            _print_record(f"{run.tool}  ·  Status: {run.status}")
            for record in run.findings:
                state = record.metadata.get("verification_status", "").removeprefix("local_")
                _print_record(f"  [{state.upper()}] {record.title}  ·  {record.evidence}")
        self.print_execution_summary(session)
        print("Use 'review remediation' for actions or 'report all' for exports.")

    @staticmethod
    def print_execution_summary(session):
        """Show the final per-status outcome counts, including unavailable tools."""
        counts = {}
        for result in session.results:
            status = "unavailable" if result.status == "missing" else result.status
            counts[status] = counts.get(status, 0) + 1
        if not counts:
            print("Tool outcomes: no tools executed.")
            return
        order = (
            "success", "skipped", "unavailable", "failed", "timeout",
            "error", "parse_error", "scoring_error",
        )
        summary = ", ".join(
            f"{name}={counts[name]}" for name in order if counts.get(name)
        )
        other = sorted(set(counts) - set(order))
        if other:
            summary += ", " + ", ".join(f"{name}={counts[name]}" for name in other)
        print(f"Tool outcomes: {summary}")

    def reports(self, mode):
        if not self.last_session:
            print("No session available. Use history and load to open a saved session.")
            return
        if mode is None:
            print("  html     Interactive report     pdf      Printable report")
            print("  markdown Text report            summary  Counts-only JSON")
            print("  all      All four above         json     Raw archive with sensitive data")
            try:
                mode = input("Format [html] > ").strip().lower() or "html"
            except (EOFError, KeyboardInterrupt):
                return
        if mode not in FORMATS:
            print("Usage: report " + "|".join(FORMATS))
            return
        if mode == "json":
            print("Sensitive export. Raw JSON includes unredacted evidence, commands and process output.")
        for name, path, error in export_reports(self.reporter, self.last_session, mode):
            if error is not None:
                _print_record(f"[!] Could not write {name} report: {error}")
            else:
                print(f"Created: {path}")

    def dispatch(self, line):

        try:
            parts = shlex.split(line)

        except ValueError as e:
            print(f"Parse error: {e}")
            return True

        if not parts:
            return True

        cmd = parts[0].lower()

        if cmd in {"exit", "quit"}:
            return False

        if cmd == "help":
            self.help()
            return True

        if cmd == "preflight":
            self.preflight_tools()
            return True

        if cmd == "status":
            self.status()
            return True

        if cmd == "history":
            if len(parts) > 2:
                print("Usage: history [limit]")
            else:
                try:
                    limit = int(parts[1]) if len(parts) == 2 else 20
                    self.show_history(limit)
                except ValueError:
                    print("History limit must be an integer.")
            return True

        if cmd == "load":
            if len(parts) == 1:
                self.choose_session()
            elif len(parts) == 2:
                self.load_saved_session(parts[1])
            else:
                print("Usage: load [session_id]")
            return True

        if cmd == "review":
            self.review(parts[1:])
            return True

        if cmd == "health":
            self.health(parts[1:])
            return True

        if cmd == "compare":
            self.compare(parts[1:])
            return True

        if cmd == "results":
            if len(parts) == 1:
                self.results()
            elif len(parts) == 2:
                self.results(parts[1])
            else:
                print("Usage: results [tool]")
            return True

        if cmd == "target":
            if len(parts) != 2:
                print("Usage: target 127.0.0.1 | localhost | ::1")
                return True
            try:
                validated = self.scope.validate(require_loopback(parts[1]))
                self.scope.resolve_and_validate(validated)
            except TargetScopeError as exc:
                print(f"Target rejected: {exc}")
                return True
            self.target = validated
            print(f"Target set: {self.target}")
            return True

        if cmd == "tools":
            if parts[1:] != ["list"]:
                print("Select temporary checks with 'scan <check> [check ...]'. External tools are disabled.")
            self.print_tools()
            return True

        if cmd == "preset":
            try:
                if len(parts) >= 4 and parts[1] == "add":
                    self.checks.add_preset(parts[2], parts[3:])
                    print(f"Preset saved until exit. Use 'scan profile {parts[2]}'.")
                elif len(parts) == 3 and parts[1] == "remove":
                    self.checks.remove_preset(parts[2])
                    print("Temporary preset removed.")
                else:
                    print("Use 'preset add <name> <check> ...' or 'preset remove <name>'.")
            except ValueError as error:
                print(error)
            return True

        if cmd == "scan":
            args = parts[1:]
            if not args:
                self.run_profile()
            elif args[0] == "profile" and len(args) == 2:
                self.run_profile(args[1])
            elif args[0] == "demo" and len(args) == 2 and args[1] not in CHECKS:
                self.run_profile("demo", scenario=args[1])
            elif all(arg in CHECKS for arg in args):
                # Use the matching preset when possible so equivalent runs compare cleanly.
                preset = next((key for key in available_profiles(self.settings)
                               if set(PROFILES[key]) == set(args)), "default")
                self.run_profile(preset, selected=args)
            else:
                print("Choose built-in checks or 'scan profile <name>'.")
                self.print_tools()
            return True

        if cmd == "workflow" and parts[1:] == ["full"]:
            self.run_profile("full")
            return True

        if cmd == "report":
            if len(parts) > 2:
                print("Usage: report " + "|".join(FORMATS))
            else:
                self.reports(parts[1].lower() if len(parts) == 2 else None)
            return True

        print(
            "Unknown command. Type 'help'."
        )

        return True

    def run(self):

        print(BANNER)

        while True:

            try:
                line = input("phantomx> ")

            except (EOFError, KeyboardInterrupt):
                print()
                break

            try:
                should_continue = self.dispatch(line)
            except Exception as exc:
                logger = getattr(self, "logger", None)
                log_exception = getattr(logger, "exception", None)
                if callable(log_exception):
                    log_exception("CLI command failed: %s", exc)
                print(f"Command failed safely ({type(exc).__name__}): {exc}")
                continue
            if not should_continue:
                break


if __name__ == "__main__":
    App().run()
