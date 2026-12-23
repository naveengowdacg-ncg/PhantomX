"""Live, in-process checks of PhantomX and a disposable loopback HTTP fixture."""

from datetime import datetime, timezone
import hashlib
from http.client import HTTPResponse
import os
from pathlib import Path
import re
import socket
import stat
import time

from core.models import Finding, Session, ToolResult
from core.scope import LOCAL_ONLY_TARGETS, require_loopback


CHECKS = {
    "policy": "Loopback policy",
    "runtime": "Process privileges",
    "privacy": "Raw report retention",
    "history": "SQLite integrity",
    "integrity": "Project file fingerprints",
    "demo": "HTTP header lab",
}
PROFILES = {
    "standard": ("policy", "runtime", "privacy", "history"),
    "privacy": ("privacy", "history"),
    "demo": ("demo",),
    "full": tuple(CHECKS),
}
DESCRIPTIONS = {
    "standard": "Check the running app and local storage. No network activity.",
    "privacy": "Review raw exports and database integrity. No network activity.",
    "demo": "Send one HEAD request to a temporary service owned by PhantomX.",
    "full": "Check local state, record project fingerprints and run the HTTP exercise.",
}
SCENARIOS = ("baseline", "protected")
_PROJECT = Path(__file__).resolve().parents[1]
_SOURCES = ("main.py", "gui.py", "core/scope.py", "core/local_checks.py", "reporting/reporter.py")
_HEADERS = (
    ("Cache-Control", "no-store", "Prevent storage of this lab response."),
    ("X-Content-Type-Options", "nosniff", "Use the declared content type."),
    ("Referrer-Policy", "no-referrer", "Omit referrer information for the lab page."),
)


def available_profiles(settings):
    allowed = settings.get("allowed_profiles", PROFILES)
    return tuple(name for name in PROFILES if name in allowed)


def default_profile(settings):
    allowed = available_profiles(settings)
    preferred = settings.get("default_profile")
    return preferred if preferred in allowed else next(iter(allowed), "")


def _lab_headers(address, scenario):
    """Exchange one fixed request between two sockets we own. No resolver or proxy."""
    address = require_loopback(address)
    if address == "localhost":
        address = "127.0.0.1"
    family = socket.AF_INET6 if address == "::1" else socket.AF_INET
    with socket.socket(family) as listener, socket.socket(family) as client:
        listener.settimeout(2)
        client.settimeout(2)
        listener.bind((address, 0))
        listener.listen(1)
        endpoint = listener.getsockname()
        client.connect(endpoint)
        peer, origin = listener.accept()
        with peer:
            peer.settimeout(2)
            if origin[:2] != client.getsockname()[:2]:
                raise OSError("Unexpected lab peer")
            authority = "[::1]" if address == "::1" else address
            request = (
                f"HEAD / HTTP/1.1\r\nHost: {authority}:{endpoint[1]}\r\nConnection: close\r\n\r\n"
            ).encode("ascii")
            client.sendall(request)
            with peer.makefile("rb") as stream:
                if stream.read(len(request)) != request:
                    raise OSError("Invalid lab request")
            response = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n"
            if scenario == "protected":
                response += "".join(f"{k}: {v}\r\n" for k, v, _ in _HEADERS)
            peer.sendall((response + "\r\n").encode("ascii"))
        with HTTPResponse(client, method="HEAD") as parsed:
            parsed.begin()
            if parsed.status != 200:
                raise OSError("Unexpected lab status")
            return parsed.headers


def _elevated():
    if os.name == "nt":
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    if hasattr(os, "geteuid"):
        return os.geteuid() == 0
    return None


def _fingerprint(relative):
    """Read only the fixed program files. Never traverse links or record source text."""
    path = _PROJECT / relative
    if path.resolve(strict=True) != path or not stat.S_ISREG(path.lstat().st_mode):
        raise OSError("Program file is not a regular local file")
    with path.open("rb") as stream:
        data = stream.read(1_048_577)
    if len(data) > 1_048_576:
        raise OSError("Program file exceeds the fingerprint limit")
    return hashlib.sha256(data).hexdigest()


class LocalChecks:
    """Only fixed checks are selectable. No executable names, ports or arbitrary URLs."""

    def __init__(self, app):
        self.app = app
        self.presets = {}

    def _selection(self, names):
        chosen = set(names)
        permitted = {item for key in available_profiles(self.app.settings) for item in PROFILES[key]}
        if not chosen or not chosen <= permitted:
            raise ValueError("Select at least one available built-in check.")
        return tuple(name for name in CHECKS if name in chosen)

    def add_preset(self, name, names):
        """Store a short list of check IDs in memory. No program or path inputs."""
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,23}", name):
            raise ValueError("Use a lowercase name of up to 24 letters, numbers, underscores or hyphens.")
        if name in self.presets or name in PROFILES or name in CHECKS or name in {
            "default", "custom", "stealth", "passive", "aggressive",
        }:
            raise ValueError("That name is in use or reserved.")
        self.presets[name] = self._selection(names)

    def remove_preset(self, name):
        if name not in self.presets:
            raise ValueError("Only temporary presets can be removed.")
        del self.presets[name]

    def _inspect(self, name, target, scenario):
        if name == "policy":
            settings = self.app.settings
            broad = sum(value not in LOCAL_ONLY_TARGETS for value in settings["authorized_targets"])
            stale = not settings["scope_required"] or broad > 0
            yield ("Configured target policy", stale,
                   f"Loopback is enforced. {broad} non-literal scope entries. "
                   f"Additional allowlist enabled: {settings['scope_required']}.",
                   "Keep only approved loopback literals in settings and enable the additional allowlist.")
        elif name == "runtime":
            elevated = _elevated()
            yield ("Application privileges", elevated is not False,
                   {True: "Elevated privileges detected.", False: "Running without elevation.",
                    None: "Privilege status is unavailable on this platform."}[elevated],
                   "Run PhantomX as an ordinary user. Local checks require no administrator privileges.")
        elif name == "privacy":
            directory = self.app.reporter.dir
            with os.scandir(directory) as files:
                raw = sum(f.name.lower().startswith("session_") and f.name.lower().endswith(".json")
                          and f.is_file(follow_symlinks=False) for f in files)
            yield ("Raw JSON archive retention", raw > 0,
                   f"{raw} session archives in the report directory. File contents were not read.",
                   "Review retention before sharing the folder. Use summary JSON for counts.")
            if os.name == "posix":
                for label, path in (("Report directory", directory),
                                    ("History database", self.app.storage.path)):
                    if str(path) == ":memory:":
                        continue
                    mode = path.lstat().st_mode
                    yield (label + " access", stat.S_ISLNK(mode) or bool(mode & 0o077),
                           f"POSIX permissions {stat.filemode(mode)}.",
                           "Review ownership and restrict access to the intended account.")
        elif name == "history":
            ok = self.app.storage.quick_check()
            yield ("Session database integrity", not ok,
                   "SQLite quick check passed." if ok else "SQLite reported a consistency problem.",
                   "Keep a protected backup." if ok else "Preserve the database and review a backup before repair.")
        elif name == "integrity":
            for relative in _SOURCES:
                yield (f"Project file / {relative}", None, f"SHA-256  {_fingerprint(relative)}",
                       "Compare this fingerprint with an earlier trusted run. Review any unexpected change.")
        elif name == "demo":
            headers = _lab_headers(target, scenario)
            for key, expected, purpose in _HEADERS:
                actual = headers.get(key)
                review = actual != expected
                yield (f"HTTP lab / {key}", review,
                       f"PhantomX {scenario} fixture returned HTTP 200. {key} = {actual or 'absent'}.",
                       (f"{purpose} Compare with the protected fixture using {key}: {expected}."
                        if review else f"Lab policy met. {purpose}"))

    def run(self, target, profile, selected=None, scenario="baseline", *, cancel=None, emit=None):
        target = require_loopback(target)
        address, = self.app.scope.resolve_and_validate(target)
        address = require_loopback(address)
        allowed = available_profiles(self.app.settings)
        if (profile not in allowed and profile not in self.presets) or scenario not in SCENARIOS:
            raise ValueError("Choose an enabled local profile and a valid lab scenario.")
        preset = PROFILES.get(profile) or self.presets[profile]
        names = self._selection(preset if selected is None else selected)
        label = profile if names == preset else "custom"
        session = Session(address, f"local-{label}")
        if "demo" in names:
            session.notes.append(f"The HTTP lab uses the {scenario} fixture. It does not test other services.")
        for index, name in enumerate(names, 1):
            if emit:
                emit(("started", str(index), name, address))
            started = time.monotonic()
            result = ToolResult(name, "local", address, datetime.now(timezone.utc).isoformat(), "", None)
            try:
                if cancel and cancel.is_set():
                    result.status = "cancelled"
                else:
                    for title, review, evidence, recommendation in self._inspect(name, address, scenario):
                        state = {True: "local_review", False: "local_pass", None: "local_recorded"}[review]
                        result.findings.append(Finding(
                            title, "observation", source_tool=name, target=address, evidence=evidence,
                            recommendation=recommendation, impact=0, exploitability=0, exposure=0,
                            metadata={"verification_status": state},
                        ))
                    result.return_code = 0
            except TimeoutError:
                result.status = "timeout"
            except Exception as exc:
                result.status = "error"
                result.stderr = f"Local check incomplete ({type(exc).__name__})."
            result.finished_at = datetime.now(timezone.utc).isoformat()
            result.duration_seconds = time.monotonic() - started
            self.app.process_result(result)
            session.results.append(result)
            if emit:
                emit(("finished", str(index), result))
        self.app.workflow._correlate_session_findings(session)
        return session
