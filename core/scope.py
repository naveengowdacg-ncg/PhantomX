"""Target syntax validation and explicit authorization-scope checks."""

import ipaddress
import re
from urllib.parse import urlsplit


_HOST_LABEL = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
LOCAL_ONLY_TARGETS = ("127.0.0.1", "localhost", "::1")


class TargetScopeError(ValueError):
    """Raised when a target is invalid or outside configured scope."""


def normalize_target(value):
    """Return a normalized host/IP, rejecting URLs, paths, and shell syntax."""
    if not isinstance(value, str):
        raise TargetScopeError("Target must be a hostname or IP address.")
    target = value.strip()
    if not target:
        raise TargetScopeError("Target cannot be empty.")
    if any(char.isspace() for char in target):
        raise TargetScopeError("Target cannot contain whitespace.")
    forbidden = "/\\@?#$;|&" + chr(96) + "<>\"'(){}[]"
    if any(char in target for char in forbidden):
        raise TargetScopeError(
            "Use a hostname or IP address only; URLs, paths, and shell syntax are not accepted."
        )
    if "://" in target:
        raise TargetScopeError("Enter a hostname or IP address, not a URL.")
    try:
        return ipaddress.ip_address(target).compressed
    except ValueError:
        pass
    target = target.rstrip(".")
    if not target or len(target) > 253:
        raise TargetScopeError("Target is not a valid hostname or IP address.")
    try:
        ascii_target = target.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise TargetScopeError("Target contains an invalid hostname.") from exc
    labels = ascii_target.split(".")
    if any(not _HOST_LABEL.fullmatch(label) for label in labels):
        raise TargetScopeError("Target is not a valid hostname or IP address.")
    if len(labels) > 1 and (len(labels[-1]) < 2 and not labels[-1].isdigit()):
        raise TargetScopeError("Target is not a valid hostname or IP address.")
    return ascii_target.lower()


def _matches_scope(target, entry):
    """Match a normalized target against an exact host, wildcard, IP, or CIDR."""
    entry = entry.strip()
    if not entry:
        return False
    if entry.startswith("*."):
        suffix = entry[2:].rstrip(".").lower()
        return target.lower().endswith("." + suffix) and target.lower() != suffix

    # Only treat as CIDR if explicitly contains a prefix length (e.g., /24).
    # This preserves exact matching for IP addresses with zone IDs (e.g., fe80::1%eth0).
    if "/" in entry:
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            network = None
        if network is not None:
            try:
                return ipaddress.ip_address(target) in network
            except ValueError:
                return False

    # Exact match for IP addresses (including zone IDs) and hostnames.
    try:
        normalized_entry = normalize_target(entry)
    except TargetScopeError:
        return False
    return target.casefold() == normalized_entry.casefold()


def normalize_http_url(value):
    """Return a canonical HTTP(S) origin and its validated host/port parts."""
    if not isinstance(value, str) or not value.strip():
        raise TargetScopeError("Discovered endpoint must be an HTTP or HTTPS URL.")
    raw = value.strip()
    if any(char.isspace() for char in raw):
        raise TargetScopeError("Discovered endpoint URL cannot contain whitespace.")
    try:
        parsed = urlsplit(raw)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            raise TargetScopeError("Only HTTP and HTTPS endpoints can be assessed.")
        if not parsed.netloc or not parsed.hostname:
            raise TargetScopeError("Discovered endpoint URL has no valid hostname.")
        if parsed.username is not None or parsed.password is not None:
            raise TargetScopeError("Endpoint URLs containing credentials are not accepted.")
        if parsed.netloc.endswith(":"):
            raise TargetScopeError("Discovered endpoint URL has an empty port.")
        host = normalize_target(parsed.hostname)
        port = parsed.port
    except ValueError as exc:
        if isinstance(exc, TargetScopeError):
            raise
        raise TargetScopeError(f"Discovered endpoint URL is invalid: {exc}") from exc
    default_port = 443 if scheme == "https" else 80
    port = default_port if port is None else port
    if port < 1 or port > 65535:
        raise TargetScopeError("Endpoint port must be between 1 and 65535.")
    authority_host = f"[{host}]" if ":" in host else host
    authority = authority_host if port == default_port else f"{authority_host}:{port}"
    return {
        "scheme": scheme,
        "host": host,
        "port": port,
        "url": f"{scheme}://{authority}",
        "path": parsed.path or "/",
    }


def require_loopback(value):
    """Accept only literal application targets, before DNS or URL normalization."""
    if isinstance(value, str) and value.isascii() and value.lower() in LOCAL_ONLY_TARGETS:
        return value.lower()
    raise TargetScopeError(
        "Target is outside configured scope. Use 127.0.0.1, localhost or ::1 on this computer."
    )


class TargetScope:
    """Match legacy policy entries offline. Live targets must also pass the loopback gate."""

    def __init__(self, scope_required=True, authorized_targets=None):
        self.scope_required = bool(scope_required)
        self.authorized_targets = list(authorized_targets or [])

    def validate(self, value):
        target = normalize_target(value)
        if not self.scope_required:
            return target
        if not self.authorized_targets:
            raise TargetScopeError(
                "No authorized targets are configured. Select a local loopback address."
            )
        if not any(_matches_scope(target, item) for item in self.authorized_targets):
            raise TargetScopeError(
                "Target is outside configured scope."
            )
        return target

    def resolve_and_validate(self, value):
        """Pin localhost to numeric loopback without asking a resolver."""
        host = self.validate(require_loopback(value))
        address = "127.0.0.1" if host == "localhost" else host
        self.validate(address)
        return (address,)

    def validate_scan_target(self, value, require_resolution=True):
        """Legacy adapter boundary. A flag or permissive policy cannot widen it."""
        if not isinstance(value, str) or not value.isascii():
            raise TargetScopeError("Target is outside configured scope. Use loopback only.")
        if value == "::1":
            host = value
        else:
            match = re.fullmatch(
                r"(?:(?:http|https)://)?(127[.]0[.]0[.]1|localhost|\[::1\])(?::([0-9]{1,5}))?/?",
                value, re.IGNORECASE,
            )
            if not match:
                raise TargetScopeError("Target is outside configured scope. Use loopback only.")
            host = match[1].strip("[]")
            if match[2] and not 1 <= int(match[2]) <= 65535:
                raise TargetScopeError("Target port must be between 1 and 65535.")
        self.resolve_and_validate(host)
        return value

    def validate_url(self, value):
        """Authorize an HTTP(S) endpoint by its hostname and return its origin."""
        endpoint = normalize_http_url(value)
        self.validate(require_loopback(endpoint["host"]))
        return endpoint["url"]


class LoopbackScope(TargetScope):
    """Fixed live policy with optional additional restrictions from old settings."""

    def validate(self, value):
        return super().validate(require_loopback(value))


def local_only_scope():
    return LoopbackScope(True, LOCAL_ONLY_TARGETS)
