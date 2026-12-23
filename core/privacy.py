"""Best-effort redaction for display and logs. Raw records stay separate."""

import re
from urllib.parse import urlsplit, urlunsplit


_ANSI = re.compile(
    r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"
    r"|(?:\x1b\]|\x9d)[^\x07\x1b\x9c\n]*(?:\x07|\x1b\\|\x9c)?"
)
_CONTROLS = re.compile(
    r"[\x00-\x09\x0b-\x1f\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)
_SURROGATES = re.compile(r"[\ud800-\udfff]")
# Bound scheme length so long runs of ordinary text cannot cause repeated
# attempts to parse the whole remainder as a scheme.
_URL = re.compile(
    r"""(?i)(?:(?<![\w+.-])(?:https?:/{0,2}|[a-z][a-z0-9+.-]{0,31}://)|/)[^\s<>"']+"""
)
_BARE_USERINFO = re.compile(
    r"""(?<![\w:.-])[\w.%+-]{1,128}:[^\s@/<>"']{1,512}@(?=[\w\[])"""
)
_HEADER = re.compile(
    r"(?i)(?<![\w-])((?:proxy-)?authorization|(?:set-)?cookie|x-api-key)"
    r"( *[:=] *)[^\n]+"
)
_ASSIGNMENT = re.compile(
    r"""(?ix)
    (?<!\w)
    ((?:password|passwd|passphrase|pwd|(?:client[-_]?)?secret|
       (?:x[-_]?)?api[-_]?key|(?:(?:access|refresh|id|auth|csrf|session)[-_]?)?token|
       (?:proxy-)?authorization|(?:set-)?cookie)["']?[ ]*[:=][ ]*)
    ("(?:[^"\\\n]|\\[^\n])*"?
    |'(?:[^'\\\n]|\\[^\n])*'?
    |\[redacted\]|[^\s,;&}\]]+)
    """
)


def _plain_text(value):
    text = str(value).replace("\r\n", "\n").replace("\r", "\n").replace("\t", " ")
    text = _CONTROLS.sub("", _ANSI.sub("", text))
    return _SURROGATES.sub("\ufffd", text)


def _redact_fields(text):
    def replace(match):
        prefix, value = match.groups()
        quote = value[0] if value[0] in ('"', "'") else ""
        if not quote and '"' in prefix:
            quote = '"'
        return f"{prefix}{quote}[redacted]{quote}"

    text = _HEADER.sub(r"\1\2[redacted]", text)
    return _ASSIGNMENT.sub(replace, text)


def _malformed_url_without_secrets(text):
    """Strip suffixes and authority credentials even when urlsplit rejects a URL."""
    text = text.split("#", 1)[0].split("?", 1)[0]
    prefix = ""
    if "://" in text:
        scheme, text = text.split("://", 1)
        prefix = scheme + "://"
    elif text.startswith("//"):
        prefix = "//"
    elif re.match(r"(?i)^https?:", text):
        scheme, text = text.split(":", 1)
        prefix = scheme + ":"
    if prefix:
        text = text.lstrip("/")
    authority, separator, path = text.partition("/")
    return prefix + authority.rsplit("@", 1)[-1] + separator + path


def safe_endpoint(value) -> str | None:
    """Return a bounded URL or path without userinfo, query or fragment."""
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        return None
    text = _plain_text(value).strip()
    if not text:
        return None
    try:
        parsed = urlsplit(text)
        if parsed.netloc:
            host = parsed.hostname or ""
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            try:
                port = parsed.port
            except ValueError:
                port = None
            authority = f"{host}:{port}" if port is not None else host
            text = urlunsplit((parsed.scheme, authority, parsed.path, "", ""))
        else:
            text = _malformed_url_without_secrets(text)
    except ValueError:
        text = _malformed_url_without_secrets(text)
    return _redact_fields(text)[:500]


def redact_text(value) -> str:
    """Clean untrusted text before clipping or encoding it for a display format."""
    text = _URL.sub(
        lambda match: safe_endpoint(match.group(0)) or "[invalid URL]",
        _plain_text(value),
    )
    return _redact_fields(_BARE_USERINFO.sub("", text))
