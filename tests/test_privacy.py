"""Privacy regressions using synthetic strings and isolated log directories."""

import json
import os
from stat import S_IMODE

import pytest

from core.logger import get_logger
from core.privacy import redact_text, safe_endpoint


@pytest.mark.parametrize(("value", "expected"), [
    ("https://alice:unused@lab.test:8443/path?x=one#frag", "https://lab.test:8443/path"),
    ("https://alice:unused@[broken/path?x=two#frag", "https://[broken/path"),
    ("//alice:unused@lab.test/path?x=three", "//lab.test/path"),
    ("http://[::1]:80/profile#details", "http://[::1]:80/profile"),
    ("/signin?account=hidden#details", "/signin"),
    ("alice:unused@lab.test/mail?x=one", "lab.test/mail"),
])
def test_clean_urls_and_paths(value, expected):
    assert safe_endpoint(value) == expected
    assert redact_text(f"GET {value}") == f"GET {expected}"


def test_clean_before_truncation_and_preserve_text_context():
    url = "https://alice:" + "s" * 1000 + "@lab.test/path?key=hidden"
    assert safe_endpoint(url) == "https://lab.test/path"
    assert redact_text({"nested": [url]}) == "{'nested': ['https://lab.test/path']}"
    assert safe_endpoint(None) is None
    assert safe_endpoint(True) is None
    assert safe_endpoint([]) is None


def test_headers_and_inline_fields_are_removed_without_swallowing_other_lines():
    raw = (
        "Authorization: Bearer first\r\nCookie: sid=second; other=third\n"
        "Set-Cookie: sid=fourth; Secure\nProxy-Authorization: Basic fifth\n"
        "X-API-Key: sixth\npassword='seventh entry' access_token=eighth user=example\n"
        'pwd="ninth truncated entry'
    )
    expected = (
        "Authorization: [redacted]\nCookie: [redacted]\n"
        "Set-Cookie: [redacted]\nProxy-Authorization: [redacted]\n"
        "X-API-Key: [redacted]\npassword='[redacted]' access_token=[redacted] user=example\n"
        'pwd="[redacted]"'
    )
    assert redact_text(raw) == expected
    assert redact_text(expected) == expected


def test_redact_json_fields_with_quotes_and_spaces():
    raw = json.dumps({
        "token": 12345, "Authorization": "Bearer alpha",
        "nested": {"api_key": "bravo", "password": 'charlie "delta" echo'},
        "description": "password rotation and cookie policy",
    })
    clean = json.loads(redact_text(raw))
    assert clean["token"] == clean["Authorization"] == "[redacted]"
    assert clean["nested"] == {"api_key": "[redacted]", "password": "[redacted]"}
    assert clean["description"] == "password rotation and cookie policy"


def test_control_sequences_are_removed_before_redaction():
    raw = (
        "to\x1b[31mken\x1b[0m=hidden\r\n"
        "\x1b]8;;https://private.test\x1b\\link\x1b]8;;\x1b\\\u202e\x00"
        "\ud800"
    )
    assert redact_text(raw) == "token=[redacted]\nlink\ufffd"
    plain = "prefix_token=public tokenization=public password policy " + "a" * 100000
    assert redact_text(plain) == plain


@pytest.fixture
def log_for():
    loggers = set()

    def create(directory):
        logger = get_logger(directory)
        loggers.add(logger)
        return logger

    yield create
    for logger in loggers:
        for handler in logger.handlers[:]:
            logger.removeHandler(handler)
            handler.close()


def test_loggers_do_not_cross_directories_or_expose_formatted_data(tmp_path, log_for):
    first, second = tmp_path / "a", tmp_path / "b"
    logger = log_for(first)
    assert log_for(first) is logger
    assert not logger.propagate
    logger.info("First project %(data)s", {"data": "token=hidden"})
    try:
        raise ValueError("https://alice:unused@[broken/path?x=hidden")
    except ValueError as exc:
        logger.exception("Operation failed %s", exc)
    log_for(second).info("Second project")

    output = (first / "execution.log").read_text(encoding="utf-8")
    assert output.count("First project") == 1
    assert "Second project" not in output
    assert "ValueError" in output and "broken/path" in output
    assert all(secret not in output for secret in ("alice", "unused", "hidden"))
    assert "First project" not in (second / "execution.log").read_text(encoding="utf-8")


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_new_logs_are_private_but_existing_permissions_are_preserved(tmp_path, log_for):
    folder = tmp_path / "local" / "reports"
    log_for(folder).info("test")
    assert S_IMODE(folder.parent.stat().st_mode) == 0o700
    assert S_IMODE(folder.stat().st_mode) == 0o700
    assert S_IMODE((folder / "execution.log").stat().st_mode) == 0o600

    existing = tmp_path / "existing"
    existing.mkdir()
    log_file = existing / "execution.log"
    log_file.touch()
    log_file.chmod(0o640)
    log_for(existing).info("test")
    assert S_IMODE(log_file.stat().st_mode) == 0o640
