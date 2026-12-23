"""Local logs with per-directory handlers and display-safe messages."""

import logging
import os
from pathlib import Path
from threading import Lock

from core.privacy import redact_text


_SETUP_LOCK = Lock()


class _RedactingFormatter(logging.Formatter):
    def format(self, record):
        # Only the fully formatted record includes exception text, tracebacks,
        # non-string arguments and values supplied through mapping interpolation.
        return redact_text(super().format(record))


def _open_private(path, flags):
    return os.open(path, flags | getattr(os, "O_NOFOLLOW", 0), 0o600)


class _PrivateFileHandler(logging.FileHandler):
    def _open(self):
        return open(
            self.baseFilename, self.mode, encoding=self.encoding,
            errors=self.errors, opener=_open_private,
        )


def get_logger(reports_dir="reports"):
    directory = Path(reports_dir).resolve()
    path = directory / "execution.log"
    with _SETUP_LOCK:
        logger = logging.getLogger(f"phantomx.{os.path.normcase(str(path))}")
        logger.propagate = False
        if not logger.handlers:
            for folder in (*reversed(directory.parents), directory):
                if not folder.exists():
                    folder.mkdir(mode=0o700, exist_ok=True)
            handler = _PrivateFileHandler(path, encoding="utf-8")
            handler.setFormatter(_RedactingFormatter(
                "%(asctime)s | %(levelname)s | %(message)s"
            ))
            logger.setLevel(logging.INFO)
            logger.addHandler(handler)
        return logger
