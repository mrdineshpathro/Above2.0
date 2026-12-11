"""Structured logging for ABOVE 3.0."""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Optional

_LOG_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
_DATE_FORMAT = "%Y-%m-%dT%H:%M:%S%z"
_configured = False


def setup_logging(
    level: str = "INFO",
    log_file: Optional[str | Path] = None,
    *,
    quiet: bool = False,
    force: bool = False,
) -> logging.Logger:
    """Configure application logging.

    Parameters
    ----------
    level:
        Log level name (DEBUG, INFO, WARNING, ERROR).
    log_file:
        Optional file path for log output.
    quiet:
        When True, suppress console handler (useful for JSON/CSV output).
    force:
        Reconfigure even if logging was already set up.
    """
    global _configured
    root = logging.getLogger("above")
    if _configured and not force:
        # Still allow level adjustment.
        root.setLevel(getattr(logging, level.upper(), logging.INFO))
        return root

    root.handlers.clear()
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    root.propagate = False

    formatter = logging.Formatter(_LOG_FORMAT, datefmt=_DATE_FORMAT)

    if not quiet:
        console = logging.StreamHandler(sys.stderr)
        console.setFormatter(formatter)
        console.setLevel(getattr(logging, level.upper(), logging.INFO))
        root.addHandler(console)

    if log_file:
        path = Path(log_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        fh = logging.FileHandler(path, encoding="utf-8")
        fh.setFormatter(formatter)
        fh.setLevel(logging.DEBUG)
        root.addHandler(fh)

    # Quiet noisy third-party loggers.
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
    logging.getLogger("scapy").setLevel(logging.WARNING)
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)

    _configured = True
    return root


def get_logger(name: str = "above") -> logging.Logger:
    """Return a namespaced logger."""
    if not name.startswith("above"):
        name = f"above.{name}"
    return logging.getLogger(name)
