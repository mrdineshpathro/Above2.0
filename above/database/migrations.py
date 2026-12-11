"""Schema migration helpers for ABOVE 3.0.

The current implementation uses SQLAlchemy metadata creation plus a
schema_migrations table for version tracking.
"""

from __future__ import annotations

from above.database.storage import SCHEMA_NAME, SCHEMA_VERSION


def current_schema_version() -> int:
    return SCHEMA_VERSION


def current_schema_name() -> str:
    return SCHEMA_NAME
