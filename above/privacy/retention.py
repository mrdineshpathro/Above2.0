"""Data retention helpers."""

from __future__ import annotations

from typing import Any

from above.core.logger import get_logger

logger = get_logger("privacy.retention")


def cleanup_database(db: Any, config: Any) -> dict[str, int]:
    """Apply configured retention policy to the database."""
    return db.cleanup(
        retention_days=config.database.retention_days,
        max_findings=config.database.max_findings,
        max_events=config.database.max_events,
        vacuum=config.database.vacuum_on_cleanup,
    )
