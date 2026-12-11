"""Database backup/restore helpers."""

from __future__ import annotations

from pathlib import Path

from above.database.storage import Database


def backup_database(db_path: str | Path, backup_dir: str | Path) -> Path:
    db = Database(db_path)
    db.init()
    return db.backup(backup_dir)


def restore_database(db_path: str | Path, backup_file: str | Path) -> None:
    db = Database(db_path)
    db.restore(backup_file)
