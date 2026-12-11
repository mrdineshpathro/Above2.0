"""JSON Lines export for ABOVE reports."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def write_jsonl_report(report: dict[str, Any], path: str | Path) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", encoding="utf-8") as f:
        summary = {k: v for k, v in report.items() if k not in {"devices", "findings"}}
        f.write(json.dumps({"record_type": "session_summary", **summary}, ensure_ascii=False) + "\n")
        for device in report.get("devices", []):
            f.write(json.dumps({"record_type": "device", **device}, ensure_ascii=False) + "\n")
        for finding in report.get("findings", []):
            f.write(json.dumps({"record_type": "finding", **finding}, ensure_ascii=False) + "\n")
