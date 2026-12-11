"""AI summarization for ABOVE reports."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from above.core.config import AboveConfig
from above.core.logger import get_logger
from above.intelligence.ollama_client import OllamaClient
from above.intelligence.prompt_security import build_safe_prompt, sanitize_untrusted_text

logger = get_logger("intelligence.summarizer")


def _compact_report_for_ai(report: dict[str, Any], *, max_findings: int = 30, max_devices: int = 30) -> str:
    """Build a compact, sanitized representation of report data for the model."""
    session = report.get("session", {})
    findings = report.get("findings", [])[:max_findings]
    devices = report.get("devices", [])[:max_devices]
    protocols = report.get("protocols", {})

    lines: list[str] = []
    lines.append(f"packets={report.get('packets', 0)}")
    lines.append(f"devices={len(report.get('devices', []))}")
    lines.append(f"findings={len(report.get('findings', []))}")
    lines.append(f"protocols={json.dumps(protocols, ensure_ascii=False)[:2000]}")
    if session:
        lines.append(f"session_status={session.get('status')}")
        lines.append(f"source_type={session.get('source_type')}")
    lines.append("top_findings:")
    for f in findings:
        lines.append(
            "- "
            + " | ".join(
                [
                    f"rule={sanitize_untrusted_text(f.get('rule_id') or f.get('rule'), max_len=64)}",
                    f"severity={sanitize_untrusted_text(f.get('severity'), max_len=16)}",
                    f"confidence={sanitize_untrusted_text(f.get('confidence'), max_len=16)}",
                    f"title={sanitize_untrusted_text(f.get('title'), max_len=140)}",
                    f"segment={sanitize_untrusted_text(f.get('affected_segment') or 'n/a', max_len=64)}",
                    f"occurrences={int(f.get('occurrences', 1) or 1)}",
                ]
            )
        )
    lines.append("sample_devices:")
    for d in devices:
        lines.append(
            "- "
            + " | ".join(
                [
                    f"mac={sanitize_untrusted_text(d.get('mac'), max_len=32)}",
                    f"vendor={sanitize_untrusted_text(d.get('vendor'), max_len=64)}",
                    f"type={sanitize_untrusted_text(d.get('device_type'), max_len=32)}",
                    f"risk={int(d.get('risk_score', 0) or 0)}",
                    f"protocols={','.join((d.get('protocols') or [])[:8])}",
                ]
            )
        )
    return "\n".join(lines)[:12000]


def summarize_report(report: dict[str, Any], config: AboveConfig) -> str:
    """Summarize a report dict using local Ollama."""
    client = OllamaClient(config)
    st = client.status()
    if not st.get("reachable"):
        raise RuntimeError(f"Ollama is not reachable at {client.endpoint}: {st.get('error')}")
    structured = _compact_report_for_ai(report)
    system, prompt = build_safe_prompt(
        "Summarize the security observations for a defender. Include: key observations, likely benign explanations, and defensive next steps.",
        structured_data=structured,
    )
    return client.generate(prompt, system=system)


def summarize_report_file(path: str | Path, config: AboveConfig) -> str:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return summarize_report(data, config)
