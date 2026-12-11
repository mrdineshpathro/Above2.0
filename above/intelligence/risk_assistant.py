"""Risk explanation and remediation assistance.

Works without AI using deterministic rule-based explanations.
Optionally uses local Ollama for richer summaries.
"""

from __future__ import annotations

from typing import Any

from above.core.logger import get_logger
from above.intelligence.ollama_client import OllamaClient
from above.intelligence.prompt_security import build_safe_prompt, sanitize_untrusted_text

logger = get_logger("intelligence.risk")


def classify_risk_local(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Deterministic local risk classification."""
    sev_weights = {"critical": 10, "high": 5, "medium": 2, "low": 1}
    score = 0
    reasons: list[str] = []
    for f in findings:
        sev = str(f.get("severity", "low")).lower()
        score += sev_weights.get(sev, 1)
        if sev in {"high", "critical"}:
            reasons.append(f"{f.get('rule_id') or f.get('rule')}: {f.get('title')}")
    score = min(100, score)
    if score >= 40:
        level = "high"
    elif score >= 15:
        level = "medium"
    else:
        level = "low"
    return {"risk_level": level, "risk_score": score, "reasons": reasons[:10]}


def explain_finding_local(finding: dict[str, Any]) -> str:
    """Explain a finding without AI."""
    rule = finding.get("rule_id") or finding.get("rule") or "unknown"
    sev = finding.get("severity", "low")
    conf = finding.get("confidence", "medium")
    title = finding.get("title", "")
    desc = finding.get("description", "")
    remediation = finding.get("recommended_action") or finding.get("mitigation") or ""
    fp = finding.get("false_positive_note") or ""
    parts = [
        f"Finding ({rule}, severity={sev}, confidence={conf}): {title}",
        desc,
        f"Recommended defensive action: {remediation}" if remediation else "",
        f"Possible false positive: {fp}" if fp else "",
    ]
    return "\n".join([p for p in parts if p])


def suggest_remediation_local(finding: dict[str, Any]) -> str:
    return str(finding.get("recommended_action") or finding.get("mitigation") or "Review the observation and validate against authorized network baselines.")


def assess_false_positive_local(finding: dict[str, Any]) -> dict[str, Any]:
    """Simple local false-positive guidance."""
    note = finding.get("false_positive_note") or ""
    confidence = str(finding.get("confidence", "medium")).lower()
    likelihood = "medium"
    if confidence == "high":
        likelihood = "low"
    elif confidence == "low":
        likelihood = "higher"
    return {
        "false_positive_likelihood": likelihood,
        "guidance": note or "Validate this observation against known-good baselines, change windows, and asset ownership.",
    }


def answer_report_question_local(report: dict[str, Any], question: str) -> str:
    """Very small deterministic Q&A over a report (no AI)."""
    q = (question or "").lower()
    findings = report.get("findings", [])
    devices = report.get("devices", [])
    if "how many findings" in q or "finding count" in q:
        return f"There are {len(findings)} findings in this report."
    if "how many devices" in q or "device count" in q:
        return f"There are {len(devices)} observed devices in this report."
    if "critical" in q:
        crit = [f for f in findings if str(f.get("severity")).lower() == "critical"]
        return f"Critical findings: {len(crit)}."
    if "high" in q:
        highs = [f for f in findings if str(f.get("severity")).lower() == "high"]
        return f"High severity findings: {len(highs)}."
    if "arp" in q:
        arp = [f for f in findings if "arp" in str(f.get("rule_id") or f.get("rule") or "").lower()]
        return f"ARP-related findings: {len(arp)}." if arp else "No ARP-related findings were recorded."
    if "dhcp" in q:
        dhcp = [f for f in findings if "dhcp" in str(f.get("rule_id") or f.get("rule") or "").lower()]
        return f"DHCP-related findings: {len(dhcp)}." if dhcp else "No DHCP-related findings were recorded."
    # Default summary.
    risk = classify_risk_local(findings)
    return (
        f"Report summary: {len(devices)} devices, {len(findings)} findings, "
        f"overall local risk={risk['risk_level']} ({risk['risk_score']}/100)."
    )


def answer_report_question(report: dict[str, Any], question: str, config: Any) -> str:
    """Answer a question using local AI when available, else deterministic fallback."""
    client = OllamaClient(config)
    st = client.status()
    if st.get("reachable") and config.ai.enabled:
        from above.intelligence.summarizer import _compact_report_for_ai

        structured = _compact_report_for_ai(report)
        system, prompt = build_safe_prompt(
            f"Answer the operator question using only the report data. Question: {sanitize_untrusted_text(question, max_len=500)}",
            structured_data=structured,
            user_question=question,
        )
        try:
            return client.generate(prompt, system=system)
        except Exception as exc:
            logger.warning("AI query failed, using local fallback: %s", exc)
    return answer_report_question_local(report, question)
