from __future__ import annotations

from pathlib import Path

import pytest

from above.detection.rules import (
    get_default_rule_definitions,
    load_rules_file,
    load_rules_from_dir,
    merge_rules,
)
from above.core.exceptions import RuleError


def test_default_rules_present():
    rules = get_default_rule_definitions()
    ids = {r.id for r in rules}
    assert "arp-conflict" in ids
    assert "multiple-dhcp-servers" in ids
    assert "multiple-ipv6-routers" in ids
    assert "snmp-insecure-version" in ids
    assert "modbus-activity" in ids
    assert len(rules) >= 15


def test_load_rules_file(tmp_path: Path):
    p = tmp_path / "rules.yaml"
    p.write_text(
        """
version: 1
rules:
  - id: custom-test
    name: Custom Test
    description: Test rule
    enabled: true
    protocol: ARP
    severity: high
    confidence: medium
    threshold: 2
    window_seconds: 60
    remediation: Do something.
    false_positive_guidance: Maybe benign.
""",
        encoding="utf-8",
    )
    rules = load_rules_file(p)
    assert len(rules) == 1
    assert rules[0].id == "custom-test"
    assert rules[0].severity == "high"


def test_forbidden_key_rejected(tmp_path: Path):
    p = tmp_path / "bad.yaml"
    p.write_text(
        """
rules:
  - id: bad
    name: Bad
    severity: low
    confidence: low
    shell: "rm -rf /"
""",
        encoding="utf-8",
    )
    with pytest.raises(RuleError):
        load_rules_file(p)


def test_unknown_key_rejected(tmp_path: Path):
    p = tmp_path / "bad.yaml"
    p.write_text(
        """
rules:
  - id: bad
    name: Bad
    severity: low
    confidence: low
    not_a_field: true
""",
        encoding="utf-8",
    )
    with pytest.raises(RuleError):
        load_rules_file(p)


def test_merge_rules_overrides():
    defaults = get_default_rule_definitions()
    overrides = [r for r in defaults if r.id == "arp-conflict"]
    overrides[0] = overrides[0].model_copy(update={"severity": "high"})
    merged = merge_rules(defaults, overrides)
    by_id = {r.id: r for r in merged}
    assert by_id["arp-conflict"].severity == "high"


def test_load_rules_dir(tmp_path: Path):
    (tmp_path / "a.yaml").write_text("rules:\n  - id: a\n    name: A\n    severity: low\n    confidence: low\n", encoding="utf-8")
    (tmp_path / "b.yml").write_text("rules:\n  - id: b\n    name: B\n    severity: low\n    confidence: low\n", encoding="utf-8")
    rules = load_rules_from_dir(tmp_path)
    assert {r.id for r in rules} == {"a", "b"}
