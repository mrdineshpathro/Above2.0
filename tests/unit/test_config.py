from __future__ import annotations

from pathlib import Path

import pytest

from above.core.config import AboveConfig, load_config, save_default_config, validate_config_file
from above.core.exceptions import ConfigurationError


def test_default_config_valid():
    cfg = AboveConfig()
    assert cfg.version == "3.0.0"
    assert cfg.dashboard.host == "127.0.0.1"
    assert cfg.ai.enabled is False
    assert cfg.alerts.enabled is False


def test_save_and_load_config(tmp_path: Path):
    path = tmp_path / "config.yaml"
    save_default_config(path)
    loaded = load_config(path)
    assert loaded.version == "3.0.0"
    assert loaded.dashboard.port == 8080


def test_validate_config_file(tmp_path: Path):
    path = tmp_path / "config.yaml"
    save_default_config(path)
    cfg = validate_config_file(path)
    assert isinstance(cfg, AboveConfig)


def test_invalid_yaml_raises(tmp_path: Path):
    path = tmp_path / "bad.yaml"
    path.write_text(":\n  - nope: [", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_config(path)


def test_unknown_key_rejected(tmp_path: Path):
    path = tmp_path / "bad.yaml"
    path.write_text("version: '3.0.0'\nunknown_key: true\n", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_config(path)


def test_env_override(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("ABOVE_AI_ENDPOINT", "http://127.0.0.1:9999")
    cfg = load_config()
    assert cfg.ai.endpoint == "http://127.0.0.1:9999"
