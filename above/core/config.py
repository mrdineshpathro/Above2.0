"""Configuration loading and validation for ABOVE 3.0.

Configuration is loaded from YAML files with safe loading only.
Environment variables can override sensitive notification credentials.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Literal, Optional

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from above.core.exceptions import ConfigurationError


def _default_data_dir() -> Path:
    return Path(os.environ.get("ABOVE_DATA_DIR", Path.home() / ".above"))


class CaptureConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    interface: Optional[str] = None
    interfaces: list[str] = Field(default_factory=list)
    bpf_filter: Optional[str] = None
    promiscuous: bool = True
    store_raw_packets: bool = False  # explicit opt-in only
    max_packets: Optional[int] = Field(default=None, ge=1)
    max_seconds: Optional[int] = Field(default=None, ge=1)
    pcap_dir: str = "pcaps"
    stream_mode: bool = True


class AnalysisConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_evidence_items: int = Field(default=200, ge=10, le=10000)
    max_packet_samples: int = Field(default=0, ge=0, le=1000)
    track_payload_entropy: bool = False  # metadata-only default
    dns_max_query_length: int = Field(default=120, ge=20, le=2048)


class DatabaseConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str = "above.db"
    echo: bool = False
    backup_dir: str = "backups"
    retention_days: int = Field(default=30, ge=1, le=3650)
    max_findings: int = Field(default=50000, ge=100)
    max_events: int = Field(default=500000, ge=1000)
    vacuum_on_cleanup: bool = True


class DashboardConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host: str = "127.0.0.1"
    port: int = Field(default=8080, ge=1, le=65535)
    auth_enabled: bool = False
    username: Optional[str] = None
    password_hash: Optional[str] = None
    secret_key: Optional[str] = None
    allow_remote: bool = False
    refresh_seconds: int = Field(default=2, ge=1, le=60)
    cors_origins: list[str] = Field(default_factory=list)

    @field_validator("host")
    @classmethod
    def _validate_host(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("dashboard host cannot be empty")
        return value.strip()


class AIConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    provider: Literal["ollama"] = "ollama"
    endpoint: str = "http://127.0.0.1:11434"
    model: str = "llama3.2"
    timeout_seconds: int = Field(default=30, ge=1, le=300)
    context_size: int = Field(default=4096, ge=256, le=131072)
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    max_prompt_chars: int = Field(default=12000, ge=500, le=100000)
    allow_network_model_pull: bool = False


class MLConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    contamination: float = Field(default=0.05, gt=0.0, lt=0.5)
    min_samples: int = Field(default=30, ge=10, le=100000)
    random_state: int = 42


class TelegramConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    bot_token: Optional[str] = None
    chat_id: Optional[str] = None
    min_severity: Literal["low", "medium", "high", "critical"] = "medium"
    cooldown_seconds: int = Field(default=60, ge=0, le=86400)


class DiscordConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    webhook_url: Optional[str] = None
    min_severity: Literal["low", "medium", "high", "critical"] = "medium"
    cooldown_seconds: int = Field(default=60, ge=0, le=86400)


class EmailConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    smtp_host: Optional[str] = None
    smtp_port: int = Field(default=587, ge=1, le=65535)
    username: Optional[str] = None
    password: Optional[str] = None
    use_tls: bool = True
    from_address: Optional[str] = None
    to_addresses: list[str] = Field(default_factory=list)
    min_severity: Literal["low", "medium", "high", "critical"] = "high"
    cooldown_seconds: int = Field(default=300, ge=0, le=86400)


class AlertsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    rate_limit_per_minute: int = Field(default=30, ge=1, le=1000)
    dedupe_window_seconds: int = Field(default=120, ge=0, le=86400)
    telegram: TelegramConfig = Field(default_factory=TelegramConfig)
    discord: DiscordConfig = Field(default_factory=DiscordConfig)
    email: EmailConfig = Field(default_factory=EmailConfig)


class PrivacyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    redact_sensitive_fields: bool = True
    anonymize_reports: bool = False
    store_raw_packets: bool = False
    hash_identifiers: bool = False
    retention_days: int = Field(default=30, ge=1, le=3650)


class ReportingConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    output_dir: str = "reports"
    default_format: Literal["json", "csv", "html", "pdf", "markdown", "jsonl"] = "json"
    include_ai_summary: bool = False
    anonymize: bool = False


class PluginsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    plugin_dir: str = "plugins"
    allowlist: list[str] = Field(default_factory=list)


class LoggingConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    file: Optional[str] = None
    quiet_console: bool = False


class TrustedEntityConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    macs: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    dhcp_servers: list[str] = Field(default_factory=list)
    dns_servers: list[str] = Field(default_factory=list)
    gateways: list[str] = Field(default_factory=list)
    ipv6_routers: list[str] = Field(default_factory=list)
    expected_vlans: list[int] = Field(default_factory=list)


class AboveConfig(BaseModel):
    """Top-level ABOVE configuration."""

    model_config = ConfigDict(extra="forbid")

    version: str = "3.0.0"
    profile: str = "default"
    data_dir: str = Field(default_factory=lambda: str(_default_data_dir()))
    capture: CaptureConfig = Field(default_factory=CaptureConfig)
    analysis: AnalysisConfig = Field(default_factory=AnalysisConfig)
    database: DatabaseConfig = Field(default_factory=DatabaseConfig)
    dashboard: DashboardConfig = Field(default_factory=DashboardConfig)
    ai: AIConfig = Field(default_factory=AIConfig)
    ml: MLConfig = Field(default_factory=MLConfig)
    alerts: AlertsConfig = Field(default_factory=AlertsConfig)
    privacy: PrivacyConfig = Field(default_factory=PrivacyConfig)
    reporting: ReportingConfig = Field(default_factory=ReportingConfig)
    plugins: PluginsConfig = Field(default_factory=PluginsConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    trusted: TrustedEntityConfig = Field(default_factory=TrustedEntityConfig)
    rules_dir: str = "rules"

    def resolve_path(self, value: str | Path) -> Path:
        """Resolve a path relative to data_dir unless absolute."""
        path = Path(value)
        if path.is_absolute():
            return path
        return Path(self.data_dir) / path

    @property
    def db_path(self) -> Path:
        return self.resolve_path(self.database.path)

    @property
    def reports_path(self) -> Path:
        return self.resolve_path(self.reporting.output_dir)

    @property
    def backups_path(self) -> Path:
        return self.resolve_path(self.database.backup_dir)

    @property
    def pcaps_path(self) -> Path:
        return self.resolve_path(self.capture.pcap_dir)


def _read_yaml(path: Path) -> dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigurationError(f"Cannot read config file {path}: {exc}") from exc
    try:
        data = yaml.safe_load(text) or {}
    except yaml.YAMLError as exc:
        raise ConfigurationError(f"Invalid YAML in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigurationError(f"Config root must be a mapping: {path}")
    return data


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    result = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def _apply_env_overrides(data: dict[str, Any]) -> dict[str, Any]:
    """Apply environment-variable overrides for sensitive settings."""
    env = os.environ
    alerts = data.setdefault("alerts", {})
    telegram = alerts.setdefault("telegram", {})
    discord = alerts.setdefault("discord", {})
    email = alerts.setdefault("email", {})
    ai = data.setdefault("ai", {})
    dashboard = data.setdefault("dashboard", {})

    mapping = {
        "ABOVE_TELEGRAM_BOT_TOKEN": (telegram, "bot_token"),
        "ABOVE_TELEGRAM_CHAT_ID": (telegram, "chat_id"),
        "ABOVE_DISCORD_WEBHOOK_URL": (discord, "webhook_url"),
        "ABOVE_SMTP_HOST": (email, "smtp_host"),
        "ABOVE_SMTP_USERNAME": (email, "username"),
        "ABOVE_SMTP_PASSWORD": (email, "password"),
        "ABOVE_SMTP_FROM": (email, "from_address"),
        "ABOVE_AI_ENDPOINT": (ai, "endpoint"),
        "ABOVE_AI_MODEL": (ai, "model"),
        "ABOVE_DASHBOARD_SECRET_KEY": (dashboard, "secret_key"),
        "ABOVE_DASHBOARD_USERNAME": (dashboard, "username"),
        "ABOVE_DASHBOARD_PASSWORD_HASH": (dashboard, "password_hash"),
    }
    for env_name, (section, key) in mapping.items():
        value = env.get(env_name)
        if value:
            section[key] = value

    if env.get("ABOVE_AI_ENABLED"):
        ai["enabled"] = env["ABOVE_AI_ENABLED"].lower() in {"1", "true", "yes", "on"}
    if env.get("ABOVE_DASHBOARD_HOST"):
        dashboard["host"] = env["ABOVE_DASHBOARD_HOST"]
    if env.get("ABOVE_DASHBOARD_PORT"):
        try:
            dashboard["port"] = int(env["ABOVE_DASHBOARD_PORT"])
        except ValueError:
            pass
    return data


def load_config(
    path: str | Path | None = None,
    *,
    profile: str | None = None,
    overrides: dict[str, Any] | None = None,
) -> AboveConfig:
    """Load configuration from YAML, applying profile/env/overrides."""
    data: dict[str, Any] = {}
    config_path = Path(path) if path else None

    if config_path and config_path.exists():
        data = _read_yaml(config_path)
    elif config_path and not config_path.exists():
        raise ConfigurationError(f"Config file not found: {config_path}")

    # Apply named profile on top of base config.
    selected_profile = profile or data.get("profile")
    if selected_profile and selected_profile != "default":
        profile_path = None
        if config_path:
            candidate = config_path.parent / "profiles" / f"{selected_profile}.yaml"
            if candidate.exists():
                profile_path = candidate
        if profile_path is None:
            # Also check built-in config/profiles next to cwd.
            candidate = Path("config/profiles") / f"{selected_profile}.yaml"
            if candidate.exists():
                profile_path = candidate
        if profile_path and profile_path.exists():
            data = _deep_merge(data, _read_yaml(profile_path))
        data["profile"] = selected_profile

    data = _apply_env_overrides(data)
    if overrides:
        data = _deep_merge(data, overrides)

    try:
        return AboveConfig.model_validate(data)
    except Exception as exc:  # pydantic ValidationError
        raise ConfigurationError(f"Configuration validation failed: {exc}") from exc


def save_default_config(path: str | Path) -> Path:
    """Write the default configuration to *path*."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    cfg = AboveConfig()
    # Render as YAML-friendly dict.
    payload = cfg.model_dump(mode="json")
    target.write_text(yaml.safe_dump(payload, sort_keys=False, allow_unicode=False), encoding="utf-8")
    return target


def validate_config_file(path: str | Path) -> AboveConfig:
    """Load and validate a config file, returning the parsed config."""
    return load_config(path)
