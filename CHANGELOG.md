# Changelog

## [3.0.0] - 2026-12-11

### Added
- Modular ABOVE 3.0 architecture (core/detection/inventory/database/dashboard/reporting/alerts/intelligence/plugins/privacy)
- Typer-based CLI with subcommands and legacy flag compatibility
- YAML rule engine with validation and safe loading
- SQLite persistence (sessions, devices, findings, notifications, reports, audit logs)
- Textual terminal dashboard with demo mode and PCAP loading
- FastAPI web dashboard (localhost-first) with WebSocket stats endpoint
- Report exports: JSON, CSV, HTML, PDF, Markdown, JSONL, Syslog
- Report anonymization option
- CSV formula-injection protection and HTML escaping
- Local Ollama AI integration (optional, graceful fallback)
- ML traffic anomaly module (Isolation Forest, optional)
- Notification manager (Telegram/Discord/Email) with cooldown/rate limiting
- Plugin manager for trusted local plugins
- Privacy redaction/anonymization/retention helpers
- Dockerfile and docker-compose.yml
- GitHub Actions CI workflow

### Changed
- Refactored monolithic `above.py` into modular components with compatibility shim
- Migrated packaging from `setup.py` to `pyproject.toml`
- Improved detection context awareness (VLAN/segment-aware observations)

### Security
- Removed legacy credential/secret exposure in console outputs (SNMP community, plaintext auth values)
- Added prompt-injection sanitization for AI inputs
- Default-local dashboard binding and explicit remote-access guard
