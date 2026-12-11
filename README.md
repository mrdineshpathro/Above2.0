# ABOVE 3.0 — See Beyond the Packets

```text
    _    ____   _____     _______   _____  ___
   / \  | __ ) / _ \ \   / / ____| |___ / / _ \
  / _ \ |  _ \| | | \ \ / /|  _|     |_ \| | | |
 / ___ \| |_) | |_| |\ V / | |___   ___) | |_| |
/_/   \_\____/ \___/  \_/  |_____| |____(_)___/
```

**ABOVE 3.0** is a passive network security monitoring, visibility, and defensive analysis framework for authorized environments.

It inspects live traffic or offline PCAP/PCAPNG captures, builds an evidence-based device inventory, generates defensive security findings, and exports professional reports. The project is designed for **Kali Linux** and other Linux environments, with optional local AI assistance via Ollama.

> **Authorized use only.** ABOVE is intended for defensive monitoring, network troubleshooting, security research, and SOC operations on networks you own or are explicitly authorized to assess. Findings are evidence-based observations, not proof of compromise.

![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-Apache--2.0-green)
![Platform](https://img.shields.io/badge/platform-Kali%20Linux%20%7C%20Linux-lightgrey)
![Version](https://img.shields.io/badge/version-3.0.0-cyan)

---

## What’s New in 3.0

ABOVE 3.0 is a major refactor of the original Above 2.x sniffer into a modular security analysis framework:

- Modular package architecture (`core/`, `detection/`, `inventory/`, `database/`, `dashboard/`, `reporting/`, `alerts/`, `intelligence/`, `plugins/`, `privacy/`)
- YAML-based detection rules with validation and safe loading
- SQLite persistence for sessions, devices, findings, alerts, and audit logs
- Rich/Textual terminal dashboard
- FastAPI local web dashboard (localhost by default)
- JSON/CSV/HTML/PDF/Markdown/JSONL/Syslog report exports
- Optional local AI summarization via Ollama (graceful fallback when unavailable)
- Optional ML anomaly scoring (Isolation Forest)
- Notification channels (Telegram/Discord/Email) with cooldown/rate limiting (disabled by default)
- Plugin system for trusted local plugins
- Privacy controls: redaction, anonymization, retention cleanup

---

## Features (Implemented)

### Network Monitoring
- Offline PCAP/PCAPNG analysis (streaming via Scapy `PcapReader`)
- Live passive capture (Scapy sniff) with capture controller (pause/resume/stop)
- Interface discovery (psutil + Scapy)
- Protocol distribution and VLAN observation
- Bounded in-memory recent-event buffer for dashboards
- Bandwidth/packet counters per session

### Defensive Detection (Rule-Driven)
- ARP conflict / duplicate-IP indicators (segment/VLAN-aware)
- Multiple/unauthorized DHCP server observations (trusted baseline aware)
- DNS metadata anomaly heuristics (long/high-entropy query patterns)
- Packet flood/rate indicator
- Multiple/unexpected IPv6 router advertisement observations
- Unknown device alert (when trusted baseline is configured)
- Unexpected VLAN activity (when expected VLANs are configured)
- Unencrypted/legacy protocol warnings (metadata-only)
- CDP/LLDP exposure observations
- STP topology/root change observation
- HSRP/VRRP redundancy observations
- OSPF/BGP routing observations
- Insecure SNMP version observation (v1/v2c) without exposing community strings
- Modbus activity observation
- Unexpected gateway indicator (trusted gateway baseline aware)

### Inventory & Persistence
- Evidence-based device inventory (MAC/IP/vendor/protocols/VLANs/first-last seen)
- OUI vendor lookup with optional local overrides
- Device type classification with confidence labels
- SQLite storage (sessions/devices/findings/alerts/reports/audit logs)
- Backup/restore and retention cleanup

### Dashboards & Reports
- Terminal dashboard (Textual) with demo mode and PCAP loading
- Web dashboard (FastAPI + Jinja2 + vanilla JS charts) with WebSocket stats endpoint
- Reports: JSON, CSV, HTML, PDF (ReportLab), Markdown, JSONL, Syslog
- CSV formula-injection neutralization
- HTML escaping for untrusted values
- Report anonymization option

### AI (Optional, Local)
- Ollama status/model listing
- Report summarization via local Ollama endpoint
- Prompt-injection sanitization for network-derived fields
- Deterministic local fallback for basic risk/Q&A functions
- No shell/tool execution by AI

---

## Architecture

```text
above/
  cli.py                    # Typer CLI (new subcommands + legacy flags)
  analysis.py               # Backward-compatible Analyzer/write_report
  core/                     # config, logging, capture, processor, session engine
  detection/                # rule loading + stateful detection engine
  inventory/                # device inventory, vendor lookup, topology helpers
  database/                 # SQLAlchemy models + SQLite storage
  dashboard/                # Textual terminal dashboard + FastAPI web dashboard
  reporting/                # JSON/CSV/HTML/PDF/Markdown/JSONL/Syslog
  alerts/                   # Telegram/Discord/Email/webhook notifications
  intelligence/             # Ollama client, prompt safety, summarizer, ML
  plugins/                  # plugin interface and safe local loader
  privacy/                  # redaction, anonymization, retention
```

Data flow:

```text
PCAP/Live Capture -> Packet Processor (sanitized metadata) -> Detection Engine + Inventory
      -> SQLite persistence / Alerts (optional) / Dashboard state -> Reports
```

---

## Installation

### Requirements
- Python **3.11+**
- Linux recommended (Kali/Ubuntu/Debian/Parrot/Arch/Fedora)
- `libpcap`/capture permissions for live sniffing (offline PCAP analysis does not require root)

### Kali Linux / Debian / Ubuntu

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip

git clone https://github.com/mrdineshpathro/Above2.0.git
cd Above2.0
python3 -m venv .venv
source .venv/bin/activate
pip install -U pip
pip install ".[all]"

above doctor
above --help
```

### Minimal install (core CLI + analysis)

```bash
pip install .
```

### Optional extras

```bash
pip install ".[dashboard]"   # web + terminal dashboard deps
pip install ".[ai]"          # AI/Ollama client deps
pip install ".[ml]"          # scikit-learn anomaly scoring
pip install ".[reports]"     # PDF report support
pip install ".[dev]"         # tests/lint/type/security tools
pip install ".[all]"         # everything
```

### pipx (isolated CLI install)

```bash
pipx install .
```

### Docker

```bash
docker build -t above3 .
docker run --rm -p 8080:8080 above3 above dashboard --web --host 0.0.0.0 --port 8080 --demo
```

> For live capture in Docker you must provide appropriate network capabilities/interfaces (e.g. `--cap-add=NET_RAW --cap-add=NET_ADMIN --net=host`) and understand the security implications. Prefer offline PCAP analysis where possible.

---

## Quick Start

### Analyze a PCAP (offline, no root)

```bash
above analyze --input capture.pcap --report report.json --format json
above analyze --input capture.pcapng --report report.html --format html
```

### Legacy-compatible CLI (preserved)

```bash
above --input capture.pcap --report report.json
above --interface eth0 --timer 60 --report report.json
above --input capture.pcap --search-vlan
```

### Live monitor (authorized interface only)

```bash
sudo above monitor --interface eth0 --duration 60 --report report.json
```

### Terminal dashboard

```bash
above dashboard --demo
above dashboard --input capture.pcap
```

### Web dashboard (localhost by default)

```bash
above dashboard --web --demo
above dashboard --web --input capture.pcap
# then open http://127.0.0.1:8080
```

---

## CLI Reference

```text
above --help
above --version
above doctor
above interfaces
above analyze --input capture.pcap
above analyze --input capture.pcapng
above monitor --interface eth0 --duration 60
above dashboard
above dashboard --demo
above dashboard --web
above devices list
above devices history --mac aa:bb:cc:dd:ee:ff
above findings list
above findings summary
above findings acknowledge <finding-id>
above topology show
above topology export --output topology.json
above rules list
above rules validate rules/default.yaml
above rules enable <rule-id>
above rules disable <rule-id>
above sessions list
above sessions compare <session-a> <session-b>
above report --input report.json --output report.pdf --format pdf
above report --input report.json --output report.html --format html
above report --input report.json --output report.csv --format csv
above report --input report.json --output events.jsonl --format jsonl
above ai status
above ai models
above ai summarize --input report.json
above config show
above config validate config/default.yaml
above config reset --output config/default.yaml
above database status
above database backup
above database restore <backup.db> --yes
above privacy status
above privacy cleanup --yes
above plugins list
above plugins info <name>
above alerts status
above alerts test --channel all
above logs
```

---

## Configuration

Default config: `config/default.yaml` (generate with `above config reset`).

Profiles are stored in `config/profiles/` and can be selected with `--profile`.

Key sections:
- `capture`: interface, promiscuous mode, pcap settings
- `analysis`: processing limits
- `database`: path, retention, cleanup
- `dashboard`: host/port, localhost-first binding
- `alerts`: Telegram/Discord/Email (disabled by default)
- `ai`: local Ollama endpoint/model/timeout (disabled by default)
- `privacy`: redaction/anonymization/retention
- `trusted`: trusted MACs/IPs/gateways/DHCP/DNS/IPv6 routers/VLAN baselines

Environment variable overrides (secrets/config):

```bash
ABOVE_AI_ENABLED=true
ABOVE_AI_ENDPOINT=http://127.0.0.1:11434
ABOVE_AI_MODEL=llama3.2
ABOVE_TELEGRAM_BOT_TOKEN=...
ABOVE_TELEGRAM_CHAT_ID=...
ABOVE_DISCORD_WEBHOOK_URL=...
ABOVE_SMTP_HOST=...
ABOVE_SMTP_USERNAME=...
ABOVE_SMTP_PASSWORD=...
```

---

## AI Integration (Local Ollama)

ABOVE can optionally use a local Ollama instance for defensive summaries.

```bash
# Example (if Ollama is installed locally)
ollama serve
ollama pull llama3.2
above ai status
above ai summarize --input report.json
```

Safety model:
- AI is **disabled by default**
- analyzes **sanitized metadata/findings only**
- network-derived strings are treated as **untrusted data** (prompt-injection filtering)
- no shell commands or network actions are executed by AI
- app continues to work when Ollama is unavailable

---

## Reports

Supported formats:
- `json` (machine-readable)
- `csv` (device inventory; formula-injection protected)
- `html` (self-contained interactive report)
- `pdf` (ReportLab)
- `markdown`
- `jsonl` (SIEM/event pipeline friendly)
- `syslog` (RFC5424-style lines)

Examples:

```bash
above analyze --input capture.pcap --report report.json --format json
above report --input report.json --output report.html --format html
above report --input report.json --output report.pdf --format pdf
above report --input report.json --output events.jsonl --format jsonl
above report --input report.json --output report.json --format json --anonymize
```

---

## Privacy, Safety, and Limitations

- Passive monitoring only (no scanning, exploitation, or credential extraction)
- No raw packet payload storage by default
- Sensitive credential material is not exposed in console/report outputs
- Dashboard binds to localhost by default
- Notifications are disabled by default
- Detection results are **observations**, not proof of compromise
- Visibility depends on capture point, SPAN/TAP placement, and traffic present

See [SECURITY.md](SECURITY.md) for details.

---

## Development

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
ruff check .
mypy above
bandit -r above
pip-audit
```

---

## Project Status / Roadmap

Implemented in this repository:
- Core refactor, detection engine, DB persistence, CLI, terminal dashboard, web dashboard, reports, alerts, plugin system, AI/ML modules, docs/tests.

Planned next:
- Richer live capture metrics (platform-specific drop counters)
- More protocol parsers and deeper topology correlation
- Authenticated multi-user web UI roles
- Signed plugin manifests and sandboxed plugin runtime
- Additional SIEM exporters (ECS/CEF templates)

See [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md) for the detailed feature checklist.

---

## Attribution

- Original project: **Above** by **Mahama Bazarov (Caster)** — https://github.com/caster0x00/Above
- ABOVE 3.0 modernization/maintainer: **Dinesh Pathro (mrdineshpathro)**
- Repository: https://github.com/mrdineshpathro/Above2.0

## Links

- GitHub: https://github.com/mrdineshpathro
- Instagram: https://www.instagram.com/mr_dineshpatro
- Support: https://buymeacoffee.com/mrdineshpathro

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
