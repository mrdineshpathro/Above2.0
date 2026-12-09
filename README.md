# 🔭 Above — Network Security Sniffer

Passive network visibility for authorized defenders. Above inspects live traffic or PCAP captures, highlights infrastructure protocols, and helps build an inventory of observed devices.

> 🛡️ Only capture or analyze traffic you are authorized to inspect. Observations are leads, **not proof of compromise**.

## ✨ Features

- 📡 Live capture and offline PCAP analysis with Scapy.
- 🧭 Legacy protocol detection, passive ARP discovery, and VLAN discovery.
- 🗂️ Streaming JSON reports with device MACs, observed IPs, vendor lookup, LLDP/CDP names, packet counts, timestamps, VLANs, and protocol totals.
- 🚨 Passive observations for conflicting ARP claims, multiple DHCP servers, and multiple IPv6 router advertisers, with evidence and remediation guidance.
- 🔎 Filter reports by protocol, IP/MAC address, VLAN and finding severity; suppress observations with an allowlist.
- 📊 CSV device inventory export. Reports do not include packet payloads or extracted credentials.

## 🚀 Installation

Python 3.11 or later is required.

```bash
git clone https://github.com/mrdineshpathro/Above2.0.git
cd Above2.0
python3 -m venv .venv
source .venv/bin/activate
pip install .
above --help
```

Live capture requires suitable capture privileges and a supported network interface; offline analysis does not require root. Platform capture dependencies such as libpcap may be needed.

## 🧪 Examples

```bash
# Analyze a capture without privileged access
above --input capture.pcap --report report.json

# Capture for 60 seconds and generate a report
sudo above --interface eth0 --timer 60 --report report.json

# Filter before analysis; protocol may be repeated (OR)
above --input capture.pcap --report arp.json --protocol ARP --vlan 42
above --input capture.pcap --report device.json --address 192.0.2.1

# Suppress observations attributed to a known address; select severity
above --input capture.pcap --report alerts.json --allowlist 192.0.2.1 --severity medium

# Export devices only
above --input capture.pcap --report devices.csv --format csv

# Existing interactive modes
above --interface eth0 --passive-arp
above --input capture.pcap --search-vlan
above --interface eth0 --timer 60 --output detected.pcap
```

For `--report`, choose exactly one of `--input` and `--interface`. Filters restrict packets before inventory and detection, so results represent only the selected traffic. Severity filtering applies to findings, not the inventory. The allowlist suppresses a finding when its triggering IP or MAC matches; it is not an authorization policy. DHCP and router multiplicity can be normal in redundant networks. Detection depends on traffic visible in the capture, and vendor lookup may be incomplete or outdated.

## 📋 Report format & privacy

JSON includes a schema version, time range, packet and protocol counts, VLAN counts, devices and findings. CSV contains devices only. Times are UTC. Captures and reports can contain sensitive network identifiers: store them securely, use access controls, and delete them according to your retention policy. Legacy console output can reveal authentication material; use care when sharing it.

## 🧰 Development

```bash
pip install -e . pytest
pytest -q
```

## 🗺️ What's next

A live dashboard, configurable detection rules and thresholds, alert webhooks, historical comparisons, and additional protocol-specific security checks remain future work. The current report is a passive summary, not a full intrusion detection system.
