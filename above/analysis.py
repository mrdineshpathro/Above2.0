"""Passive, streaming network inventory and evidence-based observations."""
from collections import Counter
from datetime import datetime, timezone
import csv
import json

from scapy.all import ARP, BOOTP, DHCP, Dot1Q, Ether, IP, IPv6, TCP, UDP
from scapy.layers.inet6 import ICMPv6ND_RA
from scapy.contrib.lldp import LLDPDU, LLDPDUSystemName
from scapy.contrib.cdp import CDPv2_HDR, CDPMsgDeviceID
from above.above_oui_dict import above_oui


def timestamp(packet):
    return datetime.fromtimestamp(float(packet.time), timezone.utc).isoformat()


class Analyzer:
    def __init__(self, protocols=None, address=None, vlan=None, severity=None, allowlist=None):
        self.protocols = {x.upper() for x in protocols or []}
        self.address = address
        self.vlan = vlan
        self.severity = severity
        self.allowlist = set(allowlist or [])
        self.devices = {}
        self.counts = Counter()
        self.vlans = Counter()
        self.findings = {}
        self.arp_addresses = {}
        self.dhcp_servers = set()
        self.routers = set()
        self.total = 0
        self.first_seen = None
        self.last_seen = None

    def observe(self, packet):
        try:
            self._observe(packet)
        except (AttributeError, IndexError, TypeError, ValueError, OverflowError):
            # A damaged frame must not stop analysis of the remaining capture.
            self.counts['MALFORMED'] += 1

    def _observe(self, p):
        names = set()
        for name, layer in [('ARP', ARP), ('DHCP', DHCP), ('IPv4', IP), ('IPv6', IPv6), ('TCP', TCP), ('UDP', UDP), ('LLDP', LLDPDU), ('CDP', CDPv2_HDR)]:
            if p.haslayer(layer):
                names.add(name.upper())
        if p.haslayer(Dot1Q):
            names.add('VLAN')
        if self.protocols and not names.intersection(self.protocols):
            return
        ips = []
        if p.haslayer(IP):
            ips.extend([p[IP].src, p[IP].dst])
        if p.haslayer(IPv6):
            ips.extend([p[IPv6].src, p[IPv6].dst])
        if p.haslayer(ARP):
            ips.extend([p[ARP].psrc, p[ARP].pdst])
        macs = [p[Ether].src, p[Ether].dst] if p.haslayer(Ether) else []
        if self.address and self.address.lower() not in [str(x).lower() for x in ips + macs]:
            return
        if self.vlan is not None and (not p.haslayer(Dot1Q) or p[Dot1Q].vlan != self.vlan):
            return
        when = timestamp(p)
        self.total += 1
        self.first_seen = min(self.first_seen, when) if self.first_seen else when
        self.last_seen = max(self.last_seen, when) if self.last_seen else when
        self.counts.update(names or ['OTHER'])
        if p.haslayer(Dot1Q):
            self.vlans[str(p[Dot1Q].vlan)] += 1
        mac = p[Ether].src.lower() if p.haslayer(Ether) else None
        src_ip = p[IP].src if p.haslayer(IP) else p[IPv6].src if p.haslayer(IPv6) else None
        if p.haslayer(ARP):
            mac, src_ip = str(p[ARP].hwsrc).lower(), str(p[ARP].psrc)
        if mac and mac != '00:00:00:00:00:00':
            device = self.devices.setdefault(mac, {'mac': mac, 'vendor': above_oui.get(mac.replace(':', '').upper()[:6], 'Unknown'), 'ips': [], 'names': [], 'first_seen': when, 'last_seen': when, 'packets': 0})
            device['first_seen'] = min(device['first_seen'], when)
            device['last_seen'] = max(device['last_seen'], when)
            device['packets'] += 1
            for layer, field in [(LLDPDUSystemName, 'system_name'), (CDPMsgDeviceID, 'val')]:
                if p.haslayer(layer):
                    raw = getattr(p[layer], field, b'')
                    name = raw.decode('utf-8', errors='replace') if isinstance(raw, bytes) else str(raw)
                    if name and name not in device['names']:
                        device['names'].append(name)
            if src_ip and src_ip not in ('0.0.0.0', '::') and src_ip not in device['ips']:
                device['ips'].append(src_ip)
        if p.haslayer(ARP) and src_ip and src_ip != '0.0.0.0':
            previous = self.arp_addresses.setdefault(src_ip, mac)
            if previous != mac:
                self.find('arp-conflict', 'medium', f'Multiple MAC addresses claim {src_ip}', f'{previous}, {mac}', when, 'Check DHCP leases and switch port records.', mac)
        if p.haslayer(DHCP) and p.haslayer(BOOTP) and p[BOOTP].op == 2 and src_ip and src_ip != '0.0.0.0':
            self.dhcp_servers.add(src_ip)
            if len(self.dhcp_servers) > 1:
                self.find('multiple-dhcp-servers', 'low', 'Multiple DHCP servers observed', ', '.join(sorted(self.dhcp_servers)), when, 'Verify that all observed servers are authorized.', src_ip)
        if p.haslayer(ICMPv6ND_RA) and src_ip:
            self.routers.add(src_ip)
            if len(self.routers) > 1:
                self.find('multiple-ipv6-routers', 'low', 'Multiple IPv6 router advertisers observed', ', '.join(sorted(self.routers)), when, 'Verify router advertisements against the network design.', src_ip)

    def find(self, rule, severity, title, evidence, when, mitigation, subject):
        if subject in self.allowlist or (self.severity and severity != self.severity):
            return
        key = (rule, title)
        if key not in self.findings:
            self.findings[key] = {'rule': rule, 'severity': severity, 'title': title, 'evidence': evidence, 'first_seen': when, 'last_seen': when, 'occurrences': 1, 'confidence': 'observation', 'mitigation': mitigation}
        else:
            item = self.findings[key]
            item['last_seen'] = max(item['last_seen'], when)
            item['first_seen'] = min(item['first_seen'], when)
            item['occurrences'] += 1
            item['evidence'] = evidence

    def report(self):
        return {'schema_version': 1, 'packets': self.total, 'first_seen': self.first_seen, 'last_seen': self.last_seen, 'protocols': dict(sorted(self.counts.items())), 'vlans': dict(sorted(self.vlans.items())), 'devices': sorted(self.devices.values(), key=lambda d: d['mac']), 'findings': list(self.findings.values())}


def write_report(report, path, fmt):
    if fmt == 'json':
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2)
            f.write('\n')
    else:
        # One row per device; findings and summary are available in JSON.
        with open(path, 'w', encoding='utf-8', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=['mac', 'vendor', 'ips', 'names', 'first_seen', 'last_seen', 'packets'])
            writer.writeheader()
            for device in report['devices']:
                writer.writerow({**device, 'ips': ';'.join(device['ips']), 'names': ';'.join(device['names'])})
