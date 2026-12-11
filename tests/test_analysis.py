import csv
import json

from scapy.all import ARP, BOOTP, DHCP, IP, UDP, Dot1Q, Ether, wrpcap

from above.analysis import Analyzer, write_report


def arp(ip, mac):
    return Ether(src=mac)/ARP(psrc=ip, hwsrc=mac)


def test_inventory_conflict_and_filters(tmp_path):
    a = Analyzer()
    a.observe(arp('192.0.2.1', '00:11:22:33:44:55'))
    a.observe(arp('192.0.2.1', '00:11:22:33:44:66'))
    report = a.report()
    assert report['packets'] == 2 and len(report['devices']) == 2
    assert report['findings'][0]['rule'] == 'arp-conflict'
    path = tmp_path / 'report.json'
    write_report(report, path, 'json')
    assert json.loads(path.read_text()) == report
    path = tmp_path / 'devices.csv'
    write_report(report, path, 'csv')
    with path.open() as f:
        assert len(list(csv.DictReader(f))) == 2
    filtered = Analyzer(protocols=['ARP'], vlan=42)
    filtered.observe(arp('192.0.2.1', '00:11:22:33:44:55'))
    filtered.observe(Ether()/Dot1Q(vlan=42)/ARP(psrc='192.0.2.2'))
    assert filtered.report()['packets'] == 1


def test_allowlist_and_severity():
    a = Analyzer(allowlist=['00:11:22:33:44:66'])
    a.observe(arp('192.0.2.1', '00:11:22:33:44:55'))
    a.observe(arp('192.0.2.1', '00:11:22:33:44:66'))
    assert not a.report()['findings']
    a = Analyzer(severity='high')
    a.observe(arp('192.0.2.1', '00:11:22:33:44:55'))
    a.observe(arp('192.0.2.1', '00:11:22:33:44:66'))
    assert not a.report()['findings']


def test_multiple_dhcp_servers():
    a = Analyzer()
    for ip in ['192.0.2.1', '192.0.2.2']:
        a.observe(Ether()/IP(src=ip)/UDP(sport=67,dport=68)/BOOTP(op=2)/DHCP(options=[('message-type', 'offer'), 'end']))
    assert a.report()['findings'][0]['rule'] == 'multiple-dhcp-servers'


def test_cli_streaming_pcap(tmp_path):
    import subprocess
    import sys
    capture, report = tmp_path/'capture.pcap', tmp_path/'report.json'
    wrpcap(str(capture), [arp('192.0.2.1', '00:11:22:33:44:55')])
    result = subprocess.run([sys.executable, '-m', 'above.above', '--input', str(capture), '--report', str(report)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert json.loads(report.read_text())['packets'] == 1
