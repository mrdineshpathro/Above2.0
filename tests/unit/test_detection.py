from __future__ import annotations

from scapy.all import ARP, Ether, IP, UDP, BOOTP, DHCP, DNS, DNSQR, IPv6, TCP
from scapy.layers.inet6 import ICMPv6ND_RA
from scapy.contrib.lldp import LLDPDU, LLDPDUSystemName, LLDPDUPortID

from above.core.processor import PacketProcessor
from above.detection.engine import DetectionEngine
from above.detection.rules import get_default_rule_definitions


def _meta(packet):
    proc = PacketProcessor()
    return proc.process(packet)


def test_arp_conflict_detected():
    engine = DetectionEngine(get_default_rule_definitions())
    m1 = _meta(Ether(src="00:11:22:33:44:55")/ARP(op=2, psrc="192.168.1.1", hwsrc="00:11:22:33:44:55", pdst="192.168.1.2"))
    m2 = _meta(Ether(src="00:11:22:33:44:66")/ARP(op=2, psrc="192.168.1.1", hwsrc="00:11:22:33:44:66", pdst="192.168.1.2"))
    engine.evaluate(m1)
    findings = engine.evaluate(m2)
    assert any(f.rule_id == "arp-conflict" for f in findings)


def test_multiple_dhcp_servers_detected():
    engine = DetectionEngine(get_default_rule_definitions())
    p1 = Ether(src="00:aa:00:aa:00:01")/IP(src="10.0.0.1", dst="255.255.255.255")/UDP(sport=67,dport=68)/BOOTP(op=2)/DHCP(options=[("message-type","offer"),"end"])
    p2 = Ether(src="00:aa:00:aa:00:02")/IP(src="10.0.0.2", dst="255.255.255.255")/UDP(sport=67,dport=68)/BOOTP(op=2)/DHCP(options=[("message-type","offer"),"end"])
    engine.evaluate(_meta(p1))
    findings = engine.evaluate(_meta(p2))
    assert any(f.rule_id == "multiple-dhcp-servers" for f in findings)


def test_multiple_ipv6_routers_detected():
    engine = DetectionEngine(get_default_rule_definitions())
    p1 = Ether(src="00:de:ad:be:ef:01")/IPv6(src="fe80::1", dst="ff02::1")/ICMPv6ND_RA()
    p2 = Ether(src="00:de:ad:be:ef:02")/IPv6(src="fe80::2", dst="ff02::1")/ICMPv6ND_RA()
    engine.evaluate(_meta(p1))
    findings = engine.evaluate(_meta(p2))
    assert any(f.rule_id == "multiple-ipv6-routers" for f in findings)


def test_unexpected_ipv6_router_with_baseline():
    rules = get_default_rule_definitions()
    engine = DetectionEngine(rules, trusted={"ipv6_routers": ["fe80::1"]})
    p2 = Ether(src="00:de:ad:be:ef:02")/IPv6(src="fe80::2", dst="ff02::1")/ICMPv6ND_RA()
    findings = engine.evaluate(_meta(p2))
    assert any(f.rule_id == "unexpected-ipv6-router" for f in findings)


def test_lldp_exposure_detected():
    engine = DetectionEngine(get_default_rule_definitions())
    p = Ether(src="00:11:22:33:44:55")/LLDPDU()/LLDPDUSystemName(system_name=b"switch1")/LLDPDUPortID(subtype=5, id=b"Gi1/0/1")
    findings = engine.evaluate(_meta(p))
    assert any(f.rule_id == "lldp-exposure" for f in findings)


def test_dns_anomaly_detected():
    engine = DetectionEngine(get_default_rule_definitions())
    # Generate multiple suspicious long/high-entropy DNS queries
    all_findings = []
    for i in range(10):
        q = f"verylongsubdomain{i}withmanylabelsandrandomchars{i}abcdefghijklmnopqrstuvwxyz.example.com"
        p = Ether(src="aa:bb:cc:dd:ee:01")/IP(src="192.168.1.50", dst="8.8.8.8")/UDP(sport=1234, dport=53)/DNS(rd=1, qd=DNSQR(qname=q))
        all_findings.extend(engine.evaluate(_meta(p)))
    assert any(f.rule_id == "dns-anomaly" for f in all_findings)


def test_finding_has_required_fields():
    engine = DetectionEngine(get_default_rule_definitions())
    m1 = _meta(Ether(src="00:11:22:33:44:55")/ARP(op=2, psrc="192.168.1.1", hwsrc="00:11:22:33:44:55"))
    m2 = _meta(Ether(src="00:11:22:33:44:66")/ARP(op=2, psrc="192.168.1.1", hwsrc="00:11:22:33:44:66"))
    engine.evaluate(m1)
    findings = engine.evaluate(m2)
    f = next(x for x in findings if x.rule_id == "arp-conflict")
    assert f.id
    assert f.rule_id
    assert f.title
    assert f.description
    assert f.severity in {"low","medium","high","critical"}
    assert f.confidence in {"low","medium","high"}
    assert f.first_seen
    assert f.last_seen
    assert f.occurrences >= 1
    assert isinstance(f.evidence, dict)
    assert f.affected_segment
    assert f.recommended_action
    assert f.false_positive_note
