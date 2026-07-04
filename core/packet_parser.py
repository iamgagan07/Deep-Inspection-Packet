"""
core/packet_parser.py
----------------------
Translates a raw Scapy packet into a normalized ParsedPacket.

This is where "packet analysis" (header fields) and the first stage of
"deep packet inspection" (looking past the header into the payload) happen.
Keeping parsing separate from capture and separate from detection follows
the single-responsibility principle: this module only answers
"what is in this packet?", it never decides "is this dangerous?".
"""

import re
from datetime import datetime

from scapy.all import IP, IPv6, TCP, UDP, ICMP, ARP, DNS, DNSQR, Raw, Ether

from core.models import ParsedPacket

# Well-known ports used to label application-layer protocol for display
_PORT_PROTOCOL_MAP = {
    80: "HTTP",
    8080: "HTTP",
    443: "HTTPS",
    53: "DNS",
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
}

_PRINTABLE_RE = re.compile(rb"[^\x20-\x7e]")


def _tcp_flags_to_str(flags) -> str:
    """Scapy exposes TCP flags as a FlagValue; str() gives a compact form
    like 'S', 'SA', 'PA', 'FA', 'R' etc. which is what analysts expect."""
    try:
        return str(flags)
    except Exception:
        return ""


def _clean_payload(raw_bytes: bytes, max_len: int = 120) -> str:
    """Produce a short, printable-only preview of a payload for the UI/logs.

    We intentionally do NOT dump full payloads into logs by default --
    this avoids accidentally persisting sensitive data (credentials, PII)
    from cleartext protocols during a demo/capture session.
    """
    if not raw_bytes:
        return ""
    truncated = raw_bytes[:max_len]
    printable = _PRINTABLE_RE.sub(b".", truncated)
    suffix = "..." if len(raw_bytes) > max_len else ""
    return printable.decode("ascii", errors="replace") + suffix


def parse_packet(pkt) -> ParsedPacket:
    """Convert a raw Scapy packet into a ParsedPacket.

    Handles Ethernet/IP/IPv6 addressing, TCP/UDP/ICMP/ARP headers, DNS query
    extraction, a light HTTP host/method sniff, and a safe payload preview.
    """
    parsed = ParsedPacket(
        timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
        length=len(pkt),
        raw_summary=pkt.summary(),
    )

    if pkt.haslayer(Ether):
        parsed.src_mac = pkt[Ether].src
        parsed.dst_mac = pkt[Ether].dst

    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        parsed.protocol = "ARP"
        parsed.src_ip = arp.psrc
        parsed.dst_ip = arp.pdst
        return parsed

    ip_layer = None
    if pkt.haslayer(IP):
        ip_layer = pkt[IP]
    elif pkt.haslayer(IPv6):
        ip_layer = pkt[IPv6]

    if ip_layer is not None:
        parsed.src_ip = ip_layer.src
        parsed.dst_ip = ip_layer.dst

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        parsed.protocol = "TCP"
        parsed.src_port = int(tcp.sport)
        parsed.dst_port = int(tcp.dport)
        parsed.tcp_flags = _tcp_flags_to_str(tcp.flags)
        app_proto = _PORT_PROTOCOL_MAP.get(parsed.dst_port) or _PORT_PROTOCOL_MAP.get(parsed.src_port)
        if app_proto:
            parsed.protocol = app_proto

    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        parsed.protocol = "UDP"
        parsed.src_port = int(udp.sport)
        parsed.dst_port = int(udp.dport)
        app_proto = _PORT_PROTOCOL_MAP.get(parsed.dst_port) or _PORT_PROTOCOL_MAP.get(parsed.src_port)
        if app_proto:
            parsed.protocol = app_proto

    elif pkt.haslayer(ICMP):
        parsed.protocol = "ICMP"

    if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
        try:
            parsed.dns_query = pkt[DNSQR].qname.decode(errors="ignore")
            parsed.protocol = "DNS"
        except Exception:
            pass

    if pkt.haslayer(Raw):
        payload_bytes = bytes(pkt[Raw].load)
        parsed.payload_preview = _clean_payload(payload_bytes)

        # Very light HTTP sniff: look at the first line of cleartext payload
        if parsed.protocol in ("TCP", "HTTP") and payload_bytes[:4] in (b"GET ", b"POST", b"HEAD", b"PUT "):
            first_line = payload_bytes.split(b"\r\n", 1)[0]
            parsed.http_info = _clean_payload(first_line, max_len=200)
            parsed.protocol = "HTTP"

    return parsed
