"""
core/models.py
--------------
Plain data structures shared across the capture, analysis, detection and
GUI layers. Using dataclasses keeps them lightweight, type-hinted, and easy
to serialize to JSON/CSV for logging.
"""

from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Optional


@dataclass
class ParsedPacket:
    """Normalized representation of a captured packet.

    Every layer of the app (analyzer, detectors, logger, GUI) works against
    this structure instead of raw Scapy objects, so Scapy stays isolated to
    the capture layer. If the capture backend ever changed (e.g. to pyshark
    or raw sockets), only core/packet_capture.py + packet_parser.py would
    need to change.
    """

    timestamp: str
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_mac: Optional[str] = None
    dst_mac: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: str = "OTHER"          # TCP / UDP / ICMP / ARP / DNS / HTTP / HTTPS
    length: int = 0
    tcp_flags: Optional[str] = None
    dns_query: Optional[str] = None
    http_info: Optional[str] = None
    payload_preview: str = ""        # truncated, printable-only preview
    raw_summary: str = ""            # scapy .summary() fallback string

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Alert:
    """A single security alert raised by the rule engine / detectors."""

    severity: str                    # LOW / MEDIUM / HIGH / CRITICAL
    reason: str
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    rule_id: Optional[str] = None
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat(timespec="seconds"))

    def to_dict(self) -> dict:
        return asdict(self)
