"""
detectors/port_scan.py
------------------------
Flags a source IP as port-scanning if it contacts an unusually high number
of distinct destination ports within a short time window. This is the
classic signature of tools like nmap's TCP connect/SYN scans.
"""

from config import settings
from core.models import ParsedPacket, Alert
from utils.helpers import SlidingWindowUniqueSet


class PortScanDetector:
    def __init__(self):
        self._tracker = SlidingWindowUniqueSet(settings.PORT_SCAN_WINDOW_SECONDS)
        self._already_alerted: set = set()

    def inspect(self, pkt: ParsedPacket):
        if pkt.protocol != "TCP" or not pkt.src_ip or pkt.dst_port is None:
            return None

        unique_ports = self._tracker.add(pkt.src_ip, pkt.dst_port)

        if unique_ports >= settings.PORT_SCAN_UNIQUE_PORT_THRESHOLD:
            # avoid spamming duplicate alerts for the same offender every packet
            if pkt.src_ip in self._already_alerted:
                return None
            self._already_alerted.add(pkt.src_ip)
            return Alert(
                severity="HIGH",
                reason=(
                    f"Possible port scan: {unique_ports} distinct destination "
                    f"ports contacted within {settings.PORT_SCAN_WINDOW_SECONDS}s"
                ),
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                rule_id="PORT_SCAN",
            )
        else:
            self._already_alerted.discard(pkt.src_ip)
        return None
