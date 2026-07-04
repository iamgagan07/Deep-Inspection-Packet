"""
detectors/ping_flood.py
--------------------------
Flags a source IP sending an abnormally high rate of ICMP echo-request
("ping") packets within a short window.
"""

from config import settings
from core.models import ParsedPacket, Alert
from utils.helpers import SlidingWindowCounter


class PingFloodDetector:
    def __init__(self):
        self._tracker = SlidingWindowCounter(settings.PING_FLOOD_WINDOW_SECONDS)
        self._already_alerted: set = set()

    def inspect(self, pkt: ParsedPacket):
        if pkt.protocol != "ICMP" or not pkt.src_ip:
            return None

        count = self._tracker.add(pkt.src_ip)

        if count >= settings.PING_FLOOD_COUNT_THRESHOLD:
            if pkt.src_ip in self._already_alerted:
                return None
            self._already_alerted.add(pkt.src_ip)
            return Alert(
                severity="HIGH",
                reason=(
                    f"Possible ping flood: {count} ICMP packets from this host "
                    f"within {settings.PING_FLOOD_WINDOW_SECONDS}s"
                ),
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                rule_id="PING_FLOOD",
            )
        else:
            self._already_alerted.discard(pkt.src_ip)
        return None
