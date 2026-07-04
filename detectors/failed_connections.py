"""
detectors/failed_connections.py
---------------------------------
Flags a source IP responsible for an unusually high number of TCP RST
(reset) packets in a short window -- often indicative of repeated failed
login/connection attempts, brute-force activity, or a scanner probing
closed ports.
"""

from config import settings
from core.models import ParsedPacket, Alert
from utils.helpers import SlidingWindowCounter


class FailedConnectionDetector:
    def __init__(self):
        self._tracker = SlidingWindowCounter(settings.FAILED_CONN_WINDOW_SECONDS)
        self._already_alerted: set = set()

    def inspect(self, pkt: ParsedPacket):
        if pkt.protocol != "TCP" or not pkt.src_ip or not pkt.tcp_flags:
            return None

        if "R" not in pkt.tcp_flags:
            return None

        count = self._tracker.add(pkt.src_ip)

        if count >= settings.FAILED_CONN_THRESHOLD:
            if pkt.src_ip in self._already_alerted:
                return None
            self._already_alerted.add(pkt.src_ip)
            return Alert(
                severity="MEDIUM",
                reason=(
                    f"Multiple failed connections: {count} TCP resets from this "
                    f"host within {settings.FAILED_CONN_WINDOW_SECONDS}s"
                ),
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                rule_id="FAILED_CONNECTIONS",
            )
        else:
            self._already_alerted.discard(pkt.src_ip)
        return None
