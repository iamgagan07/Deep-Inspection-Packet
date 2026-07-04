"""
detectors/syn_flood.py
------------------------
Flags a source IP sending an abnormally high rate of bare TCP SYN packets
(no ACK) within a short window -- the hallmark of a SYN-flood DoS attempt
or an aggressive SYN scan.
"""

from config import settings
from core.models import ParsedPacket, Alert
from utils.helpers import SlidingWindowCounter


class SynFloodDetector:
    def __init__(self):
        self._tracker = SlidingWindowCounter(settings.SYN_FLOOD_WINDOW_SECONDS)
        self._already_alerted: set = set()

    def inspect(self, pkt: ParsedPacket):
        if pkt.protocol != "TCP" or not pkt.src_ip or not pkt.tcp_flags:
            return None

        # "S" == SYN set, ACK not set (a completed handshake shows "SA"/"A")
        if pkt.tcp_flags != "S":
            return None

        count = self._tracker.add(pkt.src_ip)

        if count >= settings.SYN_FLOOD_COUNT_THRESHOLD:
            if pkt.src_ip in self._already_alerted:
                return None
            self._already_alerted.add(pkt.src_ip)
            return Alert(
                severity="CRITICAL",
                reason=(
                    f"Possible SYN flood: {count} SYN packets from this host "
                    f"within {settings.SYN_FLOOD_WINDOW_SECONDS}s"
                ),
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                rule_id="SYN_FLOOD",
            )
        else:
            self._already_alerted.discard(pkt.src_ip)
        return None
