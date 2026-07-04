"""
analyzer/statistics.py
-------------------------
Maintains running session statistics for the dashboard: protocol counts,
top talkers, bandwidth usage, and normal-vs-suspicious packet counts.

Kept separate from the rule engine because "summarizing traffic" and
"detecting threats" are different responsibilities -- the dashboard should
keep working even if detection rules change.
"""

from collections import Counter
from dataclasses import dataclass, field
from typing import Dict


@dataclass
class SessionStats:
    total_packets: int = 0
    total_bytes: int = 0
    suspicious_packets: int = 0
    protocol_counts: Counter = field(default_factory=Counter)
    src_ip_counts: Counter = field(default_factory=Counter)
    dst_ip_counts: Counter = field(default_factory=Counter)

    @property
    def normal_packets(self) -> int:
        return max(self.total_packets - self.suspicious_packets, 0)

    def top_n(self, counter: Counter, n: int = 5):
        return counter.most_common(n)


class StatisticsAnalyzer:
    def __init__(self):
        self.stats = SessionStats()

    def record(self, pkt, is_suspicious: bool = False):
        self.stats.total_packets += 1
        self.stats.total_bytes += pkt.length
        self.stats.protocol_counts[pkt.protocol] += 1
        if pkt.src_ip:
            self.stats.src_ip_counts[pkt.src_ip] += 1
        if pkt.dst_ip:
            self.stats.dst_ip_counts[pkt.dst_ip] += 1
        if is_suspicious:
            self.stats.suspicious_packets += 1

    def snapshot(self) -> Dict:
        s = self.stats
        return {
            "total_packets": s.total_packets,
            "total_bytes": s.total_bytes,
            "suspicious_packets": s.suspicious_packets,
            "normal_packets": s.normal_packets,
            "protocol_counts": dict(s.protocol_counts),
            "top_src_ips": s.top_n(s.src_ip_counts),
            "top_dst_ips": s.top_n(s.dst_ip_counts),
        }

    def reset(self):
        self.stats = SessionStats()
