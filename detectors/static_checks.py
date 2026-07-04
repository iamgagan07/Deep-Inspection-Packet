"""
detectors/static_checks.py
-----------------------------
Stateless, per-packet detectors: these don't need a time window because
they can decide "suspicious or not" by looking at a single packet.

Includes:
    * SuspiciousPortDetector  -- destination port is on a risky-port list
    * BlacklistDetector       -- source/destination IP is on a blacklist
    * KeywordDetector         -- payload contains a suspicious keyword
    * IPReputationChecker     -- mock reputation scoring (see docstring)
"""

import json
from pathlib import Path

from config import settings
from core.models import ParsedPacket, Alert


class SuspiciousPortDetector:
    def inspect(self, pkt: ParsedPacket):
        for port in (pkt.src_port, pkt.dst_port):
            if port in settings.SUSPICIOUS_PORTS:
                return Alert(
                    severity="MEDIUM",
                    reason=f"Traffic on suspicious port {port} (commonly abused/backdoor port)",
                    src_ip=pkt.src_ip,
                    dst_ip=pkt.dst_ip,
                    rule_id="SUSPICIOUS_PORT",
                )
        return None


class BlacklistDetector:
    """Loads a simple JSON blacklist of known-bad IPs.

    In a production DPI system this list would be fed by a threat-intel
    feed; here it's a local JSON file so the project is fully offline and
    demonstrable without external dependencies.
    """

    def __init__(self, blacklist_path: Path = settings.BLACKLIST_FILE):
        self.blacklist_path = blacklist_path
        self._blacklist = self._load()

    def _load(self) -> set:
        try:
            with open(self.blacklist_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                return set(data.get("blacklisted_ips", []))
        except (FileNotFoundError, json.JSONDecodeError):
            return set()

    def reload(self):
        self._blacklist = self._load()

    def inspect(self, pkt: ParsedPacket):
        for ip in (pkt.src_ip, pkt.dst_ip):
            if ip and ip in self._blacklist:
                return Alert(
                    severity="CRITICAL",
                    reason=f"Traffic involving blacklisted IP {ip}",
                    src_ip=pkt.src_ip,
                    dst_ip=pkt.dst_ip,
                    rule_id="BLACKLISTED_IP",
                )
        return None


class KeywordDetector:
    def __init__(self, keywords=None):
        self.keywords = [k.lower() for k in (keywords or settings.SUSPICIOUS_KEYWORDS)]

    def inspect(self, pkt: ParsedPacket):
        haystack = f"{pkt.payload_preview} {pkt.http_info or ''}".lower()
        if not haystack.strip():
            return None
        for kw in self.keywords:
            if kw in haystack:
                return Alert(
                    severity="HIGH",
                    reason=f"Payload matched suspicious pattern: '{kw}'",
                    src_ip=pkt.src_ip,
                    dst_ip=pkt.dst_ip,
                    rule_id="SUSPICIOUS_KEYWORD",
                )
        return None


class IPReputationChecker:
    """Mock IP reputation lookup.

    A real implementation would call a threat-intel API (AbuseIPDB,
    VirusTotal, etc.). To keep this project fully offline/runnable without
    API keys, reputation is derived deterministically from the blacklist
    plus a simple heuristic (private vs public IP), and clearly labeled as
    a mock so it's never mistaken for a real feed during an interview.
    """

    def __init__(self, blacklist_detector: BlacklistDetector):
        self._blacklist_detector = blacklist_detector

    def score(self, ip: str) -> dict:
        if not ip:
            return {"ip": ip, "reputation": "UNKNOWN", "score": 0}
        is_blacklisted = ip in self._blacklist_detector._blacklist
        is_private = (
            ip.startswith("10.") or ip.startswith("192.168.")
            or ip.startswith("127.") or ip.startswith("172.")
        )
        if is_blacklisted:
            return {"ip": ip, "reputation": "MALICIOUS", "score": 95}
        if is_private:
            return {"ip": ip, "reputation": "TRUSTED (private)", "score": 5}
        return {"ip": ip, "reputation": "NEUTRAL (mock)", "score": 20}
