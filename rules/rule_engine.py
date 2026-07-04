"""
rules/rule_engine.py
-----------------------
The RuleEngine is the single entry point the rest of the app calls to run
Deep Packet Inspection on a parsed packet. It:

    1. Loads rule metadata (enabled/disabled, severity) from rules.json,
       so rules can be toggled without touching Python code.
    2. Runs every *enabled* detector against the packet.
    3. Collects any Alerts raised and returns them.

This is intentionally a simple "list of detectors" engine rather than a
full forward-chaining rule interpreter -- appropriate for a project this
size, while still being modular: adding a new detection rule means adding
one detector class and one line to `_build_detectors()`, nothing else
changes.
"""

import json
from typing import List

from config import settings
from core.models import ParsedPacket, Alert
from detectors.port_scan import PortScanDetector
from detectors.syn_flood import SynFloodDetector
from detectors.ping_flood import PingFloodDetector
from detectors.failed_connections import FailedConnectionDetector
from detectors.static_checks import SuspiciousPortDetector, BlacklistDetector, KeywordDetector


class RuleEngine:
    def __init__(self, rules_path=settings.RULES_FILE):
        self.rules_path = rules_path
        self._rule_status = self._load_rule_status()
        self._blacklist_detector = BlacklistDetector()
        self._detectors = self._build_detectors()

    def _load_rule_status(self) -> dict:
        try:
            with open(self.rules_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return {rule["id"]: rule.get("enabled", True) for rule in data.get("rules", [])}
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    def _build_detectors(self) -> List:
        registry = [
            ("PORT_SCAN", PortScanDetector()),
            ("SYN_FLOOD", SynFloodDetector()),
            ("PING_FLOOD", PingFloodDetector()),
            ("FAILED_CONNECTIONS", FailedConnectionDetector()),
            ("SUSPICIOUS_PORT", SuspiciousPortDetector()),
            ("BLACKLISTED_IP", self._blacklist_detector),
            ("SUSPICIOUS_KEYWORD", KeywordDetector()),
        ]
        # keep only detectors whose rule is enabled (default: enabled if not listed)
        return [d for rule_id, d in registry if self._rule_status.get(rule_id, True)]

    @property
    def blacklist_detector(self) -> BlacklistDetector:
        return self._blacklist_detector

    def inspect(self, pkt: ParsedPacket) -> List[Alert]:
        """Run every enabled detector against the packet, return all alerts raised."""
        alerts = []
        for detector in self._detectors:
            try:
                alert = detector.inspect(pkt)
            except Exception:
                alert = None
            if alert:
                alerts.append(alert)
        return alerts

    def reload_rules(self):
        """Hot-reload rule enable/disable flags and blacklist from disk."""
        self._rule_status = self._load_rule_status()
        self._blacklist_detector.reload()
        self._detectors = self._build_detectors()
