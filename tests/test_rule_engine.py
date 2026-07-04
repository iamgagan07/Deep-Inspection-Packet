"""
tests/test_rule_engine.py
----------------------------
Lightweight unit tests that exercise the detection logic without needing
root privileges or a live network interface -- ParsedPacket objects are
constructed directly, bypassing Scapy/capture entirely.

Run with:
    python -m unittest discover -s tests
"""

import unittest
from datetime import datetime

from core.models import ParsedPacket
from detectors.port_scan import PortScanDetector
from detectors.syn_flood import SynFloodDetector
from detectors.static_checks import SuspiciousPortDetector, KeywordDetector, BlacklistDetector


def make_packet(**overrides) -> ParsedPacket:
    defaults = dict(
        timestamp=datetime.now().isoformat(),
        src_ip="10.0.0.5",
        dst_ip="10.0.0.1",
        protocol="TCP",
        length=64,
    )
    defaults.update(overrides)
    return ParsedPacket(**defaults)


class TestPortScanDetector(unittest.TestCase):
    def test_raises_alert_after_threshold(self):
        detector = PortScanDetector()
        alert = None
        for port in range(1, 30):
            pkt = make_packet(dst_port=port, src_port=5000)
            alert = detector.inspect(pkt) or alert
        self.assertIsNotNone(alert)
        self.assertEqual(alert.rule_id, "PORT_SCAN")

    def test_no_alert_below_threshold(self):
        detector = PortScanDetector()
        alert = None
        for port in range(1, 5):
            pkt = make_packet(dst_port=port, src_port=5000)
            alert = detector.inspect(pkt) or alert
        self.assertIsNone(alert)


class TestSynFloodDetector(unittest.TestCase):
    def test_raises_alert_on_syn_burst(self):
        detector = SynFloodDetector()
        alert = None
        for _ in range(50):
            pkt = make_packet(tcp_flags="S", dst_port=80, src_port=1234)
            alert = detector.inspect(pkt) or alert
        self.assertIsNotNone(alert)
        self.assertEqual(alert.rule_id, "SYN_FLOOD")

    def test_ignores_completed_handshake(self):
        detector = SynFloodDetector()
        alert = None
        for _ in range(50):
            pkt = make_packet(tcp_flags="SA", dst_port=80, src_port=1234)
            alert = detector.inspect(pkt) or alert
        self.assertIsNone(alert)


class TestSuspiciousPortDetector(unittest.TestCase):
    def test_flags_known_backdoor_port(self):
        detector = SuspiciousPortDetector()
        pkt = make_packet(dst_port=4444, src_port=5000)
        alert = detector.inspect(pkt)
        self.assertIsNotNone(alert)
        self.assertEqual(alert.rule_id, "SUSPICIOUS_PORT")

    def test_ignores_normal_port(self):
        detector = SuspiciousPortDetector()
        pkt = make_packet(dst_port=443, src_port=5000)
        self.assertIsNone(detector.inspect(pkt))


class TestKeywordDetector(unittest.TestCase):
    def test_flags_sql_injection_pattern(self):
        detector = KeywordDetector()
        pkt = make_packet(payload_preview="id=1 UNION SELECT username, password FROM users")
        alert = detector.inspect(pkt)
        self.assertIsNotNone(alert)

    def test_ignores_benign_payload(self):
        detector = KeywordDetector()
        pkt = make_packet(payload_preview="hello world, this is a normal chat message")
        self.assertIsNone(detector.inspect(pkt))


class TestBlacklistDetector(unittest.TestCase):
    def test_flags_blacklisted_ip(self):
        detector = BlacklistDetector()
        detector._blacklist = {"203.0.113.66"}
        pkt = make_packet(src_ip="203.0.113.66")
        alert = detector.inspect(pkt)
        self.assertIsNotNone(alert)
        self.assertEqual(alert.severity, "CRITICAL")


if __name__ == "__main__":
    unittest.main()
