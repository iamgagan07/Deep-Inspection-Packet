"""
logger/session_logger.py
---------------------------
Handles persistence of the capture session: packet logs (JSON + CSV) and
alert logs (JSON), plus on-demand report export.

Writes are buffered in memory during capture and flushed on demand /
on stop, so a long capture session doesn't do a disk write per packet.
"""

import csv
import json
import logging
from pathlib import Path
from typing import List

from config import settings
from core.models import ParsedPacket, Alert

# Standard library logging for internal diagnostics (separate from the
# packet/alert data logs, which are structured JSON/CSV for reporting).
logging.basicConfig(
    filename=settings.REPORTS_DIR / "engine.log",
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
engine_logger = logging.getLogger("dpi_engine")


class SessionLogger:
    def __init__(self):
        self.packets: List[ParsedPacket] = []
        self.alerts: List[Alert] = []

    def log_packet(self, pkt: ParsedPacket):
        self.packets.append(pkt)

    def log_alert(self, alert: Alert):
        self.alerts.append(alert)
        engine_logger.warning(f"ALERT [{alert.severity}] {alert.rule_id}: {alert.reason} "
                               f"(src={alert.src_ip}, dst={alert.dst_ip})")

    # ------------------------------------------------------------------
    # Export
    # ------------------------------------------------------------------
    def export_json(self, path: Path = settings.LOG_JSON_FILE):
        with open(path, "w", encoding="utf-8") as f:
            json.dump([p.to_dict() for p in self.packets], f, indent=2)
        return path

    def export_csv(self, path: Path = settings.LOG_CSV_FILE):
        if not self.packets:
            return path
        fieldnames = list(self.packets[0].to_dict().keys())
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for p in self.packets:
                writer.writerow(p.to_dict())
        return path

    def export_alerts(self, path: Path = settings.ALERTS_FILE):
        with open(path, "w", encoding="utf-8") as f:
            json.dump([a.to_dict() for a in self.alerts], f, indent=2)
        return path

    def export_all(self):
        return {
            "json": str(self.export_json()),
            "csv": str(self.export_csv()),
            "alerts": str(self.export_alerts()),
        }

    def clear(self):
        self.packets.clear()
        self.alerts.clear()
