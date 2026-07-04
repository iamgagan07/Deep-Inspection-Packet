"""
config/settings.py
-------------------
Central configuration for the Deep Packet Inspection engine.

Keeping tunables here (instead of scattered through the codebase) means the
detection engine can be re-tuned for a different network environment without
touching any core logic. This mirrors how production security tools separate
"policy" (rules/thresholds) from "mechanism" (detection code).
"""

from pathlib import Path

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent.parent
REPORTS_DIR = BASE_DIR / "reports"
RULES_FILE = BASE_DIR / "rules" / "rules.json"
BLACKLIST_FILE = BASE_DIR / "rules" / "blacklist.json"
LOG_JSON_FILE = REPORTS_DIR / "session_log.json"
LOG_CSV_FILE = REPORTS_DIR / "session_log.csv"
ALERTS_FILE = REPORTS_DIR / "alerts.json"

REPORTS_DIR.mkdir(exist_ok=True)

# ---------------------------------------------------------------------------
# Capture defaults
# ---------------------------------------------------------------------------
DEFAULT_BPF_FILTER = ""          # e.g. "tcp or udp or icmp"
PACKET_BUFFER_SIZE = 5000        # max packets kept in memory for the GUI table
SNIFF_TIMEOUT = 1                # seconds; lets the sniff loop check stop flag

# ---------------------------------------------------------------------------
# Detection thresholds (tunable without touching detector code)
# ---------------------------------------------------------------------------
PORT_SCAN_WINDOW_SECONDS = 5
PORT_SCAN_UNIQUE_PORT_THRESHOLD = 15     # distinct dest ports from one src IP

SYN_FLOOD_WINDOW_SECONDS = 5
SYN_FLOOD_COUNT_THRESHOLD = 40           # SYN packets from one src IP

PING_FLOOD_WINDOW_SECONDS = 5
PING_FLOOD_COUNT_THRESHOLD = 30          # ICMP echo requests from one src IP

FAILED_CONN_WINDOW_SECONDS = 10
FAILED_CONN_THRESHOLD = 8                # RST/no-SYNACK responses from one src IP

# Ports commonly abused / considered risky if seen unexpectedly
SUSPICIOUS_PORTS = {23, 2323, 4444, 31337, 6667, 1080, 3389}

# Payload keywords that may indicate exploitation attempts, credential leaks,
# or common malware C2 markers. Intentionally generic / educational -- this
# is a rule-based *heuristic*, not a signature database.
SUSPICIOUS_KEYWORDS = [
    "select * from", "union select", "drop table",       # SQLi patterns
    "<script>", "javascript:",                             # XSS patterns
    "/etc/passwd", "cmd.exe", "powershell -enc",           # command injection
    "password=", "passwd=", "token=",                      # cred leakage in cleartext
]

# ---------------------------------------------------------------------------
# GUI theme (dark, professional)
# ---------------------------------------------------------------------------
THEME = {
    "bg": "#0f1117",
    "panel_bg": "#161a23",
    "accent": "#3ba7ff",
    "accent_dim": "#1c3a52",
    "text": "#e6e9ef",
    "text_dim": "#8891a5",
    "success": "#33c17b",
    "warning": "#f2b705",
    "danger": "#ff4d5e",
    "border": "#232838",
    "font_family": "Segoe UI",
}

SEVERITY_COLORS = {
    "LOW": THEME["text_dim"],
    "MEDIUM": THEME["warning"],
    "HIGH": THEME["danger"],
    "CRITICAL": "#ff1f4d",
}
