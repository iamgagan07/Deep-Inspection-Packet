# 🛡️ Deep Packet Inspection (DPI)

**Author:** Gagan Tiwari
**Language:** Python 3.9+
**Category:** Network Security / Cybersecurity Tooling

A real-time, rule-based Deep Packet Inspection tool with a modern dark-themed
desktop GUI. It captures live network traffic, parses it down to individual
protocol fields, inspects payloads for suspicious patterns, and raises alerts
for common attack behaviors — port scans, SYN floods, ping floods, blacklisted
IPs, and more — all through a modular, independently-testable rule engine.

> **Attribution / prior art:** While researching DPI implementations before
> building this, I came across [`perryvegehan/Packet_analyzer`](https://github.com/perryvegehan/Packet_analyzer),
> a C++ DPI engine that inspects PCAP files and extracts TLS SNI/HTTP host
> information using a multi-threaded pipeline. That project uses a different
> language, a different capture model (offline PCAP vs. live sniffing), and a
> different architecture — so no code from it is reused here — but reading it
> shaped my thinking on the header-parsing/payload-inspection split described
> below. This project is an independent implementation in Python built around
> Scapy and a live-capture GUI.

---

## 1. Project Overview

Traditional packet sniffers stop at the header: source IP, destination IP,
ports, protocol. **Deep Packet Inspection goes further** — it looks inside
the payload itself to understand *what* is being sent, not just *where it's
going*. That's what makes it possible to detect things a header-only tool
would miss: SQL injection attempts in an HTTP request body, plaintext
credentials in a cleartext protocol, or malware command-and-control markers.

This project implements:

* Live packet capture (Scapy, threaded, non-blocking GUI)
* Full protocol parsing (Ethernet, ARP, IP, TCP, UDP, ICMP, DNS, HTTP)
* Payload-level inspection with a safe, truncated preview
* A modular, JSON-configurable rule engine
* Seven detection rules (scans, floods, blacklists, keywords, ports)
* A live dashboard (protocol distribution, top talkers, bandwidth)
* Packet search/filtering and a colour-coded alert feed
* JSON + CSV session logging and one-click report export
* A mock IP reputation lookup (double-click any packet row)

---

## 2. Architecture

```
                       ┌─────────────────────┐
                       │        GUI           │  (gui/app.py)
                       │  Dashboard / Table /  │
                       │  Alerts / Search      │
                       └──────────┬───────────┘
                                  │ queue (thread-safe)
                       ┌──────────▼───────────┐
                       │   PacketCapture       │  (core/packet_capture.py)
                       │  Scapy sniff() thread │
                       └──────────┬───────────┘
                                  │ raw scapy packet
                       ┌──────────▼───────────┐
                       │   packet_parser       │  (core/packet_parser.py)
                       │  raw pkt → ParsedPacket│
                       └──────────┬───────────┘
                                  │ ParsedPacket
                 ┌────────────────┼────────────────┐
                 ▼                ▼                ▼
        ┌────────────────┐ ┌────────────┐ ┌────────────────┐
        │  RuleEngine     │ │ Statistics │ │ SessionLogger   │
        │ (rules/*)       │ │ Analyzer   │ │ (JSON/CSV/log)  │
        │ runs detectors  │ │ (dashboard)│ │                 │
        └────────┬────────┘ └────────────┘ └────────────────┘
                 │ Alert(s)
                 ▼
          Alert feed (GUI) + reports/alerts.json
```

**Why this split?** Each layer has exactly one job:

| Layer | Responsibility | Knows about Scapy? |
|---|---|---|
| `core/packet_capture.py` | run sniff() in a background thread | Yes |
| `core/packet_parser.py` | raw packet → normalized `ParsedPacket` | Yes |
| `detectors/*` | "is this ParsedPacket suspicious?" | No |
| `rules/rule_engine.py` | orchestrate detectors, respect on/off flags | No |
| `analyzer/statistics.py` | running counts for the dashboard | No |
| `logger/session_logger.py` | persistence (JSON/CSV) | No |
| `gui/app.py` | render state, wire up user actions | No (calls the above) |

Only two files import Scapy at all. Everything downstream works with plain
Python dataclasses (`ParsedPacket`, `Alert`), which is what makes the
detectors unit-testable without root privileges or a live NIC (see `tests/`).

---

## 3. How DPI Differs From Basic Packet Analysis

| | Packet Analysis (headers only) | Deep Packet Inspection |
|---|---|---|
| Looks at | IP/TCP/UDP headers | Headers **and** payload |
| Can detect | Which hosts are talking, on what ports | *What* they're saying — SQLi strings, plaintext creds, malware markers |
| Example | "10.0.0.5 sent 200 packets to port 80" | "10.0.0.5 sent an HTTP request containing `UNION SELECT`" |
| This project | `packet_parser.py` populates header fields | `detectors/static_checks.py` (`KeywordDetector`) reads `payload_preview` |

---

## 4. Detection Logic (Rule Engine)

Rules are declared in `rules/rules.json` (id, description, severity,
enabled/disabled) and implemented as small, independent detector classes in
`detectors/`. `RuleEngine.inspect(packet)` runs every *enabled* detector and
collects whichever alerts fire — adding a new rule means writing one
detector class and registering it, nothing else in the app changes.

| Rule ID | Trigger | Severity |
|---|---|---|
| `PORT_SCAN` | ≥15 distinct dest. ports from one src IP in 5s | HIGH |
| `SYN_FLOOD` | ≥40 bare SYN packets from one src IP in 5s | CRITICAL |
| `PING_FLOOD` | ≥30 ICMP echo-requests from one src IP in 5s | HIGH |
| `FAILED_CONNECTIONS` | ≥8 TCP RSTs from one src IP in 10s | MEDIUM |
| `SUSPICIOUS_PORT` | Traffic on a known-risky port (23, 4444, 31337, ...) | MEDIUM |
| `BLACKLISTED_IP` | Src/Dst IP matches `rules/blacklist.json` | CRITICAL |
| `SUSPICIOUS_KEYWORD` | Payload matches a heuristic pattern (SQLi, XSS, cleartext creds) | HIGH |

Time-window rules (scan/flood/failed-conn detectors) use a shared
`SlidingWindowCounter` / `SlidingWindowUniqueSet` utility (`utils/helpers.py`)
so the "has X happened N times in T seconds" bookkeeping is written once,
not duplicated per detector.

All thresholds live in `config/settings.py` — tune them for your network
without touching detection code.

---

## 5. Folder Structure

```
DeepPacketInspection/
├── main.py                     # entry point
├── requirements.txt
├── README.md
│
├── config/
│   └── settings.py              # thresholds, ports, theme, paths
│
├── core/
│   ├── models.py                 # ParsedPacket, Alert dataclasses
│   ├── packet_capture.py         # threaded Scapy sniff() wrapper
│   └── packet_parser.py          # raw packet → ParsedPacket
│
├── detectors/
│   ├── port_scan.py
│   ├── syn_flood.py
│   ├── ping_flood.py
│   ├── failed_connections.py
│   └── static_checks.py          # suspicious port / blacklist / keyword / reputation
│
├── rules/
│   ├── rule_engine.py             # orchestrates all detectors
│   ├── rules.json                 # declarative rule metadata (enable/disable)
│   └── blacklist.json             # sample blacklisted IPs
│
├── analyzer/
│   └── statistics.py              # dashboard counters
│
├── logger/
│   └── session_logger.py          # JSON/CSV logging + export
│
├── gui/
│   └── app.py                     # Tkinter dashboard / table / alerts
│
├── utils/
│   └── helpers.py                 # SlidingWindowCounter / UniqueSet
│
├── reports/                       # generated at runtime (logs, exports)
├── assets/                        # screenshots go here
└── tests/
    └── test_rule_engine.py        # offline unit tests for detectors
```

---

## 6. Installation

```bash
git clone <your-fork-url>
cd DeepPacketInspection
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

**Npcap (Windows only):** Scapy needs [Npcap](https://npcap.com/) installed
for live capture. Linux/macOS use the OS's native packet capture (libpcap),
usually already present.

---

## 7. Usage

```bash
# Windows: run terminal as Administrator
# Linux/macOS: use sudo (raw sockets require elevated privileges)
sudo python3 main.py
```

1. Pick a network interface from the dropdown.
2. (Optional) enter a BPF filter, e.g. `tcp or icmp`.
3. Click **▶ Start** to begin live capture.
4. Watch the **Live Packets** tab populate; suspicious rows highlight in red.
5. Check the **Alerts** tab for triggered rules, colour-coded by severity.
6. Use **Search** / **Protocol** filter to narrow the packet table.
7. Double-click any packet row for a mock IP reputation check.
8. Click **⬇ Export Report** to write `reports/session_log.json`,
   `reports/session_log.csv`, and `reports/alerts.json`.

### Running the tests (no root/NIC required)

```bash
python3 -m unittest discover -s tests -v
```

---

## 8. Screenshots

*(Replace these placeholders with real screenshots after running the app.)*

```
assets/screenshot_dashboard.png   — dashboard + live packet table
assets/screenshot_alerts.png      — alert feed, colour-coded by severity
assets/screenshot_reputation.png  — IP reputation popup
```

---

## 9. Future Scope

* Replace the mock IP reputation checker with a real threat-intel API
  (AbuseIPDB / VirusTotal), with local caching to respect rate limits.
* Add TLS SNI extraction (inspect the ClientHello for the requested hostname
  even though the rest of the session is encrypted) — this is the one idea
  directly inspired by the C++ reference project mentioned above.
* Persist a rolling baseline of "normal" traffic per host and flag
  statistical deviations (a lightweight anomaly-detection layer) instead of
  purely static thresholds.
* Add a live bandwidth-over-time chart (matplotlib/Tkinter canvas).
* Package as a signed, standalone executable (PyInstaller) for non-technical
  users.
* Add PCAP file import/export for offline analysis of previously captured
  traffic.

---

## 10. Interview Questions & Answers

**Q1. Why did you separate packet capture, parsing, and detection into
different modules instead of one script?**
Single-responsibility: capture only knows how to get packets off the wire;
parsing only knows how to turn a raw packet into normalized fields;
detection only knows how to evaluate those fields against rules. This means
detectors can be unit-tested without a live NIC or root access (see
`tests/test_rule_engine.py`), and the capture backend could be swapped
(e.g., to `pyshark`) without touching detection logic at all.

**Q2. How does DPI differ from ordinary packet sniffing?**
Ordinary sniffing stops at the header (IPs, ports, protocol). DPI also
inspects the payload — this project's `KeywordDetector` scans payload text
for SQL-injection/XSS/credential-leak patterns that a header-only tool would
never see.

**Q3. How does your rule engine avoid being hardcoded?**
Rule enable/disable state and metadata live in `rules/rules.json`, not in
Python code. `RuleEngine` reads that file at startup (and can `reload_rules()`
at runtime) and only instantiates detectors whose rule is enabled. Adding a
new detection capability means writing one detector class and registering it
in `RuleEngine._build_detectors()` — no other file changes.

**Q4. How do you detect a port scan without false-positiving on a normal
web browsing session?**
By counting *distinct destination ports* touched by a single source IP
within a short sliding window (`SlidingWindowUniqueSet`), not raw packet
volume. A browser loading one page from one server touches very few distinct
ports; an nmap-style scan touches dozens in seconds.

**Q5. Why differentiate a SYN packet ("S") from a completed handshake
("SA")?**
Because `SynFloodDetector` specifically counts *bare* SYNs — pkt.tcp_flags
== "S" — since a SYN flood/scan never completes the handshake. Counting all
TCP flags would conflate normal traffic (which always includes healthy
SYN→SYN-ACK→ACK sequences) with malicious half-open connection floods.

**Q6. Why keep GUI code free of any detection logic?**
Testability and separation of concerns: `gui/app.py` never decides what's
suspicious — it just calls `rule_engine.inspect(pkt)` and renders whatever
comes back. This means the detection engine can be reused headless (e.g., in
a CLI tool or a background service) with zero changes.

**Q7. What are the performance considerations for real-time capture?**
Capture runs on its own thread so the Tkinter mainloop never blocks; parsed
packets are pushed through a `queue.Queue` and drained in controlled batches
(`_poll_queues`) rather than doing a GUI update per packet, which would
overwhelm the render loop under high traffic. Sliding-window trackers use
`deque` so eviction of old events is O(1) amortized rather than rescanning
the whole history.

**Q8. What are the current limitations?**
Detection thresholds are static, not adaptive to network baseline; the IP
reputation check is a local mock, not a live feed; and encrypted (HTTPS)
payloads can't be keyword-inspected — only metadata like SNI (future scope)
would be visible without a TLS-terminating proxy.

---

## 11. Resume-Ready Description

> **Deep Packet Inspection (DPI) Tool — Python, Scapy, Tkinter**
> Built a real-time network security tool that captures live traffic,
> performs deep packet inspection on payloads, and applies a modular,
> JSON-configurable rule engine to detect port scans, SYN/ping floods, and
> suspicious payload patterns. Designed a layered architecture (capture →
> parse → detect → log/visualize) enabling detectors to be unit-tested
> independently of live network access. Implemented a dark-themed dashboard
> with live filtering, colour-coded alerting, and JSON/CSV report export.

---

## 12. Final Checklist

- [x] Live packet capture with interface selection, Start/Stop
- [x] Header-level analysis (IP, MAC, ports, protocol, length, timestamp, TCP flags)
- [x] DNS / HTTP / ICMP / ARP parsing
- [x] Payload-level inspection with safe preview
- [x] Rule-based detection engine, rules stored in JSON, easy to modify
- [x] Port scan / SYN flood / ping flood / failed-connection detectors
- [x] Suspicious port + blacklisted IP + suspicious keyword detectors
- [x] Alerts with severity, time, source/destination IP, reason
- [x] JSON + CSV logging with report export
- [x] Statistics dashboard (protocol distribution, top talkers, bandwidth, suspicious vs normal)
- [x] Professional dark-themed GUI (dashboard, table, search, filters, alerts tab)
- [x] Mock IP reputation lookup
- [x] Modular folder structure, docstrings, type hints, exception handling
- [x] Offline unit tests for detection logic
- [x] README with architecture, interview Q&A, resume description, future scope

---

## License

This project is released under the MIT License — see `LICENSE` for details.
The conceptual reference project (`perryvegehan/Packet_analyzer`) is a
separate codebase under its own license; no code from it is included here.
