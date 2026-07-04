"""
gui/app.py
-----------
Tkinter GUI for the Deep Packet Inspection engine.

Layout:
    * Top bar   -- interface selector, BPF filter box, Start/Stop, Export
    * Left      -- dashboard stat cards + protocol breakdown
    * Center    -- tabbed view: Live Packets (table + search/filter) / Alerts
    * Status bar-- running state, packet count, last error

The GUI only ever talks to PacketCapture, RuleEngine, StatisticsAnalyzer and
SessionLogger through their public methods -- it holds no detection or
parsing logic itself, keeping the "view" layer thin and testable-by-hand.
"""

import queue
import tkinter as tk
from tkinter import ttk, messagebox

from config import settings
from core.packet_capture import PacketCapture
from core.models import ParsedPacket
from rules.rule_engine import RuleEngine
from analyzer.statistics import StatisticsAnalyzer
from logger.session_logger import SessionLogger
from detectors.static_checks import IPReputationChecker

THEME = settings.THEME
SEVERITY_COLORS = settings.SEVERITY_COLORS


class DPIApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Deep Packet Inspection — by Gagan Tiwari")
        self.geometry("1280x780")
        self.configure(bg=THEME["bg"])
        self.minsize(1100, 650)

        # Engine components
        self.rule_engine = RuleEngine()
        self.stats = StatisticsAnalyzer()
        self.logger = SessionLogger()
        self.reputation = IPReputationChecker(self.rule_engine.blacklist_detector)
        self.capture = PacketCapture(on_packet=self._enqueue_packet, on_error=self._enqueue_error)

        # Thread-safe queue: capture thread -> GUI thread
        self._packet_queue: "queue.Queue" = queue.Queue()
        self._error_queue: "queue.Queue" = queue.Queue()
        self._all_rows = []          # full packet history for search/filter
        self._is_capturing = False

        self._build_style()
        self._build_layout()
        self._poll_queues()

    # ------------------------------------------------------------------
    # Styling
    # ------------------------------------------------------------------
    def _build_style(self):
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure("TFrame", background=THEME["bg"])
        style.configure("Panel.TFrame", background=THEME["panel_bg"])
        style.configure("TLabel", background=THEME["bg"], foreground=THEME["text"],
                         font=(THEME["font_family"], 10))
        style.configure("Panel.TLabel", background=THEME["panel_bg"], foreground=THEME["text"])
        style.configure("Card.TLabel", background=THEME["panel_bg"], foreground=THEME["text_dim"],
                         font=(THEME["font_family"], 9))
        style.configure("CardValue.TLabel", background=THEME["panel_bg"], foreground=THEME["accent"],
                         font=(THEME["font_family"], 20, "bold"))
        style.configure("Header.TLabel", background=THEME["bg"], foreground=THEME["text"],
                         font=(THEME["font_family"], 14, "bold"))
        style.configure("TButton", background=THEME["accent_dim"], foreground=THEME["text"],
                         font=(THEME["font_family"], 10, "bold"), padding=6)
        style.map("TButton", background=[("active", THEME["accent"])])
        style.configure("TEntry", fieldbackground=THEME["panel_bg"], foreground=THEME["text"])
        style.configure("Treeview", background=THEME["panel_bg"], fieldbackground=THEME["panel_bg"],
                         foreground=THEME["text"], rowheight=24, bordercolor=THEME["border"])
        style.configure("Treeview.Heading", background=THEME["border"], foreground=THEME["text"],
                         font=(THEME["font_family"], 9, "bold"))
        style.map("Treeview", background=[("selected", THEME["accent_dim"])])
        style.configure("TNotebook", background=THEME["bg"], borderwidth=0)
        style.configure("TNotebook.Tab", background=THEME["panel_bg"], foreground=THEME["text"], padding=(14, 6))
        style.map("TNotebook.Tab", background=[("selected", THEME["accent_dim"])])
        style.configure("TCombobox", fieldbackground=THEME["panel_bg"], foreground=THEME["text"])

    # ------------------------------------------------------------------
    # Layout
    # ------------------------------------------------------------------
    def _build_layout(self):
        self._build_topbar()

        body = ttk.Frame(self)
        body.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        left = ttk.Frame(body, width=250)
        left.pack(side="left", fill="y", padx=(0, 10))
        left.pack_propagate(False)
        self._build_dashboard(left)

        right = ttk.Frame(body)
        right.pack(side="left", fill="both", expand=True)
        self._build_tabs(right)

        self._build_statusbar()

    def _build_topbar(self):
        bar = ttk.Frame(self)
        bar.pack(fill="x", padx=10, pady=10)

        ttk.Label(bar, text="Deep Packet Inspection", style="Header.TLabel").pack(side="left")

        controls = ttk.Frame(bar)
        controls.pack(side="right")

        ttk.Label(controls, text="Interface:").pack(side="left", padx=(0, 4))
        self.iface_var = tk.StringVar()
        interfaces = PacketCapture.list_interfaces() or ["default"]
        self.iface_combo = ttk.Combobox(controls, textvariable=self.iface_var, values=interfaces,
                                         width=22, state="readonly")
        self.iface_combo.current(0)
        self.iface_combo.pack(side="left", padx=(0, 10))

        ttk.Label(controls, text="Filter:").pack(side="left", padx=(0, 4))
        self.bpf_var = tk.StringVar(value=settings.DEFAULT_BPF_FILTER)
        ttk.Entry(controls, textvariable=self.bpf_var, width=18).pack(side="left", padx=(0, 10))

        self.start_btn = ttk.Button(controls, text="▶ Start", command=self._start_capture)
        self.start_btn.pack(side="left", padx=4)
        self.stop_btn = ttk.Button(controls, text="■ Stop", command=self._stop_capture, state="disabled")
        self.stop_btn.pack(side="left", padx=4)
        ttk.Button(controls, text="⬇ Export Report", command=self._export_reports).pack(side="left", padx=4)

    def _build_dashboard(self, parent):
        ttk.Label(parent, text="Session Overview", style="Header.TLabel").pack(anchor="w", pady=(0, 8))

        self.card_vars = {}
        cards = [
            ("total_packets", "Total Packets"),
            ("suspicious_packets", "Suspicious Packets"),
            ("normal_packets", "Normal Packets"),
            ("total_bytes", "Bandwidth (bytes)"),
        ]
        for key, label in cards:
            card = ttk.Frame(parent, style="Panel.TFrame")
            card.pack(fill="x", pady=4)
            ttk.Label(card, text=label, style="Card.TLabel").pack(anchor="w", padx=10, pady=(8, 0))
            var = tk.StringVar(value="0")
            ttk.Label(card, textvariable=var, style="CardValue.TLabel").pack(anchor="w", padx=10, pady=(0, 8))
            self.card_vars[key] = var

        ttk.Label(parent, text="Protocol Distribution", style="Header.TLabel").pack(anchor="w", pady=(16, 8))
        proto_panel = ttk.Frame(parent, style="Panel.TFrame")
        proto_panel.pack(fill="both", expand=True)
        self.protocol_list = tk.Listbox(proto_panel, bg=THEME["panel_bg"], fg=THEME["text"],
                                         bd=0, highlightthickness=0, font=(THEME["font_family"], 10))
        self.protocol_list.pack(fill="both", expand=True, padx=8, pady=8)

    def _build_tabs(self, parent):
        notebook = ttk.Notebook(parent)
        notebook.pack(fill="both", expand=True)

        packets_tab = ttk.Frame(notebook)
        alerts_tab = ttk.Frame(notebook)
        notebook.add(packets_tab, text="Live Packets")
        notebook.add(alerts_tab, text="Alerts")

        self._build_packets_tab(packets_tab)
        self._build_alerts_tab(alerts_tab)

    def _build_packets_tab(self, parent):
        toolbar = ttk.Frame(parent)
        toolbar.pack(fill="x", pady=(8, 4))

        ttk.Label(toolbar, text="Search:").pack(side="left", padx=(4, 4))
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self._apply_filter())
        ttk.Entry(toolbar, textvariable=self.search_var, width=30).pack(side="left", padx=(0, 12))

        ttk.Label(toolbar, text="Protocol:").pack(side="left", padx=(0, 4))
        self.proto_filter_var = tk.StringVar(value="ALL")
        proto_filter = ttk.Combobox(toolbar, textvariable=self.proto_filter_var, state="readonly", width=12,
                                     values=["ALL", "TCP", "UDP", "ICMP", "ARP", "DNS", "HTTP", "HTTPS"])
        proto_filter.pack(side="left")
        proto_filter.bind("<<ComboboxSelected>>", lambda *_: self._apply_filter())

        columns = ("time", "src_ip", "dst_ip", "protocol", "src_port", "dst_port", "length", "flags", "info")
        self.packet_tree = ttk.Treeview(parent, columns=columns, show="headings", height=20)
        headers = {
            "time": "Time", "src_ip": "Source IP", "dst_ip": "Destination IP", "protocol": "Protocol",
            "src_port": "Src Port", "dst_port": "Dst Port", "length": "Length", "flags": "Flags", "info": "Info",
        }
        widths = {"time": 110, "src_ip": 130, "dst_ip": 130, "protocol": 70, "src_port": 70,
                  "dst_port": 70, "length": 70, "flags": 60, "info": 260}
        for col in columns:
            self.packet_tree.heading(col, text=headers[col])
            self.packet_tree.column(col, width=widths[col], anchor="w")
        self.packet_tree.pack(fill="both", expand=True, padx=4, pady=4)
        self.packet_tree.bind("<Double-1>", self._show_ip_reputation)

    def _build_alerts_tab(self, parent):
        columns = ("time", "severity", "rule", "src_ip", "dst_ip", "reason")
        self.alert_tree = ttk.Treeview(parent, columns=columns, show="headings", height=20)
        headers = {"time": "Time", "severity": "Severity", "rule": "Rule", "src_ip": "Source IP",
                   "dst_ip": "Destination IP", "reason": "Reason"}
        widths = {"time": 150, "severity": 90, "rule": 140, "src_ip": 130, "dst_ip": 130, "reason": 400}
        for col in columns:
            self.alert_tree.heading(col, text=headers[col])
            self.alert_tree.column(col, width=widths[col], anchor="w")
        self.alert_tree.pack(fill="both", expand=True, padx=4, pady=4)

        for sev, color in SEVERITY_COLORS.items():
            self.alert_tree.tag_configure(sev, foreground=color)

    def _build_statusbar(self):
        bar = ttk.Frame(self, style="Panel.TFrame")
        bar.pack(fill="x", side="bottom")
        self.status_var = tk.StringVar(value="Idle — select an interface and click Start")
        ttk.Label(bar, textvariable=self.status_var, style="Panel.TLabel").pack(side="left", padx=10, pady=4)

    # ------------------------------------------------------------------
    # Capture control
    # ------------------------------------------------------------------
    def _start_capture(self):
        self.stats.reset()
        self.logger.clear()
        self._all_rows.clear()
        self.packet_tree.delete(*self.packet_tree.get_children())
        self.alert_tree.delete(*self.alert_tree.get_children())

        iface = self.iface_var.get()
        bpf = self.bpf_var.get().strip()
        self.capture.start(iface=iface, bpf_filter=bpf)
        self._is_capturing = True
        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.status_var.set(f"Capturing on {iface} ...")

    def _stop_capture(self):
        self.capture.stop()
        self._is_capturing = False
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self.status_var.set("Stopped. Ready to export or start a new session.")

    def _export_reports(self):
        paths = self.logger.export_all()
        messagebox.showinfo(
            "Report Exported",
            "Session report exported:\n\n"
            f"Packets (JSON): {paths['json']}\n"
            f"Packets (CSV): {paths['csv']}\n"
            f"Alerts (JSON): {paths['alerts']}",
        )

    # ------------------------------------------------------------------
    # Thread-safe queue handling (capture thread -> GUI thread)
    # ------------------------------------------------------------------
    def _enqueue_packet(self, pkt: ParsedPacket):
        self._packet_queue.put(pkt)

    def _enqueue_error(self, message: str):
        self._error_queue.put(message)

    def _poll_queues(self):
        drained = 0
        while not self._packet_queue.empty() and drained < 200:
            pkt = self._packet_queue.get()
            self._process_packet(pkt)
            drained += 1

        while not self._error_queue.empty():
            message = self._error_queue.get()
            self.status_var.set(f"⚠ {message}")
            self._is_capturing = False
            self.start_btn.config(state="normal")
            self.stop_btn.config(state="disabled")

        self.after(150, self._poll_queues)

    def _process_packet(self, pkt: ParsedPacket):
        alerts = self.rule_engine.inspect(pkt)
        is_suspicious = bool(alerts)

        self.stats.record(pkt, is_suspicious=is_suspicious)
        self.logger.log_packet(pkt)

        info = pkt.dns_query or pkt.http_info or pkt.payload_preview or pkt.raw_summary
        row = (pkt.timestamp, pkt.src_ip or "-", pkt.dst_ip or "-", pkt.protocol,
               pkt.src_port or "-", pkt.dst_port or "-", pkt.length, pkt.tcp_flags or "-", info)
        self._all_rows.append(row)
        if len(self._all_rows) > settings.PACKET_BUFFER_SIZE:
            self._all_rows.pop(0)

        if self._passes_filter(row):
            tag = "suspicious" if is_suspicious else ""
            self.packet_tree.insert("", "end", values=row, tags=(tag,))
            self.packet_tree.tag_configure("suspicious", foreground=THEME["danger"])
            self.packet_tree.see(self.packet_tree.get_children()[-1])

        for alert in alerts:
            self.logger.log_alert(alert)
            self.alert_tree.insert("", "end", values=(alert.timestamp, alert.severity, alert.rule_id,
                                                        alert.src_ip or "-", alert.dst_ip or "-", alert.reason),
                                    tags=(alert.severity,))
            self.alert_tree.see(self.alert_tree.get_children()[-1])

        self._refresh_dashboard()

    def _refresh_dashboard(self):
        snap = self.stats.snapshot()
        self.card_vars["total_packets"].set(str(snap["total_packets"]))
        self.card_vars["suspicious_packets"].set(str(snap["suspicious_packets"]))
        self.card_vars["normal_packets"].set(str(snap["normal_packets"]))
        self.card_vars["total_bytes"].set(f"{snap['total_bytes']:,}")

        self.protocol_list.delete(0, "end")
        for proto, count in sorted(snap["protocol_counts"].items(), key=lambda x: -x[1]):
            self.protocol_list.insert("end", f"  {proto:<8} {count}")

    # ------------------------------------------------------------------
    # Search / filter
    # ------------------------------------------------------------------
    def _passes_filter(self, row) -> bool:
        query = self.search_var.get().strip().lower()
        proto_filter = self.proto_filter_var.get()
        if proto_filter != "ALL" and row[3] != proto_filter:
            return False
        if query and not any(query in str(field).lower() for field in row):
            return False
        return True

    def _apply_filter(self):
        self.packet_tree.delete(*self.packet_tree.get_children())
        for row in self._all_rows:
            if self._passes_filter(row):
                self.packet_tree.insert("", "end", values=row)

    # ------------------------------------------------------------------
    # IP reputation popup (double-click a packet row)
    # ------------------------------------------------------------------
    def _show_ip_reputation(self, _event):
        selection = self.packet_tree.selection()
        if not selection:
            return
        values = self.packet_tree.item(selection[0], "values")
        src_ip = values[1]
        result = self.reputation.score(src_ip)
        messagebox.showinfo(
            "IP Reputation (mock)",
            f"IP: {result['ip']}\nReputation: {result['reputation']}\nRisk score: {result['score']}/100\n\n"
            "Note: this is a local mock lookup for demo purposes, not a live threat-intel feed.",
        )


def launch():
    app = DPIApp()
    app.mainloop()
