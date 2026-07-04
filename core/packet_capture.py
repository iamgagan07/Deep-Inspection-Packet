"""
core/packet_capture.py
------------------------
Thin, threaded wrapper around Scapy's sniff() so the GUI never blocks while
capture is running.

Design notes
------------
* Capture runs in a background thread; the GUI thread stays responsive.
* A `threading.Event` is used as the stop signal, checked via Scapy's
  `stop_filter` callback -- this is the standard non-blocking way to stop
  Scapy's sniff loop cleanly instead of killing the thread.
* Every parsed packet is pushed through an `on_packet` callback rather than
  returned, since sniff() itself never "returns" until it stops.
"""

import threading
from typing import Callable, Optional

from scapy.all import sniff, get_if_list

from core.packet_parser import parse_packet
from core.models import ParsedPacket


class PacketCapture:
    """Manages a background Scapy sniff session."""

    def __init__(self, on_packet: Callable[[ParsedPacket], None], on_error: Optional[Callable[[str], None]] = None):
        self.on_packet = on_packet
        self.on_error = on_error
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    @staticmethod
    def list_interfaces() -> list:
        """Return available network interfaces for the GUI's dropdown."""
        try:
            return get_if_list()
        except Exception:
            return []

    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self, iface: Optional[str] = None, bpf_filter: str = ""):
        if self.is_running():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run, args=(iface, bpf_filter), daemon=True
        )
        self._thread.start()

    def stop(self):
        self._stop_event.set()

    def _run(self, iface, bpf_filter):
        try:
            sniff(
                iface=iface or None,
                filter=bpf_filter or None,
                prn=self._handle_packet,
                store=False,
                stop_filter=lambda pkt: self._stop_event.is_set(),
                timeout=None,
            )
        except PermissionError:
            self._emit_error(
                "Permission denied. Live capture requires administrator/root "
                "privileges (run as Administrator on Windows, or with sudo on Linux/Mac)."
            )
        except Exception as exc:
            self._emit_error(f"Capture error: {exc}")

    def _handle_packet(self, pkt):
        try:
            parsed = parse_packet(pkt)
            self.on_packet(parsed)
        except Exception as exc:
            self._emit_error(f"Parse error: {exc}")

    def _emit_error(self, message: str):
        if self.on_error:
            self.on_error(message)
