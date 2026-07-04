#!/usr/bin/env python3
"""
main.py
--------
Entry point for the Deep Packet Inspection (DPI) tool.

Usage:
    python main.py

Live packet capture requires elevated privileges:
    Windows : run the terminal "as Administrator"
    Linux   : sudo python3 main.py   (or grant cap_net_raw to your interpreter)
    macOS   : sudo python3 main.py

Author: Gagan Tiwari
"""

import sys


def main():
    try:
        from gui.app import launch
    except ImportError as exc:
        print(f"[!] Missing dependency: {exc}\n    Run: pip install -r requirements.txt")
        sys.exit(1)

    launch()


if __name__ == "__main__":
    main()
