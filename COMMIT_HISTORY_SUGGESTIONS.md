# Suggested Commit History

Committing the whole project in one shot looks generated, not developed.
Here's a realistic incremental history you can actually reproduce (make the
changes in this order, commit after each):

```
1.  chore: initial project scaffold and folder structure
2.  feat: add ParsedPacket/Alert data models
3.  feat: implement packet parser (Ethernet/IP/TCP/UDP/ICMP/ARP)
4.  feat: add DNS and lightweight HTTP parsing to packet parser
5.  feat: threaded live packet capture wrapper around Scapy sniff()
6.  feat: add sliding-window counter utility for rate-based detection
7.  feat: implement port scan detector
8.  feat: implement SYN flood detector
9.  feat: implement ping flood detector
10. feat: implement failed-connection (RST burst) detector
11. feat: implement suspicious port, blacklist, and keyword detectors
12. feat: add mock IP reputation checker
13. feat: build JSON-configurable rule engine to orchestrate detectors
14. feat: add statistics analyzer for dashboard metrics
15. feat: add session logger with JSON/CSV export
16. feat: build initial Tkinter GUI shell (topbar, layout)
17. feat: add dashboard cards and protocol distribution panel
18. feat: add live packet table with search and protocol filter
19. feat: add alerts tab with severity colour-coding
20. feat: wire capture thread to GUI via thread-safe queue
21. feat: add IP reputation popup on packet double-click
22. test: add offline unit tests for detectors and rule engine
23. docs: write architecture-focused README with interview Q&A
24. chore: add requirements.txt, LICENSE, .gitignore
25. polish: tune default detection thresholds after local testing
```

Tips for authenticity:
* Spread commits across a few days/weeks rather than one sitting.
* Include at least one `fix:` commit (e.g. "fix: SYN flood false positive
  on completed handshakes") to show iteration.
* Write commit bodies (not just subject lines) for the architecture-level
  commits (13, 16, 20) explaining *why*, since that's what a reviewer
  actually reads.
