"""
utils/helpers.py
------------------
Small shared utilities. The centerpiece is SlidingWindowCounter, a helper
used by several detectors (port scan, SYN flood, ping flood, failed
connections) that all share the same shape of problem: "has entity X done
more than N things of type Y in the last T seconds?".

Implementing this once avoids duplicating time-window bookkeeping logic
across every detector module.
"""

import time
from collections import defaultdict, deque
from typing import Deque, Dict, Hashable, Set


class SlidingWindowCounter:
    """Counts timestamped events per key within a rolling time window.

    Example:
        counter = SlidingWindowCounter(window_seconds=5)
        counter.add("192.168.1.10")
        if counter.count("192.168.1.10") > threshold:
            raise_alert(...)
    """

    def __init__(self, window_seconds: float):
        self.window_seconds = window_seconds
        self._events: Dict[Hashable, Deque[float]] = defaultdict(deque)

    def add(self, key: Hashable, when: float = None) -> int:
        when = when if when is not None else time.time()
        dq = self._events[key]
        dq.append(when)
        self._evict(dq, when)
        return len(dq)

    def count(self, key: Hashable) -> int:
        dq = self._events.get(key)
        if not dq:
            return 0
        self._evict(dq, time.time())
        return len(dq)

    def _evict(self, dq: Deque[float], now: float):
        cutoff = now - self.window_seconds
        while dq and dq[0] < cutoff:
            dq.popleft()


class SlidingWindowUniqueSet:
    """Like SlidingWindowCounter, but counts *unique* secondary values per
    key within the window -- used for port-scan detection, where we care
    about the number of *distinct* destination ports touched by one source
    IP, not the raw packet count.
    """

    def __init__(self, window_seconds: float):
        self.window_seconds = window_seconds
        self._events: Dict[Hashable, Deque[tuple]] = defaultdict(deque)

    def add(self, key: Hashable, value: Hashable, when: float = None) -> int:
        when = when if when is not None else time.time()
        dq = self._events[key]
        dq.append((when, value))
        self._evict(dq, when)
        return len({v for _, v in dq})

    def _evict(self, dq: Deque[tuple], now: float):
        cutoff = now - self.window_seconds
        while dq and dq[0][0] < cutoff:
            dq.popleft()
