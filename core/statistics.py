"""
statistics.py
-------------
Thread-safe packet statistics engine.
Ingests parsed packet dicts and maintains all counters,
top-talker tracking, and per-second traffic rate data
consumed by the dashboard and stats panel.
"""

import logging
import threading
import time
from collections import Counter, deque
from typing import Any

logger = logging.getLogger(__name__)

# Protocols tracked individually in the stats panel
TRACKED_PROTOCOLS = ("TCP", "UDP", "ICMP", "ARP", "DNS", "HTTP", "HTTPS", "DHCP")


class PacketStatistics:
    """
    Accumulates packet metrics in a thread-safe manner.

    All public read methods return snapshots — safe to call from the GUI thread
    while the sniffer thread is calling update() concurrently.

    Attributes:
        _lock            : Protects all mutable state.
        _total           : Total packets captured this session.
        _proto_counts    : Per-protocol packet counts.
        _src_ip_counter  : Frequency counter for source IPs.
        _dst_ip_counter  : Frequency counter for destination IPs.
        _bytes_total     : Total bytes captured.
        _rate_window     : Sliding deque of (timestamp, bytes) for rate calc.
        _start_time      : Session start timestamp.
    """

    # Sliding window size in seconds for bandwidth rate calculation
    _RATE_WINDOW_SEC: int = 5

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._reset_state()

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def reset(self) -> None:
        """Clear all counters — called when a new capture session starts."""
        with self._lock:
            self._reset_state()
        logger.debug("Statistics reset.")

    def _reset_state(self) -> None:
        self._total: int = 0
        self._proto_counts: Counter = Counter()
        self._src_ip_counter: Counter = Counter()
        self._dst_ip_counter: Counter = Counter()
        self._bytes_total: int = 0
        self._rate_window: deque = deque()   # deque of (timestamp, length)
        self._start_time: float = time.time()

    # ------------------------------------------------------------------
    # Ingestion — called from the sniffer/GUI thread per packet
    # ------------------------------------------------------------------

    def update(self, packet: dict[str, Any]) -> None:
        """
        Ingest one parsed packet dict and update all counters.
        Thread-safe — can be called from any thread.
        """
        proto  = packet.get("protocol", "UNKNOWN")
        length = packet.get("length", 0)
        src_ip = packet.get("src_ip", "")
        dst_ip = packet.get("dst_ip", "")
        now    = time.time()

        with self._lock:
            self._total += 1
            self._proto_counts[proto] += 1
            self._bytes_total += length

            if src_ip:
                self._src_ip_counter[src_ip] += 1
            if dst_ip:
                self._dst_ip_counter[dst_ip] += 1

            # Sliding window for rate calculation
            self._rate_window.append((now, length))
            self._evict_old_rate_entries(now)

    # ------------------------------------------------------------------
    # Snapshot reads — safe to call from GUI thread
    # ------------------------------------------------------------------

    def get_summary(self) -> dict[str, Any]:
        """
        Return a full statistics snapshot dict for the stats panel.

        Keys:
            total, proto_counts, top_src_ips, top_dst_ips,
            bytes_total, packets_per_sec, bytes_per_sec, elapsed_sec
        """
        with self._lock:
            now = time.time()
            self._evict_old_rate_entries(now)

            pps, bps = self._calculate_rates()

            return {
                "total":          self._total,
                "proto_counts":   dict(self._proto_counts),
                "top_src_ips":    self._src_ip_counter.most_common(5),
                "top_dst_ips":    self._dst_ip_counter.most_common(5),
                "bytes_total":    self._bytes_total,
                "packets_per_sec": round(pps, 1),
                "bytes_per_sec":  round(bps, 1),
                "elapsed_sec":    round(now - self._start_time, 1),
            }

    def get_protocol_count(self, protocol: str) -> int:
        """Return the packet count for a specific protocol."""
        with self._lock:
            return self._proto_counts.get(protocol.upper(), 0)

    def get_total(self) -> int:
        """Return total packets captured."""
        with self._lock:
            return self._total

    def get_proto_distribution(self) -> dict[str, int]:
        """
        Return protocol counts for all tracked protocols.
        Used by the dashboard pie/bar chart.
        """
        with self._lock:
            return {p: self._proto_counts.get(p, 0) for p in TRACKED_PROTOCOLS}

    def get_rate_history(self) -> list[tuple[float, int]]:
        """
        Return a copy of the sliding rate window as a list of (timestamp, bytes).
        Used by the live traffic graph to plot the last N seconds.
        """
        with self._lock:
            return list(self._rate_window)

    def get_top_src_ip(self) -> str:
        """Return the single most frequent source IP, or empty string."""
        with self._lock:
            top = self._src_ip_counter.most_common(1)
            return top[0][0] if top else ""

    def get_top_dst_ip(self) -> str:
        """Return the single most frequent destination IP, or empty string."""
        with self._lock:
            top = self._dst_ip_counter.most_common(1)
            return top[0][0] if top else ""

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _evict_old_rate_entries(self, now: float) -> None:
        """Remove entries older than the sliding window. Must hold _lock."""
        cutoff = now - self._RATE_WINDOW_SEC
        while self._rate_window and self._rate_window[0][0] < cutoff:
            self._rate_window.popleft()

    def _calculate_rates(self) -> tuple[float, float]:
        """
        Calculate packets/sec and bytes/sec over the sliding window.
        Must hold _lock. Returns (pps, bps).
        """
        if not self._rate_window:
            return 0.0, 0.0

        window_bytes  = sum(entry[1] for entry in self._rate_window)
        window_packets = len(self._rate_window)
        elapsed = min(self._RATE_WINDOW_SEC, time.time() - self._start_time)

        if elapsed <= 0:
            return 0.0, 0.0

        return window_packets / elapsed, window_bytes / elapsed
