"""
=============================================================================
traffic_analyzer.py — Network Traffic Analyzer and Threat Detection System
=============================================================================
ROLE: Stateful traffic aggregation and behavioral analysis.

This module sits between raw packet capture and threat detection.
It maintains sliding-window counters and connection tables so that
threat_detector.py can make decisions based on behavioral patterns
rather than individual packets.

Key responsibilities:
  - Track per-IP connection counts in configurable time windows
  - Track per-IP destination port sets (for port scan detection)
  - Track SYN rates per source IP
  - Track ICMP packet rates per source IP
  - Expose clean query methods to threat_detector.py
  - Periodically purge stale data to avoid memory bloat
=============================================================================
"""

import time
import logging
import threading
from collections import defaultdict, deque
from typing import Dict, Set, Deque, List, Tuple

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Configuration defaults (overridable at instantiation)
# ---------------------------------------------------------------------------

DEFAULT_WINDOW_SECONDS = 60      # Rolling window for all counters
DEFAULT_PURGE_INTERVAL = 120     # How often to clean up stale entries (sec)
DEFAULT_MAX_TRACKED_IPS = 50000  # Safety cap to prevent unbounded RAM use


# ---------------------------------------------------------------------------
# TrafficAnalyzer
# ---------------------------------------------------------------------------

class TrafficAnalyzer:
    """
    Stateful engine that aggregates packet records into behavioral signals.

    Thread-safe: all public methods acquire self._lock before reading or
    writing shared state, so start_capture() can run in a background thread
    while threat_detector queries concurrently.

    Internal state
    --------------
    _connections[src_ip]        : deque of timestamps for any packet from src
    _port_contacts[src_ip]      : set of unique dst_ports contacted by src
    _syn_timestamps[src_ip]     : deque of timestamps for SYN packets from src
    _icmp_timestamps[src_ip]    : deque of ICMP packet timestamps from src
    _failed_auth[src_ip]        : deque of timestamps for likely failed logins
    _total_packets              : running count of all packets processed
    _protocol_counts            : {protocol: count} across all time
    _port_hit_counts[dst_port]  : total packets seen for each destination port
    _top_src_ips[src_ip]        : total packets originating from src
    """

    def __init__(
        self,
        window_seconds: int = DEFAULT_WINDOW_SECONDS,
        purge_interval: int = DEFAULT_PURGE_INTERVAL,
        max_tracked_ips: int = DEFAULT_MAX_TRACKED_IPS,
    ):
        self.window_seconds = window_seconds
        self.max_tracked_ips = max_tracked_ips
        self._lock = threading.Lock()

        # Per-IP behavioral state
        self._connections: Dict[str, Deque[float]] = defaultdict(deque)
        self._port_contacts: Dict[str, Set[int]] = defaultdict(set)
        self._syn_timestamps: Dict[str, Deque[float]] = defaultdict(deque)
        self._icmp_timestamps: Dict[str, Deque[float]] = defaultdict(deque)
        self._failed_auth: Dict[str, Deque[float]] = defaultdict(deque)

        # Aggregate statistics (never purged, monotonically increasing)
        self._total_packets: int = 0
        self._protocol_counts: Dict[str, int] = defaultdict(int)
        self._port_hit_counts: Dict[int, int] = defaultdict(int)
        self._top_src_ips: Dict[str, int] = defaultdict(int)
        self._alert_count: int = 0

        # Start background purge thread
        self._stop_event = threading.Event()
        self._purge_thread = threading.Thread(
            target=self._purge_loop,
            args=(purge_interval,),
            daemon=True,
            name="TrafficAnalyzer-Purge",
        )
        self._purge_thread.start()
        logger.info(
            "TrafficAnalyzer initialized | window=%ds | purge_interval=%ds",
            window_seconds, purge_interval,
        )

    # -----------------------------------------------------------------------
    # Public: ingest a packet record
    # -----------------------------------------------------------------------

    def ingest(self, record) -> None:
        """
        Process one PacketRecord and update all internal counters.

        Called once per packet from the main capture callback.
        All mutations happen inside the lock for thread safety.

        Parameters
        ----------
        record : PacketRecord (from packet_capture.py)
        """
        now = record.timestamp

        with self._lock:
            src = record.src_ip
            proto = record.protocol

            # --- Global stats -----------------------------------------------
            self._total_packets += 1
            self._protocol_counts[proto] += 1
            self._top_src_ips[src] += 1

            if record.dst_port:
                self._port_hit_counts[record.dst_port] += 1

            # --- Cap tracked IPs to avoid memory exhaustion ----------------
            if len(self._connections) >= self.max_tracked_ips:
                # Evict the oldest-seen IP (simple FIFO eviction)
                oldest_ip = next(iter(self._connections))
                self._evict_ip(oldest_ip)

            # --- Connection timestamps (all packets) -----------------------
            self._connections[src].append(now)

            # --- Port diversity tracking (detect scans) -------------------
            if record.dst_port:
                self._port_contacts[src].add(record.dst_port)

            # --- SYN packet tracking (detect SYN flood / half-open scans) -
            if proto == "TCP" and record.tcp_flags is not None:
                # SYN only = 0x002; SYN-ACK = 0x012 — we track SYN-only
                if (record.tcp_flags & 0x002) and not (record.tcp_flags & 0x010):
                    self._syn_timestamps[src].append(now)

            # --- ICMP tracking (detect ping flood) -----------------------
            if proto == "ICMP":
                self._icmp_timestamps[src].append(now)

            # --- Failed authentication heuristic -------------------------
            # RST or RST-ACK on common auth ports = possible failed login
            if proto == "TCP" and record.tcp_flags is not None:
                if (record.tcp_flags & 0x004):  # RST bit
                    if record.dst_port in {22, 21, 23, 3389, 5900, 25, 110, 143}:
                        self._failed_auth[src].append(now)

    def increment_alert_count(self):
        """Called by threat_detector to track total alerts raised."""
        with self._lock:
            self._alert_count += 1

    # -----------------------------------------------------------------------
    # Public: query methods (called by threat_detector.py)
    # -----------------------------------------------------------------------

    def get_connection_count(self, src_ip: str) -> int:
        """
        Return number of packets from src_ip within the rolling window.

        Used to detect: Excessive Connection Requests.
        """
        with self._lock:
            return self._count_in_window(self._connections[src_ip])

    def get_unique_ports_contacted(self, src_ip: str) -> int:
        """
        Return count of distinct destination ports contacted by src_ip.

        Used to detect: Port Scanning.
        A legitimate host rarely fans out to dozens of ports in seconds.
        """
        with self._lock:
            return len(self._port_contacts[src_ip])

    def get_syn_count(self, src_ip: str) -> int:
        """
        Return number of SYN-only packets sent by src_ip in the window.

        Used to detect: TCP SYN Flood and stealth port scans.
        """
        with self._lock:
            return self._count_in_window(self._syn_timestamps[src_ip])

    def get_icmp_count(self, src_ip: str) -> int:
        """
        Return number of ICMP packets from src_ip in the rolling window.

        Used to detect: ICMP / Ping Flood.
        """
        with self._lock:
            return self._count_in_window(self._icmp_timestamps[src_ip])

    def get_failed_auth_count(self, src_ip: str) -> int:
        """
        Return number of likely failed auth attempts from src_ip in window.

        Used to detect: Brute Force Attempts.
        Heuristic: RST responses on known auth ports.
        """
        with self._lock:
            return self._count_in_window(self._failed_auth[src_ip])

    def get_ports_contacted_list(self, src_ip: str) -> list:
        """Return the actual set of ports contacted by src_ip (for alerts)."""
        with self._lock:
            return sorted(self._port_contacts[src_ip])

    # -----------------------------------------------------------------------
    # Public: reporting / stats
    # -----------------------------------------------------------------------

    def get_statistics(self) -> dict:
        """
        Return a snapshot of all aggregate statistics for reporting.

        Returns
        -------
        dict with keys:
            total_packets, protocol_counts, top_src_ips (top 10),
            top_dst_ports (top 10), alert_count
        """
        with self._lock:
            top_src = sorted(
                self._top_src_ips.items(), key=lambda x: x[1], reverse=True
            )[:10]
            top_ports = sorted(
                self._port_hit_counts.items(), key=lambda x: x[1], reverse=True
            )[:10]
            return {
                "total_packets": self._total_packets,
                "protocol_counts": dict(self._protocol_counts),
                "top_src_ips": top_src,
                "top_dst_ports": top_ports,
                "alert_count": self._alert_count,
                "tracked_ips": len(self._connections),
            }

    # -----------------------------------------------------------------------
    # Private helpers
    # -----------------------------------------------------------------------

    def _count_in_window(self, dq: Deque[float]) -> int:
        """
        Count entries in dq that fall within the rolling time window.

        We remove (pop left) expired entries as we scan from the left,
        making this O(k) where k = expired entries — amortized O(1) overall.
        """
        cutoff = time.time() - self.window_seconds
        while dq and dq[0] < cutoff:
            dq.popleft()
        return len(dq)

    def _evict_ip(self, ip: str) -> None:
        """Remove all state for a tracked IP (called under lock)."""
        for store in (
            self._connections,
            self._port_contacts,
            self._syn_timestamps,
            self._icmp_timestamps,
            self._failed_auth,
        ):
            store.pop(ip, None)

    def _purge_loop(self, interval: int) -> None:
        """
        Background thread: periodically trim expired timestamps from all deques.

        Without this, deques for inactive IPs would grow stale but never
        shrink until that IP sends more traffic (triggering _count_in_window).
        The purge thread eagerly cleans them up to keep memory bounded.
        """
        while not self._stop_event.wait(timeout=interval):
            cutoff = time.time() - self.window_seconds
            with self._lock:
                for dq in list(self._connections.values()):
                    while dq and dq[0] < cutoff:
                        dq.popleft()
                for dq in list(self._syn_timestamps.values()):
                    while dq and dq[0] < cutoff:
                        dq.popleft()
                for dq in list(self._icmp_timestamps.values()):
                    while dq and dq[0] < cutoff:
                        dq.popleft()
                for dq in list(self._failed_auth.values()):
                    while dq and dq[0] < cutoff:
                        dq.popleft()
            logger.debug("TrafficAnalyzer purge complete.")

    def stop(self) -> None:
        """Signal the background purge thread to exit cleanly."""
        self._stop_event.set()
