"""
=============================================================================
logger.py — Network Traffic Analyzer and Threat Detection System
=============================================================================
ROLE: Structured logging, CSV persistence, and SIEM-ready output.

This module handles ALL I/O related to logs and alerts:

  1. Terminal output   — color-coded, human-readable real-time alerts
  2. Traffic CSV       — every packet logged to logs/traffic_YYYYMMDD.csv
  3. Alerts CSV        — every alert logged to logs/alerts_YYYYMMDD.csv
  4. Splunk KV log     — key=value format for Splunk Universal Forwarder
  5. ELK JSON log      — JSON Lines format for Logstash / Filebeat
  6. Python logging    — standard DEBUG/INFO/WARNING/ERROR via logging module

DESIGN:
  - ThreatLogger is the single writer; all callers use log_packet() / log_alert().
  - Files are opened once and kept open (flush after every write) for performance.
  - CSV columns are fixed — do not reorder them without updating Splunk/ELK configs.
=============================================================================
"""

import os
import csv
import json
import time
import logging
import datetime
import threading
from typing import Optional
from pathlib import Path

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# ANSI color codes for terminal output
# ---------------------------------------------------------------------------

class Color:
    RESET   = "\033[0m"
    RED     = "\033[91m"
    ORANGE  = "\033[93m"
    YELLOW  = "\033[33m"
    GREEN   = "\033[92m"
    CYAN    = "\033[96m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"

# Map severity → terminal color
_SEVERITY_COLOR = {
    "LOW":      Color.YELLOW,
    "MEDIUM":   Color.ORANGE,
    "HIGH":     Color.RED,
    "CRITICAL": Color.BOLD + Color.RED,
}


# ---------------------------------------------------------------------------
# CSV column schemas — NEVER change order (breaks existing dashboards)
# ---------------------------------------------------------------------------

TRAFFIC_CSV_COLUMNS = [
    "timestamp", "src_ip", "dst_ip", "protocol",
    "src_port", "dst_port", "packet_len",
    "tcp_flags_str", "icmp_type", "ttl", "raw_payload",
]

ALERT_CSV_COLUMNS = [
    "alert_id", "timestamp", "alert_type", "severity",
    "src_ip", "dst_ip", "description", "evidence",
    "mitre_tactic", "mitre_technique", "recommended_action",
]


# ---------------------------------------------------------------------------
# ThreatLogger
# ---------------------------------------------------------------------------

class ThreatLogger:
    """
    Central I/O hub for the threat detection system.

    All file handles are opened at init and closed on stop().
    Thread-safe: a single lock guards all file writes.

    Parameters
    ----------
    log_dir         : Directory where all log files are written.
    enable_splunk   : Write Splunk KV log (logs/splunk_alerts.log).
    enable_elk      : Write ELK JSON Lines log (logs/elk_alerts.jsonl).
    verbose_terminal: Print every packet to terminal (noisy but useful for demos).
    """

    def __init__(
        self,
        log_dir: str = "logs",
        enable_splunk: bool = True,
        enable_elk: bool = True,
        verbose_terminal: bool = False,
    ):
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.enable_splunk = enable_splunk
        self.enable_elk = enable_elk
        self.verbose_terminal = verbose_terminal
        self._lock = threading.Lock()
        self._packet_count = 0
        self._alert_count = 0

        # Build date-stamped filenames
        date_str = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        self._traffic_path = self.log_dir / f"traffic_{date_str}.csv"
        self._alerts_path  = self.log_dir / f"alerts_{date_str}.csv"
        self._splunk_path  = self.log_dir / "splunk_alerts.log"
        self._elk_path     = self.log_dir / "elk_alerts.jsonl"

        # Open file handles
        self._traffic_fh = open(self._traffic_path, "w", newline="", encoding="utf-8")
        self._alerts_fh  = open(self._alerts_path,  "w", newline="", encoding="utf-8")

        self._traffic_writer = csv.DictWriter(
            self._traffic_fh,
            fieldnames=TRAFFIC_CSV_COLUMNS,
            extrasaction="ignore",
        )
        self._alerts_writer = csv.DictWriter(
            self._alerts_fh,
            fieldnames=ALERT_CSV_COLUMNS,
            extrasaction="ignore",
        )

        self._traffic_writer.writeheader()
        self._alerts_writer.writeheader()
        self._traffic_fh.flush()
        self._alerts_fh.flush()

        if enable_splunk:
            self._splunk_fh = open(self._splunk_path, "a", encoding="utf-8")
        if enable_elk:
            self._elk_fh = open(self._elk_path, "a", encoding="utf-8")

        logger.info("ThreatLogger initialized. Logs: %s", self.log_dir.resolve())
        self._print_banner()

    # -----------------------------------------------------------------------
    # Public: log one packet record
    # -----------------------------------------------------------------------

    def log_packet(self, record) -> None:
        """
        Write one PacketRecord to the traffic CSV.

        Called for every captured packet. Terminal output only if
        verbose_terminal=True to avoid overwhelming stdout.

        Parameters
        ----------
        record : PacketRecord
        """
        with self._lock:
            self._packet_count += 1
            d = record.to_dict()
            # Format timestamp as human-readable for CSV readability
            d["timestamp"] = datetime.datetime.fromtimestamp(
                record.timestamp
            ).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
            self._traffic_writer.writerow(d)
            self._traffic_fh.flush()

        if self.verbose_terminal:
            ts = datetime.datetime.fromtimestamp(record.timestamp).strftime("%H:%M:%S")
            proto_color = {
                "TCP": Color.CYAN, "UDP": Color.BLUE,
                "ICMP": Color.MAGENTA, "OTHER": Color.DIM,
            }.get(record.protocol, Color.RESET)
            print(
                f"{Color.DIM}{ts}{Color.RESET} "
                f"{proto_color}{record.protocol:<5}{Color.RESET} "
                f"{record.src_ip:<17} -> {record.dst_ip:<17} "
                f"ports {record.src_port}->{record.dst_port} "
                f"flags={record.tcp_flags_str or '-'}"
            )

    # -----------------------------------------------------------------------
    # Public: log one alert
    # -----------------------------------------------------------------------

    def log_alert(self, alert) -> None:
        """
        Write one Alert to:
          1. Terminal (color-coded banner)
          2. Alerts CSV
          3. Splunk KV log (if enabled)
          4. ELK JSON Lines (if enabled)

        Parameters
        ----------
        alert : Alert (from threat_detector.py)
        """
        with self._lock:
            self._alert_count += 1

            # 1. Terminal banner
            self._print_alert_terminal(alert)

            # 2. Alerts CSV
            d = alert.to_dict()
            d["timestamp"] = datetime.datetime.fromtimestamp(
                alert.timestamp
            ).strftime("%Y-%m-%d %H:%M:%S")
            self._alerts_writer.writerow(d)
            self._alerts_fh.flush()

            # 3. Splunk KV
            if self.enable_splunk:
                splunk_line = alert.to_splunk_kv()
                self._splunk_fh.write(splunk_line + "\n")
                self._splunk_fh.flush()

            # 4. ELK JSON Lines
            if self.enable_elk:
                elk_dict = alert.to_elk_dict()
                self._elk_fh.write(json.dumps(elk_dict) + "\n")
                self._elk_fh.flush()

    # -----------------------------------------------------------------------
    # Public: stats helpers
    # -----------------------------------------------------------------------

    @property
    def packet_count(self) -> int:
        return self._packet_count

    @property
    def alert_count(self) -> int:
        return self._alert_count

    def get_log_paths(self) -> dict:
        """Return dict of all active log file paths."""
        return {
            "traffic_csv": str(self._traffic_path),
            "alerts_csv":  str(self._alerts_path),
            "splunk_log":  str(self._splunk_path) if self.enable_splunk else None,
            "elk_jsonl":   str(self._elk_path)    if self.enable_elk   else None,
        }

    # -----------------------------------------------------------------------
    # Public: cleanup
    # -----------------------------------------------------------------------

    def stop(self) -> None:
        """Flush and close all open file handles."""
        with self._lock:
            for fh in [
                self._traffic_fh, self._alerts_fh,
                getattr(self, "_splunk_fh", None),
                getattr(self, "_elk_fh",    None),
            ]:
                if fh:
                    try:
                        fh.flush()
                        fh.close()
                    except Exception:
                        pass
        logger.info("ThreatLogger stopped.")

    # -----------------------------------------------------------------------
    # Private: terminal formatting
    # -----------------------------------------------------------------------

    def _print_banner(self) -> None:
        """Print startup banner showing tool info and log paths."""
        banner = f"""
{Color.BOLD}{Color.CYAN}
╔══════════════════════════════════════════════════════════════╗
║      Network Traffic Analyzer & Threat Detection System      ║
║                      by SecurityLab                          ║
╚══════════════════════════════════════════════════════════════╝
{Color.RESET}
{Color.GREEN}[*] Traffic log : {self._traffic_path}
[*] Alerts log  : {self._alerts_path}"""
        if self.enable_splunk:
            banner += f"\n[*] Splunk log  : {self._splunk_path}"
        if self.enable_elk:
            banner += f"\n[*] ELK log     : {self._elk_path}"
        banner += f"\n[*] Started     : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
        banner += f"\n{Color.YELLOW}[!] Legal notice: Only capture traffic you own or have explicit permission to monitor.{Color.RESET}\n"
        print(banner)

    def _print_alert_terminal(self, alert) -> None:
        """Print a color-coded alert banner to stdout."""
        color = _SEVERITY_COLOR.get(alert.severity, Color.RESET)
        ts = datetime.datetime.fromtimestamp(alert.timestamp).strftime("%H:%M:%S")
        sep = "═" * 66
        print(f"\n{color}{sep}")
        print(f"  🚨 ALERT #{alert.alert_id} | {alert.alert_type} | {alert.severity}")
        print(f"  Time     : {ts}")
        print(f"  Source   : {alert.src_ip}")
        print(f"  Target   : {alert.dst_ip or 'N/A'}")
        print(f"  Detail   : {alert.description}")
        print(f"  Evidence : {alert.evidence}")
        print(f"  MITRE    : {alert.mitre_technique}")
        print(f"  Action   : {alert.recommended_action}")
        print(f"{sep}{Color.RESET}\n")


# ---------------------------------------------------------------------------
# Module-level logging setup helper
# ---------------------------------------------------------------------------

def setup_logging(level: str = "INFO", log_file: Optional[str] = None) -> None:
    """
    Configure the root Python logger.

    Parameters
    ----------
    level    : "DEBUG" | "INFO" | "WARNING" | "ERROR"
    log_file : Optional path to write Python log output (in addition to stderr).

    Call this once at the top of main.py before any module is imported.
    """
    fmt = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    handlers = [logging.StreamHandler()]
    if log_file:
        handlers.append(logging.FileHandler(log_file))
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format=fmt,
        handlers=handlers,
    )
