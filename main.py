"""
=============================================================================
main.py — Network Traffic Analyzer and Threat Detection System
=============================================================================
ROLE: Application entry point and orchestration.

This file wires together all modules:
  packet_capture  →  parse raw packets into PacketRecord
  traffic_analyzer → maintain behavioral state (connection counts, etc.)
  threat_detector  → evaluate state and fire Alert objects
  logger           → write packets, alerts, and SIEM logs
  reporter         → generate end-of-session report

Modes
-----
  live     : Sniff a live network interface (requires root / admin)
  replay   : Re-analyze an existing .pcap file (no special perms needed)
  simulate : Generate synthetic attack traffic to test detectors (no network)

Usage
-----
  sudo python3 main.py --mode live --interface eth0
  sudo python3 main.py --mode live --interface eth0 --count 1000 --filter "tcp"
  python3 main.py --mode replay --pcap /path/to/capture.pcap
  python3 main.py --mode simulate
  python3 main.py --list-interfaces

See README.md for full usage guide and lab setup instructions.
=============================================================================
"""

import sys
import time
import signal
import logging
import argparse
import threading
from typing import Optional

# Project modules
from logger import setup_logging, ThreatLogger
from packet_capture import start_capture, replay_pcap, list_interfaces
from traffic_analyzer import TrafficAnalyzer
from threat_detector import ThreatDetector, ThreatConfig
from reporter import Reporter


# ---------------------------------------------------------------------------
# Graceful shutdown state
# ---------------------------------------------------------------------------

_shutdown_requested = False
_session_start_time: float = 0.0


def _handle_sigint(signum, frame):
    """Handle Ctrl-C: set flag so main loop exits cleanly."""
    global _shutdown_requested
    _shutdown_requested = True
    print("\n\n[*] Shutdown requested — finishing up...")


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    """
    Build and return the CLI argument parser.

    All configuration can be set via CLI flags. Config file support
    can be added later without changing the module interface.
    """
    p = argparse.ArgumentParser(
        prog="main.py",
        description=(
            "Network Traffic Analyzer & Threat Detection System\n"
            "For authorized lab use only."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo python3 main.py --mode live --interface eth0
  sudo python3 main.py --mode live --interface eth0 --count 500 --timeout 120
  python3 main.py --mode replay --pcap capture.pcap
  python3 main.py --mode simulate
  python3 main.py --list-interfaces
        """,
    )

    p.add_argument(
        "--mode",
        choices=["live", "replay", "simulate"],
        default="simulate",
        help="Capture mode (default: simulate)",
    )
    p.add_argument("--interface", "-i", default=None,
                   help="Network interface for live capture (e.g. eth0, Wi-Fi)")
    p.add_argument("--pcap", default=None,
                   help="Path to .pcap file for replay mode")
    p.add_argument("--filter", "-f", default="ip",
                   help="BPF filter string (default: 'ip')")
    p.add_argument("--count", "-c", type=int, default=0,
                   help="Max packets to capture (0 = unlimited)")
    p.add_argument("--timeout", "-t", type=int, default=None,
                   help="Capture timeout in seconds")
    p.add_argument("--log-dir", default="logs",
                   help="Directory for log files (default: logs/)")
    p.add_argument("--report-dir", default="reports",
                   help="Directory for report files (default: reports/)")
    p.add_argument("--window", type=int, default=60,
                   help="Detection window in seconds (default: 60)")
    p.add_argument("--no-splunk", action="store_true",
                   help="Disable Splunk KV log output")
    p.add_argument("--no-elk", action="store_true",
                   help="Disable ELK JSON log output")
    p.add_argument("--verbose", "-v", action="store_true",
                   help="Print every captured packet to terminal")
    p.add_argument("--log-level", default="INFO",
                   choices=["DEBUG", "INFO", "WARNING", "ERROR"],
                   help="Python logging level (default: INFO)")
    p.add_argument("--list-interfaces", action="store_true",
                   help="List available network interfaces and exit")

    # Threshold overrides
    p.add_argument("--port-scan-threshold", type=int, default=15)
    p.add_argument("--brute-force-threshold", type=int, default=10)
    p.add_argument("--excessive-conn-threshold", type=int, default=200)
    p.add_argument("--icmp-flood-threshold", type=int, default=50)
    p.add_argument("--syn-flood-threshold", type=int, default=100)

    return p


# ---------------------------------------------------------------------------
# Per-packet processing pipeline
# ---------------------------------------------------------------------------

def process_packet(record, analyzer: TrafficAnalyzer,
                   detector: ThreatDetector, threat_logger: ThreatLogger) -> None:
    """
    Pipeline for a single PacketRecord:
      1. Ingest into analyzer (update state)
      2. Evaluate for threats (query state)
      3. Log packet to CSV
      4. Log any alerts to all sinks

    This function is called from the capture callback in the sniff thread.
    Keep it fast — it runs for every single packet.
    """
    analyzer.ingest(record)
    alerts = detector.evaluate(record)
    threat_logger.log_packet(record)
    for alert in alerts:
        threat_logger.log_alert(alert)


# ---------------------------------------------------------------------------
# Simulate mode — synthetic attack traffic
# ---------------------------------------------------------------------------

def run_simulate_mode(
    analyzer: TrafficAnalyzer,
    detector: ThreatDetector,
    threat_logger: ThreatLogger,
) -> None:
    """
    Generate synthetic PacketRecord objects that mimic attack patterns.

    This mode requires no network interface, no root privileges, and
    no external tools. It is designed for:
      - Unit testing the detection engine
      - CI/CD pipeline validation
      - Lab demos without live network access
      - Verifying threshold calibration

    Simulated attacks:
      1. Nmap-style SYN port scan from 192.168.1.100
      2. SSH brute-force from 10.0.0.50
      3. ICMP flood from 172.16.0.5
      4. TCP SYN flood from 203.0.113.1
      5. Excessive connections from 192.168.1.200
    """
    from packet_capture import PacketRecord
    import random

    print("\n[*] Running SIMULATION mode — no real network capture")
    print("[*] Generating synthetic attack traffic...\n")
    now = time.time()

    # ------------------------------------------------------------------
    # Attack 1: Port scan — 192.168.1.100 probes 30 unique ports
    # ------------------------------------------------------------------
    print("[SIM] Generating port scan from 192.168.1.100...")
    for port in range(20, 50):
        r = PacketRecord(
            timestamp=now,
            src_ip="192.168.1.100",
            dst_ip="10.0.0.1",
            protocol="TCP",
            src_port=random.randint(40000, 60000),
            dst_port=port,
            tcp_flags=0x002,   # SYN only
            tcp_flags_str="SYN",
            ttl=64,
            packet_len=60,
        )
        process_packet(r, analyzer, detector, threat_logger)
        now += 0.01

    # ------------------------------------------------------------------
    # Attack 2: SSH brute-force — 10.0.0.50 gets RSTs on port 22
    # ------------------------------------------------------------------
    print("[SIM] Generating SSH brute-force from 10.0.0.50...")
    for _ in range(20):
        r = PacketRecord(
            timestamp=now,
            src_ip="10.0.0.50",
            dst_ip="192.168.1.1",
            protocol="TCP",
            src_port=random.randint(40000, 60000),
            dst_port=22,
            tcp_flags=0x004,   # RST
            tcp_flags_str="RST",
            ttl=64,
            packet_len=40,
        )
        process_packet(r, analyzer, detector, threat_logger)
        now += 0.05

    # ------------------------------------------------------------------
    # Attack 3: ICMP flood — 172.16.0.5 sends 80 ping packets
    # ------------------------------------------------------------------
    print("[SIM] Generating ICMP flood from 172.16.0.5...")
    for _ in range(80):
        r = PacketRecord(
            timestamp=now,
            src_ip="172.16.0.5",
            dst_ip="10.0.0.1",
            protocol="ICMP",
            icmp_type=8,  # Echo request
            ttl=64,
            packet_len=84,
        )
        process_packet(r, analyzer, detector, threat_logger)
        now += 0.005

    # ------------------------------------------------------------------
    # Attack 4: SYN flood — 203.0.113.1 sends 150 SYN packets
    # ------------------------------------------------------------------
    print("[SIM] Generating TCP SYN flood from 203.0.113.1...")
    for _ in range(150):
        r = PacketRecord(
            timestamp=now,
            src_ip="203.0.113.1",
            dst_ip="10.0.0.1",
            protocol="TCP",
            src_port=random.randint(1024, 65535),
            dst_port=80,
            tcp_flags=0x002,
            tcp_flags_str="SYN",
            ttl=random.randint(32, 128),  # Randomized TTL typical of spoofed SYN floods
            packet_len=60,
        )
        process_packet(r, analyzer, detector, threat_logger)
        now += 0.002

    # ------------------------------------------------------------------
    # Attack 5: Excessive connections — 192.168.1.200 sends 300 packets
    # ------------------------------------------------------------------
    print("[SIM] Generating excessive connections from 192.168.1.200...")
    for _ in range(300):
        r = PacketRecord(
            timestamp=now,
            src_ip="192.168.1.200",
            dst_ip="10.0.0.1",
            protocol="TCP",
            src_port=random.randint(1024, 65535),
            dst_port=random.choice([80, 443, 8080]),
            tcp_flags=0x002,
            tcp_flags_str="SYN",
            ttl=64,
            packet_len=60,
        )
        process_packet(r, analyzer, detector, threat_logger)
        now += 0.001

    # ------------------------------------------------------------------
    # Normal traffic (baseline)
    # ------------------------------------------------------------------
    print("[SIM] Generating baseline normal traffic...")
    normal_ips = ["192.168.1.10", "192.168.1.11", "192.168.1.12"]
    for _ in range(50):
        r = PacketRecord(
            timestamp=now,
            src_ip=random.choice(normal_ips),
            dst_ip="8.8.8.8",
            protocol="UDP",
            src_port=random.randint(1024, 65535),
            dst_port=53,
            ttl=64,
            packet_len=random.randint(50, 200),
        )
        process_packet(r, analyzer, detector, threat_logger)
        now += 0.1

    print("\n[*] Simulation complete.\n")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> int:
    """
    Application entry point.

    Returns 0 on success, 1 on error.
    """
    global _session_start_time, _shutdown_requested

    parser = build_arg_parser()
    args = parser.parse_args()

    # --- Setup Python logging first -----------------------------------------
    setup_logging(
        level=args.log_level,
        log_file=f"{args.log_dir}/system.log",
    )
    log = logging.getLogger("main")

    # --- Handle --list-interfaces -------------------------------------------
    if args.list_interfaces:
        ifaces = list_interfaces()
        print("Available network interfaces:")
        for i, iface in enumerate(ifaces, 1):
            print(f"  {i:>3}. {iface}")
        return 0

    # --- Validate mode-specific args ----------------------------------------
    if args.mode == "live" and not args.interface:
        # Auto-detect default interface
        log.warning("No --interface specified. Scapy will use its default.")
    if args.mode == "replay" and not args.pcap:
        parser.error("--mode replay requires --pcap <path>")

    # --- Initialize subsystems ----------------------------------------------
    threat_config = ThreatConfig(
        port_scan_threshold=args.port_scan_threshold,
        brute_force_threshold=args.brute_force_threshold,
        excessive_conn_threshold=args.excessive_conn_threshold,
        icmp_flood_threshold=args.icmp_flood_threshold,
        syn_flood_threshold=args.syn_flood_threshold,
    )

    analyzer = TrafficAnalyzer(window_seconds=args.window)
    detector = ThreatDetector(analyzer, threat_config)
    threat_logger = ThreatLogger(
        log_dir=args.log_dir,
        enable_splunk=not args.no_splunk,
        enable_elk=not args.no_elk,
        verbose_terminal=args.verbose,
    )
    reporter = Reporter(analyzer, threat_logger, report_dir=args.report_dir)

    # Register SIGINT handler for graceful Ctrl-C
    signal.signal(signal.SIGINT, _handle_sigint)

    _session_start_time = time.time()

    # --- Dispatch to chosen mode --------------------------------------------
    try:
        if args.mode == "simulate":
            run_simulate_mode(analyzer, detector, threat_logger)

        elif args.mode == "replay":
            log.info("Replay mode: %s", args.pcap)
            replay_pcap(
                pcap_path=args.pcap,
                callback=lambda r: process_packet(r, analyzer, detector, threat_logger),
            )

        elif args.mode == "live":
            log.info("Live capture mode | interface=%s", args.interface or "default")
            print(f"[*] Capturing on {args.interface or 'default'} — press Ctrl-C to stop\n")
            start_capture(
                interface=args.interface,
                packet_count=args.count,
                bpf_filter=args.filter,
                timeout=args.timeout,
                callback=lambda r: process_packet(r, analyzer, detector, threat_logger),
            )

    except PermissionError:
        print("\n[!] ERROR: Root/Administrator privileges required for live capture.")
        print("    Run: sudo python3 main.py --mode live\n")
        return 1
    except FileNotFoundError as e:
        print(f"\n[!] ERROR: {e}\n")
        return 1
    except KeyboardInterrupt:
        pass  # Handled by SIGINT handler
    finally:
        # Always generate report and clean up
        duration = time.time() - _session_start_time
        reporter.generate(session_duration_seconds=duration)
        analyzer.stop()
        threat_logger.stop()
        log.info("Session ended. Duration: %.1fs", duration)

    return 0


if __name__ == "__main__":
    sys.exit(main())
