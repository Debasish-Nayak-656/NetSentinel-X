"""
=============================================================================
reporter.py — Network Traffic Analyzer and Threat Detection System
=============================================================================
ROLE: Post-capture reporting and metrics dashboard.

This module generates a structured summary report after a capture session
ends (or on demand). It reads aggregate stats from TrafficAnalyzer and the
ThreatLogger to produce:

  1. Console summary — printed to terminal at session end
  2. JSON report     — machine-readable, saved to reports/
  3. Text report     — human-readable, saved to reports/

The reporter is completely read-only — it never modifies analyzer state.
=============================================================================
"""

import json
import logging
import datetime
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


class Reporter:
    """
    Generates summary reports from a completed capture session.

    Parameters
    ----------
    analyzer    : TrafficAnalyzer instance (read-only access)
    threat_logger : ThreatLogger instance (read-only access)
    report_dir  : Directory where report files are saved
    """

    def __init__(self, analyzer, threat_logger, report_dir: str = "reports"):
        self.analyzer = analyzer
        self.threat_logger = threat_logger
        self.report_dir = Path(report_dir)
        self.report_dir.mkdir(parents=True, exist_ok=True)

    # -----------------------------------------------------------------------
    # Public: generate all report formats
    # -----------------------------------------------------------------------

    def generate(self, session_duration_seconds: Optional[float] = None) -> dict:
        """
        Build the full report dict and write text + JSON files.

        Parameters
        ----------
        session_duration_seconds : Total capture duration for rate calculations.
                                   If None, rates are omitted.

        Returns
        -------
        dict — the full report as a Python dict.
        """
        stats = self.analyzer.get_statistics()
        report = self._build_report(stats, session_duration_seconds)

        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        json_path = self.report_dir / f"report_{timestamp}.json"
        text_path = self.report_dir / f"report_{timestamp}.txt"

        # Write JSON
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)

        # Write text
        text = self._render_text(report)
        with open(text_path, "w", encoding="utf-8") as f:
            f.write(text)

        # Print to terminal
        self._print_summary(report)

        logger.info("Report written: %s | %s", json_path, text_path)
        report["_files"] = {"json": str(json_path), "text": str(text_path)}
        return report

    # -----------------------------------------------------------------------
    # Private: build report dict
    # -----------------------------------------------------------------------

    def _build_report(self, stats: dict, duration: Optional[float]) -> dict:
        """Assemble all metrics into a structured report dict."""
        total = stats["total_packets"]
        alerts = self.threat_logger.alert_count

        report = {
            "report_generated": datetime.datetime.now().isoformat(),
            "session_duration_seconds": round(duration, 1) if duration else "N/A",
            "summary": {
                "total_packets_captured": total,
                "total_security_alerts": alerts,
                "tracked_unique_ips": stats.get("tracked_ips", "N/A"),
            },
            "protocol_breakdown": stats["protocol_counts"],
            "top_source_ips": [
                {"ip": ip, "packet_count": count}
                for ip, count in stats["top_src_ips"]
            ],
            "top_destination_ports": [
                {"port": port, "packet_count": count, "service": _port_service(port)}
                for port, count in stats["top_dst_ports"]
            ],
            "alert_breakdown": {
                "total_alerts": alerts,
            },
            "log_files": self.threat_logger.get_log_paths(),
        }

        if duration and duration > 0:
            report["summary"]["packets_per_second"] = round(total / duration, 2)
            report["summary"]["alerts_per_minute"] = round(alerts / (duration / 60), 2) if duration >= 60 else "N/A"

        return report

    def _render_text(self, report: dict) -> str:
        """Render the report dict as a human-readable text string."""
        lines = []
        sep = "=" * 64
        lines.append(sep)
        lines.append("  NETWORK TRAFFIC ANALYZER — SESSION REPORT")
        lines.append(sep)
        lines.append(f"  Generated : {report['report_generated']}")
        lines.append(f"  Duration  : {report['session_duration_seconds']}s")
        lines.append("")

        s = report["summary"]
        lines.append("  SUMMARY")
        lines.append(f"    Total Packets Captured : {s['total_packets_captured']}")
        lines.append(f"    Total Security Alerts  : {s['total_security_alerts']}")
        lines.append(f"    Tracked Unique IPs     : {s['tracked_unique_ips']}")
        if "packets_per_second" in s:
            lines.append(f"    Packets / Second       : {s['packets_per_second']}")
        lines.append("")

        lines.append("  PROTOCOL BREAKDOWN")
        for proto, count in sorted(report["protocol_breakdown"].items(), key=lambda x: -x[1]):
            lines.append(f"    {proto:<10} : {count}")
        lines.append("")

        lines.append("  TOP 10 SOURCE IPs")
        for i, entry in enumerate(report["top_source_ips"], 1):
            lines.append(f"    {i:>2}. {entry['ip']:<20} {entry['packet_count']} pkts")
        lines.append("")

        lines.append("  TOP 10 DESTINATION PORTS")
        for i, entry in enumerate(report["top_destination_ports"], 1):
            lines.append(
                f"    {i:>2}. Port {entry['port']:<6} ({entry['service']:<15}) {entry['packet_count']} pkts"
            )
        lines.append("")
        lines.append(sep)
        return "\n".join(lines)

    def _print_summary(self, report: dict) -> None:
        """Print a compact version of the report to terminal."""
        try:
            from logger import Color
        except ImportError:
            class Color:
                BOLD = CYAN = GREEN = YELLOW = RED = RESET = ""

        print(f"\n{Color.BOLD}{Color.CYAN}{'═'*64}")
        print("  SESSION REPORT")
        print(f"{'═'*64}{Color.RESET}")

        s = report["summary"]
        print(f"  {Color.GREEN}Packets Captured : {s['total_packets_captured']}{Color.RESET}")
        print(f"  {Color.YELLOW if s['total_security_alerts'] else Color.GREEN}"
              f"Security Alerts  : {s['total_security_alerts']}{Color.RESET}")

        print(f"\n  {Color.BOLD}TOP SOURCE IPs:{Color.RESET}")
        for entry in report["top_source_ips"][:5]:
            print(f"    {entry['ip']:<20} {entry['packet_count']} packets")

        print(f"\n  {Color.BOLD}TOP DESTINATION PORTS:{Color.RESET}")
        for entry in report["top_destination_ports"][:5]:
            print(f"    Port {entry['port']:<6} ({entry['service']}) — {entry['packet_count']} packets")

        print(f"\n  Log files: {report['log_files']['traffic_csv']}")
        print(f"{'═'*64}\n")


# ---------------------------------------------------------------------------
# Helper: port → service name lookup
# ---------------------------------------------------------------------------

_WELL_KNOWN_PORTS = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet",
    25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP",
    161: "SNMP", 443: "HTTPS", 445: "SMB", 514: "Syslog",
    993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 9200: "Elasticsearch",
    27017: "MongoDB",
}


def _port_service(port: int) -> str:
    """Return a service name for a well-known port, or 'Unknown'."""
    return _WELL_KNOWN_PORTS.get(int(port), "Unknown")
