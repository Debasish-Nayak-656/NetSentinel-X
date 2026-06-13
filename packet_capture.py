"""
=============================================================================
packet_capture.py — Network Traffic Analyzer and Threat Detection System
=============================================================================
ROLE: Low-level packet capture layer.

This module is responsible for:
  - Sniffing live network packets using Scapy
  - Extracting raw fields (IPs, ports, protocol, timestamp, flags)
  - Normalizing each packet into a Python dict for downstream analysis
  - Providing both live-capture and PCAP-file replay modes

DESIGN PHILOSOPHY:
  All capture logic lives here. No threat logic, no alerting, no logging.
  Other modules import `parse_packet()` and `start_capture()` only.
=============================================================================
"""

import time
import logging
from dataclasses import dataclass, field, asdict
from typing import Optional, Callable

# Suppress Scapy's IPv6 routing warning on startup
import logging as _logging
_logging.getLogger("scapy.runtime").setLevel(_logging.ERROR)

from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, Ether, Raw

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data structure representing one normalized packet
# ---------------------------------------------------------------------------

@dataclass
class PacketRecord:
    """
    A normalized, serializable representation of a captured network packet.

    Fields
    ------
    timestamp       : Unix epoch float when the packet was captured
    src_ip          : Source IP address (string)
    dst_ip          : Destination IP address (string)
    protocol        : Protocol name: TCP | UDP | ICMP | ARP | OTHER
    src_port        : Source port (int) — 0 for non-TCP/UDP
    dst_port        : Destination port (int) — 0 for non-TCP/UDP
    packet_len      : Total captured byte length
    tcp_flags       : Raw TCP flags integer (None for non-TCP)
    tcp_flags_str   : Human-readable flags e.g. "SYN", "SYN-ACK", "FIN"
    icmp_type       : ICMP type code (None for non-ICMP)
    ttl             : IP Time-To-Live
    raw_payload     : First 64 bytes of payload (hex string) for forensics
    """
    timestamp: float = 0.0
    src_ip: str = ""
    dst_ip: str = ""
    protocol: str = "OTHER"
    src_port: int = 0
    dst_port: int = 0
    packet_len: int = 0
    tcp_flags: Optional[int] = None
    tcp_flags_str: str = ""
    icmp_type: Optional[int] = None
    ttl: int = 0
    raw_payload: str = ""

    def to_dict(self) -> dict:
        """Return packet as plain dict (CSV / JSON ready)."""
        return asdict(self)


# ---------------------------------------------------------------------------
# TCP flag decoder
# ---------------------------------------------------------------------------

_TCP_FLAG_BITS = {
    0x001: "FIN",
    0x002: "SYN",
    0x004: "RST",
    0x008: "PSH",
    0x010: "ACK",
    0x020: "URG",
    0x040: "ECE",
    0x080: "CWR",
}


def decode_tcp_flags(flags: int) -> str:
    """
    Convert raw TCP flags integer to a readable string.

    Examples
    --------
    decode_tcp_flags(0x002)  -> "SYN"
    decode_tcp_flags(0x012)  -> "SYN-ACK"
    decode_tcp_flags(0x004)  -> "RST"
    """
    active = [name for bit, name in _TCP_FLAG_BITS.items() if flags & bit]
    return "-".join(active) if active else "NONE"


# ---------------------------------------------------------------------------
# Core packet parsing
# ---------------------------------------------------------------------------

def parse_packet(scapy_pkt) -> Optional[PacketRecord]:
    """
    Transform a raw Scapy packet object into a PacketRecord.

    Parameters
    ----------
    scapy_pkt : scapy.packet.Packet
        The raw packet received from Scapy's sniff() callback.

    Returns
    -------
    PacketRecord if the packet has an IP layer, else None.

    Notes
    -----
    - Non-IP packets (pure ARP, raw Ethernet) return None and are discarded.
    - Ports default to 0 for ICMP so downstream code avoids None checks.
    """
    if not scapy_pkt.haslayer(IP):
        return None

    ip_layer = scapy_pkt[IP]
    record = PacketRecord(
        timestamp=float(scapy_pkt.time),
        src_ip=ip_layer.src,
        dst_ip=ip_layer.dst,
        ttl=ip_layer.ttl,
        packet_len=len(scapy_pkt),
    )

    # Protocol-specific fields
    if scapy_pkt.haslayer(TCP):
        tcp = scapy_pkt[TCP]
        record.protocol = "TCP"
        record.src_port = int(tcp.sport)
        record.dst_port = int(tcp.dport)
        record.tcp_flags = int(tcp.flags)
        record.tcp_flags_str = decode_tcp_flags(int(tcp.flags))

    elif scapy_pkt.haslayer(UDP):
        udp = scapy_pkt[UDP]
        record.protocol = "UDP"
        record.src_port = int(udp.sport)
        record.dst_port = int(udp.dport)

    elif scapy_pkt.haslayer(ICMP):
        icmp = scapy_pkt[ICMP]
        record.protocol = "ICMP"
        record.icmp_type = int(icmp.type)

    else:
        record.protocol = "OTHER"

    # Raw payload — first 64 bytes as hex for forensics / IDS matching
    if scapy_pkt.haslayer(Raw):
        payload_bytes = bytes(scapy_pkt[Raw].load)[:64]
        record.raw_payload = payload_bytes.hex()

    return record


# ---------------------------------------------------------------------------
# Capture orchestration
# ---------------------------------------------------------------------------

def start_capture(
    interface: Optional[str] = None,
    packet_count: int = 0,
    bpf_filter: str = "ip",
    callback: Optional[Callable[[PacketRecord], None]] = None,
    timeout: Optional[int] = None,
) -> list:
    """
    Start live packet capture on the specified network interface.

    Parameters
    ----------
    interface    : Network interface name (e.g. "eth0", "Wi-Fi").
                   None → Scapy picks the default interface.
    packet_count : How many packets to capture before stopping.
                   0 → capture indefinitely (stop with Ctrl-C).
    bpf_filter   : Berkeley Packet Filter expression.
                   Default "ip" captures all IPv4 traffic.
    callback     : Called for EVERY parsed PacketRecord (real-time feed).
    timeout      : Stop after N seconds. None = no timeout.

    Returns
    -------
    list[PacketRecord]
    """
    captured_records: list = []

    def _scapy_callback(pkt):
        record = parse_packet(pkt)
        if record is None:
            return
        captured_records.append(record)
        if callback:
            callback(record)

    iface_label = interface or "default"
    logger.info(
        "Starting capture | interface=%s | filter='%s' | count=%s | timeout=%s",
        iface_label, bpf_filter,
        packet_count if packet_count else "unlimited",
        timeout if timeout else "none",
    )

    try:
        sniff(
            iface=interface,
            filter=bpf_filter,
            prn=_scapy_callback,
            count=packet_count,
            timeout=timeout,
            store=False,
        )
    except PermissionError:
        logger.error("Permission denied. Run as root/Administrator.")
        raise
    except OSError as exc:
        logger.error("Interface error (%s): %s", iface_label, exc)
        raise

    logger.info("Capture complete. Records parsed: %d", len(captured_records))
    return captured_records


def replay_pcap(pcap_path: str, callback: Optional[Callable[[PacketRecord], None]] = None) -> list:
    """
    Replay an existing .pcap / .pcapng file for offline analysis.

    Parameters
    ----------
    pcap_path : Path to the PCAP file.
    callback  : Optional per-record callback.

    Returns
    -------
    list[PacketRecord]
    """
    from scapy.all import rdpcap

    logger.info("Replaying PCAP: %s", pcap_path)
    packets = rdpcap(pcap_path)
    records = []
    for pkt in packets:
        record = parse_packet(pkt)
        if record:
            records.append(record)
            if callback:
                callback(record)
    logger.info("PCAP replay done. Records: %d", len(records))
    return records


def list_interfaces() -> list:
    """Return available network interfaces as a list of name strings."""
    from scapy.all import get_if_list
    return get_if_list()
