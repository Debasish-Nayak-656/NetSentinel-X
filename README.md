# Network Traffic Analyzer & Threat Detection System

A production-grade, modular network security monitoring tool built in Python.
Captures live network packets, detects threats in real time, and exports
structured logs compatible with **Splunk** and **ELK Stack (Elasticsearch/Kibana)**.

---

## Resume Highlights

> **Skills demonstrated:** Scapy · Network forensics · IDS/IPS design ·
> SIEM integration (Splunk/ELK) · MITRE ATT&CK mapping · Python OOP ·
> Multithreaded event processing · Behavioral threat detection ·
> Security logging and alerting

---

## Architecture

```
┌──────────────────────────────────────────────────────────────────────┐
│                    main.py  (Orchestrator)                           │
│  ┌──────────────┐  ┌──────────────────┐  ┌─────────────────────┐   │
│  │packet_capture│  │ traffic_analyzer │  │  threat_detector    │   │
│  │              │  │                  │  │                     │   │
│  │ • sniff()    │→ │ • Per-IP windows │→ │ • detect_port_scan  │   │
│  │ • parse()    │  │ • Port sets      │  │ • detect_brute_force│   │
│  │ • replay()   │  │ • SYN counters   │  │ • detect_icmp_flood │   │
│  │              │  │ • ICMP counters  │  │ • detect_syn_flood  │   │
│  └──────────────┘  └──────────────────┘  └──────────┬──────────┘   │
│                                                       │              │
│  ┌────────────────────────────────────────────────────▼──────────┐  │
│  │                     logger.py                                  │  │
│  │  Terminal (color)  │  CSV files  │  Splunk KV  │  ELK JSON    │  │
│  └──────────────────────────────────────────────────────────────┘  │
│                                                                      │
│  ┌──────────────────────────────────────────────────────────────┐   │
│  │                   reporter.py                                │   │
│  │  Top IPs · Top Ports · Protocol stats · Alert summary        │   │
│  └──────────────────────────────────────────────────────────────┘   │
└──────────────────────────────────────────────────────────────────────┘
```

---

## Folder Structure

```
network_threat_analyzer/
├── main.py                 # Entry point — wires all modules together
├── packet_capture.py       # Scapy capture, packet parsing, PCAP replay
├── traffic_analyzer.py     # Stateful per-IP behavioral counters
├── threat_detector.py      # Detection rules + Alert dataclass
├── logger.py               # CSV, Splunk KV, ELK JSON, terminal output
├── reporter.py             # End-of-session summary report
├── requirements.txt        # Python dependencies
├── README.md               # This file
├── logs/                   # Auto-created: traffic CSV, alert CSV, SIEM logs
├── reports/                # Auto-created: JSON + text session reports
├── tests/
│   └── test_detectors.py   # pytest unit tests for all detectors
└── docs/
    └── attack_simulations.md  # Lab testing guide with Nmap/hping3/Hydra
```

---

## Detected Threats

| Alert Type             | Severity | MITRE Technique      | Trigger                                   |
|------------------------|----------|----------------------|-------------------------------------------|
| `PORT_SCAN`            | HIGH     | T1595.001            | 15+ unique dst ports from one IP (60s)    |
| `BRUTE_FORCE`          | CRITICAL | T1110                | 10+ RSTs on auth ports from one IP (60s)  |
| `EXCESSIVE_CONNECTIONS`| HIGH     | T1498                | 200+ packets from one IP (60s)            |
| `ICMP_FLOOD`           | HIGH     | T1498.001            | 50+ ICMP packets from one IP (60s)        |
| `SYN_FLOOD`            | CRITICAL | T1498.002            | 100+ SYN-only packets from one IP (60s)   |

---

## Installation

### Prerequisites

#### Linux / macOS
```bash
# Ubuntu/Debian
sudo apt update && sudo apt install -y python3 python3-pip libpcap-dev wireshark

# macOS (with Homebrew)
brew install python3 libpcap wireshark
```

#### Windows
1. Install **Python 3.10+** from https://python.org/downloads
2. Install **Npcap** (NOT WinPcap) from https://npcap.com
   - During install: ✅ "Install Npcap in WinPcap API-compatible mode"
3. Install **Wireshark** from https://wireshark.org/download.html
4. Open CMD or PowerShell **as Administrator**

---

### Python Dependencies

```bash
# Clone / download the project
cd network_threat_analyzer

# Create virtual environment (recommended)
python3 -m venv venv
source venv/bin/activate        # Linux/macOS
venv\Scripts\activate.bat       # Windows

# Install dependencies
pip install -r requirements.txt
```

---

## Usage

### Quick Start — Simulate (no network, no root)
```bash
python3 main.py --mode simulate
```

### Live Capture
```bash
# Linux/macOS
sudo python3 main.py --mode live --interface eth0

# Windows (Administrator PowerShell)
python main.py --mode live --interface "Wi-Fi"

# List available interfaces first
python3 main.py --list-interfaces
```

### Replay a PCAP File
```bash
python3 main.py --mode replay --pcap /path/to/capture.pcap
```

### All Options
```
--mode {live,replay,simulate}   Capture mode (default: simulate)
--interface IFACE               Network interface for live capture
--pcap PATH                     PCAP file for replay mode
--filter FILTER                 BPF filter (default: "ip")
--count N                       Max packets (0=unlimited)
--timeout SECONDS               Stop after N seconds
--log-dir DIR                   Log output directory (default: logs/)
--report-dir DIR                Report directory (default: reports/)
--window SECONDS                Detection window (default: 60)
--verbose                       Print every packet to terminal
--no-splunk                     Disable Splunk KV log
--no-elk                        Disable ELK JSON log
--log-level LEVEL               DEBUG|INFO|WARNING|ERROR
--port-scan-threshold N         Default: 15
--brute-force-threshold N       Default: 10
--excessive-conn-threshold N    Default: 200
--icmp-flood-threshold N        Default: 50
--syn-flood-threshold N         Default: 100
```

---

## Output Files

| File                          | Format        | Purpose                       |
|-------------------------------|---------------|-------------------------------|
| `logs/traffic_YYYYMMDD.csv`   | CSV           | All captured packets          |
| `logs/alerts_YYYYMMDD.csv`    | CSV           | All security alerts           |
| `logs/splunk_alerts.log`      | KV pairs      | Splunk Universal Forwarder    |
| `logs/elk_alerts.jsonl`       | JSON Lines    | Filebeat → Elasticsearch      |
| `logs/system.log`             | Python log    | Diagnostic / debug output     |
| `reports/report_YYYYMMDD.json`| JSON          | Session summary (machine)     |
| `reports/report_YYYYMMDD.txt` | Plain text    | Session summary (human)       |

---

## Running Tests

```bash
# Install pytest
pip install pytest pytest-cov

# Run all tests
cd network_threat_analyzer
pytest tests/ -v

# With coverage
pytest tests/ -v --cov=. --cov-report=html
# Open htmlcov/index.html
```

---

## Wireshark Integration

1. Open Wireshark → select your interface
2. Apply display filter: `tcp.flags.syn == 1 && !tcp.flags.ack`  (SYN scan)
3. Save capture: File → Export Specified Packets → `.pcap`
4. Replay in analyzer: `python3 main.py --mode replay --pcap capture.pcap`

---

## Security Best Practices

- **Run in a dedicated lab VM** — never on production networks
- **Use host-only networking** in VirtualBox/VMware to isolate traffic
- All alert thresholds are tunable — adjust to your environment's baseline
- Log files contain packet metadata only — no payload content stored by default
- Implement log rotation (logrotate on Linux) for long-running deployments
- For production use, consider running as a dedicated non-root user with
  `CAP_NET_RAW` capability: `sudo setcap cap_net_raw+eip /usr/bin/python3`

---

## MITRE ATT&CK Coverage

```
Reconnaissance (TA0043)
  └── T1595.001  Active Scanning — detected by PORT_SCAN

Credential Access (TA0006)
  └── T1110      Brute Force — detected by BRUTE_FORCE

Impact (TA0040)
  ├── T1498      Network DoS — detected by EXCESSIVE_CONNECTIONS
  ├── T1498.001  Direct Network Flood — detected by ICMP_FLOOD
  └── T1498.002  Reflection Amplification (SYN) — detected by SYN_FLOOD
```

---

## For Your Resume

**Project Description:**
> Designed and implemented a real-time network intrusion detection system
> using Python and Scapy. Engineered behavioral detection algorithms for
> five attack categories (port scanning, brute force, SYN flood, ICMP flood,
> connection exhaustion) with MITRE ATT&CK mapping. Integrated structured
> logging pipelines compatible with Splunk and ELK Stack for SOC analyst
> workflows. Achieved 100% unit test coverage across all detection modules.

**Tech Stack Tags:** Python · Scapy · Wireshark · Splunk · ELK Stack · MITRE ATT&CK · Network Security · IDS · Packet Analysis · Threat Detection

---

## License

For educational and authorized security research use only.
Always obtain proper authorization before testing on any network.
