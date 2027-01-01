# NetScope — Organization LAN Host Discovery

![Python](https://img.shields.io/badge/Python-3.13+-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Status-Active-brightgreen)

---

## Project Overview

NetScope is a desktop application for inventorying devices on organization-owned LANs.
The initial release is deliberately scoped to approved IPv4 subnets, authorized network
interfaces, host discovery, and an auditable inventory workflow.

NetScope is not a general-purpose packet sniffer, mobile application, or unrestricted
network scanner. Raw packet capture on Android and iOS is not supported by the current
desktop architecture, and discovery must only run against subnets the operator is
authorized to assess.

---

## MVP Scope

- Desktop application for Windows, Linux, and macOS
- Discovery restricted to explicitly approved IPv4 subnets
- ARP-based LAN host discovery on the selected local interface
- Inventory fields: IP address, MAC address, hostname where available, first/last seen
- SQLite-backed inventory history
- CSV/JSON export for inventory reports
- Operator audit log with subnet, interface, timestamp, and result count
- Clear warning and confirmation before a discovery run

## Explicit Non-Goals for the Initial Release

- Android and iOS applications
- Internet-wide or unrestricted CIDR scanning
- Vulnerability exploitation or active service exploitation
- Packet replay, remote capture, or arbitrary plugin execution
- "All features" from the broader packet-analysis technical ecosystem
- Discovery against networks without explicit authorization

---

## Architecture

```
NetScope/
│
├── main.py                  # Application entry point
│
├── gui/
│   ├── dashboard.py         # Live graph + stats cards
│   ├── packet_table.py      # Scrollable packet list table
│   ├── packet_details.py    # Packet inspector panel
│   └── settings.py          # Interface selector + preferences
│
├── core/
│   ├── sniffer.py           # Scapy-based packet capture engine
│   ├── parser.py            # Protocol parsing and field extraction
│   ├── filters.py           # Packet filtering logic
│   ├── exporter.py          # CSV / JSON / TXT / PCAP export
│   └── statistics.py        # Packet counters and traffic stats
│
├── database/
│   └── database.py          # SQLite storage and queries
│
├── assets/                  # Icons, images
├── logs/                    # Runtime logs
├── exports/                 # Exported capture files
├── requirements.txt
└── README.md
```

---

## Installation

### 1. Clone the repository
```bash
git clone https://github.com/<your-username>/NetScope.git
cd NetScope
```

### 2. Create a virtual environment
```bash
python -m venv venv
venv\Scripts\activate        # Windows
source venv/bin/activate     # Linux/macOS
```

### 3. Install dependencies
```bash
pip install -r requirements.txt
```

### 4. Install Npcap (Windows only)
Download and install from: https://npcap.com/#download
Required for Scapy to capture packets on Windows.

### 5. Run the application
```bash
python main.py
```

> **Note:** Run as Administrator on Windows or with `sudo` on Linux/macOS for raw packet capture.

---

## Requirements

| Package        | Version   | Purpose                        |
|----------------|-----------|--------------------------------|
| scapy          | >=2.5.0   | Packet capture and parsing     |
| customtkinter  | >=5.2.0   | Modern dark-themed GUI         |
| psutil         | >=5.9.0   | Network interface enumeration  |
| matplotlib     | >=3.7.0   | Live traffic graph             |
| requests       | >=2.31.0  | GeoIP / Whois lookups          |

---

## Intended Usage

1. Launch the desktop app: `python main.py`
2. Select the interface connected to the organization LAN
3. Enter only an approved subnet, for example `192.168.10.0/24`
4. Confirm authorization for the target subnet
5. Run host discovery
6. Review IP, MAC, and hostname inventory results
7. Export the approved inventory as CSV or JSON

The existing packet-capture implementation remains available as a technical foundation,
but the product direction and acceptance criteria are organization LAN host discovery.

---

## Screenshots

> *(Screenshots will be added after UI implementation)*

| Dashboard | Packet Table | Packet Inspector |
|-----------|-------------|-----------------|
| ![dashboard](#) | ![table](#) | ![inspector](#) |

---

## Documentation

The following diagrams are included in the project documentation:

- Flowchart — Packet capture and processing flow
- Use Case Diagram — User interactions with the system
- Class Diagram — Module relationships and class structure
- Sequence Diagram — Packet capture to display sequence
- Architecture Diagram — Full system component overview

---

## Later Scope

Potential later additions require a separate product decision and must preserve subnet
authorization controls:

- Scheduled discovery and change alerts
- Organization-managed approved-subnet profiles
- Optional DNS and DHCP-derived hostname enrichment
- Role-based inventory access and reporting
- Mobile companion for read-only reporting only
- Server-backed multi-site inventory

---

## Disclaimer

NetScope is intended for **educational and authorized network monitoring only**.
Do not use this tool on networks you do not own or have explicit permission to monitor.
Unauthorized packet sniffing may be illegal in your jurisdiction.

---

## License

MIT License — see [LICENSE](LICENSE) for details.

---

## Author

Built for cybersecurity internship portfolio and GitHub showcase.
