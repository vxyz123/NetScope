"""
parser.py
---------
Extracts structured fields from a raw Scapy packet.
Returns a flat dict consumed by the GUI, statistics engine,
database layer, and exporter — no Scapy objects leak outside this module.
"""

import logging
from datetime import datetime
from typing import Any

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet

logger = logging.getLogger(__name__)

# Protocols that run over TCP/UDP and need port-based detection
_PORT_PROTOCOLS: dict[int, str] = {
    80:   "HTTP",
    443:  "HTTPS",
    53:   "DNS",
    67:   "DHCP",
    68:   "DHCP",
    8080: "HTTP",
}


def parse_packet(packet: Packet) -> dict[str, Any]:
    """
    Parse a raw Scapy packet into a flat dictionary.

    Returns a dict with keys:
        timestamp, src_ip, dst_ip, src_mac, dst_mac,
        src_port, dst_port, protocol, length, ttl,
        flags, raw_bytes, summary, layers
    """
    result: dict[str, Any] = {
        "timestamp":  datetime.now().strftime("%H:%M:%S.%f")[:-3],
        "src_ip":     "",
        "dst_ip":     "",
        "src_mac":    "",
        "dst_mac":    "",
        "src_port":   "",
        "dst_port":   "",
        "protocol":   "UNKNOWN",
        "length":     len(packet),
        "ttl":        "",
        "flags":      "",
        "raw_bytes":  bytes(packet),
        "summary":    packet.summary(),
        "layers":     _get_layers(packet),
    }

    try:
        _parse_ethernet(packet, result)
        _parse_network(packet, result)
        _parse_transport(packet, result)
        _detect_application(packet, result)
    except Exception as exc:
        logger.debug("Partial parse error: %s", exc)

    return result


# ------------------------------------------------------------------
# Layer parsers
# ------------------------------------------------------------------

def _parse_ethernet(packet: Packet, result: dict) -> None:
    """Extract MAC addresses from the Ethernet layer."""
    if packet.haslayer(Ether):
        eth = packet[Ether]
        result["src_mac"] = eth.src
        result["dst_mac"] = eth.dst


def _parse_network(packet: Packet, result: dict) -> None:
    """Extract IP fields; handles both IPv4 and IPv6."""
    if packet.haslayer(IP):
        ip = packet[IP]
        result["src_ip"]   = ip.src
        result["dst_ip"]   = ip.dst
        result["ttl"]      = ip.ttl
        result["protocol"] = _ip_proto_name(ip.proto)

    elif packet.haslayer(IPv6):
        ip6 = packet[IPv6]
        result["src_ip"]   = ip6.src
        result["dst_ip"]   = ip6.dst
        result["ttl"]      = ip6.hlim
        result["protocol"] = "IPv6"

    elif packet.haslayer(ARP):
        arp = packet[ARP]
        result["src_ip"]   = arp.psrc
        result["dst_ip"]   = arp.pdst
        result["protocol"] = "ARP"


def _parse_transport(packet: Packet, result: dict) -> None:
    """Extract ports and TCP flags from transport layer."""
    if packet.haslayer(TCP):
        tcp = packet[TCP]
        result["src_port"] = tcp.sport
        result["dst_port"] = tcp.dport
        result["flags"]    = _tcp_flags(tcp.flags)

    elif packet.haslayer(UDP):
        udp = packet[UDP]
        result["src_port"] = udp.sport
        result["dst_port"] = udp.dport


def _detect_application(packet: Packet, result: dict) -> None:
    """
    Refine protocol label using application-layer detection.
    Priority: explicit layer check > port-based heuristic.
    """
    if packet.haslayer(DNS):
        result["protocol"] = "DNS"
        return

    if packet.haslayer(HTTPRequest) or packet.haslayer(HTTPResponse):
        result["protocol"] = "HTTP"
        return

    # Port-based fallback
    for port in (result["src_port"], result["dst_port"]):
        if port in _PORT_PROTOCOLS:
            result["protocol"] = _PORT_PROTOCOLS[port]
            return


# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------

def _ip_proto_name(proto_num: int) -> str:
    """Map IP protocol number to a human-readable name."""
    mapping = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}
    return mapping.get(proto_num, f"PROTO-{proto_num}")


def _tcp_flags(flags) -> str:
    """Convert Scapy TCP flags object to a readable string like 'SYN ACK'."""
    flag_map = {
        "F": "FIN", "S": "SYN", "R": "RST",
        "P": "PSH", "A": "ACK", "U": "URG",
        "E": "ECE", "C": "CWR",
    }
    return " ".join(v for k, v in flag_map.items() if k in str(flags))


def _get_layers(packet: Packet) -> list[str]:
    """Return a list of layer names present in the packet."""
    layers = []
    current = packet
    while current:
        layers.append(current.__class__.__name__)
        current = current.payload if current.payload else None
        if current and current.__class__.__name__ == "NoPayload":
            break
    return layers


def hex_dump(raw_bytes: bytes) -> str:
    """
    Format raw bytes as a classic hex dump.

    Example output:
        0000  45 00 00 3c  E..<
    """
    lines = []
    for i in range(0, len(raw_bytes), 16):
        chunk = raw_bytes[i:i + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{i:04x}  {hex_part:<47}  {ascii_part}")
    return "\n".join(lines)
