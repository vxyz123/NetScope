"""
filters.py
----------
Stateful packet filter.
The GUI updates filter criteria via setters; the sniffer/GUI loop
calls match() on every parsed packet dict to decide whether to display it.
"""

import logging
from typing import Any, Optional

logger = logging.getLogger(__name__)

# All protocols the UI can filter on
SUPPORTED_PROTOCOLS = {"TCP", "UDP", "ICMP", "ARP", "DNS", "HTTP", "HTTPS", "DHCP"}


class PacketFilter:
    """
    Holds the active filter state and evaluates packets against it.

    All criteria are AND-combined:
        a packet must satisfy every active criterion to pass.

    Attributes:
        _ip       : Filter by source OR destination IP substring.
        _protocol : Filter by exact protocol name (uppercase).
        _port     : Filter by source OR destination port number.
        _keyword  : Filter by keyword present in the packet summary.
    """

    def __init__(self) -> None:
        self._ip:       Optional[str] = None
        self._protocol: Optional[str] = None
        self._port:     Optional[int] = None
        self._keyword:  Optional[str] = None
        self._port_error: Optional[str] = None

    # ------------------------------------------------------------------
    # Setters — called by the GUI when the user changes filter controls
    # ------------------------------------------------------------------

    def set_ip(self, ip: str) -> None:
        """Filter by IP address substring. Empty string clears the filter."""
        self._ip = ip.strip().lower() or None

    def set_protocol(self, protocol: str) -> None:
        """Filter by protocol name. 'ALL' or empty string clears the filter."""
        value = protocol.strip().upper()
        self._protocol = value if value and value != "ALL" else None

    def set_port(self, port: str) -> None:
        """Filter by a valid TCP/UDP port; empty input clears the filter."""
        value = port.strip()
        self._port_error = None
        if not value:
            self._port = None
            return
        try:
            parsed = int(value)
        except ValueError:
            self._port = None
            self._port_error = "Port must be a number from 0 to 65535."
            return
        if not 0 <= parsed <= 65535:
            self._port = None
            self._port_error = "Port must be a number from 0 to 65535."
            return
        self._port = parsed

    def set_keyword(self, keyword: str) -> None:
        """Filter by keyword in packet summary. Empty string clears the filter."""
        self._keyword = keyword.strip().lower() or None

    def clear(self) -> None:
        """Remove all active filters."""
        self._ip = self._protocol = self._port = self._keyword = None
        self._port_error = None
        logger.debug("All filters cleared.")

    # ------------------------------------------------------------------
    # Core evaluation
    # ------------------------------------------------------------------

    def match(self, packet: dict[str, Any]) -> bool:
        """
        Return True if the packet satisfies all active filter criteria.
        Called once per packet in the GUI update loop — must be fast.
        """
        if self._port_error:
            return False
        if self._ip and not self._match_ip(packet):
            return False
        if self._protocol and not self._match_protocol(packet):
            return False
        if self._port is not None and not self._match_port(packet):
            return False
        if self._keyword and not self._match_keyword(packet):
            return False
        return True

    @property
    def is_active(self) -> bool:
        """True when at least one filter criterion is set."""
        return any([self._ip, self._protocol, self._port is not None, self._keyword, self._port_error])

    @property
    def validation_error(self) -> Optional[str]:
        """Return a user-facing error for an invalid filter value, if any."""
        return self._port_error

    @property
    def active_filters(self) -> dict[str, Any]:
        """Return a snapshot of the current filter state for display."""
        return {
            "ip":       self._ip,
            "protocol": self._protocol,
            "port":     self._port,
            "keyword":  self._keyword,
        }

    # ------------------------------------------------------------------
    # Private matchers
    # ------------------------------------------------------------------

    def _match_ip(self, packet: dict) -> bool:
        return (
            self._ip in str(packet.get("src_ip", "")).lower() or
            self._ip in str(packet.get("dst_ip", "")).lower()
        )

    def _match_protocol(self, packet: dict) -> bool:
        # The display protocol can be an application label (e.g. HTTPS), while
        # its packet still has a TCP layer.  Check both representations.
        return (
            packet.get("protocol", "").upper() == self._protocol or
            self._protocol in {str(layer).upper() for layer in packet.get("layers", [])}
        )

    def _match_port(self, packet: dict) -> bool:
        return (
            str(packet.get("src_port", "")) == str(self._port) or
            str(packet.get("dst_port", "")) == str(self._port)
        )

    def _match_keyword(self, packet: dict) -> bool:
        searchable = " ".join(
            str(packet.get(field, ""))
            for field in ("summary", "protocol", "src_ip", "dst_ip", "src_port", "dst_port", "flags")
        ).lower()
        return self._keyword in searchable
