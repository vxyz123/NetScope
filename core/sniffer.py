"""
sniffer.py
----------
Thread-safe packet capture engine using Scapy.
Runs sniffing on a background daemon thread and pushes
parsed packet dicts into a thread-safe queue consumed by the GUI.
"""

import logging
import queue
import threading
from typing import Optional

from scapy.all import AsyncSniffer, IFACES

from core.parser import parse_packet

logger = logging.getLogger(__name__)


def get_available_interfaces():
    """
    Returns a list of friendly interface strings suitable for UI dropdowns.
    Always includes 'All Interfaces (Any)' at index 0.
    """
    choices = ["All Interfaces (Any)"]
    for iface in IFACES.values():
        name = iface.name
        desc = getattr(iface, "description", "")
        ip = getattr(iface, "ip", "")

        if ip and ip != "0.0.0.0":
            label = f"{name} ({ip})"
        elif desc and desc != name and len(desc) < 40:
            label = f"{name} ({desc})"
        else:
            label = name

        if label not in choices:
            choices.append(label)

    return choices


def resolve_interface(friendly_name: str):
    """
    Resolve a friendly interface name string (e.g. 'All Interfaces (Any)', 'Wi-Fi (192.168.1.71)')
    to either a list of Scapy NetworkInterface objects or a single Scapy NetworkInterface object.
    """
    if not friendly_name or friendly_name in ("All Interfaces (Any)", "All Interfaces", "ALL", "All", "any"):
        logger.debug("Resolved '%s' -> %d Scapy interface(s)", friendly_name, len(IFACES))
        return list(IFACES.values())

    # Strip parenthetical annotations e.g. "Wi-Fi (192.168.1.71)" -> "Wi-Fi"
    clean_name = friendly_name.split(" (")[0].strip()

    # Try exact match against IFACES
    for iface in IFACES.values():
        if (iface.name == clean_name or 
            getattr(iface, "description", "") == clean_name or
            getattr(iface, "network_name", "") == clean_name or
            getattr(iface, "win_name", "") == clean_name or
            getattr(iface, "ip", "") == clean_name):
            logger.debug("Resolved '%s' -> %s", friendly_name, iface)
            return iface

    # Try partial/fuzzy match
    for iface in IFACES.values():
        if (clean_name.lower() in iface.name.lower() or 
            clean_name.lower() in getattr(iface, "description", "").lower() or
            clean_name.lower() in getattr(iface, "network_name", "").lower()):
            logger.debug("Fuzzy resolved '%s' -> %s", friendly_name, iface)
            return iface

    # Fallback — works on Linux/macOS where names match directly
    logger.debug("No IFACES match for '%s', using as-is.", friendly_name)
    return friendly_name


class PacketSniffer:
    """
    Manages the full lifecycle of a Scapy packet capture session.

    Attributes:
        interface   : Friendly interface name (resolved to Scapy object on start).
        packet_queue: Thread-safe queue; GUI reads parsed dicts from here.
        _sniffer    : Underlying Scapy AsyncSniffer instance.
        _paused     : Threading event — cleared means capture is paused.
        _running    : True while a capture session is active.
    """

    def __init__(self, interface: str, packet_queue: queue.Queue) -> None:
        self.interface: str = interface
        self.packet_queue: queue.Queue = packet_queue

        self._sniffer: Optional[AsyncSniffer] = None
        self._paused: threading.Event = threading.Event()
        self._paused.set()          # not paused by default
        self._running: bool = False

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def start(self, bpf_filter: str = "") -> None:
        """Start packet capture on the configured interface."""
        if self._running:
            logger.warning("Sniffer already running — ignoring start().")
            return

        self._running = True
        self._paused.set()

        # Resolve friendly name -> Scapy NetworkInterface object (required on Windows)
        resolved_iface = resolve_interface(self.interface)

        kwargs = {
            "iface": resolved_iface,
            "prn":   self._handle_packet,
            "store": False,
            "promisc": False,
        }
        if bpf_filter:
            kwargs["filter"] = bpf_filter

        self._sniffer = AsyncSniffer(**kwargs)
        self._sniffer.start()
        logger.info("Capture started on interface: %s", self.interface)

    def stop(self) -> None:
        """Stop packet capture and clean up."""
        if not self._running:
            return

        self._running = False
        self._paused.set()          # unblock any waiting thread

        if self._sniffer and self._sniffer.running:
            self._sniffer.stop()

        self._sniffer = None
        logger.info("Capture stopped.")

    def pause(self) -> None:
        """Pause packet processing (packets are dropped while paused)."""
        if self._running and self._paused.is_set():
            self._paused.clear()
            logger.info("Capture paused.")

    def resume(self) -> None:
        """Resume packet processing after a pause."""
        if self._running and not self._paused.is_set():
            self._paused.set()
            logger.info("Capture resumed.")

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def is_paused(self) -> bool:
        return not self._paused.is_set()

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _handle_packet(self, raw_packet) -> None:
        """
        Scapy callback — called for every captured packet.
        Blocks while paused, then parses and enqueues the packet dict.
        """
        self._paused.wait()         # blocks here when paused

        if not self._running:
            return

        try:
            parsed = parse_packet(raw_packet)
            self.packet_queue.put_nowait(parsed)
        except queue.Full:
            logger.warning("Packet queue full — dropping packet.")
        except Exception as exc:
            logger.error("Error handling packet: %s", exc)
