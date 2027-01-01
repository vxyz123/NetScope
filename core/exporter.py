"""
exporter.py
-----------
Exports captured packet lists to CSV, JSON, TXT, and PCAP formats.
All files are written to the exports/ directory with a timestamped filename.
raw_bytes and layers fields are excluded from text-based formats for readability.
"""

import csv
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# Output directory — created automatically if missing
_EXPORTS_DIR = Path(__file__).parent.parent / "exports"

# Fields written to CSV and TXT (excludes binary/internal fields)
_TEXT_FIELDS = [
    "timestamp", "src_ip", "dst_ip", "src_mac", "dst_mac",
    "src_port", "dst_port", "protocol", "length", "ttl", "flags", "summary",
]


class PacketExporter:
    """
    Writes a list of parsed packet dicts to disk in the requested format.

    Usage:
        exporter = PacketExporter()
        path = exporter.export(packets, "csv")
    """

    def __init__(self, exports_dir: Path = _EXPORTS_DIR) -> None:
        self._dir = exports_dir
        self._dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def export(self, packets: list[dict[str, Any]], fmt: str) -> Path:
        """
        Export packets to the given format.

        Args:
            packets : List of parsed packet dicts from parse_packet().
            fmt     : One of 'csv', 'json', 'txt', 'pcap'.

        Returns:
            Path to the written file.

        Raises:
            ValueError  : If fmt is not supported.
            RuntimeError: If the export fails.
        """
        fmt = fmt.lower().strip()
        dispatch = {
            "csv":  self._to_csv,
            "json": self._to_json,
            "txt":  self._to_txt,
            "pcap": self._to_pcap,
        }
        if fmt not in dispatch:
            raise ValueError(f"Unsupported export format: '{fmt}'. Choose from {list(dispatch)}")

        out_path = self._timestamped_path(fmt)
        try:
            dispatch[fmt](packets, out_path)
            logger.info("Exported %d packets to %s", len(packets), out_path)
            return out_path
        except Exception as exc:
            logger.error("Export failed (%s): %s", fmt, exc)
            raise RuntimeError(f"Export failed: {exc}") from exc

    # ------------------------------------------------------------------
    # Format writers
    # ------------------------------------------------------------------

    def _to_csv(self, packets: list[dict], path: Path) -> None:
        """Write packets as a CSV file with a header row."""
        with open(path, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=_TEXT_FIELDS, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(packets)

    def _to_json(self, packets: list[dict], path: Path) -> None:
        """
        Write packets as a JSON array.
        raw_bytes is hex-encoded so the file remains valid UTF-8 JSON.
        layers list is preserved as-is.
        """
        serialisable = []
        for p in packets:
            row = {k: v for k, v in p.items() if k != "raw_bytes"}
            if "raw_bytes" in p and isinstance(p["raw_bytes"], (bytes, bytearray)):
                row["raw_bytes"] = p["raw_bytes"].hex()
            serialisable.append(row)

        with open(path, "w", encoding="utf-8") as fh:
            json.dump(serialisable, fh, indent=2, default=str)

    def _to_txt(self, packets: list[dict], path: Path) -> None:
        """
        Write packets as a human-readable text report.
        Each packet is a numbered block with labelled fields.
        """
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(f"NetScope Capture Export\n")
            fh.write(f"Generated : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            fh.write(f"Total     : {len(packets)} packets\n")
            fh.write("=" * 60 + "\n\n")

            for idx, p in enumerate(packets, start=1):
                fh.write(f"[{idx}] {p.get('timestamp', '')}  {p.get('protocol', '')}\n")
                for field in _TEXT_FIELDS[1:]:   # skip timestamp, already shown
                    value = p.get(field, "")
                    if value not in ("", None):
                        fh.write(f"  {field:<12}: {value}\n")
                fh.write("\n")

    def _to_pcap(self, packets: list[dict], path: Path) -> None:
        """
        Write packets as a PCAP file using Scapy.
        Only packets that have raw_bytes are included.
        Imported here to avoid a hard Scapy dependency at module load.
        """
        from scapy.all import wrpcap
        from scapy.packet import Raw

        scapy_packets = []
        for p in packets:
            raw = p.get("raw_bytes")
            if raw:
                scapy_packets.append(Raw(load=raw))

        if not scapy_packets:
            raise RuntimeError("No raw packet data available for PCAP export.")

        wrpcap(str(path), scapy_packets)

    # ------------------------------------------------------------------
    # Helper
    # ------------------------------------------------------------------

    def _timestamped_path(self, ext: str) -> Path:
        """Generate a unique export filename using the current timestamp."""
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        return self._dir / f"netscope_capture_{ts}.{ext}"
