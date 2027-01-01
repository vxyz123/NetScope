"""
packet_details.py
-----------------
Packet inspector panel — shown below or beside the packet table.
Displays full packet information across four tabs when a row is clicked:
    1. Details  — labelled field/value grid
    2. Hex Dump — classic offset + hex + ASCII view
    3. Raw      — raw bytes as a hex string
    4. Layers   — protocol stack breakdown
"""

import logging
import tkinter as tk
from tkinter import ttk
import customtkinter as ctk
from typing import Any, Optional

from core.parser import hex_dump

logger = logging.getLogger(__name__)

_BG         = "#0F172A"
_BG_WIDGET  = "#1E293B"
_FG         = "#F8FAFC"
_FG_DIM     = "#94A3B8"
_ACCENT     = "#38BDF8"
_GREEN      = "#4ADE80"
_YELLOW     = "#FBBF24"
_RED        = "#F87171"
_FONT_MONO  = ("Consolas", 12)
_FONT_UI    = ("Inter", 12)
_FONT_LABEL = ("Inter", 12, "bold")

# Fields shown in the Details tab with friendly labels
_DETAIL_FIELDS: list[tuple[str, str]] = [
    ("timestamp", "Timestamp"),
    ("protocol",  "Protocol"),
    ("src_ip",    "Source IP"),
    ("src_port",  "Source Port"),
    ("dst_ip",    "Destination IP"),
    ("dst_port",  "Destination Port"),
    ("src_mac",   "Source MAC"),
    ("dst_mac",   "Destination MAC"),
    ("length",    "Packet Length"),
    ("ttl",       "TTL"),
    ("flags",     "TCP Flags"),
    ("summary",   "Summary"),
    ("layers",    "Layers"),
]

# Protocol → accent colour for the header badge
_PROTO_BADGE: dict[str, str] = {
    "TCP":   "#38BDF8",
    "UDP":   "#C084FC",
    "ICMP":  "#4ADE80",
    "ARP":   "#FBBF24",
    "DNS":   "#C084FC",
    "HTTP":  "#38BDF8",
    "HTTPS": "#38BDF8",
    "DHCP":  "#C084FC",
}


class PacketDetailsPanel(ctk.CTkFrame):
    """
    Four-tab packet inspector panel.

    Call load(packet) to populate all tabs with a new packet dict.
    Call clear() to reset to the empty/placeholder state.
    """

    def __init__(self, parent, **kwargs) -> None:
        super().__init__(parent, fg_color=_BG, corner_radius=0, **kwargs)
        self._current: Optional[dict[str, Any]] = None
        self._build()

    # ------------------------------------------------------------------
    # Build
    # ------------------------------------------------------------------

    def _build(self) -> None:
        self._build_header()
        self._build_notebook()

    def _build_header(self) -> None:
        """Top bar showing protocol badge + summary line."""
        hdr = ctk.CTkFrame(self, fg_color="#1E293B", corner_radius=0)
        hdr.pack(fill="x", side="top")

        self._badge_var   = ctk.StringVar(value="—")
        self._summary_var = ctk.StringVar(value="Select a packet to inspect")

        badge = ctk.CTkLabel(
            hdr,
            textvariable=self._badge_var,
            fg_color="#334155", text_color=_ACCENT,
            font=("Inter", 9, "bold"),
            corner_radius=4,
        )
        badge.pack(side="left", padx=(10, 10), pady=6)
        self._badge_label = badge

        ctk.CTkLabel(
            hdr,
            textvariable=self._summary_var,
            text_color=_FG_DIM,
            font=_FONT_UI,
            anchor="w",
        ).pack(side="left", fill="x", expand=True, pady=6)

    def _build_notebook(self) -> None:
        """Four-tab notebook."""
        style = ttk.Style()
        style.configure(
            "Details.TNotebook",
            background=_BG,
            borderwidth=0,
        )
        style.configure(
            "Details.TNotebook.Tab",
            background="#1E293B",
            foreground=_FG_DIM,
            font=_FONT_UI,
            padding=(12, 4),
        )
        style.map(
            "Details.TNotebook.Tab",
            background=[("selected", "#334155")],
            foreground=[("selected", _FG)],
        )

        nb = ttk.Notebook(self, style="Details.TNotebook")
        nb.pack(fill="both", expand=True, padx=0, pady=0)
        self._nb = nb

        self._tab_details = self._make_tab(nb, "  Details  ")
        self._tab_hex     = self._make_tab(nb, "  Hex Dump  ")
        self._tab_raw     = self._make_tab(nb, "  Raw Bytes  ")
        self._tab_layers  = self._make_tab(nb, "  Layers  ")

        self._build_details_tab()
        self._build_hex_tab()
        self._build_raw_tab()
        self._build_layers_tab()

    def _make_tab(self, nb: ttk.Notebook, title: str) -> ctk.CTkFrame:
        frame = ctk.CTkFrame(nb, fg_color=_BG_WIDGET, corner_radius=0)
        nb.add(frame, text=title)
        return frame

    # ------------------------------------------------------------------
    # Tab: Details
    # ------------------------------------------------------------------

    def _build_details_tab(self) -> None:
        self._details_inner = ctk.CTkScrollableFrame(self._tab_details, fg_color=_BG_WIDGET, corner_radius=0)
        self._details_inner.pack(fill="both", expand=True)

        # Pre-build label/value rows for each field
        self._detail_vars = {}
        for row_idx, (key, label) in enumerate(_DETAIL_FIELDS):
            bg = _BG_WIDGET if row_idx % 2 == 0 else "#0F172A"
            row_frame = ctk.CTkFrame(self._details_inner, fg_color=bg, corner_radius=0)
            row_frame.pack(fill="x", padx=0, pady=0)

            ctk.CTkLabel(
                row_frame, text=label,
                text_color=_FG_DIM,
                font=_FONT_LABEL,
                width=160, anchor="w",
            ).pack(side="left", padx=10, pady=5)

            var = ctk.StringVar(value="—")
            self._detail_vars[key] = var

            ctk.CTkLabel(
                row_frame,
                textvariable=var,
                text_color=_FG,
                font=_FONT_MONO,
                anchor="w",
                wraplength=480,
                justify="left",
            ).pack(side="left", fill="x", expand=True, padx=6, pady=5)

    # ------------------------------------------------------------------
    # Tab: Hex Dump
    # ------------------------------------------------------------------

    def _build_hex_tab(self) -> None:
        self._hex_text = self._make_text_widget(self._tab_hex)

    # ------------------------------------------------------------------
    # Tab: Raw Bytes
    # ------------------------------------------------------------------

    def _build_raw_tab(self) -> None:
        self._raw_text = self._make_text_widget(self._tab_raw)

    # ------------------------------------------------------------------
    # Tab: Layers
    # ------------------------------------------------------------------

    def _build_layers_tab(self) -> None:
        self._layers_text = self._make_text_widget(self._tab_layers)

    # ------------------------------------------------------------------
    # Shared helper
    # ------------------------------------------------------------------

    def _make_text_widget(self, parent) -> tk.Text:
        """Create a read-only monospaced Text widget with a scrollbar."""
        frame = ctk.CTkFrame(parent, fg_color=_BG_WIDGET, corner_radius=0)
        frame.pack(fill="both", expand=True)

        text = tk.Text(
            frame,
            bg=_BG_WIDGET, fg=_FG,
            font=_FONT_MONO,
            wrap="none",
            state="disabled",
            relief="flat",
            borderwidth=0,
            padx=10, pady=8,
            insertbackground=_FG,
            selectbackground=_ACCENT,
            selectforeground="#000000",
        )
        vsb = ctk.CTkScrollbar(frame, orientation="vertical",   command=text.yview)
        hsb = ctk.CTkScrollbar(frame, orientation="horizontal", command=text.xview)
        text.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        vsb.pack(side="right",  fill="y")
        hsb.pack(side="bottom", fill="x")
        text.pack(side="left",  fill="both", expand=True)

        # Syntax-style tags for hex dump colouring
        text.tag_configure("offset",  foreground="#94A3B8")
        text.tag_configure("hex",     foreground="#F8FAFC")
        text.tag_configure("ascii",   foreground="#94A3B8")
        text.tag_configure("layer",   foreground=_YELLOW, font=("Inter", 9, "bold"))
        text.tag_configure("value",   foreground=_FG)
        text.tag_configure("dim",     foreground=_FG_DIM)

        return text

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def load(self, packet: dict[str, Any]) -> None:
        """Populate all four tabs with data from a parsed packet dict."""
        self._current = packet
        proto = packet.get("protocol", "UNKNOWN")

        # Update header badge
        badge_color = _PROTO_BADGE.get(proto, _ACCENT)
        self._badge_var.set(f" {proto} ")
        self._badge_label.configure(text_color=badge_color)
        self._summary_var.set(packet.get("summary", ""))

        self._populate_details(packet)
        self._populate_hex(packet)
        self._populate_raw(packet)
        self._populate_layers(packet)

    def clear(self) -> None:
        """Reset all tabs to empty state."""
        self._current = None
        self._badge_var.set("—")
        self._summary_var.set("Select a packet to inspect")

        for var in self._detail_vars.values():
            var.set("—")

        for widget in (self._hex_text, self._raw_text, self._layers_text):
            self._set_text(widget, "")

    # ------------------------------------------------------------------
    # Tab populators
    # ------------------------------------------------------------------

    def _populate_details(self, packet: dict[str, Any]) -> None:
        for key, _ in _DETAIL_FIELDS:
            value = packet.get(key, "")
            if isinstance(value, list):
                value = " → ".join(value)
            self._detail_vars[key].set(str(value) if value not in ("", None) else "—")

    def _populate_hex(self, packet: dict[str, Any]) -> None:
        raw = packet.get("raw_bytes", b"")
        if not raw:
            self._set_text(self._hex_text, "No raw bytes available.")
            return

        self._hex_text.configure(state="normal")
        self._hex_text.delete("1.0", "end")

        for i in range(0, len(raw), 16):
            chunk      = raw[i:i + 16]
            hex_part   = " ".join(f"{b:02x}" for b in chunk)
            ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)

            self._hex_text.insert("end", f"{i:04x}  ", "offset")
            self._hex_text.insert("end", f"{hex_part:<47}  ", "hex")
            self._hex_text.insert("end", f"{ascii_part}\n", "ascii")

        self._hex_text.configure(state="disabled")

    def _populate_raw(self, packet: dict[str, Any]) -> None:
        raw = packet.get("raw_bytes", b"")
        if not raw:
            self._set_text(self._raw_text, "No raw bytes available.")
            return

        # Format as spaced hex groups of 4 bytes per group, 8 groups per line
        groups = [raw[i:i+4].hex() for i in range(0, len(raw), 4)]
        lines  = [" ".join(groups[i:i+8]) for i in range(0, len(groups), 8)]
        self._set_text(self._raw_text, "\n".join(lines))

    def _populate_layers(self, packet: dict[str, Any]) -> None:
        layers = packet.get("layers", [])
        if not layers:
            self._set_text(self._layers_text, "No layer information available.")
            return

        self._layers_text.configure(state="normal")
        self._layers_text.delete("1.0", "end")

        for idx, layer in enumerate(layers):
            prefix = "└─ " if idx == len(layers) - 1 else "├─ "
            indent = "   " * idx
            self._layers_text.insert("end", f"{indent}{prefix}", "dim")
            self._layers_text.insert("end", f"{layer}\n", "layer")

        # Append key header fields below the stack
        self._layers_text.insert("end", "\n─── Header Fields ───\n", "dim")
        fields = [
            ("Source IP",      packet.get("src_ip",   "—")),
            ("Destination IP", packet.get("dst_ip",   "—")),
            ("Source Port",    packet.get("src_port", "—")),
            ("Dest Port",      packet.get("dst_port", "—")),
            ("TTL",            packet.get("ttl",      "—")),
            ("Flags",          packet.get("flags",    "—")),
            ("Length",         packet.get("length",   "—")),
        ]
        for label, val in fields:
            self._layers_text.insert("end", f"  {label:<18}", "dim")
            self._layers_text.insert("end", f"{val}\n", "value")

        self._layers_text.configure(state="disabled")

    # ------------------------------------------------------------------
    # Helper
    # ------------------------------------------------------------------

    def _set_text(self, widget: tk.Text, content: str) -> None:
        """Replace the full content of a read-only Text widget."""
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", content)
        widget.configure(state="disabled")
