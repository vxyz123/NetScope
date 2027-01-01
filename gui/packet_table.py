"""
packet_table.py
---------------
Scrollable packet list table built on ttk.Treeview.
Displays one row per captured packet with protocol color-coding.
Notifies the parent via an on_select callback when a row is clicked.
"""

import logging
import tkinter as tk
from tkinter import ttk
import customtkinter as ctk
from typing import Any, Callable, Literal, Optional

logger = logging.getLogger(__name__)

# Column definitions: (header label, width, anchor)
_Anchor = Literal['center', 'e', 'n', 'ne', 'nw', 's', 'se', 'sw', 'w']
_COLUMNS: list[tuple[str, str, int, _Anchor]] = [
    ("no",        "#",          52,  "center"),
    ("timestamp", "Time",       90,  "center"),
    ("src_ip",    "Source IP",  130, "w"),
    ("src_port",  "Src Port",   70,  "center"),
    ("dst_ip",    "Dest IP",    130, "w"),
    ("dst_port",  "Dst Port",   70,  "center"),
    ("protocol",  "Protocol",   80,  "center"),
    ("length",    "Length",     65,  "center"),
    ("flags",     "Flags",      90,  "center"),
    ("ttl",       "TTL",        45,  "center"),
]

_PROTO_COLORS: dict[str, str] = {
    "TCP":     "#38BDF8",
    "UDP":     "#C084FC",
    "ICMP":    "#4ADE80",
    "ARP":     "#FBBF24",
    "DNS":     "#C084FC",
    "HTTP":    "#38BDF8",
    "HTTPS":   "#38BDF8",
    "DHCP":    "#C084FC",
    "UNKNOWN": "#94A3B8",
}

_SELECTED_COLOR = "#0C4A6E"
_FG_COLOR       = "#F8FAFC"
_BG_ODD         = "#1E293B"
_BG_EVEN        = "#1E293B"
_HEADING_BG     = "#111827"
_HEADING_FG     = "#F8FAFC"


class PacketTable(ctk.CTkFrame):
    def __init__(
        self,
        parent,
        on_select: Callable[[dict[str, Any]], None],
        **kwargs,
    ) -> None:
        super().__init__(parent, fg_color="#0F172A", corner_radius=0, **kwargs)

        self._on_select   = on_select
        self._packets:    list[dict[str, Any]] = []   # master packet store
        self._row_counter: int = 0
        self._sort_col:   Optional[str] = None
        self._sort_asc:   bool = True

        self._build_table()
        self._build_scrollbars()
        self._apply_style()

    # ------------------------------------------------------------------
    # Build
    # ------------------------------------------------------------------

    def _build_table(self) -> None:
        col_ids = [c[0] for c in _COLUMNS]
        self._tree = ttk.Treeview(
            self,
            columns=col_ids,
            show="headings",
            selectmode="browse",
        )

        for col_id, label, width, anchor in _COLUMNS:
            self._tree.heading(
                col_id,
                text=label,
                command=lambda c=col_id: self._sort_by(c),
            )
            self._tree.column(col_id, width=width, anchor=anchor, minwidth=40)

        self._tree.bind("<<TreeviewSelect>>", self._on_row_select)
        self._tree.grid(row=0, column=0, sticky="nsew")

        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=1)

    def _build_scrollbars(self) -> None:
        vsb = ctk.CTkScrollbar(self, orientation="vertical",   command=self._tree.yview)
        hsb = ctk.CTkScrollbar(self, orientation="horizontal", command=self._tree.xview)
        self._tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")

    def _apply_style(self) -> None:
        style = ttk.Style()
        style.theme_use("clam")

        style.configure(
            "Treeview",
            background=_BG_ODD,
            foreground=_FG_COLOR,
            fieldbackground=_BG_ODD,
            rowheight=24,
            font=("Consolas", 9),
            borderwidth=0,
        )
        style.configure(
            "Treeview.Heading",
            background=_HEADING_BG,
            foreground=_HEADING_FG,
            font=("Inter", 9, "bold"),
            relief="flat",
        )
        style.map(
            "Treeview",
            background=[("selected", _SELECTED_COLOR)],
            foreground=[("selected", "#F8FAFC")],
        )

        # Register one tag per protocol color
        for proto, color in _PROTO_COLORS.items():
            self._tree.tag_configure(proto, foreground=color)

        # Alternating row tags
        self._tree.tag_configure("odd",     background=_BG_ODD)
        self._tree.tag_configure("even",    background=_BG_EVEN)
        self._tree.tag_configure("search",  background="#38BDF8", foreground="#0F172A")

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def add_packet(self, packet: dict[str, Any]) -> None:
        """Append one parsed packet dict as a new table row."""
        self._row_counter += 1
        self._packets.append(packet)

        proto = packet.get("protocol", "UNKNOWN")
        tag   = proto if proto in _PROTO_COLORS else "UNKNOWN"
        parity = "odd" if self._row_counter % 2 else "even"

        values = (
            self._row_counter,
            packet.get("timestamp", ""),
            packet.get("src_ip",    ""),
            packet.get("src_port",  ""),
            packet.get("dst_ip",    ""),
            packet.get("dst_port",  ""),
            proto,
            packet.get("length",    ""),
            packet.get("flags",     ""),
            packet.get("ttl",       ""),
        )

        iid = self._tree.insert("", "end", values=values, tags=(tag, parity))

        # Auto-scroll to the latest packet
        self._tree.see(iid)

    def clear(self) -> None:
        """Remove all rows and reset the counter."""
        self._tree.delete(*self._tree.get_children())
        self._packets.clear()
        self._row_counter = 0
        logger.debug("Packet table cleared.")

    def get_selected(self) -> Optional[dict[str, Any]]:
        """Return the full packet dict for the currently selected row, or None."""
        selected = self._tree.selection()
        if not selected:
            return None
        idx = self._tree.index(selected[0])
        if 0 <= idx < len(self._packets):
            return self._packets[idx]
        return None

    def apply_search(self, term: str) -> int:
        """
        Highlight all rows whose values contain term (case-insensitive).
        Returns the count of matched rows.
        """
        self.clear_search()
        if not term:
            return 0

        term_lower = term.lower()
        count = 0
        for iid in self._tree.get_children():
            row_text = " ".join(str(v) for v in self._tree.item(iid, "values"))
            if term_lower in row_text.lower():
                current_tags = list(self._tree.item(iid, "tags"))
                self._tree.item(iid, tags=current_tags + ["search"])
                count += 1
        return count

    def clear_search(self) -> None:
        """Remove search highlight tags from all rows."""
        for iid in self._tree.get_children():
            tags = [t for t in self._tree.item(iid, "tags") if t != "search"]
            self._tree.item(iid, tags=tags)

    def get_packet_count(self) -> int:
        return self._row_counter

    # ------------------------------------------------------------------
    # Sorting
    # ------------------------------------------------------------------

    def _sort_by(self, col: str) -> None:
        """Sort table rows by the clicked column header."""
        if self._sort_col == col:
            self._sort_asc = not self._sort_asc
        else:
            self._sort_col = col
            self._sort_asc = True

        rows = [
            (self._tree.set(iid, col), iid)
            for iid in self._tree.get_children()
        ]

        # Numeric sort for numeric columns
        numeric_cols = {"no", "src_port", "dst_port", "length", "ttl"}
        try:
            if col in numeric_cols:
                rows.sort(key=lambda x: int(x[0]) if x[0] else 0, reverse=not self._sort_asc)
            else:
                rows.sort(key=lambda x: x[0].lower(), reverse=not self._sort_asc)
        except Exception:
            rows.sort(key=lambda x: x[0], reverse=not self._sort_asc)

        for pos, (_, iid) in enumerate(rows):
            self._tree.move(iid, "", pos)

        # Update heading arrow indicator
        for c_id, label, _, _ in _COLUMNS:
            arrow = ""
            if c_id == col:
                arrow = " ▲" if self._sort_asc else " ▼"
            self._tree.heading(c_id, text=dict(
                (c[0], c[1]) for c in _COLUMNS
            )[c_id] + arrow)

    # ------------------------------------------------------------------
    # Row selection
    # ------------------------------------------------------------------

    def _on_row_select(self, _event: tk.Event) -> None:
        """Fire the on_select callback with the selected packet dict."""
        packet = self.get_selected()
        if packet:
            self._on_select(packet)
