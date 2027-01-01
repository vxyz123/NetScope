"""
dashboard.py
------------
Dashboard panel — shown on the Dashboard tab of the main window.

Layout (top → bottom):
    1. Stats cards row  — 8 metric cards updated every second
    2. Charts row       — live traffic line graph (left) +
                          protocol distribution bar chart (right)

Requires: matplotlib
"""

import logging
import time
import tkinter as tk
from tkinter import ttk
import customtkinter as ctk
from typing import Any, Optional

import matplotlib
matplotlib.use("TkAgg")
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure

from core.statistics import PacketStatistics, TRACKED_PROTOCOLS

logger = logging.getLogger(__name__)

# ── Colour palette ───────────────────────────────────────────────────
_BG         = "#0F172A"
_BG_CARD    = "#1E293B"
_BG_CHART   = "#1E293B"

_FG         = "#F8FAFC"
_FG_DIM     = "#94A3B8"

_ACCENT     = "#38BDF8"
_GREEN      = "#4ADE80"
_YELLOW     = "#FBBF24"
_RED        = "#F87171"
_MAUVE      = "#C084FC"
_TEAL       = "#38BDF8"
_PEACH      = "#FBBF24"
_FONT_UI    = ("Inter", 9)
_FONT_BOLD  = ("Inter", 9,  "bold")
_FONT_NUM   = ("Inter", 20, "bold")
_FONT_SMALL = ("Inter", 8)

# Protocol bar chart colours — one per TRACKED_PROTOCOLS entry
_PROTO_CHART_COLORS = [
    "#38BDF8",
    "#C084FC",
    "#4ADE80",
    "#FBBF24",
    "#C084FC",
    "#38BDF8",
    "#38BDF8",
    "#C084FC",
]

# Card definitions: (attribute_key, label, unit, colour)
_CARDS: list[tuple[str, str, str, str]] = [
    ("total",           "Total Packets",  "",      _ACCENT),
    ("TCP",             "TCP",            "",      "#38BDF8"),
    ("UDP",             "UDP",            "",      "#C084FC"),
    ("ICMP",            "ICMP",           "",      "#4ADE80"),
    ("DNS",             "DNS",            "",      "#C084FC"),
    ("HTTP",            "HTTP",           "",      "#38BDF8"),
    ("packets_per_sec", "Pkt / sec",      "pps",   _YELLOW),
    ("bytes_per_sec",   "Bytes / sec",    "B/s",   _RED),
]

# How many seconds of history to show on the live graph
_GRAPH_WINDOW_SEC = 30


class DashboardPanel(ctk.CTkFrame):
    """
    Live dashboard panel.

    Call refresh(stats) every second from the main app's update loop
    to push new data into all cards and charts.

    Args:
        parent    : Parent tkinter widget.
        stats     : Shared PacketStatistics instance.
        interface : Current interface name string variable (tk.StringVar).
    """

    def __init__(
        self,
        parent,
        stats:     PacketStatistics,
        interface: ctk.StringVar,
        **kwargs,
    ) -> None:
        super().__init__(parent, fg_color=_BG, corner_radius=0, **kwargs)
        self._stats     = stats
        self._interface = interface

        # Rolling history for the live graph: list of (timestamp, pps)
        self._graph_history: list[tuple[float, float]] = []

        self._build()

    # ------------------------------------------------------------------
    # Build
    # ------------------------------------------------------------------

    def _build(self) -> None:
        self._build_info_bar()
        self._build_cards()
        self._build_charts()

    def _build_info_bar(self) -> None:
        """Thin top bar showing interface name and session elapsed time."""
        bar = ctk.CTkFrame(self, fg_color="#1E293B", corner_radius=0)
        bar.pack(fill="x", side="top")

        ctk.CTkLabel(
            bar, text="Interface:",
            text_color=_FG_DIM, font=_FONT_SMALL,
        ).pack(side="left", padx=(14, 0), pady=5)

        ctk.CTkLabel(
            bar, textvariable=self._interface,
            text_color=_ACCENT, font=_FONT_BOLD,
        ).pack(side="left", padx=(4, 20), pady=5)

        ctk.CTkLabel(
            bar, text="Elapsed:",
            text_color=_FG_DIM, font=_FONT_SMALL,
        ).pack(side="left", pady=5)

        self._elapsed_var = ctk.StringVar(value="0s")
        ctk.CTkLabel(
            bar, textvariable=self._elapsed_var,
            text_color=_FG, font=_FONT_BOLD,
        ).pack(side="left", padx=(4, 0), pady=5)

    def _build_cards(self) -> None:
        """Row of 8 metric cards."""
        card_row = ctk.CTkFrame(self, fg_color=_BG, corner_radius=0)
        card_row.pack(fill="x", side="top", pady=10, padx=10)

        self._card_vars = {}

        for col, (key, label, unit, color) in enumerate(_CARDS):
            card_row.columnconfigure(col, weight=1)
            card = self._make_card(card_row, label, color)
            card.grid(row=0, column=col, padx=5, sticky="ew")

            var = ctk.StringVar(value="0")
            self._card_vars[key] = var

            ctk.CTkLabel(
                card, textvariable=var,
                text_color=color,
                font=_FONT_NUM,
            ).pack(pady=(4, 0))

            if unit:
                ctk.CTkLabel(
                    card, text=unit,
                    text_color=_FG_DIM,
                    font=_FONT_SMALL,
                ).pack(pady=(0, 6))
            else:
                ctk.CTkFrame(card, fg_color=_BG_CARD, height=6, corner_radius=0).pack()

    def _make_card(self, parent, label: str, accent: str) -> ctk.CTkFrame:
        """Create a single stat card frame with a coloured top border."""
        outer = ctk.CTkFrame(parent, fg_color=accent, corner_radius=8)
        inner = ctk.CTkFrame(outer, fg_color=_BG_CARD, corner_radius=7)
        inner.pack(fill="both", expand=True, padx=1, pady=1)

        ctk.CTkLabel(
            inner, text=label,
            text_color=_FG_DIM,
            font=_FONT_SMALL,
        ).pack(anchor="w", padx=10, pady=(6, 0))

        return inner

    def _build_charts(self) -> None:
        """Two matplotlib charts side by side."""
        chart_row = ctk.CTkFrame(self, fg_color=_BG, corner_radius=0)
        chart_row.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        chart_row.columnconfigure(0, weight=3)
        chart_row.columnconfigure(1, weight=2)
        chart_row.rowconfigure(0, weight=1)

        self._build_traffic_graph(chart_row)
        self._build_proto_chart(chart_row)

    def _build_traffic_graph(self, parent) -> None:
        """Live packets/sec line graph."""
        frame = ctk.CTkFrame(parent, fg_color=_BG_CHART, corner_radius=8)
        frame.grid(row=0, column=0, sticky="nsew", padx=(0, 5))

        ctk.CTkLabel(
            frame, text="Live Traffic  (packets / sec)",
            text_color=_FG_DIM, font=_FONT_SMALL,
        ).pack(anchor="w", padx=8, pady=(6, 0))

        fig = Figure(figsize=(5, 2.6), dpi=96, facecolor=_BG_CHART)
        self._traffic_ax = fig.add_subplot(111)
        self._style_ax(self._traffic_ax)
        self._traffic_line, = self._traffic_ax.plot(
            [], [], color=_ACCENT, linewidth=1.5, antialiased=True
        )
        self._traffic_ax.set_ylabel("pkt/s", color=_FG_DIM, fontsize=7)
        self._traffic_ax.set_xlabel("seconds ago", color=_FG_DIM, fontsize=7)
        fig.tight_layout(pad=1.2)

        canvas = FigureCanvasTkAgg(fig, master=frame)
        canvas.get_tk_widget().pack(fill="both", expand=True)
        self._traffic_canvas = canvas

    def _build_proto_chart(self, parent) -> None:
        """Horizontal protocol distribution bar chart."""
        frame = ctk.CTkFrame(parent, fg_color=_BG_CHART, corner_radius=8)
        frame.grid(row=0, column=1, sticky="nsew")

        ctk.CTkLabel(
            frame, text="Protocol Distribution",
            text_color=_FG_DIM, font=_FONT_SMALL,
        ).pack(anchor="w", padx=8, pady=(6, 0))

        fig = Figure(figsize=(3, 2.6), dpi=96, facecolor=_BG_CHART)
        self._proto_ax = fig.add_subplot(111)
        self._style_ax(self._proto_ax)
        fig.tight_layout(pad=1.2)

        canvas = FigureCanvasTkAgg(fig, master=frame)
        canvas.get_tk_widget().pack(fill="both", expand=True)
        self._proto_canvas = canvas

    # ------------------------------------------------------------------
    # Styling helper
    # ------------------------------------------------------------------

    def _style_ax(self, ax) -> None:
        """Apply dark theme to a matplotlib Axes object."""
        ax.set_facecolor(_BG_CHART)
        ax.tick_params(colors=_FG_DIM, labelsize=7)
        ax.spines["bottom"].set_color(_FG_DIM)
        ax.spines["left"].set_color(_FG_DIM)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        ax.yaxis.label.set_color(_FG_DIM)
        ax.xaxis.label.set_color(_FG_DIM)

    # ------------------------------------------------------------------
    # Public API — called by the main app update loop
    # ------------------------------------------------------------------

    def refresh(self) -> None:
        """
        Pull a fresh snapshot from PacketStatistics and update
        all cards and charts. Safe to call from the GUI thread only.
        """
        summary = self._stats.get_summary()
        proto   = self._stats.get_proto_distribution()

        self._update_cards(summary, proto)
        self._update_traffic_graph(summary)
        self._update_proto_chart(proto)

        elapsed = int(summary.get("elapsed_sec", 0))
        self._elapsed_var.set(f"{elapsed}s")

    # ------------------------------------------------------------------
    # Card updater
    # ------------------------------------------------------------------

    def _update_cards(
        self,
        summary: dict[str, Any],
        proto:   dict[str, int],
    ) -> None:
        for key, var in self._card_vars.items():
            if key == "total":
                var.set(str(summary.get("total", 0)))
            elif key == "packets_per_sec":
                var.set(str(summary.get("packets_per_sec", 0.0)))
            elif key == "bytes_per_sec":
                val = summary.get("bytes_per_sec", 0.0)
                var.set(self._fmt_bytes(val))
            else:
                var.set(str(proto.get(key, 0)))

    # ------------------------------------------------------------------
    # Traffic graph updater
    # ------------------------------------------------------------------

    def _update_traffic_graph(self, summary: dict[str, Any]) -> None:
        """Append current pps to rolling history and redraw the line."""
        now = time.time()
        pps = summary.get("packets_per_sec", 0.0)
        self._graph_history.append((now, pps))

        # Trim to window
        cutoff = now - _GRAPH_WINDOW_SEC
        self._graph_history = [(t, v) for t, v in self._graph_history if t >= cutoff]

        if len(self._graph_history) < 2:
            return

        xs = [now - t for t, _ in reversed(self._graph_history)]  # seconds ago, newest first
        ys = [v for _, v in self._graph_history]

        self._traffic_line.set_data(xs, ys)
        self._traffic_ax.set_xlim(max(xs), 0)
        self._traffic_ax.set_ylim(0, max(max(ys) * 1.2, 1))
        self._traffic_canvas.draw_idle()

    # ------------------------------------------------------------------
    # Protocol chart updater
    # ------------------------------------------------------------------

    def _update_proto_chart(self, proto: dict[str, int]) -> None:
        """Redraw the horizontal bar chart with current protocol counts."""
        ax = self._proto_ax
        ax.clear()
        self._style_ax(ax)

        labels = list(TRACKED_PROTOCOLS)
        values = [proto.get(p, 0) for p in labels]

        # Only show protocols with at least 1 packet
        pairs  = [(l, v, c) for l, v, c in zip(labels, values, _PROTO_CHART_COLORS) if v > 0]
        if not pairs:
            ax.text(
                0.5, 0.5, "No data yet",
                transform=ax.transAxes,
                ha="center", va="center",
                color=_FG_DIM, fontsize=8,
            )
            self._proto_canvas.draw_idle()
            return

        labels_f  = [p[0] for p in pairs]
        values_f  = [p[1] for p in pairs]
        colors_f  = [p[2] for p in pairs]

        bars = ax.barh(labels_f, values_f, color=colors_f, height=0.55)

        # Value labels on bars
        for bar, val in zip(bars, values_f):
            ax.text(
                bar.get_width() + max(values_f) * 0.02,
                bar.get_y() + bar.get_height() / 2,
                str(val),
                va="center", ha="left",
                color=_FG, fontsize=7,
            )

        ax.set_xlim(0, max(values_f) * 1.25)
        ax.tick_params(axis="y", labelsize=7, colors=_FG)
        self._proto_canvas.draw_idle()

    # ------------------------------------------------------------------
    # Helper
    # ------------------------------------------------------------------

    @staticmethod
    def _fmt_bytes(bps: float) -> str:
        """Format bytes/sec into a human-readable string."""
        if bps >= 1_048_576:
            return f"{bps / 1_048_576:.1f}M"
        if bps >= 1024:
            return f"{bps / 1024:.1f}K"
        return str(int(bps))
