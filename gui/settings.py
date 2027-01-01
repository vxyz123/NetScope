"""
settings.py
-----------
Settings & Controls panel — shown on the Settings tab.

Sections (top → bottom):
    1. Interface selector  — dropdown populated from psutil
    2. Filter controls     — IP, port, protocol dropdown, keyword, clear button
    3. Export controls     — four format buttons (CSV / JSON / TXT / PCAP)
    4. Session controls    — clear table, save to DB toggle
"""

import logging
import tkinter as tk
from tkinter import messagebox
from typing import Callable, Optional

import psutil
import customtkinter as ctk

from core.filters import SUPPORTED_PROTOCOLS
from core.sniffer import get_available_interfaces

logger = logging.getLogger(__name__)

_BG        = "#0F172A"
_BG_SECT   = "#1E293B"
_BG_INPUT  = "#334155"
_FG        = "#F8FAFC"
_FG_DIM    = "#94A3B8"
_ACCENT    = "#38BDF8"
_GREEN     = "#4ADE80"
_RED       = "#F87171"
_YELLOW    = "#FBBF24"
_FONT_UI   = ("Inter", 12)
_FONT_BOLD = ("Inter", 12, "bold")
_FONT_HEAD = ("Inter", 14, "bold")

_PROTO_OPTIONS = ["ALL"] + sorted(SUPPORTED_PROTOCOLS)
_EXPORT_FMTS   = ["CSV", "JSON", "TXT", "PCAP"]


class SettingsPanel(ctk.CTkFrame):
    def __init__(
        self,
        parent,
        on_filter_change:    Callable[[dict], None],
        on_export:           Callable[[str], None],
        on_clear_table:      Callable[[], None],
        on_interface_change: Optional[Callable[[str], None]] = None,
        **kwargs,
    ) -> None:
        super().__init__(parent, fg_color=_BG, corner_radius=0, **kwargs)

        self._on_filter_change    = on_filter_change
        self._on_export           = on_export
        self._on_clear_table      = on_clear_table
        self._on_interface_change = on_interface_change

        self.interface_var = ctk.StringVar(value="All Interfaces (Any)")
        self.interface_var.trace_add("write", self._on_iface_changed)
        self.save_to_db_var = ctk.BooleanVar(value=False)

        self._build()
        self._populate_interfaces()

    def _build(self) -> None:
        inner = ctk.CTkScrollableFrame(self, fg_color=_BG, corner_radius=0)
        inner.pack(side="left", fill="both", expand=True)

        self._build_interface_section(inner)
        self._build_filter_section(inner)
        self._build_export_section(inner)
        self._build_session_section(inner)

    def _build_interface_section(self, parent) -> None:
        sect = self._section(parent, "Network Interface")

        ctk.CTkLabel(
            sect, text="Select interface to capture on:",
            text_color=_FG_DIM, font=_FONT_UI,
        ).grid(row=0, column=0, sticky="w", padx=10, pady=(6, 2))

        self._iface_combo = ctk.CTkComboBox(
            sect,
            variable=self.interface_var,
            state="readonly",
            font=_FONT_UI,
            width=300,
            fg_color=_BG_INPUT, text_color=_FG, border_width=0, button_color=_ACCENT,
        )
        self._iface_combo.grid(row=1, column=0, padx=10, pady=(0, 6), sticky="w")

        btn = self._btn(sect, "↺  Refresh Interfaces", self._populate_interfaces, _ACCENT)
        btn.grid(row=2, column=0, padx=10, pady=(0, 10), sticky="w")

    def _build_filter_section(self, parent) -> None:
        sect = self._section(parent, "Packet Filters")

        ctk.CTkLabel(sect, text="IP Address", text_color=_FG_DIM, font=_FONT_UI
                 ).grid(row=0, column=0, sticky="w", padx=10, pady=(6, 1))
        self._ip_var = ctk.StringVar()
        self._ip_var.trace_add("write", self._on_filter_changed)
        ip_entry = self._entry(sect, self._ip_var, "e.g. 192.168.1.1")
        ip_entry.grid(row=1, column=0, padx=10, pady=(0, 6), sticky="ew")

        ctk.CTkLabel(sect, text="Port", text_color=_FG_DIM, font=_FONT_UI
                 ).grid(row=2, column=0, sticky="w", padx=10, pady=(0, 1))
        self._port_var = ctk.StringVar()
        self._port_var.trace_add("write", self._on_filter_changed)
        port_entry = self._entry(sect, self._port_var, "e.g. 443")
        port_entry.grid(row=3, column=0, padx=10, pady=(0, 6), sticky="ew")

        ctk.CTkLabel(sect, text="Protocol", text_color=_FG_DIM, font=_FONT_UI
                 ).grid(row=4, column=0, sticky="w", padx=10, pady=(0, 1))
        self._proto_var = ctk.StringVar(value="ALL")
        self._proto_var.trace_add("write", self._on_filter_changed)
        proto_combo = ctk.CTkComboBox(
            sect,
            variable=self._proto_var,
            values=_PROTO_OPTIONS,
            state="readonly",
            font=_FONT_UI,
            width=300,
            fg_color=_BG_INPUT, text_color=_FG, border_width=0, button_color=_ACCENT,
        )
        proto_combo.grid(row=5, column=0, padx=10, pady=(0, 6), sticky="w")

        ctk.CTkLabel(sect, text="Keyword", text_color=_FG_DIM, font=_FONT_UI
                 ).grid(row=6, column=0, sticky="w", padx=10, pady=(0, 1))
        self._keyword_var = ctk.StringVar()
        self._keyword_var.trace_add("write", self._on_filter_changed)
        kw_entry = self._entry(sect, self._keyword_var, "Search in summary…")
        kw_entry.grid(row=7, column=0, padx=10, pady=(0, 6), sticky="ew")

        btn = self._btn(sect, "✕  Clear All Filters", self._clear_filters, _RED)
        btn.grid(row=8, column=0, padx=10, pady=(0, 10), sticky="w")
        sect.columnconfigure(0, weight=1)

    def _build_export_section(self, parent) -> None:
        sect = self._section(parent, "Export Capture")

        ctk.CTkLabel(
            sect, text="Export all captured packets as:",
            text_color=_FG_DIM, font=_FONT_UI,
        ).grid(row=0, column=0, columnspan=4, sticky="w", padx=10, pady=(6, 6))

        colors = [_GREEN, _ACCENT, _YELLOW, _RED]
        for col, (fmt, color) in enumerate(zip(_EXPORT_FMTS, colors)):
            btn = self._btn(sect, fmt, lambda f=fmt: self._on_export(f.lower()), color)
            btn.grid(row=1, column=col, padx=(10 if col == 0 else 4, 4), pady=(0, 10))

    def _build_session_section(self, parent) -> None:
        sect = self._section(parent, "Session")

        chk = ctk.CTkCheckBox(
            sect,
            text="Save packets to SQLite database",
            variable=self.save_to_db_var,
            text_color=_FG, fg_color=_ACCENT,
            font=_FONT_UI,
        )
        chk.grid(row=0, column=0, sticky="w", padx=10, pady=(6, 6))

        btn = self._btn(sect, "🗑  Clear Packet Table", self._on_clear_table, _YELLOW)
        btn.grid(row=1, column=0, padx=10, pady=(0, 10), sticky="w")

    def _section(self, parent, title: str) -> ctk.CTkFrame:
        wrapper = ctk.CTkFrame(parent, fg_color=_BG, corner_radius=0)
        wrapper.pack(fill="x", padx=10, pady=(0, 8))

        ctk.CTkLabel(
            wrapper, text=title,
            text_color=_ACCENT, font=_FONT_HEAD,
        ).pack(anchor="w", pady=(0, 4))

        body = ctk.CTkFrame(wrapper, fg_color=_BG_SECT, corner_radius=6)
        body.pack(fill="x")

        inner = ctk.CTkFrame(body, fg_color="transparent")
        inner.pack(side="left", fill="both", expand=True, padx=4, pady=4)
        return inner

    def _entry(self, parent, var: ctk.StringVar, placeholder: str) -> ctk.CTkEntry:
        entry = ctk.CTkEntry(
            parent,
            textvariable=var,
            placeholder_text=placeholder,
            fg_color=_BG_INPUT, text_color=_FG,
            border_width=0, font=_FONT_UI,
        )
        return entry

    def _btn(
        self,
        parent,
        text:   str,
        cmd:    Callable,
        color:  str,
    ) -> ctk.CTkButton:
        btn = ctk.CTkButton(
            parent,
            text=text,
            command=cmd,
            fg_color=_BG_INPUT, text_color=color,
            hover_color="#475569",
            font=_FONT_BOLD, width=0, corner_radius=8,
        )
        return btn

    def _on_filter_changed(self, *_) -> None:
        self._on_filter_change({
            "ip":      self._ip_var.get(),
            "port":    self._port_var.get(),
            "protocol": self._proto_var.get(),
            "keyword": self._keyword_var.get(),
        })

    def _clear_filters(self) -> None:
        self._ip_var.set("")
        self._port_var.set("")
        self._proto_var.set("ALL")
        self._keyword_var.set("")
        self._on_filter_change({"ip": "", "port": "", "protocol": "ALL", "keyword": ""})

    def _on_iface_changed(self, *_) -> None:
        if self._on_interface_change:
            self._on_interface_change(self.interface_var.get())

    def _populate_interfaces(self) -> None:
        try:
            ifaces = get_available_interfaces()
            self._iface_combo.configure(values=ifaces)

            if not self.interface_var.get() or self.interface_var.get() not in ifaces:
                self.interface_var.set(ifaces[0])
            logger.info("Interfaces loaded: %s", ifaces)
        except Exception as exc:
            logger.error("Failed to load interfaces: %s", exc)
            messagebox.showerror("Interface Error", f"Could not load interfaces:\n{exc}")

    def get_interface(self) -> str:
        return self.interface_var.get()

    def get_filters(self) -> dict:
        return {
            "ip":       self._ip_var.get(),
            "port":     self._port_var.get(),
            "protocol": self._proto_var.get(),
            "keyword":  self._keyword_var.get(),
        }
