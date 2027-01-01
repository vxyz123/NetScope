"""
main.py
-------
NetScope — Organization LAN Host Discovery
Entry point: initialises logging, builds the desktop inventory window,
wires modules together, and starts the Tkinter event loop.

Run as Administrator / sudo for raw packet capture.
"""

import logging
import queue
import sys
import tkinter as tk
import customtkinter as ctk
from datetime import datetime
from pathlib import Path
from tkinter import messagebox, ttk
from typing import Optional

# ── Logging setup (must happen before any module import) ──────────────
_LOG_DIR = Path(__file__).parent / "logs"
_LOG_DIR.mkdir(exist_ok=True)

logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s  %(levelname)-8s  %(name)s — %(message)s",
    handlers=[
        logging.FileHandler(_LOG_DIR / "netscope.log", encoding="utf-8"),
        logging.StreamHandler(sys.stdout),
    ],
)
logger = logging.getLogger("netscope.main")

# ── Project imports ───────────────────────────────────────────────────
from core.exporter   import PacketExporter
from core.filters    import PacketFilter
from core.sniffer    import PacketSniffer, get_available_interfaces
from core.statistics import PacketStatistics
from database.database import PacketDatabase
from gui.dashboard      import DashboardPanel
from gui.packet_details import PacketDetailsPanel
from gui.packet_table   import PacketTable
from gui.settings       import SettingsPanel

# ── Constants ─────────────────────────────────────────────────────────
_BG          = "#0F172A"
_BG_SIDEBAR  = "#111827"
_BG_TOPBAR   = "#111827"
_BG_STATUS   = "#111827"
_FG          = "#F8FAFC"
_FG_DIM      = "#94A3B8"
_ACCENT      = "#38BDF8"
_GREEN       = "#4ADE80"
_RED         = "#F87171"
_YELLOW      = "#FBBF24"
_FONT_UI     = ("Inter", 9)
_FONT_BOLD   = ("Inter", 9,  "bold")
_FONT_TITLE  = ("Inter", 13, "bold")
_FONT_SMALL  = ("Inter", 8)

# Packet queue max size — prevents unbounded memory growth under high traffic
_QUEUE_MAXSIZE = 20_000
# GUI poll interval in milliseconds
_POLL_MS = 50
# Dashboard refresh interval in milliseconds
_DASH_MS = 1000
# Max packets drained from queue per poll cycle (keeps GUI responsive)
_DRAIN_BATCH = 100


class NetScopeApp:
    """
    Main application class.

    Owns:
        - The Tk root window and all layout frames
        - One PacketSniffer (recreated per session)
        - Shared PacketStatistics, PacketFilter, PacketExporter, PacketDatabase
        - The GUI poll loop (_poll) and dashboard refresh loop (_refresh_dashboard)
    """

    def __init__(self, root: ctk.CTk) -> None:
        self._root = root
        self._configure_root()

        # ── Shared state ──────────────────────────────────────────────
        self._packet_queue: queue.Queue = queue.Queue(maxsize=_QUEUE_MAXSIZE)
        self._stats      = PacketStatistics()
        self._filter     = PacketFilter()
        self._exporter   = PacketExporter()
        self._db         = PacketDatabase()
        self._sniffer:   Optional[PacketSniffer] = None
        self._session_id: Optional[int] = None

        # All captured packets for the current session (for export)
        self._captured: list[dict] = []

        # ── Build UI ──────────────────────────────────────────────────
        self._interface_var = ctk.StringVar(value="All Interfaces (Any)")
        self._status_var    = ctk.StringVar(value="Ready")
        self._count_var     = ctk.StringVar(value="Packets: 0")

        self._build_topbar()
        self._build_body()
        self._build_statusbar()

        # Populate topbar interfaces
        self._populate_topbar_interfaces()

        # ── Start loops ───────────────────────────────────────────────
        self._poll()
        self._refresh_dashboard()

        logger.info("NetScope started.")

        # Auto-start capture if an interface was successfully detected
        self._root.after(500, self._auto_start_capture)

    def _auto_start_capture(self) -> None:
        """Automatically start capturing on default interface (All Interfaces) upon launch."""
        if self._interface_var.get():
            self._start_capture()

    # ------------------------------------------------------------------
    # Root window
    # ------------------------------------------------------------------

    def _configure_root(self) -> None:
        self._root.title("NetScope — Organization LAN Host Discovery")
        self._root.geometry("1280x800")
        self._root.minsize(900, 600)
        self._root.configure(fg_color=_BG)
        self._root.protocol("WM_DELETE_WINDOW", self._on_close)

        # App icon (silently skip if asset missing)
        icon_path = Path(__file__).parent / "assets" / "icon.ico"
        if icon_path.exists():
            try:
                self._root.iconbitmap(str(icon_path))
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Top toolbar
    # ------------------------------------------------------------------

    def _build_topbar(self) -> None:
        bar = ctk.CTkFrame(self._root, fg_color=_BG_TOPBAR, height=52, corner_radius=0)
        bar.pack(fill="x", side="top")
        bar.pack_propagate(False)

        # Logo / title
        ctk.CTkLabel(
            bar, text="⬡  NetScope",
            text_color=_ACCENT,
            font=_FONT_TITLE,
        ).pack(side="left", padx=16)

        ctk.CTkLabel(
            bar, text="Authorized LAN Host Discovery",
            text_color=_FG_DIM,
            font=_FONT_SMALL,
        ).pack(side="left", padx=(0, 20))

        # Interface selector in topbar
        ctk.CTkLabel(
            bar, text="Interface:",
            text_color=_FG_DIM, font=_FONT_SMALL,
        ).pack(side="left", padx=(10, 4))

        self._topbar_iface_combo = ctk.CTkComboBox(
            bar,
            variable=self._interface_var,
            state="readonly",
            font=_FONT_UI,
            width=230,
            fg_color="#1E293B", text_color=_FG, border_width=0, button_color=_ACCENT,
            command=self._on_topbar_iface_selected,
        )
        self._topbar_iface_combo.pack(side="left", padx=(0, 16))

        # Capture control buttons (right-aligned)
        self._btn_stop   = self._toolbar_btn(bar, "⏹  Stop",   self._stop_capture,   _RED)
        self._btn_resume = self._toolbar_btn(bar, "▶  Resume", self._resume_capture, _GREEN)
        self._btn_pause  = self._toolbar_btn(bar, "⏸  Pause",  self._pause_capture,  _YELLOW)
        self._btn_start  = self._toolbar_btn(bar, "▶  Start",  self._start_capture,  _GREEN)

        for btn in (self._btn_stop, self._btn_resume, self._btn_pause):
            btn.pack(side="right", padx=4, pady=10)
        self._btn_start.pack(side="right", padx=(4, 16), pady=10)

        self._update_toolbar_state(running=False, paused=False)

    def _toolbar_btn(
        self, parent, text: str, cmd, color: str
    ):
        btn = ctk.CTkButton(
            parent, text=text, command=cmd,
            fg_color="#1E293B", text_color=color,
            hover_color="#334155",
            font=_FONT_BOLD, width=0, corner_radius=8,
        )
        return btn

    def _update_toolbar_state(self, running: bool, paused: bool) -> None:
        """Enable/disable toolbar buttons based on capture state."""
        self._btn_start.configure(state="normal" if not running else "disabled")
        self._btn_stop.configure( state="normal" if running else "disabled")
        self._btn_pause.configure(state="normal" if (running and not paused) else "disabled")
        self._btn_resume.configure(state="normal" if (running and paused) else "disabled")

    # ------------------------------------------------------------------
    # Body — sidebar + main content
    # ------------------------------------------------------------------

    def _build_body(self) -> None:
        body = ctk.CTkFrame(self._root, fg_color=_BG, corner_radius=0)
        body.pack(fill="both", expand=True)

        self._build_sidebar(body)
        self._build_main_content(body)

    def _build_sidebar(self, parent) -> None:
        sidebar = ctk.CTkFrame(parent, fg_color=_BG_SIDEBAR, width=160, corner_radius=0)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)

        ctk.CTkLabel(
            sidebar, text="NAVIGATION",
            text_color=_FG_DIM,
            font=("Inter", 10, "bold"),
        ).pack(pady=(16, 4), padx=12, anchor="w")

        self._nav_buttons = {}
        nav_items = [
            ("capture",   "📡  Capture"),
            ("dashboard", "📊  Dashboard"),
            ("settings",  "⚙   Settings"),
        ]
        for key, label in nav_items:
            btn = ctk.CTkButton(
                sidebar, text=label,
                fg_color=_BG_SIDEBAR, text_color=_FG,
                hover_color="#334155",
                font=_FONT_UI,
                anchor="w", width=160, corner_radius=0,
                command=lambda k=key: self._show_tab(k),
            )
            btn.pack(fill="x")
            self._nav_buttons[key] = btn

        # Search bar at the bottom of the sidebar
        ctk.CTkLabel(
            sidebar, text="SEARCH",
            text_color=_FG_DIM,
            font=("Inter", 10, "bold"),
        ).pack(pady=(20, 4), padx=12, anchor="w")

        self._search_var = ctk.StringVar()
        search_entry = ctk.CTkEntry(
            sidebar,
            textvariable=self._search_var,
            fg_color="#1E293B", text_color=_FG,
            border_width=0, font=_FONT_UI,
        )
        search_entry.pack(fill="x", padx=10, pady=(0, 4))
        search_entry.bind("<Return>", self._on_search)

        ctk.CTkButton(
            sidebar, text="Search",
            command=self._on_search,
            fg_color="#1E293B", text_color=_ACCENT,
            hover_color="#38BDF8",
            font=_FONT_UI, width=0, corner_radius=8,
        ).pack(padx=10, anchor="w", pady=(4, 0))

        ctk.CTkButton(
            sidebar, text="Clear",
            command=self._clear_search,
            fg_color="#1E293B", text_color=_FG_DIM,
            hover_color="#94A3B8",
            font=_FONT_UI, width=0, corner_radius=8,
        ).pack(padx=10, anchor="w", pady=(4, 0))

    def _build_main_content(self, parent) -> None:
        """Right-side content area — three stacked frames, only one visible."""
        content = ctk.CTkFrame(parent, fg_color=_BG, corner_radius=0)
        content.pack(side="left", fill="both", expand=True)

        # ── Capture tab ───────────────────────────────────────────────
        self._frame_capture = ctk.CTkFrame(content, fg_color=_BG, corner_radius=0)

        # Vertical paned window: table (top) + details (bottom)
        pane = tk.PanedWindow(
            self._frame_capture,
            orient="vertical",
            bg=_BG,
            sashwidth=5,
            sashrelief="flat",
        )
        pane.pack(fill="both", expand=True)

        self._packet_table = PacketTable(
            pane,
            on_select=self._on_packet_selected,
        )
        pane.add(self._packet_table, minsize=200)

        self._packet_details = PacketDetailsPanel(pane)
        pane.add(self._packet_details, minsize=160)

        # ── Dashboard tab ─────────────────────────────────────────────
        self._frame_dashboard = DashboardPanel(
            content,
            stats=self._stats,
            interface=self._interface_var,
        )

        # ── Settings tab ──────────────────────────────────────────────
        self._frame_settings = SettingsPanel(
            content,
            on_filter_change=self._on_filter_change,
            on_export=self._on_export,
            on_clear_table=self._clear_table,
            on_interface_change=self._on_interface_changed,
        )

        # Show capture tab by default
        self._active_tab: str = ""
        self._show_tab("capture")

    # ------------------------------------------------------------------
    # Status bar
    # ------------------------------------------------------------------

    def _build_statusbar(self) -> None:
        bar = ctk.CTkFrame(self._root, fg_color=_BG_STATUS, height=26, corner_radius=0)
        bar.pack(fill="x", side="bottom")
        bar.pack_propagate(False)

        self._status_dot = ctk.CTkLabel(
            bar, text="●", text_color=_FG_DIM, font=_FONT_SMALL,
        )
        self._status_dot.pack(side="left", padx=(10, 4))

        ctk.CTkLabel(
            bar, textvariable=self._status_var,
            text_color=_FG_DIM, font=_FONT_SMALL,
        ).pack(side="left")

        ctk.CTkLabel(
            bar, textvariable=self._count_var,
            text_color=_FG_DIM, font=_FONT_SMALL,
        ).pack(side="right", padx=12)

        ctk.CTkLabel(
            bar, textvariable=self._interface_var,
            text_color=_ACCENT, font=_FONT_SMALL,
        ).pack(side="right", padx=(0, 4))

        ctk.CTkLabel(
            bar, text="Interface:",
            text_color=_FG_DIM, font=_FONT_SMALL,
        ).pack(side="right")

    # ------------------------------------------------------------------
    # Navigation
    # ------------------------------------------------------------------

    def _show_tab(self, key: str) -> None:
        """Hide all content frames and show the requested one."""
        frames = {
            "capture":   self._frame_capture,
            "dashboard": self._frame_dashboard,
            "settings":  self._frame_settings,
        }
        for k, frame in frames.items():
            frame.pack_forget()

        frames[key].pack(fill="both", expand=True)
        self._active_tab = key

        # Highlight active nav button
        for k, btn in self._nav_buttons.items():
            btn.configure(
                fg_color="#334155" if k == key else _BG_SIDEBAR,
                text_color=_ACCENT   if k == key else _FG,
            )

    # ------------------------------------------------------------------
    # Interface selection & controls
    # ------------------------------------------------------------------

    def _populate_topbar_interfaces(self) -> None:
        try:
            ifaces = get_available_interfaces()
            self._topbar_iface_combo.configure(values=ifaces)
            if not self._interface_var.get() or self._interface_var.get() not in ifaces:
                self._interface_var.set(ifaces[0])
        except Exception as exc:
            logger.error("Failed to populate topbar interfaces: %s", exc)

    def _on_topbar_iface_selected(self, choice: str) -> None:
        self._on_interface_changed(choice)

    def _on_interface_changed(self, new_iface: str) -> None:
        if not new_iface:
            return

        self._interface_var.set(new_iface)
        if hasattr(self, "_frame_settings") and self._frame_settings.get_interface() != new_iface:
            self._frame_settings.interface_var.set(new_iface)

        # If sniffer is currently running, restart capture on the new interface
        if self._sniffer and self._sniffer.is_running:
            logger.info("Switching active capture interface to: %s", new_iface)
            self._stop_capture()
            self._start_capture()

    # ------------------------------------------------------------------
    # Capture controls
    # ------------------------------------------------------------------

    def _start_capture(self) -> None:
        iface = self._interface_var.get() or self._frame_settings.get_interface()
        if not iface:
            messagebox.showwarning("No Interface", "Please select a network interface first.")
            return

        if self._sniffer and self._sniffer.is_running:
            logger.warning("Sniffer already running on %s", self._sniffer.interface)
            return

        self._interface_var.set(iface)
        if hasattr(self, "_frame_settings") and self._frame_settings.get_interface() != iface:
            self._frame_settings.interface_var.set(iface)

        self._stats.reset()
        self._captured.clear()
        self._packet_table.clear()
        self._packet_details.clear()

        # Open a new DB session if persistence is enabled
        if hasattr(self, "_frame_settings") and self._frame_settings.save_to_db_var.get():
            self._session_id = self._db.new_session(
                iface, datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            )

        self._sniffer = PacketSniffer(iface, self._packet_queue)
        self._sniffer.start()

        self._set_status("Capturing…", _GREEN)
        self._update_toolbar_state(running=True, paused=False)
        logger.info("Capture started on %s", iface)

    def _stop_capture(self) -> None:
        if self._sniffer:
            self._sniffer.stop()
            self._sniffer = None

        if self._session_id is not None:
            self._db.close_session(
                self._session_id,
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                len(self._captured),
            )
            self._session_id = None

        self._set_status("Stopped", _RED)
        self._update_toolbar_state(running=False, paused=False)
        logger.info("Capture stopped. Total packets: %d", len(self._captured))

    def _pause_capture(self) -> None:
        if self._sniffer:
            self._sniffer.pause()
            self._set_status("Paused", _YELLOW)
            self._update_toolbar_state(running=True, paused=True)

    def _resume_capture(self) -> None:
        if self._sniffer:
            self._sniffer.resume()
            self._set_status("Capturing…", _GREEN)
            self._update_toolbar_state(running=True, paused=False)

    # ------------------------------------------------------------------
    # GUI poll loop — drains the packet queue
    # ------------------------------------------------------------------

    def _poll(self) -> None:
        """
        Drain up to _DRAIN_BATCH packets from the queue per cycle.
        Runs on the GUI thread via after() — never blocks.
        """
        drained = 0
        while drained < _DRAIN_BATCH:
            try:
                packet = self._packet_queue.get_nowait()
            except queue.Empty:
                break

            self._captured.append(packet)
            self._stats.update(packet)

            # Apply active filters before displaying
            if self._filter.match(packet):
                self._packet_table.add_packet(packet)

            # Persist to DB if enabled
            if self._session_id is not None:
                self._db.insert(self._session_id, packet)

            drained += 1

        if drained:
            self._count_var.set(f"Packets: {len(self._captured)}")

        self._root.after(_POLL_MS, self._poll)

    # ------------------------------------------------------------------
    # Dashboard refresh loop
    # ------------------------------------------------------------------

    def _refresh_dashboard(self) -> None:
        """Refresh dashboard stats and charts every second."""
        if self._active_tab == "dashboard":
            self._frame_dashboard.refresh()
        self._root.after(_DASH_MS, self._refresh_dashboard)

    # ------------------------------------------------------------------
    # Callbacks
    # ------------------------------------------------------------------

    def _on_packet_selected(self, packet: dict) -> None:
        """Load the clicked packet into the details panel."""
        self._packet_details.load(packet)

    def _on_filter_change(self, filters: dict) -> None:
        """Apply new filter values and re-render the packet table."""
        self._filter.set_ip(filters.get("ip", ""))
        self._filter.set_port(filters.get("port", ""))
        self._filter.set_protocol(filters.get("protocol", "ALL"))
        self._filter.set_keyword(filters.get("keyword", ""))

        # Re-render table with current filter applied to all captured packets
        self._packet_table.clear()
        for packet in self._captured:
            if self._filter.match(packet):
                self._packet_table.add_packet(packet)

        error = self._filter.validation_error
        active = self._filter.is_active
        self._set_status(
            error or (
                f"Filter active — {self._packet_table.get_packet_count()} packets shown"
                if active else "Ready"
            ),
            _RED if error else (_YELLOW if active else _FG_DIM),
        )

    def _on_export(self, fmt: str) -> None:
        """Export captured packets in the requested format."""
        if not self._captured:
            messagebox.showinfo("Export", "No packets captured yet.")
            return
        try:
            path = self._exporter.export(self._captured, fmt)
            messagebox.showinfo("Export Complete", f"Saved to:\n{path}")
            logger.info("Exported %d packets as %s to %s", len(self._captured), fmt, path)
        except Exception as exc:
            messagebox.showerror("Export Failed", str(exc))
            logger.error("Export error: %s", exc)

    def _on_search(self, _event=None) -> None:
        term  = self._search_var.get().strip()
        count = self._packet_table.apply_search(term)
        if term:
            self._set_status(f"Search: '{term}' — {count} match(es)", _ACCENT)

    def _clear_search(self) -> None:
        self._search_var.set("")
        self._packet_table.clear_search()
        self._set_status("Ready", _FG_DIM)

    def _clear_table(self) -> None:
        self._packet_table.clear()
        self._packet_details.clear()
        self._captured.clear()
        self._stats.reset()
        self._count_var.set("Packets: 0")
        self._set_status("Table cleared", _FG_DIM)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _set_status(self, message: str, color: str = _FG_DIM) -> None:
        self._status_var.set(message)
        self._status_dot.configure(text_color=color)

    def _on_close(self) -> None:
        """Graceful shutdown — stop sniffer, close DB, destroy window."""
        logger.info("Shutting down…")
        if self._sniffer:
            self._sniffer.stop()
        if self._session_id is not None:
            self._db.close_session(
                self._session_id,
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                len(self._captured),
            )
        self._db.close()
        self._root.destroy()


# ── Entry point ───────────────────────────────────────────────────────

def main() -> None:
    ctk.set_appearance_mode("Dark")
    ctk.set_default_color_theme("blue")
    root = ctk.CTk()
    app  = NetScopeApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
