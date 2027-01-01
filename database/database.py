"""
database.py
-----------
SQLite3 persistence layer for NetScope.
Handles packet storage, session management, and filtered queries.
Uses WAL journal mode for safe concurrent reads during live capture.
"""

import json
import logging
import sqlite3
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)

# Database file lives next to this module's package folder
_DB_PATH = Path(__file__).parent.parent / "netscope.db"

# Columns stored per packet (raw_bytes stored as BLOB)
_CREATE_PACKETS_TABLE = """
CREATE TABLE IF NOT EXISTS packets (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  INTEGER NOT NULL,
    timestamp   TEXT,
    src_ip      TEXT,
    dst_ip      TEXT,
    src_mac     TEXT,
    dst_mac     TEXT,
    src_port    INTEGER,
    dst_port    INTEGER,
    protocol    TEXT,
    length      INTEGER,
    ttl         INTEGER,
    flags       TEXT,
    summary     TEXT,
    layers      TEXT,       -- JSON-encoded list
    raw_bytes   BLOB
);
"""

_CREATE_SESSIONS_TABLE = """
CREATE TABLE IF NOT EXISTS sessions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    interface   TEXT,
    started_at  TEXT,
    stopped_at  TEXT,
    total       INTEGER DEFAULT 0
);
"""

_CREATE_INDEXES = [
    "CREATE INDEX IF NOT EXISTS idx_session  ON packets (session_id);",
    "CREATE INDEX IF NOT EXISTS idx_protocol ON packets (protocol);",
    "CREATE INDEX IF NOT EXISTS idx_src_ip   ON packets (src_ip);",
    "CREATE INDEX IF NOT EXISTS idx_dst_ip   ON packets (dst_ip);",
]


class PacketDatabase:
    """
    SQLite3 wrapper for packet persistence.

    Usage:
        db = PacketDatabase()
        session_id = db.new_session("eth0")
        db.insert(session_id, packet_dict)
        rows = db.query(session_id, protocol="DNS")
        db.close_session(session_id, total=len(rows))
    """

    def __init__(self, db_path: Path = _DB_PATH) -> None:
        self._db_path = db_path
        self._conn: Optional[sqlite3.Connection] = None
        self._connect()

    # ------------------------------------------------------------------
    # Connection
    # ------------------------------------------------------------------

    def _connect(self) -> None:
        """Open connection and initialise schema."""
        try:
            self._conn = sqlite3.connect(
                str(self._db_path),
                check_same_thread=False,   # GUI + sniffer threads both use it
            )
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.row_factory = sqlite3.Row
            self._init_schema()
            logger.info("Database connected: %s", self._db_path)
        except sqlite3.Error as exc:
            logger.error("Database connection failed: %s", exc)
            raise

    def _init_schema(self) -> None:
        """Create tables and indexes if they don't exist."""
        with self._conn:
            self._conn.execute(_CREATE_PACKETS_TABLE)
            self._conn.execute(_CREATE_SESSIONS_TABLE)
            for idx in _CREATE_INDEXES:
                self._conn.execute(idx)

    def close(self) -> None:
        """Close the database connection."""
        if self._conn:
            self._conn.close()
            self._conn = None
            logger.info("Database connection closed.")

    # ------------------------------------------------------------------
    # Session management
    # ------------------------------------------------------------------

    def new_session(self, interface: str, started_at: str) -> int:
        """
        Create a new capture session row.
        Returns the new session_id.
        """
        with self._conn:
            cur = self._conn.execute(
                "INSERT INTO sessions (interface, started_at) VALUES (?, ?);",
                (interface, started_at),
            )
            session_id = cur.lastrowid
        logger.info("New session created: id=%d interface=%s", session_id, interface)
        return session_id

    def close_session(self, session_id: int, stopped_at: str, total: int) -> None:
        """Mark a session as finished with its stop time and packet count."""
        with self._conn:
            self._conn.execute(
                "UPDATE sessions SET stopped_at=?, total=? WHERE id=?;",
                (stopped_at, total, session_id),
            )

    def get_sessions(self) -> list[dict]:
        """Return all sessions ordered by most recent first."""
        cur = self._conn.execute(
            "SELECT * FROM sessions ORDER BY id DESC;"
        )
        return [dict(row) for row in cur.fetchall()]

    # ------------------------------------------------------------------
    # Packet insertion
    # ------------------------------------------------------------------

    def insert(self, session_id: int, packet: dict[str, Any]) -> None:
        """
        Persist one parsed packet dict.
        layers list is JSON-encoded; raw_bytes stored as BLOB.
        """
        try:
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO packets
                        (session_id, timestamp, src_ip, dst_ip, src_mac, dst_mac,
                         src_port, dst_port, protocol, length, ttl, flags,
                         summary, layers, raw_bytes)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?);
                    """,
                    (
                        session_id,
                        packet.get("timestamp", ""),
                        packet.get("src_ip", ""),
                        packet.get("dst_ip", ""),
                        packet.get("src_mac", ""),
                        packet.get("dst_mac", ""),
                        packet.get("src_port") or None,
                        packet.get("dst_port") or None,
                        packet.get("protocol", ""),
                        packet.get("length", 0),
                        packet.get("ttl") or None,
                        packet.get("flags", ""),
                        packet.get("summary", ""),
                        json.dumps(packet.get("layers", [])),
                        packet.get("raw_bytes", b""),
                    ),
                )
        except sqlite3.Error as exc:
            logger.error("Insert failed: %s", exc)

    def insert_many(self, session_id: int, packets: list[dict[str, Any]]) -> None:
        """Bulk insert a list of packet dicts in a single transaction."""
        rows = [
            (
                session_id,
                p.get("timestamp", ""),
                p.get("src_ip", ""),
                p.get("dst_ip", ""),
                p.get("src_mac", ""),
                p.get("dst_mac", ""),
                p.get("src_port") or None,
                p.get("dst_port") or None,
                p.get("protocol", ""),
                p.get("length", 0),
                p.get("ttl") or None,
                p.get("flags", ""),
                p.get("summary", ""),
                json.dumps(p.get("layers", [])),
                p.get("raw_bytes", b""),
            )
            for p in packets
        ]
        try:
            with self._conn:
                self._conn.executemany(
                    """
                    INSERT INTO packets
                        (session_id, timestamp, src_ip, dst_ip, src_mac, dst_mac,
                         src_port, dst_port, protocol, length, ttl, flags,
                         summary, layers, raw_bytes)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?);
                    """,
                    rows,
                )
        except sqlite3.Error as exc:
            logger.error("Bulk insert failed: %s", exc)

    # ------------------------------------------------------------------
    # Queries
    # ------------------------------------------------------------------

    def query(
        self,
        session_id: int,
        protocol:   Optional[str] = None,
        src_ip:     Optional[str] = None,
        dst_ip:     Optional[str] = None,
        port:       Optional[int] = None,
        keyword:    Optional[str] = None,
        limit:      int = 5000,
    ) -> list[dict]:
        """
        Fetch packets for a session with optional filters.
        Returns a list of plain dicts (raw_bytes excluded for speed).
        """
        sql    = "SELECT * FROM packets WHERE session_id=?"
        params: list[Any] = [session_id]

        if protocol:
            sql += " AND protocol=?"
            params.append(protocol.upper())
        if src_ip:
            sql += " AND src_ip LIKE ?"
            params.append(f"%{src_ip}%")
        if dst_ip:
            sql += " AND dst_ip LIKE ?"
            params.append(f"%{dst_ip}%")
        if port:
            sql += " AND (src_port=? OR dst_port=?)"
            params.extend([port, port])
        if keyword:
            sql += " AND summary LIKE ?"
            params.append(f"%{keyword}%")

        sql += f" ORDER BY id ASC LIMIT {limit};"

        cur = self._conn.execute(sql, params)
        rows = cur.fetchall()
        return [
            {k: row[k] for k in row.keys() if k != "raw_bytes"}
            for row in rows
        ]

    def get_packet_raw(self, packet_id: int) -> Optional[bytes]:
        """Fetch raw_bytes for a single packet by its id."""
        cur = self._conn.execute(
            "SELECT raw_bytes FROM packets WHERE id=?;", (packet_id,)
        )
        row = cur.fetchone()
        return bytes(row["raw_bytes"]) if row and row["raw_bytes"] else None

    def count(self, session_id: int) -> int:
        """Return total packet count for a session."""
        cur = self._conn.execute(
            "SELECT COUNT(*) FROM packets WHERE session_id=?;", (session_id,)
        )
        return cur.fetchone()[0]

    def purge_session(self, session_id: int) -> None:
        """Delete all packets belonging to a session."""
        with self._conn:
            self._conn.execute(
                "DELETE FROM packets WHERE session_id=?;", (session_id,)
            )
            self._conn.execute(
                "DELETE FROM sessions WHERE id=?;", (session_id,)
            )
        logger.info("Session %d purged.", session_id)
