# database.py
# Everything that reads or writes the SQLite database.

import sqlite3
from datetime import datetime

import config


def connect():
    conn = sqlite3.connect(config.DB_FILE, timeout=10)
    conn.row_factory = sqlite3.Row  # rows behave like dictionaries
    return conn


def init_db():
    """Create the tables if they do not exist yet."""
    conn = connect()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS events (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            time       TEXT NOT NULL,
            src_ip     TEXT NOT NULL,
            service    TEXT,
            dst_port   INTEGER,
            event_type TEXT NOT NULL,
            details    TEXT,
            origin     TEXT NOT NULL,     -- 'opencanary', 'honeytoken' or 'dotdecoy' (derived, e.g. port scan)
            logtype    INTEGER,           -- OpenCanary logtype code, if any
            ref        TEXT               -- where the event came from, e.g. 'opencanary.log line 12'
        );

        CREATE TABLE IF NOT EXISTS blocks (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            src_ip     TEXT NOT NULL,
            time       TEXT NOT NULL,
            score      INTEGER NOT NULL,
            reason     TEXT,
            command    TEXT NOT NULL,
            active     INTEGER NOT NULL DEFAULT 1
        );

        -- Small key/value table, used for the collector checkpoint.
        CREATE TABLE IF NOT EXISTS state (
            key   TEXT PRIMARY KEY,
            value TEXT
        );
    """)
    conn.commit()
    conn.close()


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def add_event(src_ip, service, event_type, details="", origin="opencanary",
              time=None, dst_port=None, logtype=None, ref=None):
    conn = connect()
    cur = conn.execute(
        "INSERT INTO events (time, src_ip, service, dst_port, event_type, details, origin, logtype, ref) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (time or now(), src_ip, service, dst_port, event_type, details, origin, logtype, ref),
    )
    conn.commit()
    event_id = cur.lastrowid
    conn.close()
    return event_id


def get_events(limit=500):
    conn = connect()
    rows = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_events_for_ip(src_ip):
    conn = connect()
    rows = conn.execute("SELECT * FROM events WHERE src_ip = ? ORDER BY id", (src_ip,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_recent_connections(src_ip, since):
    """Plain connections from src_ip at or after the time 'since' (used for scan detection)."""
    conn = connect()
    rows = conn.execute(
        "SELECT * FROM events WHERE src_ip = ? AND event_type = 'connection' AND time >= ?",
        (src_ip, since),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def has_event_since(src_ip, event_type, since):
    conn = connect()
    row = conn.execute(
        "SELECT id FROM events WHERE src_ip = ? AND event_type = ? AND time >= ?",
        (src_ip, event_type, since),
    ).fetchone()
    conn.close()
    return row is not None


def has_token_trigger_since(src_ip, token, since):
    """True if this ip already triggered this honeytoken at or after 'since'."""
    conn = connect()
    row = conn.execute(
        "SELECT id FROM events WHERE src_ip = ? AND event_type = 'honeytoken' AND ref = ? AND time >= ?",
        (src_ip, f"GET /t/{token}", since),
    ).fetchone()
    conn.close()
    return row is not None


def get_all_ips():
    conn = connect()
    rows = conn.execute("SELECT DISTINCT src_ip FROM events").fetchall()
    conn.close()
    return [r["src_ip"] for r in rows]


def add_block(src_ip, score, reason, command):
    conn = connect()
    conn.execute(
        "INSERT INTO blocks (src_ip, time, score, reason, command, active) VALUES (?, ?, ?, ?, ?, 1)",
        (src_ip, now(), score, reason, command),
    )
    conn.commit()
    conn.close()


def is_blocked(src_ip):
    conn = connect()
    row = conn.execute("SELECT id FROM blocks WHERE src_ip = ? AND active = 1", (src_ip,)).fetchone()
    conn.close()
    return row is not None


def has_block_history(src_ip):
    """True if this ip was ever blocked (active or removed by an admin)."""
    conn = connect()
    row = conn.execute("SELECT id FROM blocks WHERE src_ip = ?", (src_ip,)).fetchone()
    conn.close()
    return row is not None


def remove_block(src_ip):
    """Mark the block as removed (we keep the row as history)."""
    conn = connect()
    cur = conn.execute("UPDATE blocks SET active = 0 WHERE src_ip = ? AND active = 1", (src_ip,))
    conn.commit()
    conn.close()
    return cur.rowcount > 0


def get_blocks():
    conn = connect()
    rows = conn.execute("SELECT * FROM blocks ORDER BY id DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_state(key, default=None):
    conn = connect()
    row = conn.execute("SELECT value FROM state WHERE key = ?", (key,)).fetchone()
    conn.close()
    return row["value"] if row else default


def set_state(key, value):
    conn = connect()
    conn.execute("INSERT OR REPLACE INTO state (key, value) VALUES (?, ?)", (key, str(value)))
    conn.commit()
    conn.close()


def clear_all():
    """Delete every event and block (used to start a new test session)."""
    conn = connect()
    conn.execute("DELETE FROM events")
    conn.execute("DELETE FROM blocks")
    conn.commit()
    conn.close()
