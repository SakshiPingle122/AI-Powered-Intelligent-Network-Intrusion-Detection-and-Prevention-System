"""SQLite database connection management, initialization, and parameterized query helpers."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Sequence

from werkzeug.security import generate_password_hash

from config import Config

DEFAULT_SYSTEM_SETTINGS: list[tuple[str, str, str]] = [
    (
        "live_capture_enabled",
        "false",
        "Enable live Scapy capture only on explicitly authorized lab interfaces",
    ),
    (
        "authorized_cidrs",
        ",".join(Config.DEFAULT_AUTHORIZED_CIDRS),
        "Comma-separated CIDR ranges authorized for traffic monitoring",
    ),
    (
        "active_model",
        "Random Forest",
        "Primary supervised ML model used for real-time flow classification",
    ),
    (
        "anomaly_threshold",
        "0.65",
        "Confidence/anomaly score threshold (0.0-1.0) for flagging suspicious flows",
    ),
    (
        "auto_generate_alerts",
        "true",
        "Automatically create security alerts when threats exceed threshold",
    ),
    (
        "prevention_mode",
        "simulation_only",
        "Prevention mode is strictly reversible simulation; firewall rules are never auto-modified",
    ),
]


@contextmanager
def get_db_connection(db_path: Path | str | None = None) -> Iterator[sqlite3.Connection]:
    """Yield a SQLite connection with foreign keys enabled and Row mapping."""
    resolved_path = Path(db_path) if db_path is not None else Config.DATABASE_PATH
    resolved_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(resolved_path), timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def fetch_one(
    query: str,
    params: Sequence[Any] = (),
    db_path: Path | str | None = None,
) -> dict[str, Any] | None:
    """Execute a parameterized SELECT query and return a single row as a dict."""
    with get_db_connection(db_path) as conn:
        row = conn.execute(query, params).fetchone()
        return dict(row) if row is not None else None


def fetch_all(
    query: str,
    params: Sequence[Any] = (),
    db_path: Path | str | None = None,
) -> list[dict[str, Any]]:
    """Execute a parameterized SELECT query and return all rows as dicts."""
    with get_db_connection(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]


def execute_query(
    query: str,
    params: Sequence[Any] = (),
    db_path: Path | str | None = None,
) -> int:
    """Execute a parameterized INSERT/UPDATE/DELETE statement and return affected row count."""
    with get_db_connection(db_path) as conn:
        cursor = conn.execute(query, params)
        return cursor.rowcount


def insert_record(
    query: str,
    params: Sequence[Any] = (),
    db_path: Path | str | None = None,
) -> int:
    """Execute a parameterized INSERT statement and return the newly created row ID."""
    with get_db_connection(db_path) as conn:
        cursor = conn.execute(query, params)
        return int(cursor.lastrowid)


def record_audit_log(
    username: str,
    action: str,
    *,
    user_id: int | None = None,
    target_type: str = "",
    target_id: str = "",
    details: str = "",
    ip_address: str = "127.0.0.1",
    db_path: Path | str | None = None,
) -> int:
    """Append an administrative or security response event to the audit_logs table."""
    return insert_record(
        """
        INSERT INTO audit_logs (user_id, username, action, target_type, target_id, details, ip_address)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (user_id, username, action, target_type, str(target_id), details, ip_address),
        db_path=db_path,
    )


def init_db(db_path: Path | str | None = None) -> None:
    """Initialize SQLite schema, default settings, and bootstrap administrator account."""
    Config.ensure_directories()
    schema_sql = Config.SCHEMA_PATH.read_text(encoding="utf-8")

    with get_db_connection(db_path) as conn:
        conn.executescript(schema_sql)

        # Seed default settings without overwriting user-customized values
        for key, value, description in DEFAULT_SYSTEM_SETTINGS:
            conn.execute(
                """
                INSERT OR IGNORE INTO system_settings (setting_key, setting_value, description)
                VALUES (?, ?, ?)
                """,
                (key, value, description),
            )

        # Bootstrap default admin user only if users table is empty
        user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if user_count == 0:
            pw_hash = generate_password_hash(Config.DEFAULT_ADMIN_PASSWORD)
            conn.execute(
                """
                INSERT INTO users (username, email, password_hash, role, is_active)
                VALUES (?, ?, ?, 'admin', 1)
                """,
                (Config.DEFAULT_ADMIN_USERNAME, "admin@ai-ids.local", pw_hash),
            )
            conn.execute(
                """
                INSERT INTO audit_logs (username, action, target_type, target_id, details, ip_address)
                VALUES (?, 'SYSTEM_BOOTSTRAP', 'database', 'users', 'Initialized database and default admin account', '127.0.0.1')
                """,
                (Config.DEFAULT_ADMIN_USERNAME,),
            )
