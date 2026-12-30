"""Database package for AI-IDS/IPS."""

from .database import (
    execute_query,
    fetch_all,
    fetch_one,
    get_db_connection,
    init_db,
    insert_record,
    record_audit_log,
)

__all__ = [
    "execute_query",
    "fetch_all",
    "fetch_one",
    "get_db_connection",
    "init_db",
    "insert_record",
    "record_audit_log",
]
