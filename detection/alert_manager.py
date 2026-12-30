"""Security alert creation, querying, and lifecycle management (Open -> Acknowledged -> Resolved)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from database.database import execute_query, fetch_all, fetch_one, insert_record, record_audit_log


def create_security_alert(
    threat_id: int,
    title: str,
    description: str,
    threat_category: str,
    severity: str,
    src_ip: str,
    dst_ip: str,
    recommended_action: str,
    db_path: Path | str | None = None,
) -> int:
    """Insert a new security alert linked to a detected threat."""
    return insert_record(
        """
        INSERT INTO security_alerts (
            threat_id, title, description, threat_category, severity,
            src_ip, dst_ip, status, recommended_action
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'Open', ?)
        """,
        (threat_id, title, description, threat_category, severity, src_ip, dst_ip, recommended_action),
        db_path=db_path,
    )


def list_alerts(
    *,
    severity: str = "",
    status: str = "",
    category: str = "",
    search_ip: str = "",
    limit: int = 100,
    db_path: Path | str | None = None,
) -> list[dict[str, Any]]:
    """Query security alerts with optional parameterized filters."""
    clauses: list[str] = ["1=1"]
    params: list[Any] = []

    if severity:
        clauses.append("sa.severity = ?")
        params.append(severity)
    if status:
        clauses.append("sa.status = ?")
        params.append(status)
    if category:
        clauses.append("sa.threat_category = ?")
        params.append(category)
    if search_ip:
        clauses.append("(sa.src_ip LIKE ? OR sa.dst_ip LIKE ?)")
        like_ip = f"%{search_ip.strip()}%"
        params.extend([like_ip, like_ip])

    params.append(min(max(1, int(limit)), 500))
    where_sql = " AND ".join(clauses)

    return fetch_all(
        f"""
        SELECT sa.*, dt.model_used, dt.confidence_score, dt.anomaly_score, dt.protocol, dt.traffic_source
        FROM security_alerts sa
        JOIN detected_threats dt ON dt.id = sa.threat_id
        WHERE {where_sql}
        ORDER BY sa.created_at DESC, sa.id DESC
        LIMIT ?
        """,
        params,
        db_path=db_path,
    )


def update_alert_status(
    alert_id: int,
    new_status: str,
    *,
    user_id: int,
    username: str,
    ip_address: str = "127.0.0.1",
    simulation_note: str = "",
    db_path: Path | str | None = None,
) -> bool:
    """Transition a security alert status and record an administrative audit trail entry."""
    valid_statuses = {"Open", "Acknowledged", "Mitigated (Simulated)", "Resolved", "False Positive"}
    if new_status not in valid_statuses:
        raise ValueError(f"Invalid alert status: {new_status}")

    existing = fetch_one(
        "SELECT id, status, title FROM security_alerts WHERE id = ?",
        (alert_id,),
        db_path=db_path,
    )
    if not existing:
        return False

    if new_status == "Acknowledged":
        execute_query(
            """
            UPDATE security_alerts
            SET status = ?, acknowledged_by = ?, acknowledged_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now'),
                updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
            WHERE id = ?
            """,
            (new_status, user_id, alert_id),
            db_path=db_path,
        )
    elif new_status in ("Resolved", "False Positive"):
        execute_query(
            """
            UPDATE security_alerts
            SET status = ?, resolved_by = ?, resolved_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now'),
                updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
            WHERE id = ?
            """,
            (new_status, user_id, alert_id),
            db_path=db_path,
        )
    else:
        execute_query(
            """
            UPDATE security_alerts
            SET status = ?, simulation_applied = COALESCE(NULLIF(?, ''), simulation_applied),
                updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
            WHERE id = ?
            """,
            (new_status, simulation_note, alert_id),
            db_path=db_path,
        )

    record_audit_log(
        username=username,
        user_id=user_id,
        action=f"ALERT_STATUS_{new_status.upper().replace(' ', '_')}",
        target_type="security_alert",
        target_id=str(alert_id),
        details=f"Changed alert #{alert_id} ({existing['title']}) from '{existing['status']}' to '{new_status}'. {simulation_note}".strip(),
        ip_address=ip_address,
        db_path=db_path,
    )
    return True
