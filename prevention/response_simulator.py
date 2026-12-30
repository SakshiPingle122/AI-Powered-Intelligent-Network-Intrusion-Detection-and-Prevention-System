"""Safe, reversible prevention response simulator (no real firewall or OS network modification)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from database.database import execute_query, fetch_all, fetch_one, record_audit_log

SIMULATION_CATALOG: dict[str, dict[str, str]] = {
    "simulate_ip_quarantine": {
        "label": "Simulate Source IP Quarantine",
        "description": "Marks the offending source IP as quarantined in the SOC simulation ledger (no OS firewall change).",
        "reversible_action": "Revert Simulated Quarantine",
    },
    "simulate_rate_limit": {
        "label": "Simulate Port Rate-Limiting",
        "description": "Models a token-bucket rate limit on the targeted service port for impact assessment.",
        "reversible_action": "Remove Simulated Rate Limit",
    },
    "simulate_host_isolation": {
        "label": "Simulate Endpoint Isolation",
        "description": "Flags internal endpoint for simulated VLAN containment during incident triage.",
        "reversible_action": "Restore Simulated Network Access",
    },
    "simulate_waf_patch": {
        "label": "Simulate Virtual WAF Rule",
        "description": "Models an application-layer inspection signature against repeated exploit patterns.",
        "reversible_action": "Disable Simulated WAF Rule",
    },
}


def apply_prevention_simulation(
    alert_id: int,
    action_key: str,
    *,
    user_id: int,
    username: str,
    ip_address: str = "127.0.0.1",
    db_path: Path | str | None = None,
) -> dict[str, Any]:
    """Apply a safe, reversible prevention simulation to an alert and log it in audit_logs."""
    if action_key not in SIMULATION_CATALOG:
        raise ValueError(f"Unsupported simulation action: {action_key}")

    alert = fetch_one(
        "SELECT id, title, src_ip, dst_ip, status FROM security_alerts WHERE id = ?",
        (alert_id,),
        db_path=db_path,
    )
    if not alert:
        raise LookupError(f"Security alert #{alert_id} not found.")

    sim = SIMULATION_CATALOG[action_key]
    note = f"{sim['label']} applied on {alert['src_ip']} -> {alert['dst_ip']} (REVERSIBLE SIMULATION ONLY)"

    execute_query(
        """
        UPDATE security_alerts
        SET status = 'Mitigated (Simulated)',
            simulation_applied = ?,
            acknowledged_by = COALESCE(acknowledged_by, ?),
            acknowledged_at = COALESCE(acknowledged_at, strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
            updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
        WHERE id = ?
        """,
        (sim["label"], user_id, alert_id),
        db_path=db_path,
    )

    record_audit_log(
        username=username,
        user_id=user_id,
        action="PREVENTION_SIMULATION_APPLIED",
        target_type="security_alert",
        target_id=str(alert_id),
        details=note,
        ip_address=ip_address,
        db_path=db_path,
    )

    return {
        "alert_id": alert_id,
        "action_key": action_key,
        "simulation_label": sim["label"],
        "status": "Mitigated (Simulated)",
        "reversible": True,
        "note": note,
    }


def revert_prevention_simulation(
    alert_id: int,
    *,
    user_id: int,
    username: str,
    ip_address: str = "127.0.0.1",
    db_path: Path | str | None = None,
) -> dict[str, Any]:
    """Safely revert a previously simulated prevention action back to Acknowledged status."""
    alert = fetch_one(
        "SELECT id, title, src_ip, simulation_applied FROM security_alerts WHERE id = ?",
        (alert_id,),
        db_path=db_path,
    )
    if not alert:
        raise LookupError(f"Security alert #{alert_id} not found.")

    previous_sim = alert.get("simulation_applied") or "None"
    execute_query(
        """
        UPDATE security_alerts
        SET status = 'Acknowledged',
            simulation_applied = '',
            updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
        WHERE id = ?
        """,
        (alert_id,),
        db_path=db_path,
    )

    record_audit_log(
        username=username,
        user_id=user_id,
        action="PREVENTION_SIMULATION_REVERTED",
        target_type="security_alert",
        target_id=str(alert_id),
        details=f"Reverted simulation '{previous_sim}' on alert #{alert_id} (src={alert['src_ip']})",
        ip_address=ip_address,
        db_path=db_path,
    )

    return {
        "alert_id": alert_id,
        "reverted_simulation": previous_sim,
        "status": "Acknowledged",
    }


def list_active_simulations(db_path: Path | str | None = None) -> list[dict[str, Any]]:
    """Return all alerts currently under reversible prevention simulation."""
    return fetch_all(
        """
        SELECT id, title, severity, src_ip, dst_ip, threat_category, simulation_applied, updated_at
        FROM security_alerts
        WHERE status = 'Mitigated (Simulated)'
        ORDER BY updated_at DESC
        """,
        db_path=db_path,
    )
