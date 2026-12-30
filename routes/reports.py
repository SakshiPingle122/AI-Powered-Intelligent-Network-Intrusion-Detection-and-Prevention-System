"""Reports & Logs routes: filtered SQLite log queries, audit logs, and PDF report download."""

from __future__ import annotations

from typing import Any

from flask import Blueprint, current_app, render_template, request, send_file, session

from database.database import fetch_all, record_audit_log
from reports.pdf_generator import generate_security_pdf_report
from routes.auth import login_required

reports_bp = Blueprint("reports", __name__)


@reports_bp.route("/reports")
@login_required
def reports_page() -> Any:
    """Filterable network logs, threat history, audit trail, and PDF report export page."""
    db_path = current_app.config.get("DATABASE_PATH")

    start_date = request.args.get("start_date", "").strip()
    end_date = request.args.get("end_date", "").strip()
    ip_filter = request.args.get("ip", "").strip()
    protocol_filter = request.args.get("protocol", "").strip()
    category_filter = request.args.get("category", "").strip()

    log_clauses = ["1=1"]
    log_params: list[Any] = []
    if start_date:
        log_clauses.append("nl.timestamp >= ?")
        log_params.append(start_date)
    if end_date:
        log_clauses.append("nl.timestamp <= ?")
        log_params.append(end_date + "T23:59:59Z")
    if ip_filter:
        log_clauses.append("(nl.src_ip LIKE ? OR nl.dst_ip LIKE ?)")
        like_ip = f"%{ip_filter}%"
        log_params.extend([like_ip, like_ip])
    if protocol_filter:
        log_clauses.append("nl.protocol = ?")
        log_params.append(protocol_filter)
    if category_filter:
        log_clauses.append("dt.threat_category = ?")
        log_params.append(category_filter)

    where_sql = " AND ".join(log_clauses)
    logs = fetch_all(
        f"""
        SELECT nl.id, nl.timestamp, nl.src_ip, nl.dst_ip, nl.src_port, nl.dst_port,
               nl.protocol, nl.packet_count, nl.byte_count, nl.traffic_source, nl.status,
               dt.threat_category, dt.severity, dt.confidence_score
        FROM network_logs nl
        LEFT JOIN detected_threats dt ON dt.log_id = nl.id
        WHERE {where_sql}
        ORDER BY nl.id DESC
        LIMIT 120
        """,
        log_params,
        db_path=db_path,
    )

    protocols = [
        r["protocol"]
        for r in fetch_all("SELECT DISTINCT protocol FROM network_logs ORDER BY protocol", db_path=db_path)
    ]
    categories = [
        r["threat_category"]
        for r in fetch_all(
            "SELECT DISTINCT threat_category FROM detected_threats ORDER BY threat_category", db_path=db_path
        )
    ]
    audit_logs = fetch_all(
        """
        SELECT id, username, action, target_type, target_id, details, ip_address, created_at
        FROM audit_logs
        ORDER BY id DESC
        LIMIT 30
        """,
        db_path=db_path,
    )

    return render_template(
        "reports.html",
        logs=logs,
        protocols=protocols,
        categories=categories,
        audit_logs=audit_logs,
        filters={
            "start_date": start_date,
            "end_date": end_date,
            "ip": ip_filter,
            "protocol": protocol_filter,
            "category": category_filter,
        },
    )


@reports_bp.route("/reports/download-pdf")
@login_required
def download_pdf() -> Any:
    """Generate and stream a downloadable PDF security assessment report."""
    db_path = current_app.config.get("DATABASE_PATH")
    filters = {
        "start_date": request.args.get("start_date", "").strip(),
        "end_date": request.args.get("end_date", "").strip(),
        "ip": request.args.get("ip", "").strip(),
        "protocol": request.args.get("protocol", "").strip(),
    }
    pdf_path = generate_security_pdf_report(
        generated_by=session.get("username", "admin"),
        filters=filters,
        db_path=db_path,
    )
    record_audit_log(
        username=session.get("username", "admin"),
        user_id=session.get("user_id"),
        action="PDF_REPORT_GENERATED",
        target_type="report",
        target_id=pdf_path.name,
        details=f"Generated downloadable PDF security report: {pdf_path.name}",
        ip_address=request.remote_addr or "127.0.0.1",
        db_path=db_path,
    )
    return send_file(
        str(pdf_path),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=pdf_path.name,
    )
