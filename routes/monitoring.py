"""Network Monitoring routes: authorized live Scapy capture, offline PCAP analysis, and labeled traffic simulation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from flask import (
    Blueprint,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.utils import secure_filename

from config import Config
from database.database import fetch_all, fetch_one, record_audit_log
from detection.intrusion_detector import IntrusionDetector
from network.pcap_analyzer import analyze_pcap_file, generate_sample_pcap
from network.traffic_capture import (
    capture_live_traffic,
    generate_simulated_traffic_batch,
    list_network_interfaces,
)
from routes.auth import login_required, validate_csrf_request

monitoring_bp = Blueprint("monitoring", __name__)


@monitoring_bp.route("/monitoring", methods=["GET", "POST"])
@login_required
def monitoring_page() -> Any:
    """Network Monitoring page with interface discovery, PCAP upload, live capture, and simulation."""
    db_path = current_app.config.get("DATABASE_PATH")

    live_row = fetch_one(
        "SELECT setting_value FROM system_settings WHERE setting_key = 'live_capture_enabled'",
        db_path=db_path,
    )
    cidr_row = fetch_one(
        "SELECT setting_value FROM system_settings WHERE setting_key = 'authorized_cidrs'",
        db_path=db_path,
    )
    live_enabled = bool(live_row and live_row["setting_value"].lower() == "true")
    authorized_cidrs = [
        c.strip()
        for c in (cidr_row["setting_value"] if cidr_row else ",".join(Config.DEFAULT_AUTHORIZED_CIDRS)).split(",")
        if c.strip()
    ]

    if request.method == "POST":
        if not validate_csrf_request():
            flash("Invalid security token.", "danger")
            return redirect(url_for("monitoring.monitoring_page"))

        mode = request.form.get("mode", "simulate")
        detector = IntrusionDetector(db_path=db_path)
        ip_addr = request.remote_addr or "127.0.0.1"

        try:
            if mode == "simulate":
                count = int(request.form.get("sim_count", "12"))
                profile = request.form.get("sim_profile", "mixed")
                flows = generate_simulated_traffic_batch(count=count, profile=profile)
                result = detector.analyze_and_record_flows(flows)
                record_audit_log(
                    username=session["username"],
                    user_id=session["user_id"],
                    action="SIMULATED_TRAFFIC_ANALYZED",
                    target_type="network_logs",
                    target_id="batch",
                    details=(
                        f"Analyzed {result['total_flows']} SIMULATED flows ({profile}): "
                        f"Normal={result['normal_count']}, Suspicious={result['suspicious_count']}, "
                        f"Malicious={result['malicious_count']}, Alerts={result['alerts_created']}"
                    ),
                    ip_address=ip_addr,
                    db_path=db_path,
                )
                flash(
                    f"[SIMULATED TRAFFIC] Analyzed {result['total_flows']} flows — "
                    f"Normal: {result['normal_count']}, Suspicious: {result['suspicious_count']}, "
                    f"Malicious: {result['malicious_count']} (Alerts created: {result['alerts_created']}).",
                    "info",
                )

            elif mode == "pcap_demo":
                demo_pcap = generate_sample_pcap()
                pcap_summary = analyze_pcap_file(demo_pcap)
                result = detector.analyze_and_record_flows(pcap_summary["flows"])
                record_audit_log(
                    username=session["username"],
                    user_id=session["user_id"],
                    action="PCAP_ANALYZED",
                    target_type="pcap",
                    target_id=pcap_summary["filename"],
                    details=(
                        f"Analyzed {pcap_summary['packets_inspected']} packets / {result['total_flows']} flows "
                        f"from {pcap_summary['filename']}: Malicious={result['malicious_count']}, Suspicious={result['suspicious_count']}"
                    ),
                    ip_address=ip_addr,
                    db_path=db_path,
                )
                flash(
                    f"[OFFLINE PCAP: {pcap_summary['filename']}] Inspected {pcap_summary['packets_inspected']} packets "
                    f"into {result['total_flows']} flows — Malicious: {result['malicious_count']}, "
                    f"Suspicious: {result['suspicious_count']}.",
                    "success",
                )

            elif mode == "pcap_upload":
                uploaded = request.files.get("pcap_file")
                if not uploaded or not uploaded.filename:
                    flash("Please select a .pcap or .pcapng file to analyze.", "warning")
                    return redirect(url_for("monitoring.monitoring_page"))
                ext = Path(uploaded.filename).suffix.lower()
                if ext not in Config.ALLOWED_PCAP_EXTENSIONS:
                    flash("Unsupported file format. Upload .pcap, .pcapng, or .cap files.", "danger")
                    return redirect(url_for("monitoring.monitoring_page"))

                Config.ensure_directories()
                safe_name = secure_filename(uploaded.filename)
                saved_pcap = Config.PCAP_UPLOAD_FOLDER / safe_name
                uploaded.save(saved_pcap)

                pcap_summary = analyze_pcap_file(saved_pcap)
                if not pcap_summary["flows"]:
                    flash(f"No IP/TCP/UDP/ARP flows found in {safe_name}.", "warning")
                    return redirect(url_for("monitoring.monitoring_page"))

                result = detector.analyze_and_record_flows(pcap_summary["flows"])
                record_audit_log(
                    username=session["username"],
                    user_id=session["user_id"],
                    action="PCAP_UPLOAD_ANALYZED",
                    target_type="pcap",
                    target_id=safe_name,
                    details=f"Uploaded PCAP {safe_name}: {pcap_summary['packets_inspected']} packets, {result['total_flows']} flows",
                    ip_address=ip_addr,
                    db_path=db_path,
                )
                flash(
                    f"[PCAP: {safe_name}] Extracted {result['total_flows']} flows from {pcap_summary['packets_inspected']} packets. "
                    f"Alerts created: {result['alerts_created']}.",
                    "success",
                )

            elif mode == "live_capture":
                iface = request.form.get("interface", "").strip()
                pkt_count = int(request.form.get("packet_count", "30"))
                duration_sec = int(request.form.get("duration_sec", "5"))
                cap = capture_live_traffic(
                    interface=iface,
                    packet_count=pkt_count,
                    duration_sec=duration_sec,
                    authorized_cidrs=authorized_cidrs,
                    live_capture_enabled=live_enabled,
                )
                if cap["flows"]:
                    result = detector.analyze_and_record_flows(cap["flows"])
                    msg = (
                        f"[LIVE CAPTURE: {cap['interface']}] Captured {cap['packets_captured']} packets -> "
                        f"{result['total_flows']} authorized flows (Malicious: {result['malicious_count']}, "
                        f"Suspicious: {result['suspicious_count']})."
                    )
                else:
                    msg = (
                        f"[LIVE CAPTURE: {cap['interface']}] Captured {cap['packets_captured']} packets; "
                        f"0 flows matched authorized CIDRs."
                    )
                record_audit_log(
                    username=session["username"],
                    user_id=session["user_id"],
                    action="LIVE_CAPTURE_EXECUTED",
                    target_type="interface",
                    target_id=cap["interface"],
                    details=msg,
                    ip_address=ip_addr,
                    db_path=db_path,
                )
                flash(msg, "success")

        except PermissionError as exc:
            flash(str(exc), "warning")
        except Exception as exc:
            flash(f"Monitoring error: {exc}", "danger")

        return redirect(url_for("monitoring.monitoring_page"))

    interfaces = list_network_interfaces()
    recent_logs = fetch_all(
        """
        SELECT id, timestamp, src_ip, dst_ip, src_port, dst_port, protocol,
               packet_count, byte_count, duration, traffic_source, status, raw_summary
        FROM network_logs
        ORDER BY id DESC
        LIMIT 50
        """,
        db_path=db_path,
    )
    proto_stats = fetch_all(
        """
        SELECT protocol, COUNT(*) AS cnt, SUM(byte_count) AS total_bytes
        FROM network_logs
        GROUP BY protocol
        ORDER BY cnt DESC
        """,
        db_path=db_path,
    )
    source_stats = fetch_all(
        """
        SELECT traffic_source, COUNT(*) AS cnt
        FROM network_logs
        GROUP BY traffic_source
        """,
        db_path=db_path,
    )
    return render_template(
        "monitoring.html",
        interfaces=interfaces,
        recent_logs=recent_logs,
        proto_stats=proto_stats,
        source_stats=source_stats,
        live_enabled=live_enabled,
        authorized_cidrs=authorized_cidrs,
    )


@monitoring_bp.route("/api/monitoring/logs")
@login_required
def api_monitoring_logs() -> Any:
    """Return latest network logs JSON for live table updates."""
    db_path = current_app.config.get("DATABASE_PATH")
    rows = fetch_all(
        """
        SELECT id, timestamp, src_ip, dst_ip, src_port, dst_port, protocol,
               packet_count, byte_count, duration, traffic_source, status
        FROM network_logs
        ORDER BY id DESC
        LIMIT 30
        """,
        db_path=db_path,
    )
    return jsonify({"logs": rows})
