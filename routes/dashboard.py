"""Dashboard, Intrusion Detection, Threat Analysis, ML Models, Alerts, and Settings routes."""

from __future__ import annotations

import json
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
from database.database import execute_query, fetch_all, fetch_one, record_audit_log
from detection.alert_manager import list_alerts, update_alert_status
from detection.intrusion_detector import IntrusionDetector
from models.dataset_manager import generate_sample_datasets
from models.train_model import train_and_evaluate_all
from prevention.response_simulator import (
    SIMULATION_CATALOG,
    apply_prevention_simulation,
    list_active_simulations,
    revert_prevention_simulation,
)
from routes.auth import admin_required, login_required, validate_csrf_request

dashboard_bp = Blueprint("dashboard", __name__)


def _get_dashboard_snapshot(db_path: Path | str | None) -> dict[str, Any]:
    """Aggregate KPI counts, chart distributions, and recent incidents from SQLite."""
    counts = fetch_one(
        """
        SELECT
            COUNT(*) AS total_events,
            COALESCE(SUM(CASE WHEN status = 'Normal' THEN 1 ELSE 0 END), 0) AS normal_count,
            COALESCE(SUM(CASE WHEN status = 'Suspicious' THEN 1 ELSE 0 END), 0) AS suspicious_count,
            COALESCE(SUM(CASE WHEN status = 'Malicious' THEN 1 ELSE 0 END), 0) AS malicious_count
        FROM network_logs
        """,
        db_path=db_path,
    ) or {"total_events": 0, "normal_count": 0, "suspicious_count": 0, "malicious_count": 0}

    threat_counts = fetch_one(
        """
        SELECT
            COUNT(*) AS total_threats,
            COALESCE(SUM(CASE WHEN severity = 'Critical' THEN 1 ELSE 0 END), 0) AS critical_threats,
            COALESCE(SUM(CASE WHEN severity = 'High' THEN 1 ELSE 0 END), 0) AS high_threats
        FROM detected_threats
        """,
        db_path=db_path,
    ) or {"total_threats": 0, "critical_threats": 0, "high_threats": 0}

    alert_counts = fetch_one(
        """
        SELECT
            COUNT(*) AS total_alerts,
            COALESCE(SUM(CASE WHEN status = 'Open' THEN 1 ELSE 0 END), 0) AS open_alerts,
            COALESCE(SUM(CASE WHEN severity IN ('Critical', 'High') AND status = 'Open' THEN 1 ELSE 0 END), 0) AS urgent_open_alerts
        FROM security_alerts
        """,
        db_path=db_path,
    ) or {"total_alerts": 0, "open_alerts": 0, "urgent_open_alerts": 0}

    protocols = fetch_all(
        """
        SELECT protocol, COUNT(*) AS cnt
        FROM network_logs
        GROUP BY protocol
        ORDER BY cnt DESC
        LIMIT 8
        """,
        db_path=db_path,
    )

    categories = fetch_all(
        """
        SELECT threat_category, COUNT(*) AS cnt
        FROM detected_threats
        GROUP BY threat_category
        ORDER BY cnt DESC
        LIMIT 8
        """,
        db_path=db_path,
    )

    timeline = fetch_all(
        """
        SELECT
            substr(timestamp, 1, 16) AS bucket,
            SUM(CASE WHEN status = 'Normal' THEN 1 ELSE 0 END) AS normal_cnt,
            SUM(CASE WHEN status != 'Normal' THEN 1 ELSE 0 END) AS threat_cnt
        FROM network_logs
        GROUP BY bucket
        ORDER BY bucket DESC
        LIMIT 14
        """,
        db_path=db_path,
    )
    timeline.reverse()

    recent_incidents = fetch_all(
        """
        SELECT sa.id, sa.title, sa.threat_category, sa.severity, sa.src_ip, sa.dst_ip,
               sa.status, sa.created_at, dt.model_used, dt.confidence_score, dt.traffic_source
        FROM security_alerts sa
        JOIN detected_threats dt ON dt.id = sa.threat_id
        ORDER BY sa.created_at DESC, sa.id DESC
        LIMIT 8
        """,
        db_path=db_path,
    )

    model_perf = fetch_all(
        """
        SELECT model_name, model_type, accuracy, precision_score, recall_score, f1_score, roc_auc,
               silhouette_score, explained_variance, dataset_name
        FROM model_performance
        WHERE is_active = 1
        ORDER BY id ASC
        """,
        db_path=db_path,
    )

    return {
        "counts": counts,
        "threat_counts": threat_counts,
        "alert_counts": alert_counts,
        "protocols": protocols,
        "categories": categories,
        "timeline": timeline,
        "recent_incidents": recent_incidents,
        "model_perf": model_perf,
    }


@dashboard_bp.route("/")
@dashboard_bp.route("/dashboard")
@login_required
def index() -> Any:
    """Main SOC Security Dashboard page."""
    db_path = current_app.config.get("DATABASE_PATH")
    snapshot = _get_dashboard_snapshot(db_path)
    return render_template("dashboard.html", snapshot=snapshot)


@dashboard_bp.route("/api/dashboard/metrics")
@login_required
def api_dashboard_metrics() -> Any:
    """JSON metrics endpoint used for live dashboard refresh."""
    db_path = current_app.config.get("DATABASE_PATH")
    snapshot = _get_dashboard_snapshot(db_path)
    return jsonify(snapshot)


@dashboard_bp.route("/intrusion-detection", methods=["GET"])
@login_required
def intrusion_detection() -> Any:
    """AI Intrusion Detection workspace: live flow analyzer & detected threat log."""
    db_path = current_app.config.get("DATABASE_PATH")
    threats = fetch_all(
        """
        SELECT id, detected_at, threat_category, attack_label, model_used,
               confidence_score, anomaly_score, severity, src_ip, dst_ip, protocol, traffic_source, details
        FROM detected_threats
        ORDER BY detected_at DESC, id DESC
        LIMIT 50
        """,
        db_path=db_path,
    )
    active_setting = fetch_one(
        "SELECT setting_value FROM system_settings WHERE setting_key = 'active_model'",
        db_path=db_path,
    )
    return render_template(
        "intrusion_detection.html",
        threats=threats,
        active_model=active_setting["setting_value"] if active_setting else "Random Forest",
        available_models=["Random Forest", "Decision Tree", "SVM (RBF)", "XGBoost"],
    )


@dashboard_bp.route("/api/detection/predict-flow", methods=["POST"])
@login_required
def api_predict_flow() -> Any:
    """Run AI intrusion detection on an interactive flow payload and optionally log to SQLite."""
    if not validate_csrf_request():
        return jsonify({"error": "Invalid CSRF token"}), 400

    data = request.get_json(silent=True) or request.form.to_dict()
    try:
        flow = {
            "src_ip": str(data.get("src_ip", "192.168.1.105")).strip(),
            "dst_ip": str(data.get("dst_ip", "192.168.1.10")).strip(),
            "src_port": int(data.get("src_port", 52100)),
            "dst_port": int(data.get("dst_port", 80)),
            "protocol": str(data.get("protocol", "TCP")).strip().upper(),
            "duration": max(float(data.get("duration", 0.25)), 0.001),
            "total_fwd_packets": max(int(data.get("total_fwd_packets", 12)), 1),
            "total_bwd_packets": max(int(data.get("total_bwd_packets", 10)), 0),
            "total_fwd_bytes": max(int(data.get("total_fwd_bytes", 3200)), 0),
            "total_bwd_bytes": max(int(data.get("total_bwd_bytes", 2800)), 0),
            "syn_flag_count": max(int(data.get("syn_flag_count", 1)), 0),
            "ack_flag_count": max(int(data.get("ack_flag_count", 8)), 0),
            "rst_flag_count": max(int(data.get("rst_flag_count", 0)), 0),
            "fin_flag_count": max(int(data.get("fin_flag_count", 1)), 0),
            "traffic_source": "simulated",
            "raw_summary": "Manual Flow Inspector Submission",
        }
        flow["packet_count"] = flow["total_fwd_packets"] + flow["total_bwd_packets"]
        flow["byte_count"] = flow["total_fwd_bytes"] + flow["total_bwd_bytes"]
    except (TypeError, ValueError) as exc:
        return jsonify({"error": f"Invalid numeric flow parameter: {exc}"}), 400

    model_name = data.get("model_name") or None
    record_to_db = str(data.get("record_to_db", "true")).lower() == "true"

    db_path = current_app.config.get("DATABASE_PATH")
    detector = IntrusionDetector(db_path=db_path)

    if record_to_db:
        batch_res = detector.analyze_and_record_flows([flow], model_name=model_name)
        item = batch_res["results"][0]
        record_audit_log(
            username=session["username"],
            user_id=session["user_id"],
            action="MANUAL_FLOW_INSPECTED",
            target_type="network_log",
            target_id=str(item["log_id"]),
            details=f"Classified flow {flow['src_ip']}->{flow['dst_ip']}:{flow['dst_port']} as {item['status']} ({item['attack_label']})",
            ip_address=request.remote_addr or "127.0.0.1",
            db_path=db_path,
        )
        return jsonify(item)

    prediction = detector.predict_flow(flow, model_name=model_name)
    return jsonify(prediction)


@dashboard_bp.route("/threat-analysis")
@login_required
def threat_analysis() -> Any:
    """Threat Analysis page: attacker IPs, targeted ports, categories, and model attribution."""
    db_path = current_app.config.get("DATABASE_PATH")
    top_attackers = fetch_all(
        """
        SELECT src_ip, COUNT(*) AS threat_count, MAX(severity) AS max_severity,
               GROUP_CONCAT(DISTINCT threat_category) AS categories
        FROM detected_threats
        GROUP BY src_ip
        ORDER BY threat_count DESC
        LIMIT 10
        """,
        db_path=db_path,
    )
    by_severity = fetch_all(
        """
        SELECT severity, COUNT(*) AS cnt
        FROM detected_threats
        GROUP BY severity
        """,
        db_path=db_path,
    )
    by_category = fetch_all(
        """
        SELECT threat_category, COUNT(*) AS cnt, ROUND(AVG(confidence_score), 4) AS avg_conf
        FROM detected_threats
        GROUP BY threat_category
        ORDER BY cnt DESC
        """,
        db_path=db_path,
    )
    recent_threats = fetch_all(
        """
        SELECT dt.*, nl.dst_port, nl.packet_count, nl.byte_count
        FROM detected_threats dt
        JOIN network_logs nl ON nl.id = dt.log_id
        ORDER BY dt.detected_at DESC, dt.id DESC
        LIMIT 40
        """,
        db_path=db_path,
    )
    return render_template(
        "threat_analysis.html",
        top_attackers=top_attackers,
        by_severity=by_severity,
        by_category=by_category,
        recent_threats=recent_threats,
    )


@dashboard_bp.route("/models", methods=["GET", "POST"])
@login_required
def models_page() -> Any:
    """Machine Learning Models & Dataset Management page."""
    db_path = current_app.config.get("DATABASE_PATH")

    if request.method == "POST":
        if not validate_csrf_request():
            flash("Security token mismatch.", "danger")
            return redirect(url_for("dashboard.models_page"))

        action = request.form.get("action", "train")
        if action == "set_active_model":
            chosen = request.form.get("active_model", "Random Forest")
            if chosen in {"Random Forest", "Decision Tree", "SVM (RBF)", "XGBoost"}:
                execute_query(
                    """
                    UPDATE system_settings
                    SET setting_value = ?, updated_by = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
                    WHERE setting_key = 'active_model'
                    """,
                    (chosen, session["user_id"]),
                    db_path=db_path,
                )
                record_audit_log(
                    username=session["username"],
                    user_id=session["user_id"],
                    action="ACTIVE_MODEL_CHANGED",
                    target_type="system_settings",
                    target_id="active_model",
                    details=f"Set primary classifier to {chosen}",
                    ip_address=request.remote_addr or "127.0.0.1",
                    db_path=db_path,
                )
                flash(f"Primary detection model switched to {chosen}.", "success")
            return redirect(url_for("dashboard.models_page"))

        # Handle dataset upload or sample dataset training
        dataset_choice = request.form.get("dataset_choice", "cicids2017")
        target_csv: Path | None = None

        uploaded = request.files.get("dataset_file")
        if uploaded and uploaded.filename:
            ext = Path(uploaded.filename).suffix.lower()
            if ext not in Config.ALLOWED_CSV_EXTENSIONS:
                flash("Only .csv dataset files are supported.", "danger")
                return redirect(url_for("dashboard.models_page"))
            safe_name = secure_filename(uploaded.filename)
            Config.ensure_directories()
            target_csv = Config.UPLOAD_FOLDER / safe_name
            uploaded.save(target_csv)
        else:
            cic_path, unsw_path = generate_sample_datasets()
            target_csv = unsw_path if dataset_choice == "unsw_nb15" else cic_path

        try:
            summary = train_and_evaluate_all(dataset_path=target_csv, db_path=db_path)
            stats = summary["dataset_stats"]
            record_audit_log(
                username=session["username"],
                user_id=session["user_id"],
                action="ML_MODELS_TRAINED",
                target_type="model_performance",
                target_id=stats["dataset_name"],
                details=(
                    f"Trained 7 models on {stats['dataset_name']} ({stats['schema_detected']} schema, "
                    f"{stats['clean_rows']} clean rows, {stats['duplicates_removed']} dups removed, "
                    f"{stats['missing_values_imputed']} missing values imputed)"
                ),
                ip_address=request.remote_addr or "127.0.0.1",
                db_path=db_path,
            )
            flash(
                f"Trained all models on {stats['dataset_name']} ({stats['schema_detected']}): "
                f"{stats['clean_rows']} clean samples, {stats['duplicates_removed']} duplicates removed, "
                f"{stats['missing_values_imputed']} missing values imputed.",
                "success",
            )
        except Exception as exc:
            flash(f"Training failed: {exc}", "danger")
        return redirect(url_for("dashboard.models_page"))

    raw_models = fetch_all(
        """
        SELECT * FROM model_performance
        WHERE is_active = 1
        ORDER BY id ASC
        """,
        db_path=db_path,
    )
    models_data: list[dict[str, Any]] = []
    pca_scatter: list[dict[str, Any]] = []
    kmeans_clusters: list[dict[str, Any]] = []
    feature_importances: list[dict[str, Any]] = []

    for row in raw_models:
        row["confusion_matrix"] = json.loads(row.get("confusion_matrix_json") or "[]")
        row["extra"] = json.loads(row.get("extra_metrics_json") or "{}")
        if row["model_name"] == "PCA":
            pca_scatter = row["extra"].get("scatter_sample", [])
        if row["model_name"] == "K-Means Clustering":
            kmeans_clusters = row["extra"].get("clusters", [])
        if row["model_name"] == "Random Forest":
            feature_importances = row["extra"].get("feature_importances", [])
        models_data.append(row)

    active_setting = fetch_one(
        "SELECT setting_value FROM system_settings WHERE setting_key = 'active_model'",
        db_path=db_path,
    )
    return render_template(
        "models.html",
        models_data=models_data,
        pca_scatter=pca_scatter,
        kmeans_clusters=kmeans_clusters,
        feature_importances=feature_importances,
        active_model=active_setting["setting_value"] if active_setting else "Random Forest",
    )


@dashboard_bp.route("/alerts", methods=["GET", "POST"])
@login_required
def alerts_page() -> Any:
    """Security Alerts & Safe Reversible Prevention Simulation page."""
    db_path = current_app.config.get("DATABASE_PATH")

    if request.method == "POST":
        if not validate_csrf_request():
            flash("Invalid security token.", "danger")
            return redirect(url_for("dashboard.alerts_page"))

        action_type = request.form.get("action_type", "")
        try:
            alert_id = int(request.form.get("alert_id", "0"))
        except ValueError:
            flash("Invalid alert ID.", "danger")
            return redirect(url_for("dashboard.alerts_page"))

        ip_addr = request.remote_addr or "127.0.0.1"
        try:
            if action_type == "status_update":
                new_status = request.form.get("new_status", "Acknowledged")
                updated = update_alert_status(
                    alert_id,
                    new_status,
                    user_id=session["user_id"],
                    username=session["username"],
                    ip_address=ip_addr,
                    db_path=db_path,
                )
                flash("Alert status updated." if updated else "Alert not found.", "success" if updated else "warning")
            elif action_type == "simulate_prevention":
                sim_key = request.form.get("simulation_action", "simulate_ip_quarantine")
                res = apply_prevention_simulation(
                    alert_id,
                    sim_key,
                    user_id=session["user_id"],
                    username=session["username"],
                    ip_address=ip_addr,
                    db_path=db_path,
                )
                flash(f"{res['simulation_label']} applied safely (reversible simulation).", "success")
            elif action_type == "revert_simulation":
                revert_prevention_simulation(
                    alert_id,
                    user_id=session["user_id"],
                    username=session["username"],
                    ip_address=ip_addr,
                    db_path=db_path,
                )
                flash(f"Reverted simulated mitigation on Alert #{alert_id}.", "info")
        except Exception as exc:
            flash(f"Action failed: {exc}", "danger")

        return redirect(url_for("dashboard.alerts_page"))

    severity_f = request.args.get("severity", "").strip()
    status_f = request.args.get("status", "").strip()
    ip_f = request.args.get("ip", "").strip()

    alerts = list_alerts(severity=severity_f, status=status_f, search_ip=ip_f, db_path=db_path)
    active_sims = list_active_simulations(db_path=db_path)

    return render_template(
        "alerts.html",
        alerts=alerts,
        active_sims=active_sims,
        simulation_catalog=SIMULATION_CATALOG,
        filters={"severity": severity_f, "status": status_f, "ip": ip_f},
    )


@dashboard_bp.route("/settings", methods=["GET", "POST"])
@login_required
@admin_required
def settings() -> Any:
    """System Settings & Audit Log viewer."""
    db_path = current_app.config.get("DATABASE_PATH")

    if request.method == "POST":
        if not validate_csrf_request():
            flash("Invalid security token.", "danger")
            return redirect(url_for("dashboard.settings"))

        live_enabled = "true" if request.form.get("live_capture_enabled") == "on" else "false"
        auto_alerts = "true" if request.form.get("auto_generate_alerts") == "on" else "false"
        cidrs = request.form.get("authorized_cidrs", "").strip() or ",".join(Config.DEFAULT_AUTHORIZED_CIDRS)
        active_model = request.form.get("active_model", "Random Forest")
        try:
            threshold = float(request.form.get("anomaly_threshold", "0.65"))
            threshold = min(max(threshold, 0.30), 0.99)
        except ValueError:
            threshold = 0.65

        updates = {
            "live_capture_enabled": live_enabled,
            "auto_generate_alerts": auto_alerts,
            "authorized_cidrs": cidrs,
            "active_model": active_model,
            "anomaly_threshold": f"{threshold:.2f}",
        }
        for key, val in updates.items():
            execute_query(
                """
                UPDATE system_settings
                SET setting_value = ?, updated_by = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
                WHERE setting_key = ?
                """,
                (val, session["user_id"], key),
                db_path=db_path,
            )

        record_audit_log(
            username=session["username"],
            user_id=session["user_id"],
            action="SETTINGS_UPDATED",
            target_type="system_settings",
            target_id="all",
            details=f"Updated system settings: active_model={active_model}, threshold={threshold:.2f}, live_capture={live_enabled}",
            ip_address=request.remote_addr or "127.0.0.1",
            db_path=db_path,
        )
        flash("System settings saved and logged to audit trail.", "success")
        return redirect(url_for("dashboard.settings"))

    rows = fetch_all("SELECT setting_key, setting_value, description FROM system_settings", db_path=db_path)
    settings_map = {r["setting_key"]: r["setting_value"] for r in rows}
    audit_logs = fetch_all(
        """
        SELECT id, username, action, target_type, target_id, details, ip_address, created_at
        FROM audit_logs
        ORDER BY created_at DESC, id DESC
        LIMIT 30
        """,
        db_path=db_path,
    )
    return render_template(
        "settings.html",
        settings_map=settings_map,
        audit_logs=audit_logs,
        available_models=["Random Forest", "Decision Tree", "SVM (RBF)", "XGBoost"],
    )
