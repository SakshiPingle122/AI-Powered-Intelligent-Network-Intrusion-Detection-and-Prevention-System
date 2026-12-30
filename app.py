"""Main Flask application factory and entry point for AEGIS AI-IDS/IPS."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from flask import Flask, jsonify, render_template, request, session

from config import Config
from database.database import fetch_one, init_db
from detection.intrusion_detector import IntrusionDetector
from models.dataset_manager import generate_sample_datasets
from models.train_model import train_and_evaluate_all
from network.pcap_analyzer import SCAPY_AVAILABLE, generate_sample_pcap
from network.traffic_capture import generate_simulated_traffic_batch
from routes.auth import auth_bp, get_csrf_token
from routes.dashboard import dashboard_bp
from routes.monitoring import monitoring_bp
from routes.reports import reports_bp


def bootstrap_application_data(db_path: Path | str | None = None) -> None:
    """Initialize database, sample datasets/PCAP, baseline ML models, and initial demo logs if empty."""
    Config.ensure_directories()
    init_db(db_path)

    cic_path, _ = generate_sample_datasets()
    if SCAPY_AVAILABLE and not (Config.SAMPLES_DIR / "demo_traffic.pcap").exists():
        try:
            generate_sample_pcap()
        except Exception:
            pass

    prep_path = Config.SAVED_MODELS_DIR / "preprocessor.joblib"
    model_count_row = fetch_one("SELECT COUNT(*) AS cnt FROM model_performance", db_path=db_path)
    if not prep_path.exists() or not model_count_row or model_count_row["cnt"] == 0:
        train_and_evaluate_all(dataset_path=cic_path, db_path=db_path)

    log_count_row = fetch_one("SELECT COUNT(*) AS cnt FROM network_logs", db_path=db_path)
    if not log_count_row or log_count_row["cnt"] == 0:
        detector = IntrusionDetector(db_path=db_path)
        initial_flows = generate_simulated_traffic_batch(count=14, profile="mixed")
        detector.analyze_and_record_flows(initial_flows)


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    """Create and configure the Flask application instance."""
    app = Flask(
        __name__,
        template_folder=str(Config.BASE_DIR / "templates"),
        static_folder=str(Config.BASE_DIR / "static"),
    )
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    db_path = app.config.get("DATABASE_PATH", Config.DATABASE_PATH)
    init_db(db_path)

    if not app.config.get("TESTING", False):
        bootstrap_application_data(db_path)

    # Register blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(monitoring_bp)
    app.register_blueprint(reports_bp)

    @app.context_processor
    def inject_global_context() -> dict[str, Any]:
        open_alerts = 0
        if "user_id" in session:
            row = fetch_one(
                "SELECT COUNT(*) AS cnt FROM security_alerts WHERE status = 'Open'",
                db_path=app.config.get("DATABASE_PATH"),
            )
            open_alerts = int(row["cnt"]) if row else 0
        return {
            "app_name": Config.APP_SHORT_NAME,
            "app_version": Config.VERSION,
            "csrf_token": get_csrf_token,
            "open_alert_badge": open_alerts,
            "current_user": session.get("username"),
            "current_role": session.get("role"),
        }

    @app.errorhandler(404)
    def not_found_error(_err: Any) -> Any:
        if request.path.startswith("/api/"):
            return jsonify({"error": "Endpoint not found"}), 404
        return render_template("error.html", code=404, message="The requested SOC resource was not found."), 404

    @app.errorhandler(500)
    def internal_error(_err: Any) -> Any:
        if request.path.startswith("/api/"):
            return jsonify({"error": "Internal server error"}), 500
        return render_template("error.html", code=500, message="An internal server error occurred safely."), 500

    return app


if __name__ == "__main__":
    application = create_app()
    application.run(host="127.0.0.1", port=5000, debug=False)
