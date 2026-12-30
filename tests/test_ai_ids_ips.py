"""End-to-end unit and integration tests for AI-IDS/IPS."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from app import create_app
from config import Config
from database.database import fetch_all, fetch_one, init_db
from detection.alert_manager import update_alert_status
from detection.intrusion_detector import IntrusionDetector
from models.dataset_manager import generate_sample_datasets, load_and_preprocess_csv
from models.train_model import train_and_evaluate_all
from network.pcap_analyzer import SCAPY_AVAILABLE, analyze_pcap_file, generate_sample_pcap
from network.traffic_capture import (
    capture_live_traffic,
    generate_simulated_traffic_batch,
    is_ip_in_authorized_cidrs,
)
from prevention.response_simulator import apply_prevention_simulation, revert_prevention_simulation
from reports.pdf_generator import generate_security_pdf_report


@pytest.fixture(scope="module")
def shared_ml_artifacts(tmp_path_factory: pytest.TempPathFactory):
    """Train ML models once per test module for fast, isolated verification."""
    root = tmp_path_factory.mktemp("ml_bundle")
    db_path = root / "ml_init.db"
    models_dir = root / "saved_models"
    charts_dir = root / "charts"
    init_db(db_path)
    cic_path, unsw_path = generate_sample_datasets(root / "samples")
    train_summary = train_and_evaluate_all(
        dataset_path=cic_path,
        db_path=db_path,
        saved_dir=models_dir,
        charts_dir=charts_dir,
    )
    return {
        "models_dir": models_dir,
        "charts_dir": charts_dir,
        "cic_path": cic_path,
        "unsw_path": unsw_path,
        "train_summary": train_summary,
    }


@pytest.fixture()
def temp_env(tmp_path: Path, shared_ml_artifacts: dict[str, Any]):
    """Provide an isolated SQLite DB and Flask test client per test."""
    db_path = tmp_path / "test_ids.db"
    init_db(db_path)

    app = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": db_path,
            "WTF_CSRF_ENABLED": False,
        }
    )
    client = app.test_client()
    return {
        "app": app,
        "client": client,
        "db_path": db_path,
        **shared_ml_artifacts,
    }


def _login_admin(client: Any) -> Any:
    return client.post(
        "/login",
        data={"username": Config.DEFAULT_ADMIN_USERNAME, "password": Config.DEFAULT_ADMIN_PASSWORD},
        follow_redirects=True,
    )


def test_database_schema_and_auth_protection(temp_env: dict[str, Any]) -> None:
    """Verify all 7 SQLite tables exist, unauthenticated users are blocked, and login/logout work."""
    db_path = temp_env["db_path"]
    tables = {
        r["name"]
        for r in fetch_all("SELECT name FROM sqlite_master WHERE type='table'", db_path=db_path)
    }
    expected = {
        "users",
        "network_logs",
        "detected_threats",
        "security_alerts",
        "model_performance",
        "system_settings",
        "audit_logs",
    }
    assert expected.issubset(tables)

    client = temp_env["client"]
    # Unauthenticated redirect on dashboard & 401 on API
    resp_dash = client.get("/dashboard", follow_redirects=False)
    assert resp_dash.status_code == 302
    assert "/login" in resp_dash.headers["Location"]

    resp_api = client.get("/api/dashboard/metrics")
    assert resp_api.status_code == 401

    # Wrong password rejected
    bad_login = client.post("/login", data={"username": "admin", "password": "wrong-password"})
    assert bad_login.status_code == 401

    # Valid admin login succeeds
    good_login = _login_admin(client)
    assert good_login.status_code == 200
    assert b"SOC Security Operations Dashboard" in good_login.data

    # Logout clears session
    client.get("/logout", follow_redirects=True)
    assert client.get("/dashboard", follow_redirects=False).status_code == 302


def test_dataset_cleaning_and_ml_models(temp_env: dict[str, Any]) -> None:
    """Verify CICIDS2017 & UNSW-NB15 preprocessing and all 7 ML models produce real test metrics."""
    cic_prep = load_and_preprocess_csv(temp_env["cic_path"])
    assert cic_prep.schema_detected == "CICIDS2017"
    assert cic_prep.stats["duplicates_removed"] >= 10
    assert cic_prep.stats["missing_values_imputed"] >= 5

    unsw_prep = load_and_preprocess_csv(temp_env["unsw_path"])
    assert unsw_prep.schema_detected == "UNSW-NB15"
    assert unsw_prep.stats["clean_rows"] > 1000

    models = temp_env["train_summary"]["models"]
    names = {m["model_name"] for m in models}
    assert {
        "Random Forest",
        "Decision Tree",
        "SVM (RBF)",
        "XGBoost",
        "Isolation Forest",
        "K-Means Clustering",
        "PCA",
    }.issubset(names)

    for m in models:
        if m["model_type"] in ("supervised", "unsupervised") and m["model_name"] != "K-Means Clustering":
            assert 0.0 <= m["accuracy"] <= 1.0
            assert 0.0 <= m["f1_score"] <= 1.0
        elif m["model_name"] == "PCA":
            assert 0.0 < m["explained_variance"] <= 1.0
        elif m["model_name"] == "K-Means Clustering":
            assert -1.0 <= m["silhouette_score"] <= 1.0


def test_network_monitoring_pcap_and_safeguards(tmp_path: Path) -> None:
    """Verify live capture policy lock, CIDR validation, simulation tagging, and Scapy PCAP parsing."""
    assert is_ip_in_authorized_cidrs("192.168.1.25", ["192.168.0.0/16"]) is True
    assert is_ip_in_authorized_cidrs("8.8.8.8", ["192.168.0.0/16"]) is False

    with pytest.raises(PermissionError):
        capture_live_traffic("Loopback", live_capture_enabled=False)

    sim_flows = generate_simulated_traffic_batch(count=6, profile="mixed")
    assert len(sim_flows) == 6
    assert all(f["traffic_source"] == "simulated" for f in sim_flows)

    if SCAPY_AVAILABLE:
        pcap_file = generate_sample_pcap(tmp_path / "unit_demo.pcap")
        pcap_res = analyze_pcap_file(pcap_file)
        assert pcap_res["packets_inspected"] > 20
        assert pcap_res["flows_extracted"] >= 4
        assert all(f["traffic_source"] == "pcap" for f in pcap_res["flows"])


def test_intrusion_detection_prevention_and_pdf_report(temp_env: dict[str, Any], tmp_path: Path) -> None:
    """Verify end-to-end flow classification, alert creation, reversible simulation, audit log, and PDF."""
    db_path = temp_env["db_path"]
    detector = IntrusionDetector(saved_dir=temp_env["models_dir"], db_path=db_path)

    attack_flows = generate_simulated_traffic_batch(count=8, profile="attack")
    normal_flows = generate_simulated_traffic_batch(count=4, profile="normal")
    res = detector.analyze_and_record_flows(attack_flows + normal_flows)

    assert res["total_flows"] == 12
    assert res["malicious_count"] + res["suspicious_count"] >= 1
    assert res["alerts_created"] >= 1

    alert = fetch_one("SELECT id, status FROM security_alerts ORDER BY id DESC LIMIT 1", db_path=db_path)
    assert alert is not None
    alert_id = int(alert["id"])

    # Apply reversible prevention simulation
    sim_out = apply_prevention_simulation(
        alert_id, "simulate_ip_quarantine", user_id=1, username="admin", db_path=db_path
    )
    assert sim_out["status"] == "Mitigated (Simulated)"
    assert sim_out["reversible"] is True

    # Revert simulation cleanly
    rev_out = revert_prevention_simulation(alert_id, user_id=1, username="admin", db_path=db_path)
    assert rev_out["status"] == "Acknowledged"

    # Resolve alert
    assert update_alert_status(alert_id, "Resolved", user_id=1, username="admin", db_path=db_path) is True
    resolved_row = fetch_one("SELECT status FROM security_alerts WHERE id = ?", (alert_id,), db_path=db_path)
    assert resolved_row is not None and resolved_row["status"] == "Resolved"

    # Audit log captures actions
    audits = fetch_all("SELECT action FROM audit_logs", db_path=db_path)
    actions = {a["action"] for a in audits}
    assert "PREVENTION_SIMULATION_APPLIED" in actions
    assert "PREVENTION_SIMULATION_REVERTED" in actions

    # PDF generation
    pdf_path = generate_security_pdf_report(tmp_path / "test_report.pdf", generated_by="admin", db_path=db_path)
    assert pdf_path.exists()
    assert pdf_path.read_bytes()[:5] == b"%PDF-"


def test_all_dashboard_pages_and_api_routes(temp_env: dict[str, Any]) -> None:
    """Verify all 9 dashboard pages and JSON endpoints render cleanly when authenticated."""
    client = temp_env["client"]
    _login_admin(client)

    pages = [
        "/dashboard",
        "/monitoring",
        "/intrusion-detection",
        "/threat-analysis",
        "/models",
        "/alerts",
        "/reports",
        "/settings",
    ]
    for route in pages:
        resp = client.get(route)
        assert resp.status_code == 200, f"Route {route} returned {resp.status_code}"

    # Interactive flow prediction API
    pred_resp = client.post(
        "/api/detection/predict-flow",
        json={
            "src_ip": "10.0.2.50",
            "dst_ip": "192.168.1.10",
            "dst_port": 80,
            "protocol": "TCP",
            "duration": 0.08,
            "total_fwd_packets": 160,
            "total_bwd_packets": 1,
            "total_fwd_bytes": 128000,
            "total_bwd_bytes": 64,
            "syn_flag_count": 48,
            "record_to_db": True,
        },
    )
    assert pred_resp.status_code == 200
    pred_json = pred_resp.get_json()
    assert pred_json["status"] in ("Normal", "Suspicious", "Malicious")

    # PDF download endpoint
    pdf_resp = client.get("/reports/download-pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.mimetype == "application/pdf"
    assert pdf_resp.data[:5] == b"%PDF-"
