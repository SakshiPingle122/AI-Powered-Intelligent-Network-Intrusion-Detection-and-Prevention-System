"""AI-based Intrusion Detection Engine combining supervised classification and Isolation Forest anomaly detection."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from config import Config
from database.database import fetch_one, insert_record
from detection.alert_manager import create_security_alert
from detection.threat_classifier import classify_threat_details
from models.isolation_forest import score_anomalies
from models.train_model import train_and_evaluate_all
from network.feature_extraction import flow_to_feature_dict, flow_to_feature_vector

MODEL_FILE_MAP: dict[str, str] = {
    "Random Forest": "random_forest.joblib",
    "Decision Tree": "decision_tree.joblib",
    "SVM (RBF)": "svm_model.joblib",
    "XGBoost": "xgboost_model.joblib",
}


class IntrusionDetector:
    """Loads trained ML models and classifies incoming or replayed network flows."""

    def __init__(self, saved_dir: Path | None = None, db_path: Path | str | None = None) -> None:
        self.saved_dir = saved_dir or Config.SAVED_MODELS_DIR
        self.db_path = db_path if db_path is not None else Config.DATABASE_PATH
        self.preprocessor: dict[str, Any] | None = None
        self.models: dict[str, Any] = {}
        self.isolation_forest: Any | None = None

    def ensure_models_loaded(self) -> None:
        """Load saved models from disk; train baseline models automatically if missing."""
        prep_path = self.saved_dir / "preprocessor.joblib"
        if not prep_path.exists():
            train_and_evaluate_all(db_path=self.db_path, saved_dir=self.saved_dir)

        self.preprocessor = joblib.load(prep_path)
        for name, filename in MODEL_FILE_MAP.items():
            fpath = self.saved_dir / filename
            if fpath.exists():
                self.models[name] = joblib.load(fpath)

        iso_path = self.saved_dir / "isolation_forest.joblib"
        if iso_path.exists():
            self.isolation_forest = joblib.load(iso_path)

    def _get_settings(self) -> tuple[str, float, bool]:
        """Read active ML model, threshold, and auto-alert settings from SQLite."""
        active_row = fetch_one(
            "SELECT setting_value FROM system_settings WHERE setting_key = 'active_model'",
            db_path=self.db_path,
        )
        thresh_row = fetch_one(
            "SELECT setting_value FROM system_settings WHERE setting_key = 'anomaly_threshold'",
            db_path=self.db_path,
        )
        alert_row = fetch_one(
            "SELECT setting_value FROM system_settings WHERE setting_key = 'auto_generate_alerts'",
            db_path=self.db_path,
        )
        model_name = active_row["setting_value"] if active_row else "Random Forest"
        try:
            threshold = float(thresh_row["setting_value"]) if thresh_row else 0.65
        except ValueError:
            threshold = 0.65
        auto_alert = (alert_row["setting_value"].lower() == "true") if alert_row else True
        return model_name, min(max(threshold, 0.3), 0.99), auto_alert

    def predict_flow(
        self,
        flow: dict[str, Any],
        model_name: str | None = None,
        threshold: float | None = None,
    ) -> dict[str, Any]:
        """Run ML inference on a single flow without writing to DB."""
        self.ensure_models_loaded()
        assert self.preprocessor is not None

        default_model, default_thresh, _ = self._get_settings()
        chosen_model = model_name or default_model
        if chosen_model not in self.models:
            chosen_model = "Random Forest" if "Random Forest" in self.models else next(iter(self.models))

        eff_threshold = threshold if threshold is not None else default_thresh
        clf = self.models[chosen_model]
        scaler = self.preprocessor["scaler"]
        class_names: list[str] = self.preprocessor["class_names"]

        vec = flow_to_feature_vector(flow).reshape(1, -1)
        vec_scaled = scaler.transform(vec)

        pred_idx = int(clf.predict(vec_scaled)[0])
        predicted_label = class_names[pred_idx] if pred_idx < len(class_names) else "Unknown"

        if hasattr(clf, "predict_proba"):
            proba = clf.predict_proba(vec_scaled)[0]
            confidence = float(np.max(proba))
            # If predicted normal, track highest non-normal attack probability too
            normal_idx = class_names.index("Normal") if "Normal" in class_names else -1
            if predicted_label == "Normal" and normal_idx >= 0:
                attack_probs = [float(p) for i, p in enumerate(proba) if i != normal_idx]
                attack_prob_max = max(attack_probs) if attack_probs else 0.0
            else:
                attack_prob_max = confidence
        else:
            confidence = 0.80
            attack_prob_max = 0.80 if predicted_label != "Normal" else 0.10

        anomaly_flag = 0
        anomaly_score = 0.0
        if self.isolation_forest is not None:
            iso_flags, iso_scores = score_anomalies(self.isolation_forest, vec_scaled)
            anomaly_flag = int(iso_flags[0])
            anomaly_score = round(float(iso_scores[0]), 4)

        # Decision fusion between supervised classifier and unsupervised Isolation Forest
        if predicted_label != "Normal" and confidence >= eff_threshold:
            status = "Malicious"
            final_label = predicted_label
        elif predicted_label != "Normal" and confidence >= 0.45:
            status = "Suspicious"
            final_label = predicted_label
        elif anomaly_flag == 1 and anomaly_score >= max(eff_threshold, 0.72):
            status = "Suspicious"
            final_label = "Anomalous Behavior"
            confidence = max(confidence, anomaly_score)
        else:
            status = "Normal"
            final_label = "Normal"

        return {
            "model_used": chosen_model,
            "status": status,
            "attack_label": final_label,
            "confidence_score": round(float(confidence), 4),
            "attack_probability": round(float(attack_prob_max), 4),
            "anomaly_score": anomaly_score,
            "anomaly_flag": anomaly_flag,
            "features": flow_to_feature_dict(flow),
        }

    def analyze_and_record_flows(
        self,
        flows: list[dict[str, Any]],
        *,
        model_name: str | None = None,
        threshold: float | None = None,
        auto_alert: bool | None = None,
    ) -> dict[str, Any]:
        """Classify a batch of flows, store network logs, detected threats, and security alerts."""
        _, _, default_auto_alert = self._get_settings()
        should_alert = default_auto_alert if auto_alert is None else auto_alert

        analyzed_items: list[dict[str, Any]] = []
        normal_count = 0
        suspicious_count = 0
        malicious_count = 0
        alerts_created = 0

        for flow in flows:
            pred = self.predict_flow(flow, model_name=model_name, threshold=threshold)
            status = pred["status"]

            if status == "Normal":
                normal_count += 1
            elif status == "Suspicious":
                suspicious_count += 1
            else:
                malicious_count += 1

            log_id = insert_record(
                """
                INSERT INTO network_logs (
                    timestamp, src_ip, dst_ip, src_port, dst_port, protocol,
                    packet_count, byte_count, duration, tcp_flags, traffic_source,
                    status, features_json, raw_summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    flow.get("timestamp") or "",
                    flow.get("src_ip", "0.0.0.0"),
                    flow.get("dst_ip", "0.0.0.0"),
                    int(flow.get("src_port", 0)),
                    int(flow.get("dst_port", 0)),
                    flow.get("protocol", "TCP"),
                    int(flow.get("packet_count", 1)),
                    int(flow.get("byte_count", 0)),
                    float(flow.get("duration", 0.0)),
                    str(flow.get("tcp_flags", ""))[:32],
                    flow.get("traffic_source", "simulated"),
                    status,
                    json.dumps(pred["features"]),
                    flow.get("raw_summary", ""),
                ),
                db_path=self.db_path,
            )

            threat_id = None
            alert_id = None
            if status in ("Suspicious", "Malicious"):
                meta = classify_threat_details(
                    pred["attack_label"],
                    pred["confidence_score"],
                    pred["anomaly_score"],
                )
                details_str = (
                    f"Source={flow.get('traffic_source', 'simulated')} | "
                    f"Port {flow.get('src_port', 0)} -> {flow.get('dst_port', 0)} | "
                    f"Packets={flow.get('packet_count', 1)}, Bytes={flow.get('byte_count', 0)}"
                )
                threat_id = insert_record(
                    """
                    INSERT INTO detected_threats (
                        log_id, threat_category, attack_label, model_used,
                        confidence_score, anomaly_score, severity,
                        src_ip, dst_ip, protocol, traffic_source, details
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        log_id,
                        meta["threat_category"],
                        pred["attack_label"],
                        pred["model_used"],
                        pred["confidence_score"],
                        pred["anomaly_score"],
                        meta["severity"],
                        flow.get("src_ip", "0.0.0.0"),
                        flow.get("dst_ip", "0.0.0.0"),
                        flow.get("protocol", "TCP"),
                        flow.get("traffic_source", "simulated"),
                        details_str,
                    ),
                    db_path=self.db_path,
                )

                if should_alert:
                    alert_desc = (
                        f"{pred['attack_label']} detected by {pred['model_used']} "
                        f"(confidence {pred['confidence_score']*100:.1f}%, anomaly {pred['anomaly_score']*100:.1f}%). "
                        f"{details_str}"
                    )
                    alert_id = create_security_alert(
                        threat_id=threat_id,
                        title=meta["title"],
                        description=alert_desc,
                        threat_category=meta["threat_category"],
                        severity=meta["severity"],
                        src_ip=flow.get("src_ip", "0.0.0.0"),
                        dst_ip=flow.get("dst_ip", "0.0.0.0"),
                        recommended_action=meta["recommended_action"],
                        db_path=self.db_path,
                    )
                    alerts_created += 1

            analyzed_items.append(
                {
                    "log_id": log_id,
                    "threat_id": threat_id,
                    "alert_id": alert_id,
                    "src_ip": flow.get("src_ip"),
                    "dst_ip": flow.get("dst_ip"),
                    "dst_port": flow.get("dst_port"),
                    "protocol": flow.get("protocol"),
                    "traffic_source": flow.get("traffic_source", "simulated"),
                    **pred,
                }
            )

        return {
            "total_flows": len(flows),
            "normal_count": normal_count,
            "suspicious_count": suspicious_count,
            "malicious_count": malicious_count,
            "alerts_created": alerts_created,
            "results": analyzed_items,
        }
