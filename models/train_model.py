"""Unified training pipeline for all 7 ML algorithms with leakage-free evaluation and SQLite persistence."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from config import Config
from database.database import execute_query, insert_record
from models.dataset_manager import generate_sample_datasets, load_and_preprocess_csv
from models.decision_tree import build_decision_tree
from models.evaluate_models import (
    evaluate_binary_anomaly_detector,
    evaluate_supervised_classifier,
    save_matplotlib_evaluation_charts,
)
from models.isolation_forest import build_isolation_forest, score_anomalies
from models.kmeans_pca import fit_kmeans, fit_pca
from models.random_forest import build_random_forest, get_feature_importances
from models.svm_model import build_svm_model
from models.xgboost_model import XGBOOST_AVAILABLE, build_xgboost_model


def train_and_evaluate_all(
    dataset_path: Path | str | None = None,
    db_path: Path | str | None = None,
    saved_dir: Path | None = None,
    charts_dir: Path | None = None,
) -> dict[str, Any]:
    """Train all 7 ML algorithms on a real/sample CSV dataset, evaluate on test split, and persist results."""
    Config.ensure_directories()
    models_out = saved_dir or Config.SAVED_MODELS_DIR
    models_out.mkdir(parents=True, exist_ok=True)
    charts_out = charts_dir or Config.IMAGES_DIR

    if dataset_path is None:
        cic_path, _ = generate_sample_datasets()
        target_csv = cic_path
    else:
        target_csv = Path(dataset_path)

    prepared = load_and_preprocess_csv(target_csv)
    X_raw_np = prepared.X_raw.to_numpy(dtype=float)
    y_multi = prepared.y_multiclass
    y_bin = prepared.y_binary
    class_names = prepared.class_names

    # Ensure stratified split is safe even if a rare class has very few rows
    unique_cls, cls_counts = np.unique(y_multi, return_counts=True)
    stratify_target = y_multi if (len(unique_cls) > 1 and np.min(cls_counts) >= 2) else None

    X_train_raw, X_test_raw, y_train_m, y_test_m, y_train_b, y_test_b = train_test_split(
        X_raw_np,
        y_multi,
        y_bin,
        test_size=0.25,
        random_state=42,
        stratify=stratify_target,
    )

    # Fit StandardScaler exclusively on training data to avoid data leakage
    scaler = StandardScaler()
    X_train = scaler.fit_transform(X_train_raw)
    X_test = scaler.transform(X_test_raw)

    results: list[dict[str, Any]] = []
    trained_artifacts: dict[str, Any] = {
        "scaler": scaler,
        "label_encoder": prepared.label_encoder,
        "class_names": class_names,
        "feature_names": Config.CANONICAL_FEATURES,
        "dataset_name": prepared.dataset_name,
    }

    # 1. Random Forest
    t0 = time.perf_counter()
    rf = build_random_forest()
    rf.fit(X_train, y_train_m)
    rf_time = time.perf_counter() - t0
    rf_pred = rf.predict(X_test)
    rf_proba = rf.predict_proba(X_test) if hasattr(rf, "predict_proba") else None
    rf_metrics = evaluate_supervised_classifier("Random Forest", y_test_m, rf_pred, rf_proba, class_names, rf_time)
    rf_metrics["extra"] = {"feature_importances": get_feature_importances(rf, Config.CANONICAL_FEATURES)[:8]}
    results.append(rf_metrics)
    joblib.dump(rf, models_out / "random_forest.joblib")

    # 2. Decision Tree
    t0 = time.perf_counter()
    dt = build_decision_tree()
    dt.fit(X_train, y_train_m)
    dt_time = time.perf_counter() - t0
    dt_pred = dt.predict(X_test)
    dt_proba = dt.predict_proba(X_test) if hasattr(dt, "predict_proba") else None
    dt_metrics = evaluate_supervised_classifier("Decision Tree", y_test_m, dt_pred, dt_proba, class_names, dt_time)
    dt_metrics["extra"] = {"tree_depth": int(dt.get_depth()), "leaf_count": int(dt.get_n_leaves())}
    results.append(dt_metrics)
    joblib.dump(dt, models_out / "decision_tree.joblib")

    # 3. Support Vector Machine (SVM)
    t0 = time.perf_counter()
    svm = build_svm_model()
    svm.fit(X_train, y_train_m)
    svm_time = time.perf_counter() - t0
    svm_pred = svm.predict(X_test)
    svm_proba = svm.predict_proba(X_test) if hasattr(svm, "predict_proba") else None
    svm_metrics = evaluate_supervised_classifier("SVM (RBF)", y_test_m, svm_pred, svm_proba, class_names, svm_time)
    base_est = getattr(svm, "estimator", svm)
    n_sv = int(np.sum(getattr(base_est, "n_support_", [0])))
    svm_metrics["extra"] = {"kernel": "rbf", "support_vectors": n_sv}
    results.append(svm_metrics)
    joblib.dump(svm, models_out / "svm_model.joblib")

    # 4. XGBoost
    if XGBOOST_AVAILABLE:
        t0 = time.perf_counter()
        xgb = build_xgboost_model(num_classes=len(class_names))
        xgb.fit(X_train, y_train_m)
        xgb_time = time.perf_counter() - t0
        xgb_pred = xgb.predict(X_test)
        xgb_proba = xgb.predict_proba(X_test) if hasattr(xgb, "predict_proba") else None
        xgb_metrics = evaluate_supervised_classifier("XGBoost", y_test_m, xgb_pred, xgb_proba, class_names, xgb_time)
        xgb_metrics["extra"] = {"n_estimators": 120, "max_depth": 6}
        results.append(xgb_metrics)
        joblib.dump(xgb, models_out / "xgboost_model.joblib")

    # 5. Isolation Forest (unsupervised anomaly detector fit on training data, evaluated on test binary labels)
    t0 = time.perf_counter()
    attack_rate = float(np.mean(y_train_b)) if len(y_train_b) > 0 else 0.15
    iso = build_isolation_forest(contamination=min(max(attack_rate, 0.05), 0.45))
    iso.fit(X_train)
    iso_time = time.perf_counter() - t0
    iso_pred_bin, iso_scores = score_anomalies(iso, X_test)
    iso_metrics = evaluate_binary_anomaly_detector(
        "Isolation Forest", y_test_b, iso_pred_bin, iso_scores, iso_time
    )
    iso_metrics["extra"] = {"contamination": round(min(max(attack_rate, 0.05), 0.45), 3)}
    results.append(iso_metrics)
    joblib.dump(iso, models_out / "isolation_forest.joblib")

    # 6. PCA (dimensionality reduction fit on train, transform test)
    t0 = time.perf_counter()
    pca, X_train_pca, pca_info = fit_pca(X_train, n_components=3)
    pca_time = time.perf_counter() - t0
    X_test_pca = pca.transform(X_test)
    # Sample 200 points for interactive 2D scatter plot on dashboard
    sample_n = min(200, len(X_test_pca))
    pca_scatter = [
        {
            "pc1": round(float(X_test_pca[i, 0]), 4),
            "pc2": round(float(X_test_pca[i, 1]), 4) if X_test_pca.shape[1] > 1 else 0.0,
            "label": class_names[int(y_test_m[i])] if int(y_test_m[i]) < len(class_names) else "Unknown",
        }
        for i in range(sample_n)
    ]
    pca_metrics = {
        "model_name": "PCA",
        "model_type": "dimensionality_reduction",
        "accuracy": None,
        "precision": None,
        "recall": None,
        "f1_score": None,
        "roc_auc": None,
        "explained_variance": pca_info["cumulative_explained_variance"],
        "confusion_matrix": [],
        "class_names": [],
        "training_time_sec": round(pca_time, 4),
        "extra": {**pca_info, "scatter_sample": pca_scatter},
    }
    results.append(pca_metrics)
    joblib.dump(pca, models_out / "pca_model.joblib")

    # 7. K-Means Clustering
    t0 = time.perf_counter()
    n_clusters = max(2, min(len(class_names), 6))
    kmeans, _, km_info = fit_kmeans(X_train, y_binary=y_train_b, n_clusters=n_clusters)
    km_time = time.perf_counter() - t0
    km_metrics = {
        "model_name": "K-Means Clustering",
        "model_type": "unsupervised",
        "accuracy": None,
        "precision": None,
        "recall": None,
        "f1_score": None,
        "roc_auc": None,
        "silhouette_score": km_info["silhouette_score"],
        "confusion_matrix": [],
        "class_names": [],
        "training_time_sec": round(km_time, 4),
        "extra": km_info,
    }
    results.append(km_metrics)
    joblib.dump(kmeans, models_out / "kmeans_model.joblib")

    # Save shared preprocessing artifacts
    joblib.dump(
        {
            "scaler": scaler,
            "label_encoder": prepared.label_encoder,
            "class_names": class_names,
            "feature_names": Config.CANONICAL_FEATURES,
            "dataset_name": prepared.dataset_name,
        },
        models_out / "preprocessor.joblib",
    )

    # Persist evaluation metrics into SQLite model_performance table
    target_db = db_path if db_path is not None else Config.DATABASE_PATH
    execute_query("UPDATE model_performance SET is_active = 0", db_path=target_db)
    for res in results:
        insert_record(
            """
            INSERT INTO model_performance (
                model_name, model_type, dataset_name, sample_count,
                accuracy, precision_score, recall_score, f1_score, roc_auc,
                silhouette_score, explained_variance, confusion_matrix_json,
                extra_metrics_json, training_time_sec, is_active
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
            """,
            (
                res["model_name"],
                res["model_type"],
                prepared.dataset_name,
                prepared.stats["clean_rows"],
                res.get("accuracy"),
                res.get("precision"),
                res.get("recall"),
                res.get("f1_score"),
                res.get("roc_auc"),
                res.get("silhouette_score"),
                res.get("explained_variance"),
                json.dumps(res.get("confusion_matrix", [])),
                json.dumps(res.get("extra", {})),
                res.get("training_time_sec", 0.0),
            ),
            db_path=target_db,
        )

    chart_paths = save_matplotlib_evaluation_charts(results, charts_out)

    return {
        "dataset_stats": prepared.stats,
        "test_samples": int(len(X_test)),
        "train_samples": int(len(X_train)),
        "models": results,
        "charts": chart_paths,
    }


if __name__ == "__main__":
    from database.database import init_db

    init_db()
    summary = train_and_evaluate_all()
    print(f"Dataset: {summary['dataset_stats']}")
    for m in summary["models"]:
        print(
            f"- {m['model_name']} ({m['model_type']}): "
            f"acc={m.get('accuracy')}, f1={m.get('f1_score')}, auc={m.get('roc_auc')}, "
            f"sil={m.get('silhouette_score')}, var={m.get('explained_variance')}"
        )
