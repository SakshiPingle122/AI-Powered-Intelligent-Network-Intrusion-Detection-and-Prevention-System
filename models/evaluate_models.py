"""Model evaluation utilities: computes Accuracy, Precision, Recall, F1, Confusion Matrix, ROC-AUC, and Matplotlib charts."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)


def evaluate_supervised_classifier(
    model_name: str,
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_proba: np.ndarray | None,
    class_names: list[str],
    training_time_sec: float,
) -> dict[str, Any]:
    """Compute genuine test-set evaluation metrics for a multi-class classifier."""
    acc = float(accuracy_score(y_true, y_pred))
    prec = float(precision_score(y_true, y_pred, average="weighted", zero_division=0))
    rec = float(recall_score(y_true, y_pred, average="weighted", zero_division=0))
    f1 = float(f1_score(y_true, y_pred, average="weighted", zero_division=0))
    cm = confusion_matrix(y_true, y_pred).tolist()

    roc_auc: float | None = None
    if y_proba is not None:
        try:
            unique_classes = np.unique(y_true)
            if len(unique_classes) == 2:
                pos_scores = y_proba[:, 1] if y_proba.ndim == 2 else y_proba
                roc_auc = float(roc_auc_score(y_true, pos_scores))
            elif len(unique_classes) > 2 and y_proba.ndim == 2:
                roc_auc = float(
                    roc_auc_score(
                        y_true,
                        y_proba,
                        multi_class="ovr",
                        average="weighted",
                        labels=list(range(y_proba.shape[1])),
                    )
                )
        except ValueError:
            roc_auc = None

    return {
        "model_name": model_name,
        "model_type": "supervised",
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1_score": round(f1, 4),
        "roc_auc": round(roc_auc, 4) if roc_auc is not None else None,
        "confusion_matrix": cm,
        "class_names": class_names,
        "training_time_sec": round(training_time_sec, 4),
    }


def evaluate_binary_anomaly_detector(
    model_name: str,
    y_true_binary: np.ndarray,
    y_pred_binary: np.ndarray,
    anomaly_scores: np.ndarray,
    training_time_sec: float,
) -> dict[str, Any]:
    """Compute genuine binary evaluation metrics for unsupervised Isolation Forest on test data."""
    acc = float(accuracy_score(y_true_binary, y_pred_binary))
    prec = float(precision_score(y_true_binary, y_pred_binary, zero_division=0))
    rec = float(recall_score(y_true_binary, y_pred_binary, zero_division=0))
    f1 = float(f1_score(y_true_binary, y_pred_binary, zero_division=0))
    cm = confusion_matrix(y_true_binary, y_pred_binary, labels=[0, 1]).tolist()
    try:
        roc_auc = float(roc_auc_score(y_true_binary, anomaly_scores))
    except ValueError:
        roc_auc = None

    return {
        "model_name": model_name,
        "model_type": "unsupervised",
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1_score": round(f1, 4),
        "roc_auc": round(roc_auc, 4) if roc_auc is not None else None,
        "confusion_matrix": cm,
        "class_names": ["Normal", "Anomaly"],
        "training_time_sec": round(training_time_sec, 4),
    }


def save_matplotlib_evaluation_charts(
    results: list[dict[str, Any]],
    output_dir: Path,
) -> dict[str, str]:
    """Generate Matplotlib comparison bar chart and best-model confusion matrix PNGs."""
    output_dir.mkdir(parents=True, exist_ok=True)
    generated: dict[str, str] = {}
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return generated

    supervised = [r for r in results if r.get("accuracy") is not None]
    if not supervised:
        return generated

    # 1. Model Comparison Bar Chart
    names = [r["model_name"] for r in supervised]
    accs = [r["accuracy"] * 100.0 for r in supervised]
    f1s = [(r["f1_score"] or 0.0) * 100.0 for r in supervised]

    x = np.arange(len(names))
    width = 0.35

    fig, ax = plt.subplots(figsize=(9, 4.5), dpi=130)
    fig.patch.set_facecolor("#0f172a")
    ax.set_facecolor("#1e293b")
    ax.bar(x - width / 2, accs, width, label="Accuracy (%)", color="#38bdf8")
    ax.bar(x + width / 2, f1s, width, label="F1-Score (%)", color="#22c55e")
    ax.set_ylabel("Score (%)", color="#e2e8f0")
    ax.set_title("ML Intrusion Detection Model Comparison (Test Set)", color="#f8fafc", fontsize=12)
    ax.set_xticks(x)
    ax.set_xticklabels(names, rotation=15, ha="right", color="#cbd5e1")
    ax.tick_params(axis="y", colors="#cbd5e1")
    ax.set_ylim(0, 108)
    ax.legend(facecolor="#0f172a", edgecolor="#334155", labelcolor="#e2e8f0")
    ax.grid(axis="y", linestyle="--", alpha=0.25, color="#94a3b8")
    plt.tight_layout()
    comp_path = output_dir / "model_comparison.png"
    fig.savefig(comp_path, facecolor=fig.get_facecolor())
    plt.close(fig)
    generated["comparison_chart"] = str(comp_path)

    # 2. Confusion Matrix of best supervised model
    best = max(
        [r for r in supervised if r["model_type"] == "supervised"] or supervised,
        key=lambda r: r.get("f1_score") or 0.0,
    )
    cm = np.array(best.get("confusion_matrix") or [])
    labels = best.get("class_names") or []
    if cm.size > 0:
        fig2, ax2 = plt.subplots(figsize=(6.5, 5.2), dpi=130)
        fig2.patch.set_facecolor("#0f172a")
        ax2.set_facecolor("#1e293b")
        im = ax2.imshow(cm, interpolation="nearest", cmap="Blues")
        fig2.colorbar(im, ax=ax2)
        ax2.set_title(f"Confusion Matrix — {best['model_name']}", color="#f8fafc", fontsize=11)
        tick_marks = np.arange(len(labels))
        ax2.set_xticks(tick_marks)
        ax2.set_xticklabels(labels, rotation=30, ha="right", color="#cbd5e1", fontsize=8)
        ax2.set_yticks(tick_marks)
        ax2.set_yticklabels(labels, color="#cbd5e1", fontsize=8)
        thresh = cm.max() / 2.0 if cm.max() > 0 else 0.5
        for i in range(cm.shape[0]):
            for j in range(cm.shape[1]):
                ax2.text(
                    j,
                    i,
                    format(cm[i, j], "d"),
                    ha="center",
                    va="center",
                    color="white" if cm[i, j] > thresh else "#0f172a",
                    fontsize=8,
                )
        ax2.set_ylabel("Actual Label", color="#e2e8f0")
        ax2.set_xlabel("Predicted Label", color="#e2e8f0")
        plt.tight_layout()
        cm_path = output_dir / "confusion_matrix.png"
        fig2.savefig(cm_path, facecolor=fig2.get_facecolor())
        plt.close(fig2)
        generated["confusion_matrix_chart"] = str(cm_path)

    return generated
