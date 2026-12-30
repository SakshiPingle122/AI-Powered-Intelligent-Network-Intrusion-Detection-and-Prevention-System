"""Isolation Forest unsupervised anomaly detector for zero-day / unusual network behavior."""

from __future__ import annotations

import numpy as np
from sklearn.ensemble import IsolationForest


def build_isolation_forest(
    contamination: float = 0.15,
    n_estimators: int = 120,
    random_state: int = 42,
) -> IsolationForest:
    """Instantiate an Isolation Forest model for unsupervised anomaly detection."""
    bounded_contam = min(max(float(contamination), 0.01), 0.49)
    return IsolationForest(
        n_estimators=n_estimators,
        contamination=bounded_contam,
        random_state=random_state,
        n_jobs=-1,
    )


def score_anomalies(model: IsolationForest, X_scaled: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """Return binary anomaly predictions (1=anomalous, 0=normal) and normalized [0,1] anomaly scores."""
    raw_preds = model.predict(X_scaled)  # -1 is anomaly, 1 is inlier
    binary_preds = (raw_preds == -1).astype(int)

    # decision_function: higher means more normal; invert and map smoothly via sigmoid-like scaling
    raw_scores = -model.decision_function(X_scaled)
    min_s, max_s = float(np.min(raw_scores)), float(np.max(raw_scores))
    if max_s - min_s > 1e-9:
        norm_scores = (raw_scores - min_s) / (max_s - min_s)
    else:
        norm_scores = np.clip(0.5 + raw_scores, 0.0, 1.0)
    return binary_preds, norm_scores
