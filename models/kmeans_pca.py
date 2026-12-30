"""K-Means Clustering and Principal Component Analysis (PCA) modules for traffic grouping & dimensionality reduction."""

from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.cluster import KMeans
from sklearn.decomposition import PCA
from sklearn.metrics import silhouette_score


def fit_pca(X_scaled: np.ndarray, n_components: int = 3) -> tuple[PCA, np.ndarray, dict[str, Any]]:
    """Fit PCA to reduce dimensionality and return explained variance metrics."""
    comp = min(n_components, X_scaled.shape[1], X_scaled.shape[0])
    pca = PCA(n_components=comp, random_state=42)
    X_pca = pca.fit_transform(X_scaled)
    ratios = [round(float(r), 4) for r in pca.explained_variance_ratio_]
    metrics = {
        "n_components": int(comp),
        "explained_variance_ratio": ratios,
        "cumulative_explained_variance": round(float(sum(ratios)), 4),
    }
    return pca, X_pca, metrics


def fit_kmeans(
    X_scaled: np.ndarray,
    y_binary: np.ndarray | None = None,
    n_clusters: int = 4,
    random_state: int = 42,
) -> tuple[KMeans, np.ndarray, dict[str, Any]]:
    """Fit K-Means clustering on network flows and compute silhouette & cluster purity metrics."""
    k = min(max(2, n_clusters), len(X_scaled))
    kmeans = KMeans(n_clusters=k, n_init=10, random_state=random_state)
    cluster_labels = kmeans.fit_predict(X_scaled)

    sil = 0.0
    if len(set(cluster_labels)) > 1 and len(X_scaled) > k:
        sample_limit = min(len(X_scaled), 3000)
        sil = float(silhouette_score(X_scaled[:sample_limit], cluster_labels[:sample_limit]))

    cluster_summary: list[dict[str, Any]] = []
    for cid in range(k):
        mask = cluster_labels == cid
        size = int(np.sum(mask))
        attack_rate = round(float(np.mean(y_binary[mask])), 4) if y_binary is not None and size > 0 else 0.0
        cluster_summary.append(
            {
                "cluster_id": cid,
                "size": size,
                "attack_rate": attack_rate,
            }
        )

    metrics = {
        "n_clusters": int(k),
        "inertia": round(float(kmeans.inertia_), 2),
        "silhouette_score": round(sil, 4),
        "clusters": cluster_summary,
    }
    return kmeans, cluster_labels, metrics
