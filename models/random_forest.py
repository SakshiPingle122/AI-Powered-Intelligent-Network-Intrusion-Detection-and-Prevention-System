"""Random Forest classifier for multi-class network intrusion detection."""

from __future__ import annotations

from typing import Any

from sklearn.ensemble import RandomForestClassifier


def build_random_forest(
    n_estimators: int = 120,
    max_depth: int | None = 16,
    random_state: int = 42,
) -> RandomForestClassifier:
    """Instantiate a configured Random Forest classifier with balanced class weights."""
    return RandomForestClassifier(
        n_estimators=n_estimators,
        max_depth=max_depth,
        min_samples_split=4,
        class_weight="balanced",
        n_jobs=-1,
        random_state=random_state,
    )


def get_feature_importances(model: RandomForestClassifier, feature_names: list[str]) -> list[dict[str, Any]]:
    """Return sorted feature importance scores for explainability charts."""
    importances = getattr(model, "feature_importances_", None)
    if importances is None:
        return []
    pairs = [
        {"feature": name, "importance": round(float(score), 4)}
        for name, score in zip(feature_names, importances)
    ]
    return sorted(pairs, key=lambda x: x["importance"], reverse=True)
