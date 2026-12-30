"""Decision Tree classifier for interpretable suspicious network traffic pattern detection."""

from __future__ import annotations

from sklearn.tree import DecisionTreeClassifier


def build_decision_tree(
    max_depth: int = 12,
    min_samples_split: int = 5,
    random_state: int = 42,
) -> DecisionTreeClassifier:
    """Instantiate a Decision Tree classifier tuned to avoid overfitting on flow data."""
    return DecisionTreeClassifier(
        max_depth=max_depth,
        min_samples_split=min_samples_split,
        class_weight="balanced",
        random_state=random_state,
    )
