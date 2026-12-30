"""XGBoost classifier for high-accuracy multi-class cyber attack classification."""

from __future__ import annotations

from typing import Any

try:
    from xgboost import XGBClassifier
    XGBOOST_AVAILABLE = True
except ImportError:  # pragma: no cover - graceful handling if xgboost is missing
    XGBClassifier = None  # type: ignore[assignment]
    XGBOOST_AVAILABLE = False


def build_xgboost_model(
    num_classes: int = 2,
    n_estimators: int = 120,
    max_depth: int = 6,
    learning_rate: float = 0.1,
    random_state: int = 42,
) -> Any:
    """Instantiate an XGBoost classifier configured for binary or multi-class intrusion detection."""
    if not XGBOOST_AVAILABLE or XGBClassifier is None:
        raise RuntimeError(
            "xgboost package is not installed. Install it with 'pip install xgboost' to enable XGBoost training."
        )
    objective = "multi:softprob" if num_classes > 2 else "binary:logistic"
    eval_metric = "mlogloss" if num_classes > 2 else "logloss"
    return XGBClassifier(
        n_estimators=n_estimators,
        max_depth=max_depth,
        learning_rate=learning_rate,
        subsample=0.9,
        colsample_bytree=0.9,
        objective=objective,
        eval_metric=eval_metric,
        n_jobs=-1,
        random_state=random_state,
    )
