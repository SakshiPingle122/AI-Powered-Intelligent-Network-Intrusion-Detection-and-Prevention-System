"""Support Vector Machine (SVM) classifier with probability calibration for traffic classification."""

from __future__ import annotations

from sklearn.calibration import CalibratedClassifierCV
from sklearn.svm import SVC


def build_svm_model(
    c_param: float = 2.0,
    kernel: str = "rbf",
    random_state: int = 42,
) -> CalibratedClassifierCV:
    """Instantiate an RBF-kernel SVM wrapped in CalibratedClassifierCV for probability & ROC-AUC."""
    base_svc = SVC(
        C=c_param,
        kernel=kernel,
        gamma="scale",
        class_weight="balanced",
        random_state=random_state,
    )
    return CalibratedClassifierCV(estimator=base_svc, cv=3, ensemble=False)
