"""A fitted estimator plus isotonic calibration, loadable by the existing scanners.

Scanners call ``predict_proba`` with a DataFrame whose columns are
``feature_names_in_`` and require ``classes_ == [0, 1]``.
"""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd


class CalibratedFeatureModel:
    def __init__(
        self,
        estimator: Any,
        calibrator: Any,
        feature_names: list[str],
        feature_schema: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        self.estimator = estimator
        self.calibrator = calibrator
        self.feature_names_in_ = np.array(feature_names, dtype=object)
        self.n_features_in_ = len(feature_names)
        self.feature_schema = feature_schema
        self.classes_ = np.array([0, 1])
        self.metadata = metadata or {}

    def raw_probability(self, features: pd.DataFrame) -> np.ndarray:
        frame = features.reindex(columns=list(self.feature_names_in_))
        classes = list(self.estimator.classes_)
        return self.estimator.predict_proba(frame)[:, classes.index(1)]

    def predict_proba(self, features: pd.DataFrame) -> np.ndarray:
        raw = self.raw_probability(features)
        calibrated = raw if self.calibrator is None else self.calibrator.predict(raw)
        calibrated = np.clip(np.asarray(calibrated, dtype=float), 0.0, 1.0)
        return np.column_stack([1.0 - calibrated, calibrated])

    def predict(self, features: pd.DataFrame) -> np.ndarray:
        return (self.predict_proba(features)[:, 1] >= 0.5).astype(int)
