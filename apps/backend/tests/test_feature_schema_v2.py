import pickle
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler

from app.core.config import Settings
from app.ml.calibrated_model import CalibratedFeatureModel
from app.ml.html_feature_extractor import (
    HTML_MODEL_FEATURE_COLUMNS,
    HTML_V2_FEATURE_COLUMNS,
    HTML_V2_SCHEMA,
    extract_html_features_dataframe,
    extract_html_v2_features,
)
from app.ml.url_features_v2 import FEATURE_SCHEMA, URL_V2_FEATURE_COLUMNS, extract_url_v2_features
from app.services.html_scraper_scanner import HtmlScraperScanner
from app.services.ml_model_scanner import MLModelScanner
from scripts.export_training_datasets import build_html_rows, build_url_rows


def _fit_v2_model(columns: list[str], schema: str) -> CalibratedFeatureModel:
    rng = np.random.default_rng(0)
    x = pd.DataFrame(rng.random((80, len(columns))), columns=columns)
    y = (x[columns[0]] > 0.5).astype(int).to_numpy()
    estimator = LogisticRegression().fit(x, y)
    calibrator = IsotonicRegression(out_of_bounds="clip").fit(estimator.predict_proba(x)[:, 1], y)
    return CalibratedFeatureModel(estimator, calibrator, columns, schema)


def test_calibrated_model_returns_two_valid_columns_and_reorders_input() -> None:
    model = _fit_v2_model(URL_V2_FEATURE_COLUMNS, FEATURE_SCHEMA)
    frame = pd.DataFrame([extract_url_v2_features("https://garanti-bbva-guvenlik.com/giris")])
    shuffled = frame[list(reversed(frame.columns))]
    probabilities = model.predict_proba(shuffled)
    assert probabilities.shape == (1, 2)
    assert np.allclose(probabilities.sum(axis=1), 1.0)
    assert np.allclose(probabilities, model.predict_proba(frame))
    assert list(model.classes_) == [0, 1]


def test_url_scanner_uses_v2_features_and_ignores_legacy_scaler(tmp_path: Path) -> None:
    model_path = tmp_path / "url.pkl"
    model_path.write_bytes(pickle.dumps(_fit_v2_model(URL_V2_FEATURE_COLUMNS, FEATURE_SCHEMA)))
    scaler_path = tmp_path / "scaler.pkl"
    scaler = StandardScaler().fit(np.zeros((2, len(URL_V2_FEATURE_COLUMNS))))
    scaler_path.write_bytes(pickle.dumps(scaler))
    settings = Settings(ml_model_path=str(model_path), ml_scaler_path=str(scaler_path))

    scanner = MLModelScanner(settings)
    result = scanner.scan("https://garanti-bbva-guvenlik.com/giris")

    assert scanner.scaler is None
    assert result.status == "completed"
    assert result.details["feature_schema"] == FEATURE_SCHEMA
    assert result.details["feature_count"] == len(URL_V2_FEATURE_COLUMNS)


def test_html_scanner_uses_content_only_features_for_v2_model(tmp_path: Path) -> None:
    model_path = tmp_path / "html.pkl"
    model_path.write_bytes(pickle.dumps(_fit_v2_model(HTML_V2_FEATURE_COLUMNS, HTML_V2_SCHEMA)))
    scanner = HtmlScraperScanner(model_path=str(model_path), isolated=False)
    html = "<html><title>Giriş</title><form action='https://x.top/p'><input type=password></form></html>"
    result = scanner._predict_html_model("https://a.example/login", html)
    assert result["available"] is True
    assert sorted(result["features"]) == sorted(HTML_V2_FEATURE_COLUMNS)


def test_v2_html_columns_equal_v1_values_so_stored_v1_features_can_be_reused() -> None:
    html = "<html><title>x</title><form action='http://a.b/c'><input type=password></form><a href='#'>x</a></html>"
    v1 = extract_html_features_dataframe(url="https://ex.com/a", raw_html=html, final_url="https://ex.com/a")
    v2 = extract_html_v2_features("https://ex.com/a", html)
    assert set(HTML_V2_FEATURE_COLUMNS) <= set(HTML_MODEL_FEATURE_COLUMNS)
    assert all(float(v1.iloc[0][name]) == v2[name] for name in HTML_V2_FEATURE_COLUMNS)


def test_v2_dataset_export_recomputes_url_features_and_skips_incomplete_html() -> None:
    samples = [
        {"url": "https://edevlet-giris.com/", "label": 1, "url_features": {"UrlLength": 99},
         "html_features": {name: 1.0 for name in HTML_V2_FEATURE_COLUMNS}},
        {"url": "https://www.trendyol.com/", "label": 0, "html_features": {"FormCount": 1.0}},
    ]
    url_rows = build_url_rows(samples, "v2")
    assert set(URL_V2_FEATURE_COLUMNS) <= set(url_rows[0])
    assert url_rows[0]["BrandInDomainLabel"] == 1.0
    html_rows = build_html_rows(samples, HTML_V2_FEATURE_COLUMNS)
    assert len(html_rows) == 1 and html_rows[0]["result"] == 1
