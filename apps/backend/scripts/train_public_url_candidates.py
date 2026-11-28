"""Compare URL model families on the cleaned public dataset and save the chosen candidate.

Training uses the ``train`` split, calibration and model choice the ``validation``
split, and the ``test`` split is read once at the end. Splits are whole registrable
domains, so a domain never appears on both sides. The output is a candidate only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pickle
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import average_precision_score, roc_auc_score, roc_curve
from sklearn.utils.class_weight import compute_sample_weight

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.ml.calibrated_model import CalibratedFeatureModel  # noqa: E402
from app.ml.incremental_model import IncrementalBinaryClassifier  # noqa: E402
from app.ml.url_features_v2 import (  # noqa: E402
    FEATURE_SCHEMA,
    URL_V2_FEATURE_COLUMNS,
    extract_url_v2_dataframe,
    url_body,
)

PROBE_CLEAN = [
    "https://www.google.com/",
    "https://accounts.google.com/v3/signin/identifier?continue=https%3A%2F%2Fmail.google.com%2Fmail%2F&service=mail",
    "https://www.turkiye.gov.tr/",
    "https://giris.turkiye.gov.tr/Giris/gir",
    "https://www.ziraatbank.com.tr/tr/bireysel",
    "https://sube.garantibbva.com.tr/isube/login/login/passwordentrypersonal-tr",
    "https://www.trendyol.com/sr?q=ayakkabi&qt=ayakkabi&st=ayakkabi&os=1",
    "https://www.hepsiburada.com/",
    "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=4765445b-32c6-49b0-83e6-1d93765276ca&response_type=code",
    "https://github.com/KeremDuz/ALLSAFE",
    "https://www.yurticikargo.com/tr/online-servisler/gonderi-sorgula?code=402918334512",
    "https://drive.google.com/file/d/1aBcDeFgHiJkLmNoPqRsTuVwXyZ012345/view?usp=sharing",
    "https://www.paypal.com/signin",
    "https://www.amazon.com.tr/gp/css/order-history?ref_=nav_orders_first",
    "https://www.sahibinden.com/ilan/emlak-konut-satilik-kadikoy-moda-3-plus1-1182736455/detay",
    "https://www.akbank.com/tr-tr/sayfalar/default.aspx",
    "https://outlook.office365.com/mail/",
    "https://appleid.apple.com/sign-in",
    "https://www.e-devlet.gov.tr/",
    "https://forms.office.com/Pages/ResponsePage.aspx?id=DQSIkWdsW0yxEjajBLZtrQAAAAAAAAAAAAN__l2b4DlUMjBZU1BOR0lYT1oyRk9MVzE0TzhRQy4u",
]
PROBE_PHISH = [
    "http://paypal-account-verify.secure-login.xyz/webscr/cmd=login",
    "http://192.168.10.5/apple/verify/index.php",
    "https://garanti-bbva-guvenlik.com/giris",
    "https://turkiye-gov-tr.edevlet-iade.com/basvuru",
    "https://ptt-kargo-teslimat.top/odeme?id=88213",
    "https://ziraat-bireysel.web.app/",
    "https://microsoft-365-login.pages.dev/",
    "https://hgs-borc-sorgula.net/",
    "https://yurtici-kargo-adres-guncelle.site/track",
    "https://secure.netflix.com.account-update.info/login",
    "https://edevlet-giris.com/",
    "https://akbank-mobil.online/",
    "https://trendyol-kampanya.shop/",
    "https://www.garantibbva-tr.com/",
    "https://sites.google.com/view/office365-verify-account",
    "https://ipfs.io/ipfs/bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/index.html",
]


def metrics(y: np.ndarray, p: np.ndarray, threshold: float = 0.5) -> dict[str, float]:
    predicted = p >= threshold
    tp = int((predicted & (y == 1)).sum())
    fp = int((predicted & (y == 0)).sum())
    fn = int((~predicted & (y == 1)).sum())
    tn = int((~predicted & (y == 0)).sum())
    fpr, tpr, _ = roc_curve(y, p)
    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    return {
        "rows": int(len(y)),
        "roc_auc": round(float(roc_auc_score(y, p)), 4),
        "pr_auc": round(float(average_precision_score(y, p)), 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(2 * precision * recall / max(1e-9, precision + recall), 4),
        "false_positive_rate": round(fp / max(1, fp + tn), 4),
        "recall_at_fpr_1pct": round(float(tpr[fpr <= 0.01].max()), 4),
        "recall_at_fpr_0_1pct": round(float(tpr[fpr <= 0.001].max()), 4),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
    }


class CharGramModel:
    """Comparison only: hashed character n-grams need the raw URL at training time."""

    def __init__(self) -> None:
        self.vectorizer = HashingVectorizer(
            analyzer="char_wb", ngram_range=(3, 5), n_features=2**20, alternate_sign=False, norm="l2"
        )
        self.model = SGDClassifier(loss="log_loss", alpha=2e-6, max_iter=15, random_state=42)
        self.classes_ = np.array([0, 1])

    def fit(self, urls: pd.Series, y: np.ndarray) -> CharGramModel:
        weights = compute_sample_weight("balanced", y)
        self.model.fit(self.vectorizer.transform(urls.map(url_body).str.lower()), y, sample_weight=weights)
        return self

    def predict_proba(self, urls: pd.Series) -> np.ndarray:
        return self.model.predict_proba(self.vectorizer.transform(urls.map(url_body).str.lower()))


def candidates(seed: int):
    return {
        "hist_gradient_boosting": lambda: HistGradientBoostingClassifier(
            max_iter=600, learning_rate=0.08, max_leaf_nodes=63, min_samples_leaf=40,
            l2_regularization=1.0, early_stopping=True, validation_fraction=0.1,
            n_iter_no_change=30, random_state=seed,
        ),
        "random_forest": lambda: RandomForestClassifier(
            n_estimators=200, min_samples_leaf=2, n_jobs=-1, class_weight="balanced_subsample",
            random_state=seed,
        ),
        "incremental_sgd": lambda: IncrementalBinaryClassifier(
            feature_names=URL_V2_FEATURE_COLUMNS, alpha=0.0001, epochs=8, batch_size=4096,
            random_state=seed,
        ),
    }


def artifact_size(model) -> float:
    return round(len(pickle.dumps(model, protocol=pickle.HIGHEST_PROTOCOL)) / 1_048_576, 2)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--skip", nargs="*", default=[])
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)

    data = pd.read_csv(args.dataset, compression="gzip", low_memory=False)
    dataset_sha256 = hashlib.sha256(args.dataset.read_bytes()).hexdigest()
    parts = {name: data[data["split"] == name] for name in ("train", "validation", "test")}
    x = {name: part[URL_V2_FEATURE_COLUMNS] for name, part in parts.items()}
    y = {name: part["result"].to_numpy(dtype=int) for name, part in parts.items()}
    print({name: int(len(part)) for name, part in parts.items()}, flush=True)

    results: dict[str, dict] = {}
    fitted: dict[str, object] = {}
    weights = compute_sample_weight("balanced", y["train"])
    for name, build in candidates(args.seed).items():
        if name in args.skip:
            continue
        started = time.time()
        model = build()
        if name == "incremental_sgd":
            model.fit(x["train"], y["train"], sample_weight=weights)
        elif name == "random_forest":
            model.fit(x["train"], y["train"])
        else:
            model.fit(x["train"], y["train"], sample_weight=weights)
        seconds = time.time() - started
        p_val = model.predict_proba(x["validation"])[:, 1]
        results[name] = {
            "fit_seconds": round(seconds, 1),
            "size_mb": artifact_size(model),
            "validation": metrics(y["validation"], p_val),
        }
        fitted[name] = model
        print(name, results[name], flush=True)

    if "char_ngram_sgd" not in args.skip:
        started = time.time()
        text_model = CharGramModel().fit(parts["train"]["url"], y["train"])
        p_val = text_model.predict_proba(parts["validation"]["url"])[:, 1]
        results["char_ngram_sgd"] = {
            "fit_seconds": round(time.time() - started, 1),
            "size_mb": artifact_size(text_model),
            "validation": metrics(y["validation"], p_val),
            "note": "Needs raw URLs for training; ALLSAFE exports numeric features only.",
        }
        print("char_ngram_sgd", results["char_ngram_sgd"], flush=True)

    feature_models = [name for name in fitted]
    chosen = max(feature_models, key=lambda n: (results[n]["validation"]["pr_auc"], -results[n]["size_mb"]))
    base = fitted[chosen]
    calibrator = IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0)
    calibrator.fit(base.predict_proba(x["validation"])[:, 1], y["validation"])
    final = CalibratedFeatureModel(
        base, calibrator, URL_V2_FEATURE_COLUMNS, FEATURE_SCHEMA,
        metadata={"family": chosen, "dataset_sha256": dataset_sha256},
    )

    p_test = final.predict_proba(x["test"])[:, 1]
    test = {"all": metrics(y["test"], p_test)}
    for source in sorted(parts["test"]["source"].unique()):
        mask = (parts["test"]["source"] == source).to_numpy()
        test[source] = metrics(y["test"][mask], p_test[mask])

    started = time.time()
    probe = {
        "clean": {u: round(float(final.predict_proba(extract_url_v2_dataframe(u))[0, 1]), 3) for u in PROBE_CLEAN},
        "phishing_like": {u: round(float(final.predict_proba(extract_url_v2_dataframe(u))[0, 1]), 3) for u in PROBE_PHISH},
    }
    per_url_ms = (time.time() - started) / (len(PROBE_CLEAN) + len(PROBE_PHISH)) * 1000

    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    model_path = args.output_dir / f"phishcatch_url_model_v2_{stamp}.pkl"
    with model_path.open("xb") as handle:
        pickle.dump(final, handle, protocol=pickle.HIGHEST_PROTOCOL)
    report = {
        "created_at": datetime.now(UTC).isoformat(),
        "feature_schema": FEATURE_SCHEMA,
        "features": URL_V2_FEATURE_COLUMNS,
        "dataset_sha256": dataset_sha256,
        "split": "registrable-domain hash 70/15/15; test read once",
        "label_provenance": "public third-party labels (balanced_urls.csv, Mendeley 2020-2021); not verified in this deployment",
        "sklearn_version": sklearn.__version__,
        "candidates": results,
        "chosen": chosen,
        "calibration": "isotonic on validation split",
        "test": test,
        "probe_handmade_urls": probe,
        "probe_per_url_ms": round(per_url_ms, 1),
        "model_file": model_path.name,
        "model_sha256": hashlib.sha256(model_path.read_bytes()).hexdigest(),
        "model_size_mb": round(model_path.stat().st_size / 1_048_576, 2),
    }
    model_path.with_suffix(".metadata.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({"chosen": chosen, "test": test, "size_mb": report["model_size_mb"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
