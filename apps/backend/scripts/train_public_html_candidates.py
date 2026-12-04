"""Compare HTML content model families on the cleaned Mendeley pages.

Same protocol as the URL trainer: whole registrable domains per split, model choice
and isotonic calibration on ``validation``, ``test`` read once. The features are
content-only (html_content_v2), so this model is independent evidence from the URL
model. The output is a candidate only; promotion is a separate, reviewed step.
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

import pandas as pd
import sklearn
from sklearn.isotonic import IsotonicRegression
from sklearn.utils.class_weight import compute_sample_weight

BACKEND_ROOT = Path(__file__).resolve().parents[1]
for path in (BACKEND_ROOT, Path(__file__).resolve().parent):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from app.ml.calibrated_model import CalibratedFeatureModel  # noqa: E402
from app.ml.html_feature_extractor import (  # noqa: E402
    HTML_V2_FEATURE_COLUMNS,
    HTML_V2_SCHEMA,
    extract_html_v2_dataframe,
)
from app.ml.incremental_model import IncrementalBinaryClassifier  # noqa: E402
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier  # noqa: E402
from train_public_url_candidates import artifact_size, metrics  # noqa: E402

NEWS = """<html><head><title>Ekonomide son durum</title></head><body><header><nav>
<a href="/">Anasayfa</a><a href="/gundem">Gündem</a><a href="/spor">Spor</a></nav></header>
<article><h1>Merkez Bankası faiz kararını açıkladı</h1><p>{}</p></article>
<footer><a href="/iletisim">İletişim</a> <a href="/kvkk">KVKK</a></footer></body></html>""".format(
    "Piyasalar karar sonrası yatay seyretti. " * 60
)
SHOP = """<html><head><title>Ayakkabı - Mağaza</title><link rel="icon" href="/favicon.ico"></head><body>
<nav>{}</nav><form action="/arama" method="get"><input name="q" placeholder="Ara"></form>
<div class="urunler">{}</div><footer><a href="/hakkimizda">Hakkımızda</a></footer></body></html>""".format(
    "".join(f'<a href="/kategori/{i}">Kategori {i}</a>' for i in range(30)),
    "".join(f'<div><img src="/img/{i}.jpg" alt="Ürün {i}"><a href="/urun/{i}">Ürün {i}</a></div>' for i in range(40)),
)
OFFICIAL_LOGIN = """<html><head><title>Sign in</title></head><body><nav>{}</nav>
<form action="/session" method="post"><input name="login"><input type="password" name="password">
<button>Sign in</button></form><a href="/password_reset">Forgot password?</a>
<footer><a href="/terms">Terms</a><a href="/privacy">Privacy</a></footer></body></html>""".format(
    "".join(f'<a href="/docs/{i}">Docs {i}</a>' for i in range(15))
)
KIT_LOGIN = """<html><head><title>Garanti BBVA İnternet Şubesi</title></head><body>
<img src="https://www.garantibbva.com.tr/content/logo.png"><form action="https://collect-panel.top/post.php" method="post">
<input name="tckn" placeholder="T.C. Kimlik No"><input type="password" name="sifre" placeholder="Şifre">
<button>Giriş</button></form><script>document.oncontextmenu=function(){return false}</script></body></html>"""
CARD_KIT = """<html><head><title>Kargo ödeme</title></head><body><h1>Teslimat için 9,90 TL ödeyin</h1>
<form action="send.php" method="post"><input name="cc" placeholder="Kart numarası"><input name="exp">
<input name="cvv" placeholder="CVV"><input name="sms" placeholder="SMS kodu"><button>Öde</button></form></body></html>"""
PROBE_PAGES = {
    "clean": {"news_article": NEWS, "shop_listing": SHOP, "official_style_login": OFFICIAL_LOGIN},
    "phishing_like": {"bank_kit_external_post": KIT_LOGIN, "cargo_card_kit": CARD_KIT},
}


def candidates(seed: int):
    return {
        "hist_gradient_boosting": lambda: HistGradientBoostingClassifier(
            max_iter=500, learning_rate=0.06, max_leaf_nodes=31, min_samples_leaf=30,
            l2_regularization=1.0, early_stopping=True, validation_fraction=0.1,
            n_iter_no_change=30, random_state=seed,
        ),
        "random_forest": lambda: RandomForestClassifier(
            n_estimators=300, min_samples_leaf=2, n_jobs=-1, class_weight="balanced_subsample",
            random_state=seed,
        ),
        "incremental_sgd": lambda: IncrementalBinaryClassifier(
            feature_names=HTML_V2_FEATURE_COLUMNS, alpha=0.0001, epochs=10, batch_size=2048,
            random_state=seed,
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)

    data = pd.read_csv(args.dataset, compression="gzip", low_memory=False)
    dataset_sha256 = hashlib.sha256(args.dataset.read_bytes()).hexdigest()
    parts = {name: data[data["split"] == name] for name in ("train", "validation", "test")}
    x = {name: part[HTML_V2_FEATURE_COLUMNS].astype(float) for name, part in parts.items()}
    y = {name: part["result"].to_numpy(dtype=int) for name, part in parts.items()}
    print({name: int(len(part)) for name, part in parts.items()}, flush=True)

    results: dict[str, dict] = {}
    fitted: dict[str, object] = {}
    weights = compute_sample_weight("balanced", y["train"])
    for name, build in candidates(args.seed).items():
        started = time.time()
        model = build()
        if name == "random_forest":
            model.fit(x["train"], y["train"])
        else:
            model.fit(x["train"], y["train"], sample_weight=weights)
        p_val = model.predict_proba(x["validation"])[:, 1]
        results[name] = {
            "fit_seconds": round(time.time() - started, 1),
            "size_mb": artifact_size(model),
            "validation": metrics(y["validation"], p_val),
        }
        fitted[name] = model
        print(name, results[name], flush=True)

    chosen = max(fitted, key=lambda n: (results[n]["validation"]["pr_auc"], -results[n]["size_mb"]))
    base = fitted[chosen]
    calibrator = IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0)
    calibrator.fit(base.predict_proba(x["validation"])[:, 1], y["validation"])
    final = CalibratedFeatureModel(
        base, calibrator, HTML_V2_FEATURE_COLUMNS, HTML_V2_SCHEMA,
        metadata={"family": chosen, "dataset_sha256": dataset_sha256},
    )
    test = {"all": metrics(y["test"], final.predict_proba(x["test"])[:, 1])}

    probe: dict[str, dict[str, float]] = {}
    started = time.time()
    for group, pages in PROBE_PAGES.items():
        probe[group] = {
            name: round(float(final.predict_proba(extract_html_v2_dataframe("https://example.org/", html))[0, 1]), 3)
            for name, html in pages.items()
        }
    per_page_ms = (time.time() - started) / sum(len(p) for p in PROBE_PAGES.values()) * 1000

    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    model_path = args.output_dir / f"phishcatch_html_model_v2_{stamp}.pkl"
    with model_path.open("xb") as handle:
        pickle.dump(final, handle, protocol=pickle.HIGHEST_PROTOCOL)
    report = {
        "created_at": datetime.now(UTC).isoformat(),
        "feature_schema": HTML_V2_SCHEMA,
        "features": HTML_V2_FEATURE_COLUMNS,
        "dataset_sha256": dataset_sha256,
        "split": "registrable-domain hash 70/15/15; duplicate pages removed; test read once",
        "label_provenance": "Mendeley 2020-2021 public labels; not verified in this deployment",
        "sklearn_version": sklearn.__version__,
        "candidates": results,
        "chosen": chosen,
        "calibration": "isotonic on validation split",
        "test": test,
        "probe_synthetic_pages": probe,
        "probe_per_page_ms": round(per_page_ms, 1),
        "model_file": model_path.name,
        "model_sha256": hashlib.sha256(model_path.read_bytes()).hexdigest(),
        "model_size_mb": round(model_path.stat().st_size / 1_048_576, 2),
    }
    model_path.with_suffix(".metadata.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({"chosen": chosen, "test": test, "probe": probe, "size_mb": report["model_size_mb"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
