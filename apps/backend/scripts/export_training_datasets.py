from __future__ import annotations

import argparse
import csv
import hashlib
from pathlib import Path
import sys
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.core.config import settings
from app.ml.feature_extractor import URL_FEATURE_COLUMNS, extract_features_dict
from app.ml.html_feature_extractor import HTML_MODEL_FEATURE_COLUMNS, HTML_V2_FEATURE_COLUMNS
from app.ml.url_features_v2 import URL_V2_FEATURE_COLUMNS, extract_url_v2_features
from app.storage import TrainingStore
from app.ml.evaluation import PROVENANCE_COLUMNS
from app.services.html_policy import site_key


DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "generated"
URL_OUTPUT_NAME = "url_training_dataset.csv"
HTML_OUTPUT_NAME = "html_training_dataset.csv"
TARGET_COLUMN = "result"
FEATURE_SCHEMAS = ("v1", "v2")


def feature_columns(feature_schema: str) -> tuple[list[str], list[str]]:
    """URL and HTML columns for a schema; v2 HTML columns are a subset of v1 with equal values."""
    if feature_schema == "v2":
        return URL_V2_FEATURE_COLUMNS, HTML_V2_FEATURE_COLUMNS
    return URL_FEATURE_COLUMNS, HTML_MODEL_FEATURE_COLUMNS


def main() -> int:
    args = parse_args()
    return export_training_datasets(
        db_path=args.db_path,
        output_dir=args.output_dir,
        include_unapproved=args.include_unapproved,
        feature_schema=args.feature_schema,
    )


def export_training_datasets(
    *,
    db_path: Path,
    output_dir: Path,
    include_unapproved: bool = False,
    feature_schema: str = "v1",
) -> int:
    url_columns, html_columns = feature_columns(feature_schema)
    store = TrainingStore(db_path)
    store.init_db()

    samples = store.training_samples(approved_only=not include_unapproved)
    output_dir.mkdir(parents=True, exist_ok=True)

    url_rows = build_url_rows(samples, feature_schema)
    html_rows = build_html_rows(samples, html_columns)

    url_output = output_dir / URL_OUTPUT_NAME
    html_output = output_dir / HTML_OUTPUT_NAME
    write_dataset(url_output, url_columns, url_rows)
    write_dataset(html_output, html_columns, html_rows)

    print(f"Training datasets exported (feature schema {feature_schema})")
    print(f"DB: {store.db_path}")
    print(f"Samples read: {len(samples)}")
    print(f"URL rows: {len(url_rows)} -> {url_output}")
    print(f"HTML rows: {len(html_rows)} -> {html_output}")
    print(f"HTML skipped without features: {len(samples) - len(html_rows)}")
    return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Export approved training samples to URL and HTML model CSV datasets.")
    parser.add_argument("--db-path", type=Path, default=Path(settings.training_db_path))
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument(
        "--include-unapproved",
        action="store_true",
        help="Export all training samples instead of only approved_for_training=1 samples.",
    )
    parser.add_argument("--feature-schema", choices=FEATURE_SCHEMAS, default="v1")
    return parser.parse_args()


def build_url_rows(samples: list[dict[str, Any]], feature_schema: str = "v1") -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for sample in samples:
        url = str(sample.get("final_url") or sample["url"])
        if feature_schema == "v2":
            # v2 URL features are a pure function of the URL; stored v1 values do not apply.
            features, columns = extract_url_v2_features(url), URL_V2_FEATURE_COLUMNS
        else:
            features = sample.get("url_features")
            if not isinstance(features, dict):
                features = extract_features_dict(url)
            columns = URL_FEATURE_COLUMNS
        rows.append({**feature_row(features, columns, int(sample["label"])), **provenance(sample)})
    return rows


def build_html_rows(
    samples: list[dict[str, Any]], columns: list[str] = HTML_MODEL_FEATURE_COLUMNS
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for sample in samples:
        features = sample.get("html_features")
        # A sample missing a column was captured with another schema; never fill it with zeros.
        if not isinstance(features, dict) or any(column not in features for column in columns):
            continue
        rows.append({**feature_row(features, columns, int(sample["label"])), **provenance(sample)})
    return rows


def feature_row(features: dict[str, Any], columns: list[str], label: int) -> dict[str, float | int]:
    row: dict[str, float | int] = {}
    for column in columns:
        row[column] = float(features.get(column, 0.0) or 0.0)
    row[TARGET_COLUMN] = label
    return row


def provenance(sample: dict[str, Any]) -> dict[str, object]:
    url = str(sample.get("final_url") or sample["url"])
    def digest(value: str) -> str:
        return hashlib.sha256(value.encode()).hexdigest()
    return {"sample_id": digest(url), "domain_group": digest(site_key(url)),
            "template_group": sample.get("html_hash") or "",
            "observed_at": sample.get("observed_at") or "",
            "label_source": sample.get("label_source") or "",
            "verified_label": bool(sample.get("approved_for_training"))}


def write_dataset(path: Path, feature_columns: list[str], rows: list[dict[str, Any]]) -> None:
    fieldnames = feature_columns + [TARGET_COLUMN] + PROVENANCE_COLUMNS
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


if __name__ == "__main__":
    raise SystemExit(main())
