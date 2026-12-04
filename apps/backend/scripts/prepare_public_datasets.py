"""Clean the public URL datasets and write v2 URL features with domain-grouped splits.

Outputs go to a private directory outside Git:
  url_dataset_v2.csv.gz   url, result, source, observed_at, html_file, domain_group, split, features
  cleaning_report.json    removed-row counts and class balance per split
"""

from __future__ import annotations

import argparse
import json
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import pandas as pd

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.ml.public_dataset import (  # noqa: E402
    clean_urls,
    load_balanced_urls,
    load_mendeley_index,
    split_bucket,
)
from app.ml.url_features_v2 import URL_V2_FEATURE_COLUMNS, extract_url_v2_features  # noqa: E402


def _features(urls: list[str]) -> list[list[float]]:
    rows = []
    for url in urls:
        values = extract_url_v2_features(url)
        rows.append([values[column] for column in URL_V2_FEATURE_COLUMNS])
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--balanced-csv", type=Path, required=True)
    parser.add_argument("--mendeley-index", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=8)
    args = parser.parse_args()

    args.output_dir.mkdir(parents=True, exist_ok=True)
    output = args.output_dir / "url_dataset_v2.csv.gz"
    if output.exists():
        print(f"Refusing to overwrite {output}", file=sys.stderr)
        return 2

    raw = pd.concat(
        [load_balanced_urls(args.balanced_csv), load_mendeley_index(args.mendeley_index)],
        ignore_index=True,
    )
    data, report = clean_urls(raw)
    data["split"] = data["domain_group"].map(split_bucket)

    urls = data["url"].tolist()
    chunks = [urls[i : i + 5000] for i in range(0, len(urls), 5000)]
    with ProcessPoolExecutor(max_workers=args.workers) as pool:
        feature_rows = [row for part in pool.map(_features, chunks) for row in part]
    features = pd.DataFrame(feature_rows, columns=URL_V2_FEATURE_COLUMNS)
    data = pd.concat([data.drop(columns=["body_key"]), features], axis=1)
    data.to_csv(output, index=False, compression="gzip")

    by_split = (
        data.groupby(["split", "source", "result"]).size().rename("rows").reset_index().to_dict("records")
    )
    summary = {
        "sources": {
            "balanced_urls": str(args.balanced_csv.name),
            "mendeley_index": str(args.mendeley_index.name),
        },
        "raw_rows_by_source": raw["source"].value_counts().to_dict(),
        "cleaning": report.as_dict(),
        "feature_schema": "url_lexical_v2",
        "split": "sha256(registrable domain) 70/15/15",
        "rows_by_split": by_split,
        "domains": int(data["domain_group"].nunique()),
    }
    (args.output_dir / "cleaning_report.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary["cleaning"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
