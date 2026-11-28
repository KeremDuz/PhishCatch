"""Extract html_content_v2 features from the saved Mendeley pages.

Uses the cleaned URL dataset so the HTML rows share its de-duplication and its
registrable-domain split. Pages are cut at the live scanner's 1 MiB body limit.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import pandas as pd

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.ml.html_feature_extractor import (  # noqa: E402
    HTML_V2_FEATURE_COLUMNS,
    HTML_V2_SCHEMA,
    extract_html_v2_features,
)

MAX_HTML_BYTES = 1024 * 1024


def _row(item: tuple[str, str]) -> tuple[list[float] | None, str | None]:
    url, path = item
    try:
        raw = Path(path).read_bytes()[:MAX_HTML_BYTES]
    except OSError:
        return None, None
    html = raw.decode("utf-8", errors="replace")
    digest = hashlib.sha256(html.encode("utf-8")).hexdigest()
    values = extract_html_v2_features(url, html)
    return [values[name] for name in HTML_V2_FEATURE_COLUMNS], digest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url-dataset", type=Path, required=True)
    parser.add_argument("--pages-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=8)
    args = parser.parse_args()
    if args.output.exists():
        print(f"Refusing to overwrite {args.output}", file=sys.stderr)
        return 2

    columns = ["url", "result", "source", "observed_at", "html_file", "domain_group", "split"]
    data = pd.read_csv(args.url_dataset, usecols=columns, compression="gzip")
    data = data[data["source"].eq("mendeley") & data["html_file"].notna()].reset_index(drop=True)
    files = {path.name: path for path in args.pages_root.rglob("*.html")}
    data["page_path"] = data["html_file"].map(lambda name: str(files.get(name, "")))
    missing = int(data["page_path"].eq("").sum())
    data = data[data["page_path"].ne("")].reset_index(drop=True)

    items = list(zip(data["url"], data["page_path"], strict=True))
    with ProcessPoolExecutor(max_workers=args.workers) as pool:
        results = list(pool.map(_row, items, chunksize=200))
    keep = [index for index, (values, _) in enumerate(results) if values is not None]
    features = pd.DataFrame([results[i][0] for i in keep], columns=HTML_V2_FEATURE_COLUMNS)
    data = data.iloc[keep].reset_index(drop=True).drop(columns=["page_path"])
    data["html_sha256"] = [results[i][1] for i in keep]
    # The same captured page under two URLs is one template; keep it on one side only.
    before = len(data)
    data = pd.concat([data, features], axis=1).drop_duplicates("html_sha256", keep="first")
    data.to_csv(args.output, index=False, compression="gzip")
    report = {
        "schema": HTML_V2_SCHEMA,
        "rows": len(data),
        "missing_pages": missing,
        "unreadable_pages": len(items) - len(keep),
        "duplicate_pages_removed": before - len(data),
        "rows_by_split": data.groupby(["split", "result"]).size().rename("rows").reset_index().to_dict("records"),
    }
    args.output.with_suffix(".report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
