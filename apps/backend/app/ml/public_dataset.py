"""Cleaning of the public datasets the original models were trained on.

Sources (kept outside Git):
- ``balanced_urls.csv``: 632,508 URLs labelled benign/malicious. Benign rows carry an
  added ``https://www.`` prefix; "malicious" mixes phishing, defacement and malware.
- Mendeley ``index.sql`` + saved HTML pages: 80,000 pages labelled legitimate/phishing,
  captured December 2020 - November 2021.

Public labels are third-party labels, not labels verified in this deployment. A model
trained here is a candidate; promotion stays a separate, gated decision.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

import pandas as pd

from app.ml.url_features_v2 import url_body
from app.utils.url_utils import parse_url_parts

MENDELEY_ROW = re.compile(
    r"^\((?P<rec_id>\d+), '(?P<url>(?:\\'|[^'])*)', '(?P<website>[^']+\.html)', "
    r"(?P<result>[01]), '(?P<created>[^']+)'\)[,;]?$"
)

# Malicious rows that are not phishing pages. They teach "compromised CMS" or
# "malware download" rather than credential theft, so they are removed.
DEFACEMENT_PATTERNS = re.compile(
    r"(option=com_|[?&]itemid=\d|index\.php\?view=|/component/|com_content|"
    r"index\.php/component|mosconfig|/joomla/)",
    re.IGNORECASE,
)
MALWARE_PATTERNS = re.compile(
    r"(\.(exe|apk|msi|dll|scr|bin|jar|sh|bat|ps1|vbs|zip|rar|7z|iso|doc|docm|xls|xlsm)"
    r"(?:$|[?#])|/mozi\.[am]|/bins?/|/i/|\.arm\d?$|\.mips$|\.x86$)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class CleaningReport:
    input_rows: int
    invalid: int
    defacement_removed: int
    malware_removed: int
    duplicates_removed: int
    label_conflicts_removed: int
    output_rows: int
    clean_rows: int
    phishing_rows: int

    def as_dict(self) -> dict[str, int]:
        return dict(self.__dict__)


def load_balanced_urls(path: Path) -> pd.DataFrame:
    frame = pd.read_csv(path, dtype={"url": str})
    if not {"url", "result"}.issubset(frame.columns):
        raise ValueError("balanced_urls.csv must contain url and result columns")
    return pd.DataFrame(
        {
            "url": frame["url"].astype(str),
            "result": frame["result"].astype(int),
            "source": "balanced_urls",
            "observed_at": pd.NaT,
            "html_file": None,
        }
    )


def load_mendeley_index(index_sql: Path) -> pd.DataFrame:
    rows = []
    with index_sql.open(encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            match = MENDELEY_ROW.match(line.strip())
            if match:
                rows.append(
                    {
                        "url": match["url"].replace("\\'", "'"),
                        "result": int(match["result"]),
                        "source": "mendeley",
                        "observed_at": pd.Timestamp(match["created"], tz="UTC"),
                        "html_file": match["website"],
                    }
                )
    return pd.DataFrame(rows)


def non_phishing_reason(url: str) -> str | None:
    if DEFACEMENT_PATTERNS.search(url):
        return "defacement"
    if MALWARE_PATTERNS.search(url):
        return "malware"
    return None


def domain_group(url: str) -> str:
    parts = parse_url_parts(f"http://{url_body(url)}")
    return parts.registrable_domain or parts.ascii_hostname


def _valid(url: str) -> bool:
    body = url_body(url)
    if not body or len(body) > 2048 or any(character.isspace() for character in body):
        return False
    host = body.split("/", 1)[0].split("?", 1)[0]
    return "." in host or host.replace(".", "").isdigit()


def clean_urls(frame: pd.DataFrame) -> tuple[pd.DataFrame, CleaningReport]:
    data = frame.copy()
    input_rows = len(data)
    data = data[data["url"].map(_valid)]
    invalid = input_rows - len(data)

    reasons = data["url"].map(non_phishing_reason).where(data["result"] == 1)
    defacement = int((reasons == "defacement").sum())
    malware = int((reasons == "malware").sum())
    data = data[reasons.isna()]

    data = data.assign(body_key=data["url"].map(lambda value: url_body(value).lower().rstrip("/")))
    conflicts = data.groupby("body_key")["result"].nunique()
    conflicted = set(conflicts[conflicts > 1].index)
    conflict_rows = int(data["body_key"].isin(conflicted).sum())
    data = data[~data["body_key"].isin(conflicted)]
    # Prefer the Mendeley copy when both sources hold one URL: it has a date and HTML.
    data = data.sort_values("source", key=lambda s: s.ne("mendeley"), kind="stable")
    before = len(data)
    data = data.drop_duplicates("body_key", keep="first")
    duplicates = before - len(data)

    data = data.assign(domain_group=data["url"].map(domain_group))
    data = data.reset_index(drop=True)
    report = CleaningReport(
        input_rows=input_rows,
        invalid=invalid,
        defacement_removed=defacement,
        malware_removed=malware,
        duplicates_removed=duplicates,
        label_conflicts_removed=conflict_rows,
        output_rows=len(data),
        clean_rows=int((data["result"] == 0).sum()),
        phishing_rows=int((data["result"] == 1).sum()),
    )
    return data, report


def split_bucket(group: str, *, validation: float = 0.15, test: float = 0.15) -> str:
    """Deterministic train/validation/test bucket for a whole registrable domain."""
    value = int(hashlib.sha256(group.encode("utf-8")).hexdigest()[:8], 16) / 0xFFFFFFFF
    if value < test:
        return "test"
    if value < test + validation:
        return "validation"
    return "train"
