"""Private fresh hashes from declared phishing/warning-list providers.

One scanner reads one or more snapshot files (for example PhishTank or CERT
Polska plus the Turkish national warning list). A match in any fresh snapshot is
malicious; a miss is never clean evidence.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from datetime import UTC, datetime
from pathlib import Path
from threading import RLock
from urllib.parse import urlsplit, urlunsplit

from app.models.schemas import StageResult
from app.services.base_scanner import BaseScanner
from app.utils.url_utils import canonicalize_url

MAX_FEED_BYTES = 24 * 1024**2
MAX_FEED_ENTRIES = 250_000
# Domain-scoped warning lists. "sgb" is the Turkish national CERT list
# (T.C. Siber Güvenlik Başkanlığı, formerly USOM).
DOMAIN_SOURCES = frozenset({"certpl", "sgb"})
SOURCES = frozenset({"phishtank", *DOMAIN_SOURCES})
# CERT Polska is refreshed every five minutes, so an older copy is stale.
SOURCE_MAX_AGE_SECONDS = {"certpl": 900}


def url_digest(url: str) -> str:
    if not isinstance(url, str) or not 1 <= len(url) <= 2048:
        raise ValueError("invalid_url")
    parts = urlsplit(canonicalize_url(url))
    if (
        parts.scheme not in {"http", "https"}
        or not parts.hostname
        or parts.username
        or parts.password
    ):
        raise ValueError("invalid_url")
    # Preserve path/query semantics; fragments are not sent to the HTTP server.
    value = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))
    return hashlib.sha256(value.encode()).hexdigest()


def text_digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _valid_hashes(values: object) -> bool:
    return isinstance(values, list) and all(
        isinstance(v, str)
        and len(v) == 64
        and all(c in "0123456789abcdef" for c in v)
        for v in values
    )


class _Snapshot:
    """One snapshot file, reloaded when its size or modification time changes."""

    def __init__(self, path: Path, max_age_hours: int) -> None:
        self.path = path
        self.max_age_hours = max_age_hours
        self.signature: tuple[int, int] | None = None
        self.hashes: frozenset[str] = frozenset()
        self.ip_hashes: frozenset[str] = frozenset()
        self.fetched_at: datetime | None = None
        self.source = "unconfigured"

    def health(self) -> dict[str, object]:
        try:
            stat = self.path.stat()
            signature = (stat.st_mtime_ns, stat.st_size)
            if signature != self.signature:
                if stat.st_size > MAX_FEED_BYTES:
                    raise ValueError("feed_size")
                data = json.loads(self.path.read_text(encoding="utf-8"))
                source = data.get("source")
                values = data["domain_sha256" if source in DOMAIN_SOURCES else "url_sha256"]
                ip_values = data.get("ip_sha256", []) if source == "sgb" else []
                fetched = datetime.fromisoformat(data["fetched_at"])
                if (
                    data.get("schema") != "phishcatch-feed-1"
                    or source not in SOURCES
                    or fetched.tzinfo is None
                    or not _valid_hashes(values)
                    or not _valid_hashes(ip_values)
                    or not 1 <= len(values) + len(ip_values) <= MAX_FEED_ENTRIES
                ):
                    raise ValueError("feed_schema")
                self.hashes = frozenset(values)
                self.ip_hashes = frozenset(ip_values)
                self.fetched_at = fetched
                self.signature = signature
                self.source = source
            assert self.fetched_at is not None
            age = (datetime.now(UTC) - self.fetched_at).total_seconds()
            maximum_age = min(
                self.max_age_hours * 3600,
                SOURCE_MAX_AGE_SECONDS.get(self.source, self.max_age_hours * 3600),
            )
            return {
                "available": -300 <= age <= maximum_age,
                "source": self.source,
                "fetched_at": self.fetched_at.isoformat(),
                "entries": len(self.hashes) + len(self.ip_hashes),
                "age_seconds": round(age),
            }
        except (OSError, ValueError, TypeError, KeyError, AttributeError, AssertionError):
            self.signature = None
            self.hashes = frozenset()
            self.ip_hashes = frozenset()
            self.fetched_at = None
            return {"available": False, "source": self.source}

    def matches(self, url: str) -> bool:
        if self.source not in DOMAIN_SOURCES:
            return url_digest(url) in self.hashes
        host = (urlsplit(canonicalize_url(url)).hostname or "").lower().rstrip(".")
        try:
            address = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            address = None
        if address is not None:
            # IP entries are exact; IP suffixes are not parent domains.
            return text_digest(address.compressed) in self.ip_hashes
        labels = host.split(".")
        return any(
            text_digest(".".join(labels[index:])) in self.hashes
            for index in range(max(0, len(labels) - 1))
        )


class LocalPhishingFeed(BaseScanner):
    def __init__(
        self,
        path: str | Path,
        max_age_hours: int = 26,
        extra_paths: tuple[str | Path, ...] | list[str | Path] = (),
    ) -> None:
        super().__init__(name="LocalPhishingFeed")
        self.path = Path(path)
        self.max_age_hours = max(1, min(max_age_hours, 48))
        self._lock = RLock()
        self._snapshots = [
            _Snapshot(Path(item), self.max_age_hours)
            for item in (self.path, *extra_paths)
        ]

    def health(self) -> dict[str, object]:
        with self._lock:
            reports = [snapshot.health() for snapshot in self._snapshots]
            available = [report for report in reports if report["available"] is True]
            primary = dict(available[0] if available else reports[0])
            primary["available"] = bool(available)
            if len(reports) > 1:
                primary["sources"] = reports
                primary["entries"] = sum(int(report.get("entries", 0)) for report in available)
            return primary

    def scan(self, url: str) -> StageResult:
        with self._lock:
            info = self.health()
            if info["available"] is not True:
                return StageResult(
                    scanner=self.name,
                    verdict="unknown",
                    status="unavailable",
                    reason="Fresh warning feed unavailable",
                    details=info,
                )
            matched_sources: list[str] = []
            try:
                for snapshot in self._snapshots:
                    if snapshot.health()["available"] is True and snapshot.matches(url):
                        matched_sources.append(snapshot.source)
            except ValueError:
                return StageResult(
                    scanner=self.name,
                    verdict="unknown",
                    status="failed",
                    reason="Invalid feed lookup URL",
                )
            matched = bool(matched_sources)
            first = matched_sources[0] if matched else str(info.get("source"))
            return StageResult(
                scanner=self.name,
                verdict="malicious" if matched else "unknown",
                risk_score=0.97 if matched else 0.0,
                reason="Known phishing/warning-list match"
                if matched
                else "No match in declared warning list",
                details={
                    **info,
                    "match_scope": "domain_and_subdomains"
                    if first in DOMAIN_SOURCES
                    else "exact_url",
                    "matched": matched,
                    "matched_sources": matched_sources,
                },
            )
