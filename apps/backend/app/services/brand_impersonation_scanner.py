"""High-precision brand impersonation in the hostname.

Only three rules run here: a catalogued brand on an unrelated registrable domain,
a one- or two-letter misspelling of a brand, and a homoglyph hostname whose
skeleton spells a brand. The broader URL heuristics stay out of the pipeline.
A hit asks for review; combined with other evidence it can support phishing.
"""

from __future__ import annotations

from app.ml.url_features_v2 import HOSTING_PLATFORMS, SENSITIVE_WORDS, SUSPICIOUS_TLDS
from app.models.schemas import StageResult
from app.services.base_scanner import BaseScanner
from app.services.brand_catalog import BRAND_HOSTS, EXACT_TOKEN_BRANDS, brands_in_text, is_official_host, tokens
from app.utils.url_utils import is_ip_hostname, parse_url_parts


def _distance(left: str, right: str, limit: int) -> int:
    if abs(len(left) - len(right)) > limit:
        return limit + 1
    previous = list(range(len(right) + 1))
    for i, a in enumerate(left, 1):
        current = [i]
        for j, b in enumerate(right, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (a != b)))
        previous = current
    return previous[-1]


# Free hosting and tunnel services that are not in the URL model's feature list; a
# brand on one of their subdomains is a page by an unknown tenant.
SHARED_HOSTS = frozenset({
    "gitbook.io", "typedream.app", "craftum.io", "wasmer.app", "trycloudflare.com",
    "b-cdn.net", "linodeobjects.com", "onrender.com", "weeblysite.com", "workers.dev",
    "framer.website", "webflow.io", "carrd.co", "wordpress.com", "github.io",
})


def lookalike_brands(hostname: str, registrable: str) -> set[str]:
    hits: set[str] = set()
    for token in tokens(hostname):
        if len(token) < 5:
            continue
        for brand in BRAND_HOSTS:
            if len(brand) < 6 or brand in token or brand in EXACT_TOKEN_BRANDS:
                continue
            limit = 1 if len(brand) < 9 else 2
            if 0 < _distance(token, brand, limit) <= limit and not is_official_host(registrable, hostname, brand):
                hits.add(brand)
    return hits


class BrandImpersonationScanner(BaseScanner):
    def __init__(self) -> None:
        super().__init__(name="BrandImpersonation")

    def scan(self, url: str) -> StageResult:
        parts = parse_url_parts(url)
        hostname = parts.ascii_hostname.lower()
        registrable = parts.registrable_domain
        if not hostname or is_ip_hostname(hostname):
            return StageResult(scanner=self.name, verdict="unknown", risk_score=0, reason="No hostname brand check")

        named = {b for b in brands_in_text(hostname) if not is_official_host(registrable, hostname, b)}
        skeleton = {
            b
            for b in brands_in_text(parts.skeleton_hostname)
            if b not in named and not is_official_host(registrable, hostname, b)
        } if parts.is_idn else set()
        lookalike = lookalike_brands(hostname, registrable) - named

        tld = parts.suffix.rsplit(".", 1)[-1] if parts.suffix else ""
        shared_host = any(
            hostname == h or hostname.endswith(f".{h}") for h in HOSTING_PLATFORMS | SHARED_HOSTS
        )
        amplified = (
            tld in SUSPICIOUS_TLDS
            or shared_host
            or any(word in hostname for word in SENSITIVE_WORDS)
        )
        # The brand is the whole domain label under another suffix (roblox.ly, roblox.com.ss).
        label = registrable.split(".", 1)[0] if registrable else ""
        suffix_swap = label in named
        score, rules = 0.0, []
        if named:
            score = max(score, 0.55 if amplified else 0.45)
            rules.append("brand_on_unrelated_domain")
        if lookalike:
            score = max(score, 0.5)
            rules.append("brand_misspelling")
        if skeleton:
            score = max(score, 0.6)
            rules.append("homoglyph_brand")
        if not rules:
            return StageResult(
                scanner=self.name, verdict="unknown", risk_score=0,
                reason="No catalogued brand imitated in the hostname",
            )
        brands = sorted(named | lookalike | skeleton)
        # A deceptive host: misspelled or homoglyph brand, the brand under another
        # suffix, or a brand on a suspicious TLD / free shared host. Ordinary fan or
        # partner domains (robloxguides.com) are not deceptive by this definition.
        deceptive_host = bool(lookalike or skeleton or suffix_swap or (named and amplified))
        return StageResult(
            scanner=self.name,
            verdict="unknown",
            risk_score=score,
            reason=f"Hostname imitates brand(s) on an unrelated domain: {', '.join(brands[:3])}",
            details={
                "requires_review": True,
                "rules": rules,
                "brands": brands[:5],
                "deceptive_host": deceptive_host,
            },
        )
