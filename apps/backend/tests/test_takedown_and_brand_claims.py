"""Provider block pages, brand identity claims and DNS-filter corroboration (policy v7)."""

from __future__ import annotations

import pytest

from app.core.pipeline import ScanningPipeline
from app.core.risk_aggregator import RiskAggregator
from app.models.schemas import StageResult
from app.services.base_scanner import BaseScanner
from app.services.brand_catalog import brands_in_page_text, brands_in_text
from app.services.brand_impersonation_scanner import BrandImpersonationScanner
from app.services.html_policy import classify_provider_block
from app.services.html_scraper_scanner import HtmlScraperScanner
from app.services.page_fetch import BufferedPageResponse, PageArtifact

CLOUDFLARE_WARNING = (
    b"<html><head><title>Suspected Phishing | Cloudflare</title></head><body>"
    b"<h1>Warning</h1><h2>Suspected Phishing</h2>"
    b"<p>This website has been reported for potential phishing.</p>"
    b"<p>Cloudflare Ray ID: 0000 Performance &amp; security by Cloudflare</p></body></html>"
)
BUNNY_SUSPENDED = (
    b"<html><title>BunnyCDN Node FR1</title><body>Domain suspended or not configured. "
    b"If you are the administrator, check your BunnyCDN account.</body></html>"
)


class Fixed(BaseScanner):
    def __init__(self, result: StageResult) -> None:
        super().__init__(result.scanner)
        self.result = result
        self.calls = 0

    def scan(self, url: str) -> StageResult:
        self.calls += 1
        return self.result.model_copy(deep=True)


class Forbidden(BaseScanner):
    def scan(self, url: str) -> StageResult:
        pytest.fail(f"{self.name} must not run for a DNS-filtered target")


def _url_model(probability: float) -> StageResult:
    return StageResult(
        scanner="MLModelScanner",
        verdict="malicious" if probability >= 0.5 else "clean",
        risk_score=probability,
        malicious_probability=probability,
        clean_probability=1 - probability,
    )


def _page_stage(url: str, status: int, body: bytes) -> StageResult:
    page = PageArtifact(url, url, status, "text/html", body, (), "")
    scanner = HtmlScraperScanner(model_path=None, isolated=False)
    scanner._safe_get = lambda target, headers: (BufferedPageResponse(page), page.final_url, [])
    return scanner.scan(url)


# ── Provider block pages ─────────────────────────────────────────────────


def test_provider_block_pages_are_recognised_only_on_error_responses() -> None:
    assert classify_provider_block(403, CLOUDFLARE_WARNING) == {
        "kind": "provider_phishing_warning",
        "provider": "cloudflare",
    }
    assert classify_provider_block(403, BUNNY_SUSPENDED)["kind"] == "hosting_suspended"
    assert classify_provider_block(200, CLOUDFLARE_WARNING) is None
    assert classify_provider_block(404, b"<title>Not found</title>") is None
    assert classify_provider_block(403, CLOUDFLARE_WARNING + b" " * (70 * 1024)) is None


def test_cloudflare_phishing_warning_is_malicious() -> None:
    stage = _page_stage("https://kit.workers.dev/", 403, CLOUDFLARE_WARNING)
    assert stage.verdict == "malicious"
    assert stage.details["provider_block"]["kind"] == "provider_phishing_warning"
    assert RiskAggregator().aggregate([stage]).final_verdict == "malicious"


def test_hosting_suspension_only_corroborates_a_strong_url_alert() -> None:
    stage = _page_stage("https://share-prod-auth.b-cdn.net/", 403, BUNNY_SUSPENDED)
    assert stage.status == "completed" and stage.verdict == "unknown"
    aggregator = RiskAggregator()
    assert aggregator.aggregate([stage]).final_verdict == "unknown"
    assert aggregator.aggregate([_url_model(0.85), stage]).final_verdict == "unknown"
    decision = aggregator.aggregate([_url_model(0.97), stage])
    assert decision.final_verdict == "malicious"
    assert decision.signals["url_model_corroborated_by"] == ["provider_suspended"]


# ── Brand identity claims ────────────────────────────────────────────────


def _title_stage(url: str, title: str) -> StageResult:
    html = f"<html><head><title>{title}</title></head><body><p>Profile</p></body></html>"
    return _page_stage(url, 200, html.encode())


@pytest.mark.parametrize(
    "url",
    [
        "https://roblox.com.ss/users/1/profile",  # brand under another suffix
        "https://roblox.ly/users/1/profile",
        "https://robiox.com.gr/users/1/profile",  # misspelling
    ],
)
def test_deceptive_host_with_same_brand_title_is_malicious(url: str) -> None:
    stages = [
        BrandImpersonationScanner().scan(url),
        _url_model(0.05),  # short, ordinary-looking address
        _title_stage(url, "player123 - Roblox"),
    ]
    decision = RiskAggregator().aggregate(stages)
    assert decision.final_verdict == "malicious"
    assert any(item["scanner"] == "BrandIdentityClaim" for item in decision.signals["positive"])


def test_fan_site_or_other_brand_title_is_not_an_identity_claim() -> None:
    fan = "https://robloxguides.com/best-games"
    stages = [BrandImpersonationScanner().scan(fan), _url_model(0.05), _title_stage(fan, "Best Roblox games")]
    assert RiskAggregator().aggregate(stages).final_verdict != "malicious"
    other = "https://roblox.ly/users/1"
    stages = [BrandImpersonationScanner().scan(other), _url_model(0.05), _title_stage(other, "Steam Community")]
    assert RiskAggregator().aggregate(stages).final_verdict != "malicious"


def test_new_brands_and_accented_titles_are_recognised() -> None:
    assert brands_in_text("dkb-uberprufung.me") == {"dkb"}
    assert brands_in_text("aramex.qj-track-au.com") == {"aramex"}
    assert brands_in_text("first-bank.com") == set()
    assert brands_in_page_text("The United States Internal Revenue Service") == {"irs"}
    assert brands_in_page_text("BankID | Klarna") == {"bankid", "klarna"}
    assert brands_in_page_text("Róbinhood Login") == {"robinhood"}


# ── Cloudflare DNS filter corroborates URL-only evidence ─────────────────


def _dns(review: bool) -> StageResult:
    return StageResult(
        scanner="CloudflareDnsSecurity",
        verdict="unknown",
        risk_score=0.0,
        details={"requires_review": review, "filtered": review},
    )


def _filtered_pipeline(probability: float) -> ScanningPipeline:
    return ScanningPipeline(
        [Fixed(_url_model(probability)), Forbidden("HtmlScraper")],
        redirect_resolver=Forbidden("UrlResolver"),
        threat_intel_scanners=[Fixed(_dns(True))],
    )


def test_dns_filter_with_url_model_alert_is_malicious_without_fetching() -> None:
    result = _filtered_pipeline(0.95).run("https://kit.pages.dev/")
    assert result.final_verdict == "malicious"
    assert result.decided_by == "DnsSecurityReview"
    assert [stage.scanner for stage in result.stages] == [
        "CloudflareDnsSecurity",
        "MLModelScanner",
        "TargetContentCoverage",
    ]


def test_dns_filter_alone_stays_unknown() -> None:
    result = _filtered_pipeline(0.05).run("https://shop.example/")
    assert result.final_verdict == "unknown"
    assert RiskAggregator().aggregate([_dns(True)]).final_verdict == "unknown"
    assert RiskAggregator().aggregate([_dns(False)]).final_verdict == "unknown"
