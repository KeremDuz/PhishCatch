from bs4 import BeautifulSoup

from app.core.risk_aggregator import RiskAggregator
from app.models.schemas import StageResult
from app.services.brand_catalog import brands_in_page_text
from app.services.brand_impersonation_scanner import BrandImpersonationScanner
from app.services.html_scraper_scanner import HtmlScraperScanner

SCANNER = BrandImpersonationScanner()


def _rules(url: str) -> list[str]:
    return list(SCANNER.scan(url).details.get("rules", []))


def test_turkish_bank_on_unrelated_domain_requires_review() -> None:
    result = SCANNER.scan("https://garantibbva-tr-guvenlik.com/giris")
    assert result.verdict == "unknown"
    assert result.details["requires_review"] is True
    assert "brand_on_unrelated_domain" in result.details["rules"]
    assert result.risk_score is not None and 0.45 <= result.risk_score < 0.6


def test_official_domains_and_gov_tr_are_not_flagged() -> None:
    for url in (
        "https://sube.garantibbva.com.tr/isube/login",
        "https://giris.turkiye.gov.tr/Giris/gir",
        "https://accounts.google.com/signin",
        "https://www.ziraatbank.com.tr/",
    ):
        assert _rules(url) == [], url


def test_misspelling_and_homoglyph_are_detected() -> None:
    assert "brand_misspelling" in _rules("https://paypa1-login.xyz/")
    assert "brand_misspelling" in _rules("https://micros0ft.com/")
    assert "homoglyph_brand" in _rules("https://xn--pypal-4ve.com/")


def test_brand_only_in_path_is_not_a_hostname_claim() -> None:
    assert _rules("https://example.com/garanti") == []


def test_brand_scanner_corroborates_url_model_alert() -> None:
    stages = [
        StageResult(scanner="MLModelScanner", verdict="unknown", risk_score=0.9, malicious_probability=0.9),
        SCANNER.scan("https://garantibbva-tr-guvenlik.com/giris"),
    ]
    decision = RiskAggregator().aggregate(stages)
    assert decision.final_verdict == "malicious"
    assert decision.signals["url_model_uncorroborated"] is False


def test_brand_alone_is_never_clean_or_malicious() -> None:
    decision = RiskAggregator().aggregate([SCANNER.scan("https://edevlet-odeme.web.app/")])
    assert decision.final_verdict == "unknown"


def test_page_brand_names_are_whole_words_with_turkish_folding() -> None:
    assert "garantibbva" in brands_in_page_text("Garanti BBVA İnternet Şubesi")
    assert "ziraatbank" in brands_in_page_text("Ziraat Bankası Giriş")
    assert brands_in_page_text("Ürün 2 yıl garanti belgesi") == set()
    assert brands_in_page_text("Attention: Post office hours") == set()


def _visual_signals(html: str, url: str, credentials: int = 1) -> list[dict[str, object]]:
    scanner = HtmlScraperScanner(model_path=None, isolated=False)
    findings = {"credentials": [{"name": "password"}] * credentials}
    return scanner._scan_visual_brand_signals(BeautifulSoup(html, "html.parser"), url, findings)


def test_turkish_brand_title_with_password_form_on_unrelated_host_flags() -> None:
    signals = _visual_signals("<title>Garanti BBVA İnternet Şubesi Giriş</title>", "https://garanti-destek.com/")
    assert signals and signals[0]["rule"] == "visual_brand_mismatch"


def test_brand_title_on_official_host_does_not_flag() -> None:
    assert _visual_signals("<title>Garanti BBVA Giriş</title>", "https://sube.garantibbva.com.tr/") == []


def test_substring_brands_no_longer_match_ordinary_words() -> None:
    html = "<title>Attention: Post Office account login</title>"
    assert _visual_signals(html, "https://example.org/") == []


def test_title_brand_claim_is_recorded_without_any_form() -> None:
    scanner = HtmlScraperScanner(model_path=None, isolated=False)
    soup = BeautifulSoup("<title>Instagram</title><div id=root></div>", "html.parser")
    assert scanner._title_brand_claims(soup, "https://ifps62-x.vercel.app/") == ["instagram"]
    assert scanner._title_brand_claims(soup, "https://www.instagram.com/") == []
    meta = BeautifulSoup("<title>Meta for Business | Page Appeal</title>", "html.parser")
    assert scanner._title_brand_claims(meta, "https://a-b.pages.dev/x") == ["meta"]
    assert scanner._title_brand_claims(BeautifulSoup("<title>Meta description tips</title>", "html.parser"), "https://blog.example/") == []
