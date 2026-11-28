"""SGB (USOM) warning list, human-verification pages and Cloudflare URL Scanner."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from bs4 import BeautifulSoup

from app.core.pipeline import ScanningPipeline
from app.core.risk_aggregator import RiskAggregator
from app.models.schemas import StageResult
from app.services import feed_update
from app.services.cloudflare_url_scanner import CloudflareUrlScanner, RenderedScan
from app.services.html_policy import dynamic_coverage_reasons, is_human_verification_page
from app.services.local_phishing_feed import LocalPhishingFeed
from app.services.page_fetch import PageArtifact
from test_detection_policy import FixedScanner

ACCOUNT = "0123456789abcdef0123456789abcdef"
SCAN_ID = "095be615-a8ad-4c33-8e9c-c7612fbf6c9f"


def _row(value: str, kind: str = "domain", desc: str = "PH") -> dict[str, object]:
    return {"url": value, "type": kind, "desc": desc, "source": "SB", "criticality_level": 4}


def _sgb_feed(tmp_path, rows):
    path = tmp_path / "sgb.json"
    feed_update.write_snapshot(feed_update.decode_sgb(rows), path)
    return path


# ── SGB / USOM warning list ─────────────────────────────────────────────


def test_sgb_rows_keep_phishing_and_malware_but_drop_scans_and_shared_roots() -> None:
    snapshot = feed_update.decode_sgb(
        [
            _row("Bad-Bank-Giris.com", desc="BP"),
            _row("www.kargo-takip.shop", desc="PH"),
            _row("is.gd"),  # a shortener root would flag every short link
            _row("tenant.pages.dev"),  # one tenant on a platform is fine
            _row("198.51.100.7", kind="ip", desc="MI"),
            _row("203.0.113.9", kind="ip", desc="CA"),  # port scanner, not a web threat
            _row("odeme-sayfasi.online/fz8cmD?utm=1", kind="url"),
            _row("not a domain"),
            "garbage",
        ]
    )
    assert snapshot["source"] == "sgb"
    assert len(snapshot["domain_sha256"]) == 4
    assert len(snapshot["ip_sha256"]) == 1
    assert snapshot["skipped"] == {"category": 1, "invalid": 2, "shared_root": 1}


def test_sgb_domains_match_subdomains_ips_match_exactly(tmp_path) -> None:
    path = _sgb_feed(
        tmp_path,
        [_row("bad-bank-giris.com"), _row("198.51.100.7", kind="ip", desc="MI"), _row("tenant.pages.dev")],
    )
    feed = LocalPhishingFeed(tmp_path / "missing-primary.json", extra_paths=[path])
    for url in (
        "https://bad-bank-giris.com/login",
        "https://sube.bad-bank-giris.com/",
        "http://198.51.100.7/panel",
        "https://tenant.pages.dev/x",
    ):
        result = feed.scan(url)
        assert result.verdict == "malicious", url
        assert result.details["matched_sources"] == ["sgb"]
    for url in (
        "https://bank-giris.com/",
        "https://bad-bank-giris.com.evil.example/",
        "http://100.7/",
        "https://other.pages.dev/",
    ):
        assert feed.scan(url).verdict == "unknown", url


def test_primary_feed_and_sgb_are_combined(tmp_path) -> None:
    primary = tmp_path / "certpl.json"
    feed_update.write_snapshot(feed_update.decode_certpl(b"polish-bad.example\n"), primary)
    sgb = _sgb_feed(tmp_path, [_row("turkish-bad.example")])
    feed = LocalPhishingFeed(primary, extra_paths=[sgb])
    assert feed.health()["available"] is True
    assert feed.health()["entries"] == 2
    assert feed.scan("https://polish-bad.example/").details["matched_sources"] == ["certpl"]
    assert feed.scan("https://turkish-bad.example/").details["matched_sources"] == ["sgb"]
    assert feed.scan("https://clean.example/").verdict == "unknown"


def test_stale_sgb_snapshot_is_unavailable(tmp_path) -> None:
    path = tmp_path / "sgb.json"
    feed_update.write_snapshot(
        feed_update.decode_sgb([_row("old-bad.example")], datetime.now(UTC) - timedelta(hours=30)),
        path,
    )
    result = LocalPhishingFeed(path).scan("https://old-bad.example/")
    assert result.status == "unavailable"


def test_sgb_download_follows_one_based_pages(monkeypatch) -> None:
    pages = {1: [_row("a.example")], 2: [_row("b.example")]}
    requested: list[str] = []

    class Response:
        def __init__(self, body: bytes) -> None:
            self.body = body

        def read(self, limit: int) -> bytes:
            return self.body[:limit]

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class Opener:
        def open(self, request, timeout):
            import json
            from urllib.parse import parse_qs, urlsplit

            requested.append(request.full_url)
            page = int(parse_qs(urlsplit(request.full_url).query)["page"][0])
            return Response(json.dumps({"models": pages[page], "page": page - 1, "pageCount": 2}).encode())

    monkeypatch.setattr(feed_update, "build_opener", lambda *handlers: Opener())
    rows = feed_update.download_sgb(365)
    assert [row["url"] for row in rows] == ["a.example", "b.example"]
    assert all(url.startswith(feed_update.SGB_SOURCE + "?") for url in requested)
    assert "date_gte=" in requested[0]


# ── Human-verification interstitials ────────────────────────────────────


def test_challenge_pages_are_a_coverage_gap() -> None:
    for html in (
        "<title>Just a moment...</title><body>Checking</body>",
        "<title>Güvenlik</title><h1>Verify you are human</h1>",
        "<h1>İnsan olduğunuzu doğrulayın</h1>",
        "<body><div class='cf-turnstile' data-sitekey='x'></div><p>Please wait</p></body>",
    ):
        soup = BeautifulSoup(html, "html.parser")
        assert is_human_verification_page(soup), html
        assert "human_verification_challenge" in dynamic_coverage_reasons(soup, {})


def test_ordinary_page_with_captcha_is_not_a_challenge_and_soup_is_untouched() -> None:
    html = (
        "<title>Contact us</title><body><form><input name=email><textarea name=msg></textarea>"
        "<div class='g-recaptcha'></div></form><script>var x = 1;</script>"
        + "<p>About our company.</p>" * 40
        + "</body>"
    )
    soup = BeautifulSoup(html, "html.parser")
    assert not is_human_verification_page(soup)
    assert soup.find("script") is not None
    small = BeautifulSoup(
        "<body><div class='g-recaptcha'></div><input name=password type=password></body>", "html.parser"
    )
    assert not is_human_verification_page(small)


# ── Cloudflare URL Scanner ──────────────────────────────────────────────


class FakeResponse:
    def __init__(self, status: int, body: object = None, content: bytes | None = None) -> None:
        self.status_code = status
        self._body = body
        self.content = content if content is not None else b"{}"

    def json(self):
        return self._body


class FakeSession:
    def __init__(self, report: dict[str, object], dom: bytes = b"<html><title>x</title></html>") -> None:
        self.report = report
        self.dom = dom
        self.posts: list[dict[str, object]] = []
        self.polls = 0
        self.trust_env = True

    def post(self, url, json, headers, timeout, allow_redirects):
        assert url == f"https://api.cloudflare.com/client/v4/accounts/{ACCOUNT}/urlscanner/v2/scan"
        assert headers["Authorization"] == "Bearer token"
        self.posts.append(json)
        return FakeResponse(200, {"uuid": SCAN_ID})

    def get(self, url, headers, timeout, allow_redirects):
        if url.endswith(f"/result/{SCAN_ID}"):
            self.polls += 1
            return FakeResponse(404) if self.polls == 1 else FakeResponse(200, self.report)
        if url.endswith(f"/dom/{SCAN_ID}"):
            return FakeResponse(200, content=self.dom)
        raise AssertionError(url)

    def close(self) -> None:
        pass


def _scanner(session: FakeSession, **kwargs) -> CloudflareUrlScanner:
    return CloudflareUrlScanner(ACCOUNT, "token", poll_seconds=0, session=session, **kwargs)


def _report(malicious: bool) -> dict[str, object]:
    return {
        "task": {"success": True},
        "page": {"url": "https://final.example/login"},
        "verdicts": {"overall": {"malicious": malicious, "categories": [{"name": "Phishing"}]}},
    }


def test_cloudflare_malicious_verdict_is_reputation_evidence() -> None:
    session = FakeSession(_report(True))
    rendered = _scanner(session).scan_rendered("https://phish.example/login#frag")
    assert rendered.stage.verdict == "malicious"
    assert rendered.page is None
    assert session.posts == [{"url": "https://phish.example/login", "visibility": "Unlisted"}]
    decision = RiskAggregator().aggregate([rendered.stage])
    assert decision.final_verdict == "malicious"


def test_cloudflare_miss_returns_dom_but_is_never_clean() -> None:
    rendered = _scanner(FakeSession(_report(False))).scan_rendered("https://site.example/")
    assert rendered.stage.verdict == "unknown"
    assert rendered.page is not None
    assert rendered.page.final_url == "https://final.example/login"
    assert RiskAggregator().aggregate([rendered.stage]).final_verdict == "unknown"


def test_cloudflare_privacy_guards_send_nothing() -> None:
    session = FakeSession(_report(True))
    query = _scanner(session).scan_rendered("https://site.example/reset?token=secret")
    public = _scanner(session, visibility="Public").scan_rendered("https://site.example/")
    unconfigured = CloudflareUrlScanner(None, None, session=session).scan_rendered("https://site.example/")
    assert {query.stage.status, public.stage.status, unconfigured.stage.status} == {"unavailable"}
    assert query.stage.details["privacy"] == "query_url_not_allowed"
    assert public.stage.details["privacy"] == "public_visibility_not_allowed"
    assert session.posts == []
    allowed = _scanner(session, visibility="Public", allow_public=True).scan_rendered("https://site.example/")
    assert allowed.stage.verdict == "malicious"
    assert session.posts == [{"url": "https://site.example/", "visibility": "Public"}]


class StubRenderedScanner(FixedScanner):
    def __init__(self, rendered: RenderedScan) -> None:
        super().__init__(rendered.stage)
        self.rendered = rendered
        self.calls = 0

    def scan_rendered(self, url: str) -> RenderedScan:
        self.calls += 1
        return self.rendered


class StubHtmlScanner(FixedScanner):
    def __init__(self, static: StageResult, rendered: StageResult) -> None:
        super().__init__(static)
        self.rendered = rendered

    def scan_artifact(self, page: PageArtifact) -> StageResult:
        return self.rendered.model_copy(deep=True)


def _page() -> PageArtifact:
    return PageArtifact("https://x.example/", "https://x.example/", 200, "text/html", b"<html></html>", (), "")


def _pipeline(static: StageResult, rendered: StageResult, cloudflare: StubRenderedScanner) -> ScanningPipeline:
    return ScanningPipeline(
        [StubHtmlScanner(static, rendered), cloudflare],
        redirect_resolver=FixedScanner(StageResult(scanner="UrlResolver", verdict="unknown")),
    )


def test_rendered_page_phishing_turns_unknown_into_malicious() -> None:
    static = StageResult(
        scanner="HtmlScraper", verdict="unknown", status="completed", risk_score=0.3,
        details={"requires_review": True, "dynamic_analysis": {"required": True, "available": False}},
    )
    rendered = StageResult(
        scanner="HtmlScraper", verdict="malicious", status="completed", risk_score=0.92,
        details={"rule_threat_score": 0.9, "rule_context": {"strong_signal": True}},
    )
    cloudflare = StubRenderedScanner(
        RenderedScan(
            StageResult(scanner="CloudflareUrlScanner", verdict="unknown", status="completed", risk_score=0.0),
            _page(),
        )
    )
    result = _pipeline(static, rendered, cloudflare).run("https://x.example/")
    assert cloudflare.calls == 1
    assert [stage.scanner for stage in result.stages][-2:] == ["CloudflareUrlScanner", "RenderedHtml"]
    assert result.final_verdict == "malicious"


def test_decided_verdict_does_not_send_url_to_cloudflare() -> None:
    clean_page = StageResult(
        scanner="HtmlScraper", verdict="clean", status="completed", risk_score=0.0,
        details={"rule_threat_score": 0.0},
    )
    cloudflare = StubRenderedScanner(
        RenderedScan(StageResult(scanner="CloudflareUrlScanner", verdict="malicious", status="completed"))
    )
    result = _pipeline(clean_page, clean_page, cloudflare).run("https://x.example/")
    assert cloudflare.calls == 0
    assert result.final_verdict == "clean"


def test_static_and_rendered_views_of_one_page_are_not_double_counted() -> None:
    view = {"rule_threat_score": 0.5, "rule_context": {"strong_signal": False}}
    static = StageResult(scanner="HtmlScraper", verdict="unknown", status="completed", risk_score=0.5, details=view)
    rendered = static.model_copy(update={"scanner": "RenderedHtml"})
    one = RiskAggregator().aggregate([static])
    both = RiskAggregator().aggregate([static, rendered])
    assert both.risk_score == one.risk_score
