from functools import lru_cache

from app.core.config import settings
from app.core.pipeline import ScanningPipeline
from app.core.scan_cache import ScannerResultCache
from app.services.brand_impersonation_scanner import BrandImpersonationScanner
from app.services.cloudflare_dns_scanner import CloudflareDnsSecurityScanner
from app.services.cloudflare_url_scanner import CloudflareUrlScanner
from app.services.html_scraper_scanner import HtmlScraperScanner
from app.services.local_phishing_feed import LocalPhishingFeed
from app.services.ml_model_scanner import MLModelScanner
from app.services.rdap_scanner import RdapScanner
from app.services.threat_intel_scanners import (
    GoogleSafeBrowsingScanner,
    GoogleWebRiskScanner,
    UrlhausScanner,
)
from app.services.url_resolver_scanner import UrlResolverScanner
from app.services.virustotal_scanner import VirusTotalScanner
from app.services.web_risk_scanner import LookupQuota
from app.storage import TrainingStore


@lru_cache(maxsize=1)
def get_scanning_pipeline() -> ScanningPipeline:
    """
    Backend karar akışı:

    1. UrlResolver     → Gizli preprocessing; kısa link/redirect çöz, ekranda katman olarak gösterilmez.
    2. Reputation     → Güncel yerel phishing listesi ve yapılandırılmış itibar kaynakları.
                         Bu katmanda en az bir kaynak malicious dönerse pipeline burada durur.
    3. RDAP            → İsteğe bağlı kayıt yaşı bağlamı; güvenli olduğuna kanıt değildir.
    4. MLModel         → URL-only lexical skor üretir.
    5. HtmlScraper     → Aynı GET üzerinde statik DOM/form/HTML modeli; eksik JS açıkça belirtilir.
    6. RiskAggregator  → Çalışan katmanların sinyalini final karara çevirir.

    URLHeuristicScanner bilinçli olarak pipeline dışında tutulur.
    """
    threat_intel_scanners = [
        LocalPhishingFeed(
            settings.phishing_feed_path,
            settings.phishing_feed_max_age_hours,
            extra_paths=[settings.sgb_feed_path] if settings.sgb_feed_path else [],
        ),
    ]
    if settings.cloudflare_dns_security_enabled:
        threat_intel_scanners.append(CloudflareDnsSecurityScanner())

    # The free profile cannot activate a billed/credentialed legacy provider
    # merely because an old environment file still contains a key.
    if settings.urlhaus_auth_key and not settings.reputation_free_only:
        threat_intel_scanners.append(UrlhausScanner(auth_key=settings.urlhaus_auth_key))

    # Select a single Google source. These are not independent votes.
    if settings.google_safe_browsing_api_key and not settings.google_web_risk_api_key and not settings.reputation_free_only:
        threat_intel_scanners.append(
            GoogleSafeBrowsingScanner(api_key=settings.google_safe_browsing_api_key)
        )

    # A key alone does not authorize full-URL sharing.
    if settings.google_web_risk_api_key and not settings.reputation_free_only:
        threat_intel_scanners.append(
            GoogleWebRiskScanner(
                api_key=settings.google_web_risk_api_key,
                allow_url_sharing=settings.google_web_risk_allow_url_sharing,
                allow_query_urls=settings.google_web_risk_allow_query_urls,
                quota_path=settings.google_web_risk_quota_path,
                daily_limit=settings.google_web_risk_daily_limit,
                monthly_limit=settings.google_web_risk_monthly_limit,
            )
        )

    # VirusTotal — key varsa ekle (opsiyonel, düşük limit; çoklu key ile 429 rotasyonu desteklenir)
    if settings.virustotal_api_keys and not settings.reputation_free_only:
        threat_intel_scanners.append(VirusTotalScanner(settings=settings))

    scanners = [
        RdapScanner(),
        # Brand-in-hostname evidence is independent of the URL model and can corroborate it.
        BrandImpersonationScanner(),
    ]

    # ML Model — hızlı URL lexical sinyal üretir
    scanners.append(MLModelScanner(settings=settings))

    # HtmlScraper — yavaş ama derin DOM/form sinyali üretir
    scanners.append(
        HtmlScraperScanner(
            model_path=settings.html_model_path,
            browser_render_enabled=settings.html_browser_render_enabled,
            browser_timeout_ms=settings.html_browser_render_timeout_ms,
            browser_screenshot_enabled=settings.html_browser_screenshot_enabled,
            isolated=True,
        )
    )

    # Last resort for undecided URLs: Cloudflare's browser opens the page. It runs
    # only while the verdict is still unknown and never turns a miss into clean.
    if settings.cloudflare_url_scanner_account_id and settings.cloudflare_url_scanner_api_token:
        scanners.append(
            CloudflareUrlScanner(
                account_id=settings.cloudflare_url_scanner_account_id,
                api_token=settings.cloudflare_url_scanner_api_token,
                visibility=settings.cloudflare_url_scanner_visibility,
                allow_public=settings.cloudflare_url_scanner_allow_public,
                allow_query_urls=settings.cloudflare_url_scanner_allow_query_urls,
                timeout_seconds=settings.cloudflare_url_scanner_timeout_seconds,
                quota=LookupQuota(
                    settings.cloudflare_url_scanner_quota_path,
                    settings.cloudflare_url_scanner_daily_limit,
                    settings.cloudflare_url_scanner_monthly_limit,
                ),
            )
        )

    scan_cache = (
        ScannerResultCache(
            ttl_seconds=settings.scanner_cache_ttl_seconds,
            max_entries=settings.scanner_cache_max_entries,
        )
        if settings.scanner_cache_enabled
        else None
    )

    return ScanningPipeline(
        scanners=scanners,
        redirect_resolver=UrlResolverScanner(),
        threat_intel_scanners=threat_intel_scanners,
        scan_cache=scan_cache,
        skip_html_on_confident_clean=settings.html_skip_on_confident_clean,
        html_skip_max_prior_risk=settings.html_skip_max_prior_risk,
        fetch_worker=True,
    )


@lru_cache(maxsize=1)
def get_training_store() -> TrainingStore:
    store = TrainingStore(settings.training_db_path)
    store.init_db()
    return store
