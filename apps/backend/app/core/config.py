import os
from pathlib import Path

from dotenv import load_dotenv
from pydantic import BaseModel, Field, SecretStr, model_validator

BACKEND_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(BACKEND_ROOT / ".env")

DEFAULT_CORS_ALLOWED_ORIGINS = (
    "http://localhost:3000,"
    "http://localhost:5173,"
    "http://localhost:8000,"
    "http://localhost:8080,"
    "http://127.0.0.1:3000,"
    "http://127.0.0.1:5173,"
    "http://127.0.0.1:8000,"
    "http://127.0.0.1:8080"
)


def _csv_env(name: str, default: str = "") -> list[str]:
    return [value.strip() for value in os.getenv(name, default).split(",") if value.strip()]


def _dedupe_non_empty(values: list[str | None]) -> list[str]:
    deduped: list[str] = []
    seen: set[str] = set()
    for value in values:
        clean_value = (value or "").strip()
        if clean_value and clean_value not in seen:
            deduped.append(clean_value)
            seen.add(clean_value)
    return deduped


def _virustotal_api_keys_env() -> list[str]:
    numbered_key_names = [
        name
        for name in os.environ
        if name.startswith("VIRUSTOTAL_API_KEY")
        and name.removeprefix("VIRUSTOTAL_API_KEY").isdigit()
    ]
    numbered_keys = [
        os.environ[name]
        for name in sorted(
            numbered_key_names,
            key=lambda value: int(value.removeprefix("VIRUSTOTAL_API_KEY")),
        )
    ]
    return _dedupe_non_empty(
        [
            os.getenv("VIRUSTOTAL_API_KEY"),
            *_csv_env("VIRUSTOTAL_API_KEYS"),
            *numbered_keys,
        ]
    )


def _bool_env(name: str, default: str = "0") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


class Settings(BaseModel):
    app_name: str = "PhishCatch Backend"
    app_version: str = "1.0.0"
    allsafe_integration_key: SecretStr | None = Field(
        default_factory=lambda: SecretStr(os.environ["ALLSAFE_INTEGRATION_KEY"])
        if os.getenv("ALLSAFE_INTEGRATION_KEY", "").strip() else None
    )
    cors_allowed_origins: list[str] = Field(
        default_factory=lambda: _csv_env("CORS_ALLOWED_ORIGINS", DEFAULT_CORS_ALLOWED_ORIGINS)
    )

    virustotal_api_key: str | None = Field(default_factory=lambda: os.getenv("VIRUSTOTAL_API_KEY") or None)
    virustotal_api_keys: list[str] = Field(default_factory=_virustotal_api_keys_env)
    virustotal_timeout_seconds: int = int(os.getenv("VIRUSTOTAL_TIMEOUT_SECONDS", "10"))

    google_safe_browsing_api_key: str | None = Field(default_factory=lambda: os.getenv("GOOGLE_SAFE_BROWSING_API_KEY"))
    google_web_risk_api_key: str | None = Field(default_factory=lambda: os.getenv("GOOGLE_WEB_RISK_API_KEY"), repr=False)
    google_web_risk_allow_url_sharing: bool = Field(default_factory=lambda: _bool_env("GOOGLE_WEB_RISK_ALLOW_URL_SHARING"))
    google_web_risk_allow_query_urls: bool = Field(default_factory=lambda: _bool_env("GOOGLE_WEB_RISK_ALLOW_QUERY_URLS"))
    google_web_risk_daily_limit: int = Field(default_factory=lambda: int(os.getenv("GOOGLE_WEB_RISK_DAILY_LIMIT", "1000")), ge=0, le=100000)
    google_web_risk_monthly_limit: int = Field(default_factory=lambda: int(os.getenv("GOOGLE_WEB_RISK_MONTHLY_LIMIT", "20000")), ge=0, le=100000)
    google_web_risk_quota_path: str = Field(default_factory=lambda: os.getenv("GOOGLE_WEB_RISK_QUOTA_PATH", str(BACKEND_ROOT / "data" / "web-risk-usage.sqlite3")))
    reputation_free_only: bool = Field(default_factory=lambda: _bool_env("REPUTATION_FREE_ONLY", "1"))
    cloudflare_dns_security_enabled: bool = Field(default_factory=lambda: _bool_env("CLOUDFLARE_DNS_SECURITY_ENABLED", "0"))
    # Cloudflare URL Scanner renders undecided pages in Cloudflare's browser. The URL leaves
    # the organisation: Unlisted by default; Public and query-string URLs need explicit opt-in.
    cloudflare_url_scanner_account_id: str | None = Field(default_factory=lambda: os.getenv("CLOUDFLARE_URL_SCANNER_ACCOUNT_ID") or None)
    cloudflare_url_scanner_api_token: str | None = Field(default_factory=lambda: os.getenv("CLOUDFLARE_URL_SCANNER_API_TOKEN") or None, repr=False)
    cloudflare_url_scanner_visibility: str = Field(default_factory=lambda: os.getenv("CLOUDFLARE_URL_SCANNER_VISIBILITY", "Unlisted"))
    cloudflare_url_scanner_allow_public: bool = Field(default_factory=lambda: _bool_env("CLOUDFLARE_URL_SCANNER_ALLOW_PUBLIC"))
    cloudflare_url_scanner_allow_query_urls: bool = Field(default_factory=lambda: _bool_env("CLOUDFLARE_URL_SCANNER_ALLOW_QUERY_URLS"))
    cloudflare_url_scanner_timeout_seconds: int = Field(default_factory=lambda: int(os.getenv("CLOUDFLARE_URL_SCANNER_TIMEOUT_SECONDS", "60")), ge=10, le=120)
    cloudflare_url_scanner_daily_limit: int = Field(default_factory=lambda: int(os.getenv("CLOUDFLARE_URL_SCANNER_DAILY_LIMIT", "15")), ge=0, le=100000)
    cloudflare_url_scanner_monthly_limit: int = Field(default_factory=lambda: int(os.getenv("CLOUDFLARE_URL_SCANNER_MONTHLY_LIMIT", "450")), ge=0, le=100000)
    cloudflare_url_scanner_quota_path: str = Field(default_factory=lambda: os.getenv("CLOUDFLARE_URL_SCANNER_QUOTA_PATH", str(BACKEND_ROOT / "data" / "cloudflare-url-scanner-usage.sqlite3")))

    ml_model_path: str = os.getenv("ML_MODEL_PATH", "phishcatch_url_model.pkl")
    ml_scaler_path: str | None = Field(default_factory=lambda: os.getenv("ML_SCALER_PATH") or None)
    ml_malicious_threshold: float = float(os.getenv("ML_MALICIOUS_THRESHOLD", "0.5"))
    ml_confident_malicious_threshold: float = float(os.getenv("ML_CONFIDENT_MALICIOUS_THRESHOLD", "0.95"))
    ml_confident_clean_threshold: float = float(os.getenv("ML_CONFIDENT_CLEAN_THRESHOLD", "0.15"))

    html_model_path: str | None = Field(default_factory=lambda: os.getenv("HTML_MODEL_PATH", "phishcatch_html_model.pkl"))
    html_browser_render_enabled: bool = Field(default_factory=lambda: _bool_env("HTML_BROWSER_RENDER_ENABLED", "0"))
    html_browser_render_timeout_ms: int = int(os.getenv("HTML_BROWSER_RENDER_TIMEOUT_MS", "7000"))
    html_browser_screenshot_enabled: bool = Field(default_factory=lambda: _bool_env("HTML_BROWSER_SCREENSHOT_ENABLED", "0"))
    html_skip_on_confident_clean: bool = Field(default_factory=lambda: _bool_env("HTML_SKIP_ON_CONFIDENT_CLEAN", "1"))
    html_skip_max_prior_risk: float = float(os.getenv("HTML_SKIP_MAX_PRIOR_RISK", "0.08"))

    scanner_cache_enabled: bool = Field(default_factory=lambda: _bool_env("SCANNER_CACHE_ENABLED", "1"))
    scanner_cache_ttl_seconds: int = int(os.getenv("SCANNER_CACHE_TTL_SECONDS", "900"))
    scanner_cache_max_entries: int = int(os.getenv("SCANNER_CACHE_MAX_ENTRIES", "2048"))

    urlhaus_auth_key: str | None = Field(default_factory=lambda: os.getenv("URLHAUS_AUTH_KEY"))
    phishing_feed_path: str = Field(default_factory=lambda: os.getenv("PHISHING_FEED_PATH", str(BACKEND_ROOT / "data" / "phishing-feed.json")))
    phishing_feed_max_age_hours: int = Field(default_factory=lambda: int(os.getenv("PHISHING_FEED_MAX_AGE_HOURS", "26")))
    # Turkish national warning list (T.C. Siber Güvenlik Başkanlığı / USOM); off until a snapshot path is set.
    sgb_feed_path: str | None = Field(default_factory=lambda: os.getenv("SGB_FEED_PATH") or None)

    training_db_path: str = os.getenv(
        "TRAINING_DB_PATH",
        str(BACKEND_ROOT / "data" / "phishcatch_training.sqlite3"),
    )
    training_admin_token: str | None = Field(default_factory=lambda: os.getenv("TRAINING_ADMIN_TOKEN") or None)
    training_admin_username: str | None = Field(default_factory=lambda: os.getenv("TRAINING_ADMIN_USERNAME") or None)
    training_admin_password: str | None = Field(default_factory=lambda: os.getenv("TRAINING_ADMIN_PASSWORD") or None)
    training_admin_session_ttl_seconds: int = int(os.getenv("TRAINING_ADMIN_SESSION_TTL_SECONDS", "28800"))

    @model_validator(mode="after")
    def normalize_virustotal_api_keys(self) -> "Settings":
        self.virustotal_api_keys = _dedupe_non_empty(
            [
                self.virustotal_api_key,
                *self.virustotal_api_keys,
            ]
        )
        self.virustotal_api_key = self.virustotal_api_keys[0] if self.virustotal_api_keys else None
        return self


settings = Settings()
