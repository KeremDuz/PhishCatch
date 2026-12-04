"""Cloudflare URL Scanner: Cloudflare's own browser opens the page.

PhishCatch never solves CAPTCHAs or evades bot protection itself. When the
static fetch could not decide, the URL is submitted to Cloudflare's scanner,
which renders it in a real browser. Its verdict is reputation evidence, and its
rendered DOM is analysed by the same HTML rules and model. "Not malicious" from
Cloudflare is never clean evidence.

Privacy: the URL leaves the organisation. Scans are ``Unlisted`` by default
(paid Cloudflare plans). ``Public`` scans appear in Cloudflare Radar's public
list and are sent only when explicitly allowed, and URLs with a query string
(which may carry tokens or personal data) are never sent unless allowed.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlsplit, urlunsplit

import requests

from app.models.schemas import StageResult
from app.services.base_scanner import BaseScanner
from app.services.page_fetch import PageArtifact
from app.services.web_risk_scanner import LookupQuota

API_ROOT = "https://api.cloudflare.com/client/v4/accounts"
MAX_JSON_BYTES = 4 * 1024**2
MAX_DOM_BYTES = 1024 * 1024
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_ACCOUNT = re.compile(r"[0-9a-f]{32}")


@dataclass(frozen=True)
class RenderedScan:
    stage: StageResult
    page: PageArtifact | None = None


class CloudflareUrlScanner(BaseScanner):
    def __init__(
        self,
        account_id: str | None,
        api_token: str | None,
        visibility: str = "Unlisted",
        allow_public: bool = False,
        allow_query_urls: bool = False,
        timeout_seconds: int = 60,
        poll_seconds: float = 6.0,
        quota: LookupQuota | None = None,
        session: requests.Session | None = None,
    ) -> None:
        super().__init__(name="CloudflareUrlScanner")
        self.account_id = account_id or ""
        self._api_token = api_token or ""
        self.visibility = visibility if visibility in {"Unlisted", "Public"} else "Unlisted"
        self.allow_public = allow_public
        self.allow_query_urls = allow_query_urls
        self.timeout_seconds = max(10, min(timeout_seconds, 120))
        self.poll_seconds = max(0.0, poll_seconds)
        self.quota = quota
        self._session = session

    def scan(self, url: str) -> StageResult:
        return self.scan_rendered(url).stage

    def _unavailable(self, reason: str, **details: object) -> RenderedScan:
        return RenderedScan(
            StageResult(
                scanner=self.name,
                verdict="unknown",
                status="unavailable",
                risk_score=0.0,
                reason=reason,
                details=details,
            )
        )

    def _failed(self, reason: str, error: str, **details: object) -> RenderedScan:
        return RenderedScan(
            StageResult(
                scanner=self.name,
                verdict="unknown",
                status="failed",
                risk_score=0.0,
                reason=reason,
                details={"error": error, **details},
            )
        )

    def submission_url(self, url: str) -> str | None:
        parts = urlsplit(url)
        if (
            parts.scheme not in {"http", "https"}
            or not parts.hostname
            or parts.username
            or parts.password
        ):
            return None
        if parts.query and not self.allow_query_urls:
            return None
        return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))

    def scan_rendered(self, url: str) -> RenderedScan:
        if not _ACCOUNT.fullmatch(self.account_id) or not self._api_token:
            return self._unavailable("Cloudflare URL Scanner not configured")
        if self.visibility == "Public" and not self.allow_public:
            return self._unavailable(
                "Public Cloudflare scans are disabled; they would publish the URL",
                privacy="public_visibility_not_allowed",
            )
        target = self.submission_url(url)
        if target is None:
            return self._unavailable(
                "URL not sent to Cloudflare: query strings may carry personal data",
                privacy="query_url_not_allowed",
            )
        if self.quota is not None and not self.quota.reserve():
            return self._unavailable("Cloudflare URL Scanner quota exhausted", quota="exhausted")

        session = self._session or requests.Session()
        session.trust_env = False
        headers = {"Authorization": f"Bearer {self._api_token}"}
        base = f"{API_ROOT}/{self.account_id}/urlscanner/v2"
        deadline = time.monotonic() + self.timeout_seconds
        try:
            response = session.post(
                f"{base}/scan",
                json={"url": target, "visibility": self.visibility},
                headers=headers,
                timeout=(3, 10),
                allow_redirects=False,
            )
            if response.status_code == 429:
                return self._failed("Cloudflare URL Scanner rate limit", "rate_limited", status_code=429)
            if response.status_code not in {200, 201}:
                return self._failed(
                    "Cloudflare URL Scanner rejected the submission",
                    "provider_http_error",
                    status_code=response.status_code,
                )
            scan_id = str(self._json(response).get("uuid") or "").lower()
            if not _UUID.fullmatch(scan_id):
                return self._failed("Cloudflare URL Scanner returned no scan id", "unexpected_response")

            report: dict[str, object] | None = None
            while time.monotonic() < deadline:
                time.sleep(self.poll_seconds)
                result = session.get(
                    f"{base}/result/{scan_id}", headers=headers, timeout=(3, 10), allow_redirects=False
                )
                if result.status_code == 404:
                    continue  # still in progress
                if result.status_code != 200:
                    return self._failed(
                        "Cloudflare URL Scanner result unavailable",
                        "provider_http_error",
                        status_code=result.status_code,
                    )
                report = self._json(result)
                break
            if report is None:
                return self._failed("Cloudflare URL Scanner timed out", "timeout", scan_id=scan_id)
            return self._interpret(report, scan_id, target, session, headers, base)
        except (requests.RequestException, ValueError, TypeError):
            return self._failed("Cloudflare URL Scanner request failed", "provider_request_failed")
        finally:
            if self._session is None:
                session.close()

    @staticmethod
    def _json(response: requests.Response) -> dict[str, object]:
        if len(response.content) > MAX_JSON_BYTES:
            raise ValueError("provider_response_limit")
        value = response.json()
        if not isinstance(value, dict):
            raise TypeError("unexpected_response")
        return value

    def _interpret(
        self,
        report: dict[str, object],
        scan_id: str,
        target: str,
        session: requests.Session,
        headers: dict[str, str],
        base: str,
    ) -> RenderedScan:
        task = report.get("task") if isinstance(report.get("task"), dict) else {}
        page = report.get("page") if isinstance(report.get("page"), dict) else {}
        verdicts = report.get("verdicts") if isinstance(report.get("verdicts"), dict) else {}
        overall = verdicts.get("overall") if isinstance(verdicts.get("overall"), dict) else {}
        meta = report.get("meta") if isinstance(report.get("meta"), dict) else {}
        processors = meta.get("processors") if isinstance(meta.get("processors"), dict) else {}
        phishing = processors.get("phishing")
        phishing_kinds = (
            [str(item)[:64] for item in phishing.get("data", [])][:5]
            if isinstance(phishing, dict) and isinstance(phishing.get("data"), list)
            else []
        )
        final_url = page.get("url") if isinstance(page.get("url"), str) else target
        malicious = overall.get("malicious") is True
        details: dict[str, object] = {
            "scan_id": scan_id,
            "visibility": self.visibility,
            "final_url": final_url[:2048],
            "provider_malicious": malicious,
            "phishing_kinds": phishing_kinds,
            "categories": [
                str(item.get("name"))[:64]
                for item in (overall.get("categories") or [])
                if isinstance(item, dict) and item.get("name")
            ][:5]
            if isinstance(overall.get("categories"), list)
            else [],
        }
        if task.get("success") is False:
            return self._failed("Cloudflare could not load the page", "page_not_loaded", **details)
        if malicious:
            return RenderedScan(
                StageResult(
                    scanner=self.name,
                    verdict="malicious",
                    status="completed",
                    risk_score=0.95,
                    reason="Cloudflare URL Scanner marked the page malicious",
                    details=details,
                )
            )

        artifact: PageArtifact | None = None
        dom = session.get(f"{base}/dom/{scan_id}", headers=headers, timeout=(3, 10), allow_redirects=False)
        if dom.status_code == 200 and 0 < len(dom.content) <= MAX_DOM_BYTES and final_url.startswith(("http://", "https://")):
            artifact = PageArtifact(
                original_url=target,
                final_url=final_url[:2048],
                status_code=200,
                content_type="text/html",
                body=dom.content,
                redirect_chain=(),
                fetched_at=datetime.now(UTC).isoformat(),
            )
        details["rendered_dom_available"] = artifact is not None
        # A miss is no proof: Cloudflare's crawler can be cloaked like ours.
        return RenderedScan(
            StageResult(
                scanner=self.name,
                verdict="unknown",
                status="completed",
                risk_score=0.0,
                reason="Cloudflare URL Scanner found no malicious verdict (not clean evidence)",
                details=details,
            ),
            artifact,
        )
