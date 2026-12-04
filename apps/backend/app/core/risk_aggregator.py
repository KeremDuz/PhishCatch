from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from app.models.schemas import StageResult

FinalVerdict = Literal["malicious", "clean", "unknown"]


@dataclass(frozen=True)
class RiskEvidence:
    scanner: str
    score: float
    reason: str

    def as_dict(self) -> dict[str, object]:
        return {
            "scanner": self.scanner,
            "score": round(self.score, 4),
            "reason": self.reason,
        }


@dataclass(frozen=True)
class RiskDecision:
    final_verdict: FinalVerdict
    risk_score: float
    confidence: float | None
    malicious_probability: float | None
    clean_probability: float | None
    summary: str
    signals: dict[str, object] = field(default_factory=dict)


class RiskAggregator:
    """Combines scanner evidence into the public phishing/clean/unknown verdict."""

    MALICIOUS_THRESHOLD = 0.6
    UNKNOWN_THRESHOLD = 0.35
    HTML_SIGNAL_THRESHOLD = 0.3
    POLICY_VERSION = "phishcatch-risk-v7"
    # Lexical URL models see only the address string. Long legitimate share IDs
    # (cloud drives, forms) and short lookalike domains fool them in opposite
    # directions, so they may raise an alert but not decide phishing alone.
    URL_MODEL_SCANNERS = frozenset({"MLModelScanner", "RedirectUrlModel"})
    UNCORROBORATED_RISK_CAP = 0.59
    STRONG_URL_PROBABILITY = 0.9
    THREAT_INTEL_SCANNERS = {
        "LocalPhishingFeed",
        "URLhausScanner",
        "GoogleSafeBrowsing",
        "GoogleWebRisk",
        "VirusTotalScanner",
        "CloudflareUrlScanner",
    }
    # The static fetch and a third-party browser render of the same page.
    HTML_SCANNERS = frozenset({"HtmlScraper", "RenderedHtml"})
    # A deceptive host and the page it serves claim the same brand.
    BRAND_IDENTITY_CLAIM_SCORE = 0.8
    # Cloudflare's security resolver filtered the host. Corroborates other
    # evidence; alone it stays below the malicious threshold.
    DNS_FILTER_SCORE = 0.45

    def aggregate(self, stages: list[StageResult]) -> RiskDecision:
        positive: list[RiskEvidence] = []
        negative: list[RiskEvidence] = []

        for stage in stages:
            stage_positive, stage_negative = self._score_stage(stage)
            if stage_positive:
                positive.append(stage_positive)
            if stage_negative:
                negative.append(stage_negative)
        # Two views of one page are not independent votes: keep the stronger.
        html_positive = [item for item in positive if item.scanner in self.HTML_SCANNERS]
        if len(html_positive) > 1:
            strongest = max(html_positive, key=lambda item: item.score)
            positive = [
                item for item in positive
                if item.scanner not in self.HTML_SCANNERS or item is strongest
            ]
        claimed = self._brand_identity_claim(stages)
        if claimed:
            positive.append(
                RiskEvidence(
                    "BrandIdentityClaim",
                    self.BRAND_IDENTITY_CLAIM_SCORE,
                    f"A deceptive host serves a page claiming the same brand: {', '.join(claimed)}",
                )
            )

        positive_risk = self._noisy_or(evidence.score for evidence in positive)
        negative_offset = self._negative_offset(positive, negative)
        risk_score = self._clamp(positive_risk - negative_offset)
        url_model_uncorroborated = (
            risk_score >= self.MALICIOUS_THRESHOLD
            and bool(positive)
            and all(evidence.scanner in self.URL_MODEL_SCANNERS for evidence in positive)
        )
        # A weak page observation that carries no score of its own can still confirm
        # a strong URL-model alert: the fetched page claims a brand that does not
        # own the host. It decides nothing alone.
        url_model_corroborated_by = (
            self._weak_page_corroboration(stages) if url_model_uncorroborated else []
        )
        if url_model_corroborated_by and max(
            (
                stage.malicious_probability or 0.0
                for stage in stages
                if stage.scanner in self.URL_MODEL_SCANNERS and stage.status == "completed"
            ),
            default=0.0,
        ) >= self.STRONG_URL_PROBABILITY:
            url_model_uncorroborated = False
        else:
            url_model_corroborated_by = []
        # The same rule for the HTML model: a model score with no DOM rule evidence
        # (an ordinary login form looks like a phishing kit to it) cannot decide alone.
        html_model_only = {
            stage.scanner
            for stage in stages
            if stage.scanner in self.HTML_SCANNERS
            and float(stage.details.get("rule_threat_score") or 0.0) < self.HTML_SIGNAL_THRESHOLD
            and not (stage.details.get("rule_context") or {}).get("strong_signal")
        }
        html_model_uncorroborated = (
            risk_score >= self.MALICIOUS_THRESHOLD
            and bool(positive)
            and bool(html_model_only)
            and all(evidence.scanner in html_model_only for evidence in positive)
        )
        if url_model_uncorroborated or html_model_uncorroborated:
            # Keep the alert visible as "unknown"; never turn it into "clean".
            risk_score = min(risk_score, self.UNCORROBORATED_RISK_CAP)

        unresolved_alerts = [
            stage.scanner
            for stage in stages
            if stage.status == "completed"
            and (
                stage.verdict == "malicious"
                or stage.details.get("requires_review") is True
            )
        ]
        if risk_score >= self.MALICIOUS_THRESHOLD:
            final_verdict: FinalVerdict = "malicious"
        elif (
            positive
            and risk_score >= self.UNKNOWN_THRESHOLD
            or unresolved_alerts
            or not stages
            or any(stage.status != "completed" for stage in stages)
            or all(
                stage.verdict == "unknown" or stage.scanner == "UrlResolver"
                for stage in stages
            )
        ):
            final_verdict = "unknown"
        else:
            final_verdict = "clean"
        # The combined rule score has no calibrated probability or confidence.
        # Preserve real URL-model probabilities separately from the final verdict.
        probability_stage = next(
            (
                stage
                for stage in stages
                if stage.scanner == "MLModelScanner"
                and stage.status == "completed"
                and stage.malicious_probability is not None
                and stage.clean_probability is not None
            ),
            None,
        )

        strongest_positive = max(positive, key=lambda item: item.score, default=None)
        strongest_negative = max(negative, key=lambda item: item.score, default=None)
        summary = self._summary(
            final_verdict, risk_score, strongest_positive, strongest_negative
        )

        return RiskDecision(
            final_verdict=final_verdict,
            risk_score=round(risk_score, 4),
            confidence=None,
            malicious_probability=probability_stage.malicious_probability
            if probability_stage
            else None,
            clean_probability=probability_stage.clean_probability
            if probability_stage
            else None,
            summary=summary,
            signals={
                "policy_version": self.POLICY_VERSION,
                "unresolved_local_alerts": unresolved_alerts,
                "url_model_uncorroborated": url_model_uncorroborated,
                "html_model_uncorroborated": html_model_uncorroborated,
                "url_model_corroborated_by": url_model_corroborated_by,
                "malicious_threshold": self.MALICIOUS_THRESHOLD,
                "unknown_threshold": self.UNKNOWN_THRESHOLD,
                "probability_source": probability_stage.scanner
                if probability_stage
                else None,
                "positive": [
                    evidence.as_dict()
                    for evidence in sorted(
                        positive, key=lambda item: item.score, reverse=True
                    )
                ],
                "negative": [
                    evidence.as_dict()
                    for evidence in sorted(
                        negative, key=lambda item: item.score, reverse=True
                    )
                ],
            },
        )

    @staticmethod
    def _brand_identity_claim(stages: list[StageResult]) -> list[str]:
        """Brands that both a deceptive hostname and its page title claim.

        roblox.ly serving "username - Roblox" is an impersonation even when the
        URL model sees a short, ordinary-looking address. A fan site on its own
        domain (robloxguides.com) does not count: its host is not deceptive.
        """
        brand_stage = next(
            (
                s for s in stages
                if s.scanner == "BrandImpersonation"
                and s.status == "completed"
                and s.details.get("deceptive_host") is True
            ),
            None,
        )
        if brand_stage is None:
            return []
        host_brands = set(brand_stage.details.get("brands") or [])
        page_brands = {
            brand
            for s in stages
            if s.scanner in {"HtmlScraper", "RenderedHtml"} and s.status == "completed"
            for brand in (s.details.get("title_brand_claims") or [])
        }
        return sorted(host_brands & page_brands)

    @staticmethod
    def _weak_page_corroboration(stages: list[StageResult]) -> list[str]:
        pages = [
            s for s in stages
            if s.scanner in {"HtmlScraper", "RenderedHtml"} and s.status == "completed"
        ]
        if not pages:
            return []
        reasons = []
        if any(page.details.get("title_brand_claims") for page in pages):
            reasons.append("title_brand_claim")
        # The host is up but its provider suspended it (abuse or billing).
        if any(
            (page.details.get("provider_block") or {}).get("kind") == "hosting_suspended"
            for page in pages
        ):
            reasons.append("provider_suspended")
        # A login or payment form alone is not used: ordinary sites have them too
        # (a legitimate community login page with a 0.96 URL score was flagged).
        return reasons

    def _score_stage(
        self, stage: StageResult
    ) -> tuple[RiskEvidence | None, RiskEvidence | None]:
        reason = stage.reason or f"{stage.scanner} returned {stage.verdict}"
        if stage.status != "completed":
            return None, None

        if stage.scanner == "CloudflareDnsSecurity":
            if stage.details.get("requires_review") is True:
                return RiskEvidence(stage.scanner, self.DNS_FILTER_SCORE, reason), None
            return None, None

        if stage.scanner in self.THREAT_INTEL_SCANNERS and stage.verdict == "malicious":
            score = self._clamp(
                stage.risk_score or stage.confidence or 0.95, minimum=0.75
            )
            return RiskEvidence(stage.scanner, score, reason), None

        if stage.scanner == "UrlResolver":
            return self._score_url_resolver(stage, reason)

        if stage.scanner == "WhoisScanner":
            return self._score_whois(stage, reason)

        if stage.scanner in {"MLModelScanner", "RedirectUrlModel"}:
            return self._score_ml(stage, reason)

        if stage.scanner in self.HTML_SCANNERS:
            return self._score_html(stage, reason)

        if stage.verdict == "malicious":
            score = stage.risk_score or stage.confidence or 0.7
            return RiskEvidence(
                stage.scanner, self._clamp(score, minimum=0.6), reason
            ), None

        if stage.risk_score is not None and stage.risk_score > 0:
            return RiskEvidence(
                stage.scanner, self._clamp(stage.risk_score), reason
            ), None

        if stage.verdict == "clean":
            return None, RiskEvidence(stage.scanner, 0.03, reason)

        return None, None

    def _score_url_resolver(
        self, stage: StageResult, reason: str
    ) -> tuple[RiskEvidence | None, RiskEvidence | None]:
        safety = stage.details.get("safety") or {}
        if safety:
            # Fetch restrictions are missing evidence, not phishing evidence.
            return None, None

        redirect_chain = stage.details.get("redirect_chain") or []
        if len(redirect_chain) >= 4:
            return RiskEvidence(stage.scanner, 0.2, "Long redirect chain"), None

        if stage.risk_score is not None and stage.risk_score > 0:
            return RiskEvidence(
                stage.scanner, self._clamp(stage.risk_score), reason
            ), None

        return None, None

    def _score_whois(
        self, stage: StageResult, reason: str
    ) -> tuple[RiskEvidence | None, RiskEvidence | None]:
        signal = stage.details.get("signal")
        if signal == "direct_ip":
            return RiskEvidence(stage.scanner, 0.55, reason), None
        if signal == "new_domain":
            return RiskEvidence(
                stage.scanner, self._clamp(stage.risk_score or 0.45), reason
            ), None
        # Registration age is context, not evidence that current content is safe.
        return None, None

    def _score_ml(
        self, stage: StageResult, reason: str
    ) -> tuple[RiskEvidence | None, RiskEvidence | None]:
        probability = stage.malicious_probability
        if probability is None:
            return None, None

        if probability >= 0.5:
            if probability >= 0.95:
                score = min(0.92, 0.85 + ((probability - 0.95) * 1.4))
            elif probability >= 0.9:
                score = min(0.84, 0.78 + ((probability - 0.9) * 1.2))
            elif probability >= 0.85:
                score = min(0.78, 0.72 + ((probability - 0.85) * 1.2))
            elif probability >= 0.8:
                score = 0.62 + ((probability - 0.8) * 2.0)
            else:
                score = 0.25 + ((probability - 0.5) * 0.8)
            return RiskEvidence(stage.scanner, score, reason), None

        clean_strength = min(0.35, (0.5 - probability) * 0.8)
        if clean_strength <= 0:
            return None, None
        return None, RiskEvidence(stage.scanner, clean_strength, reason)

    def _score_html(
        self, stage: StageResult, reason: str
    ) -> tuple[RiskEvidence | None, RiskEvidence | None]:
        threat_score = stage.risk_score
        if threat_score is None:
            threat_score = stage.details.get("threat_score")
        if threat_score is None:
            return None, None

        threat_score = float(threat_score)
        context = stage.details.get("rule_context") or {}
        if context.get("strong_signal") is True and threat_score >= 0.8:
            return RiskEvidence(
                stage.scanner,
                max(0.75, self._html_evidence_score(threat_score)),
                reason,
            ), None
        if threat_score >= self.HTML_SIGNAL_THRESHOLD:
            return RiskEvidence(
                stage.scanner, self._html_evidence_score(threat_score), reason
            ), None

        return None, RiskEvidence(stage.scanner, 0.1, reason)

    def _negative_offset(
        self, positive: list[RiskEvidence], negative: list[RiskEvidence]
    ) -> float:
        raw_offset = min(0.45, sum(evidence.score for evidence in negative))
        if raw_offset <= 0:
            return 0.0

        has_threat_intel_hit = any(
            evidence.scanner in self.THREAT_INTEL_SCANNERS and evidence.score >= 0.75
            for evidence in positive
        )
        if has_threat_intel_hit:
            return 0.0

        has_strong_local_hit = any(
            evidence.scanner in {"HtmlScraper", "MLModelScanner", "URLHeuristicScanner"}
            and evidence.score >= 0.6
            for evidence in positive
        )
        if has_strong_local_hit:
            return min(0.05, raw_offset)

        has_moderate_non_html_hit = any(
            evidence.scanner not in {"UrlResolver", "HtmlScraper"}
            and evidence.score >= 0.4
            for evidence in positive
        )
        if has_moderate_non_html_hit:
            return min(0.04, raw_offset)

        has_multiple_local_hits = (
            len(
                [evidence for evidence in positive if evidence.scanner != "UrlResolver"]
            )
            >= 2
            and max((evidence.score for evidence in positive), default=0.0) >= 0.35
        )
        if has_multiple_local_hits:
            return min(0.04, raw_offset)

        return raw_offset

    @staticmethod
    def _noisy_or(scores) -> float:
        safe_product = 1.0
        for score in scores:
            safe_product *= 1 - RiskAggregator._clamp(float(score))
        return 1 - safe_product

    @classmethod
    def _html_evidence_score(cls, raw_score: float) -> float:
        raw_score = cls._clamp(raw_score)
        if raw_score < cls.HTML_SIGNAL_THRESHOLD:
            return 0.0
        if raw_score < 0.6:
            return 0.14 + (((raw_score - cls.HTML_SIGNAL_THRESHOLD) / 0.3) * 0.16)
        if raw_score < 0.85:
            return 0.36 + (((raw_score - 0.6) / 0.25) * 0.14)
        return min(0.75, 0.5 + (((raw_score - 0.85) / 0.15) * 0.25))

    @staticmethod
    def _clamp(value: float, minimum: float = 0.0, maximum: float = 1.0) -> float:
        return max(minimum, min(maximum, value))

    @staticmethod
    def _summary(
        final_verdict: FinalVerdict,
        risk_score: float,
        strongest_positive: RiskEvidence | None,
        strongest_negative: RiskEvidence | None,
    ) -> str:
        if final_verdict == "malicious":
            if strongest_positive:
                return f"Phishing risk is high: {strongest_positive.reason}"
            return "Phishing risk is high based on combined scanner signals."

        if final_verdict == "unknown":
            if strongest_positive:
                return f"Suspicious phishing signals found: {strongest_positive.reason}"
            return "Analysis is incomplete or inconclusive; a clean result could not be established."

        if strongest_negative and risk_score < 0.25:
            return f"No strong phishing signal found: {strongest_negative.reason}"
        return "No strong phishing signal found; internal signals stayed below the phishing threshold."
