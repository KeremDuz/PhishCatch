"""Decision policy v3: a lexical URL model may alert, but not decide phishing alone.

These are rule tests with fixed stage results, not trained-model accuracy tests.
"""

from __future__ import annotations

from app.core.risk_aggregator import RiskAggregator
from app.models.schemas import StageResult


def url_model(probability: float, scanner: str = "MLModelScanner") -> StageResult:
    return StageResult(
        scanner=scanner,
        verdict="malicious" if probability >= 0.95 else "unknown",
        status="completed",
        risk_score=probability,
        malicious_probability=probability,
        clean_probability=round(1 - probability, 4),
    )


def html(threat_score: float) -> StageResult:
    return StageResult(
        scanner="HtmlScraper",
        verdict="clean" if threat_score < 0.3 else "unknown",
        status="completed",
        risk_score=threat_score,
        details={},
    )


def feed(verdict: str = "clean") -> StageResult:
    return StageResult(scanner="LocalPhishingFeed", verdict=verdict, status="completed")


def new_domain() -> StageResult:
    return StageResult(
        scanner="RdapScanner",
        verdict="unknown",
        status="completed",
        risk_score=0.15,
        details={"signal": "new_domain", "optional_context": True},
    )


def decide(stages: list[StageResult]):
    return RiskAggregator().aggregate(stages)


def test_high_url_probability_with_clean_page_is_unknown_not_malicious():
    # Observed offline: a legitimate cloud-drive share link scored 0.996.
    result = decide([feed(), url_model(0.996), html(0.05)])
    assert result.final_verdict == "unknown"
    assert result.risk_score < RiskAggregator.MALICIOUS_THRESHOLD
    assert result.signals["url_model_uncorroborated"] is True
    assert result.malicious_probability == 0.996


def test_uncorroborated_url_alert_is_never_reported_clean():
    result = decide([feed(), url_model(0.85), html(0.02)])
    assert result.final_verdict == "unknown"
    assert result.signals["url_model_uncorroborated"] is True


def test_original_and_redirect_url_models_do_not_corroborate_each_other():
    result = decide(
        [feed(), url_model(0.97), url_model(0.97, scanner="RedirectUrlModel"), html(0.0)]
    )
    assert result.final_verdict == "unknown"
    assert result.signals["url_model_uncorroborated"] is True


def test_page_evidence_corroborates_url_alert():
    result = decide([feed(), url_model(0.9), html(0.5)])
    assert result.final_verdict == "malicious"
    assert result.signals["url_model_uncorroborated"] is False


def test_recent_registration_corroborates_url_alert():
    result = decide([feed(), new_domain(), url_model(0.9), html(0.02)])
    assert result.final_verdict == "malicious"
    assert result.signals["url_model_uncorroborated"] is False


def test_local_feed_match_alone_still_decides_phishing():
    result = decide([feed("malicious")])
    assert result.final_verdict == "malicious"
    assert result.signals["url_model_uncorroborated"] is False


def test_low_url_probability_with_clean_page_stays_clean():
    result = decide([feed(), url_model(0.05), html(0.02)])
    assert result.final_verdict == "clean"
    assert result.signals["url_model_uncorroborated"] is False


def _html(model_score: float, rule_score: float = 0.0, strong: bool = False) -> StageResult:
    threat = 1 - (1 - rule_score) * (1 - model_score)
    return StageResult(
        scanner="HtmlScraper",
        verdict="unknown",
        risk_score=threat,
        details={"rule_threat_score": rule_score, "rule_context": {"strong_signal": strong}},
    )


def test_html_model_alone_on_ordinary_login_page_is_unknown_not_malicious() -> None:
    url = StageResult(scanner="MLModelScanner", verdict="clean", risk_score=0.03, malicious_probability=0.03)
    decision = RiskAggregator().aggregate([url, _html(0.968)])
    assert decision.final_verdict == "unknown"
    assert decision.signals["html_model_uncorroborated"] is True


def test_html_model_with_dom_rule_evidence_can_be_malicious() -> None:
    decision = RiskAggregator().aggregate([_html(0.9, rule_score=0.6, strong=True)])
    assert decision.final_verdict == "malicious"


def test_url_and_html_models_agreeing_corroborate_each_other() -> None:
    url = StageResult(scanner="MLModelScanner", verdict="unknown", risk_score=0.9, malicious_probability=0.9)
    decision = RiskAggregator().aggregate([url, _html(0.95)])
    assert decision.final_verdict == "malicious"


def _page(claims: list[str] | None = None, sensitive: list[str] | None = None) -> StageResult:
    return StageResult(
        scanner="HtmlScraper",
        verdict="unknown",
        risk_score=0.0,
        details={
            "rule_threat_score": 0.0,
            "rule_context": {"strong_signal": False, "sensitive_families": sensitive or []},
            "title_brand_claims": claims or [],
        },
    )


def _url(probability: float) -> StageResult:
    return StageResult(
        scanner="MLModelScanner", verdict="unknown", risk_score=probability, malicious_probability=probability
    )


def test_strong_url_alert_with_title_brand_on_unrelated_host_is_malicious() -> None:
    decision = RiskAggregator().aggregate([_url(0.99), _page(claims=["instagram"])])
    assert decision.final_verdict == "malicious"
    assert decision.signals["url_model_corroborated_by"] == ["title_brand_claim"]


def test_login_form_alone_does_not_corroborate_a_strong_url_alert() -> None:
    decision = RiskAggregator().aggregate([_url(0.96), _page(sensitive=["credentials"])])
    assert decision.final_verdict == "unknown"


def test_weak_page_observation_cannot_lift_a_moderate_url_score() -> None:
    decision = RiskAggregator().aggregate([_url(0.85), _page(claims=["instagram"])])
    assert decision.final_verdict == "unknown"
    assert decision.signals["url_model_corroborated_by"] == []


def test_title_brand_claim_alone_decides_nothing() -> None:
    decision = RiskAggregator().aggregate([_url(0.05), _page(claims=["instagram"])])
    assert decision.final_verdict != "malicious"
