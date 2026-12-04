"""Cleaning rules for public training data and the leak-free v2 URL features."""

from __future__ import annotations

import pandas as pd
from app.ml.public_dataset import clean_urls, non_phishing_reason, split_bucket
from app.ml.url_features_v2 import URL_V2_FEATURE_COLUMNS, extract_url_v2_features, url_body
from app.services.brand_catalog import brands_in_text


def rows(*items):
    return pd.DataFrame(
        [
            {"url": url, "result": result, "source": source, "observed_at": pd.NaT, "html_file": None}
            for url, result, source in items
        ]
    )


def test_scheme_and_www_do_not_change_v2_features():
    variants = ["https://www.example.com/a?b=1", "http://example.com/a?b=1", "example.com/a?b=1"]
    features = [extract_url_v2_features(url) for url in variants]
    assert features[0] == features[1] == features[2]
    assert "NoHttps" not in URL_V2_FEATURE_COLUMNS
    assert url_body("HTTPS://www.Example.com/x") == "Example.com/x"


def test_brand_on_unrelated_domain_is_separated_from_official_domain():
    fake = extract_url_v2_features("https://garantibbva-tr.com/giris")
    real = extract_url_v2_features("https://sube.garantibbva.com.tr/isube/login")
    gov = extract_url_v2_features("https://giris.turkiye.gov.tr/Giris/gir")
    assert fake["BrandInDomainLabel"] == 1 and fake["OfficialBrandDomain"] == 0
    assert real["BrandInDomainLabel"] == 0 and real["OfficialBrandDomain"] == 1
    assert gov["BrandInSubdomain"] == 0 and gov["OfficialBrandDomain"] == 1


def test_short_brand_tokens_match_whole_tokens_only():
    assert "ptt" in brands_in_text("ptt-kargo-teslimat.top")
    assert "ptt" not in brands_in_text("httpstest.com")
    assert "steam" not in brands_in_text("steamboat-tours.com")


def test_hosting_platform_is_flagged():
    assert extract_url_v2_features("https://ziraat-bireysel.web.app/")["IsHostingPlatform"] == 1
    assert extract_url_v2_features("https://drive.google.com/file/d/abc/view")["IsHostingPlatform"] == 1


def test_non_phishing_malicious_rows_are_identified():
    assert non_phishing_reason("http://site.de/index.php?option=com_jea&Itemid=55") == "defacement"
    assert non_phishing_reason("http://1.2.3.4/bins/mozi.m") == "malware"
    assert non_phishing_reason("http://evil.example/setup.exe") == "malware"
    assert non_phishing_reason("http://paypal-verify.example/webscr/login") is None


def test_cleaning_removes_defacement_duplicates_and_label_conflicts():
    data, report = clean_urls(
        rows(
            ("https://www.good.example/", 0, "balanced_urls"),
            ("http://good.example", 0, "mendeley"),
            ("http://cms.example/index.php?option=com_user", 1, "balanced_urls"),
            ("http://both.example/x", 1, "balanced_urls"),
            ("https://www.both.example/x", 0, "balanced_urls"),
            ("http://phish.example/login", 1, "balanced_urls"),
            ("not a url", 0, "balanced_urls"),
        )
    )
    assert report.invalid == 1
    assert report.defacement_removed == 1
    assert report.label_conflicts_removed == 2
    assert report.duplicates_removed == 1
    assert sorted(data["domain_group"]) == ["good.example", "phish.example"]
    # The dated Mendeley copy wins over the undated duplicate.
    assert data.loc[data["domain_group"] == "good.example", "source"].item() == "mendeley"


def test_split_keeps_a_domain_in_one_bucket():
    assert split_bucket("example.com") == split_bucket("example.com")
    buckets = {split_bucket(f"domain{index}.com") for index in range(200)}
    assert buckets == {"train", "validation", "test"}
