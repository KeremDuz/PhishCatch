"""URL lexical features, schema url_lexical_v2.

v1 features were computed on the raw string. Public training sets prefixed nearly
every benign URL with ``https://www.``, so scheme and ``www.`` encoded the label.
v2 removes both before measuring, drops ``NoHttps``, and separates the registrable
domain from subdomains and path so a brand claim on an unrelated domain is visible.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import urlsplit

import pandas as pd

from app.services.brand_catalog import brands_in_text, is_official_host, tokens
from app.utils.url_utils import is_ip_hostname, parse_url_parts

FEATURE_SCHEMA = "url_lexical_v2"

URL_V2_FEATURE_COLUMNS = [
    "BodyLength",
    "HostnameLength",
    "PathLength",
    "QueryLength",
    "FragmentLength",
    "FirstDirLength",
    "NumDots",
    "SubdomainLevel",
    "PathLevel",
    "NumDash",
    "NumDashInHostname",
    "NumDashInDomainLabel",
    "AtSymbol",
    "TildeSymbol",
    "NumUnderscore",
    "NumPercent",
    "NumQueryComponents",
    "NumEquals",
    "NumDigitsHost",
    "NumDigitsPath",
    "DigitRatio",
    "IpAddress",
    "HasPort",
    "IsShortened",
    "IsHostingPlatform",
    "SuspiciousTld",
    "TldLength",
    "DomainLabelLength",
    "DomainLabelEntropy",
    "DomainLabelVowelRatio",
    "LongestHostToken",
    "LongestPathToken",
    "PathEntropy",
    "NumSensitiveWords",
    "SensitiveWordInHost",
    "BrandInDomainLabel",
    "BrandInSubdomain",
    "BrandInPath",
    "OfficialBrandDomain",
    "Punycode",
    "HttpsInHostname",
    "DoubleSlashInPath",
    "ScriptExtension",
    "EmbeddedUrl",
]

SENSITIVE_WORDS = (
    "login", "signin", "logon", "verify", "verification", "account", "update", "secure",
    "security", "password", "banking", "wallet", "confirm", "unlock", "suspend",
    "giris", "dogrula", "dogrulama", "hesap", "sifre", "guvenlik", "odeme", "iade",
    "basvuru", "kampanya", "teslimat", "borc", "ceza",
)

# Registry suffixes with a long record of abuse in public reports. A weak signal only.
SUSPICIOUS_TLDS = frozenset({
    "xyz", "top", "club", "online", "site", "shop", "live", "icu", "cfd", "sbs", "buzz",
    "rest", "click", "link", "work", "support", "fun", "monster", "cyou", "vip", "win",
    "bid", "loan", "gq", "ml", "cf", "ga", "tk", "zip", "mov", "info",
})

# User-content platforms: the registrable domain says nothing about the page owner.
HOSTING_PLATFORMS = frozenset({
    "blogspot.com", "github.io", "netlify.app", "vercel.app", "pages.dev", "workers.dev",
    "web.app", "firebaseapp.com", "weebly.com", "wixsite.com", "webflow.io", "framer.app",
    "godaddysites.com", "glitch.me", "herokuapp.com", "000webhostapp.com", "ngrok.io",
    "ngrok-free.app", "replit.app", "repl.co", "surge.sh", "azurewebsites.net",
    "appspot.com", "r2.dev", "ipfs.io", "dweb.link", "sites.google.com", "forms.gle",
    "docs.google.com", "drive.google.com", "storage.googleapis.com", "s3.amazonaws.com",
    "blob.core.windows.net", "sharepoint.com", "notion.site", "jimdosite.com",
})

SHORTENERS = frozenset({
    "bit.ly", "goo.gl", "tinyurl.com", "t.co", "is.gd", "ow.ly", "cutt.ly", "rebrand.ly",
    "shorturl.at", "tiny.cc", "rb.gy", "s.id", "t.ly", "bitly.com",
})

_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)
_SCRIPT_EXT = re.compile(r"\.(php|asp|aspx|jsp|cgi|pl)(?:$|[/?#])", re.IGNORECASE)
_EMBEDDED_URL = re.compile(r"(https?(:|%3a)//|www\.)", re.IGNORECASE)


def url_body(url: str) -> str:
    """The URL without scheme and a leading ``www.``; lowercase host, original path."""
    raw = str(url or "").strip()
    raw = _SCHEME.sub("", raw)
    if raw.lower().startswith("www."):
        raw = raw[4:]
    return raw


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    total = len(value)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def _hosting_platform(hostname: str) -> bool:
    return any(hostname == item or hostname.endswith(f".{item}") for item in HOSTING_PLATFORMS)


def extract_url_v2_features(url: str) -> dict[str, float]:
    body = url_body(url)
    parts = parse_url_parts(f"http://{body}")
    split = urlsplit(f"http://{body}")
    hostname = parts.ascii_hostname.lower()
    if hostname.startswith("www."):
        hostname = hostname[4:]
    path, query, fragment = split.path or "", split.query or "", split.fragment or ""
    subdomain = parts.subdomain[4:] if parts.subdomain.startswith("www.") else parts.subdomain
    if subdomain == "www":
        subdomain = ""
    label = parts.domain_label.lower()
    suffix = parts.suffix.lower()
    tld = suffix.rsplit(".", 1)[-1] if suffix else ""
    path_tokens = tokens(path + " " + query)
    host_tokens = tokens(hostname)
    lower_body = body.lower()

    official = {
        brand
        for brand in brands_in_text(hostname)
        if is_official_host(parts.registrable_domain, hostname, brand)
    }
    in_label = {b for b in brands_in_text(label) if b not in official}
    in_subdomain = {b for b in brands_in_text(subdomain) if b not in official}
    in_path = brands_in_text(path + " " + query) - official
    digits_host = sum(character.isdigit() for character in hostname)
    digits_path = sum(character.isdigit() for character in path + query)
    letters = sum(character.isalpha() for character in body)
    vowels = sum(character in "aeiou" for character in label)

    return {
        "BodyLength": float(len(body)),
        "HostnameLength": float(len(hostname)),
        "PathLength": float(len(path)),
        "QueryLength": float(len(query)),
        "FragmentLength": float(len(fragment)),
        "FirstDirLength": float(len(next((p for p in path.split("/") if p), ""))),
        "NumDots": float(body.count(".")),
        "SubdomainLevel": float(len([p for p in subdomain.split(".") if p])),
        "PathLevel": float(len([p for p in path.split("/") if p])),
        "NumDash": float(body.count("-")),
        "NumDashInHostname": float(hostname.count("-")),
        "NumDashInDomainLabel": float(label.count("-")),
        "AtSymbol": float(body.count("@")),
        "TildeSymbol": float(body.count("~")),
        "NumUnderscore": float(body.count("_")),
        "NumPercent": float(body.count("%")),
        "NumQueryComponents": float(len([p for p in query.split("&") if p])),
        "NumEquals": float(body.count("=")),
        "NumDigitsHost": float(digits_host),
        "NumDigitsPath": float(digits_path),
        "DigitRatio": float((digits_host + digits_path) / max(1, digits_host + digits_path + letters)),
        "IpAddress": float(is_ip_hostname(hostname)),
        "HasPort": float(split.port is not None),
        "IsShortened": float(hostname in SHORTENERS),
        "IsHostingPlatform": float(_hosting_platform(hostname)),
        "SuspiciousTld": float(tld in SUSPICIOUS_TLDS),
        "TldLength": float(len(tld)),
        "DomainLabelLength": float(len(label)),
        "DomainLabelEntropy": float(round(_entropy(label), 4)),
        "DomainLabelVowelRatio": float(vowels / max(1, sum(c.isalpha() for c in label))),
        "LongestHostToken": float(max((len(t) for t in host_tokens), default=0)),
        "LongestPathToken": float(max((len(t) for t in path_tokens), default=0)),
        "PathEntropy": float(round(_entropy(path + query), 4)),
        "NumSensitiveWords": float(sum(word in lower_body for word in SENSITIVE_WORDS)),
        "SensitiveWordInHost": float(any(word in hostname for word in SENSITIVE_WORDS)),
        "BrandInDomainLabel": float(bool(in_label)),
        "BrandInSubdomain": float(bool(in_subdomain)),
        "BrandInPath": float(bool(in_path)),
        "OfficialBrandDomain": float(bool(official)),
        "Punycode": float(parts.has_punycode_label),
        "HttpsInHostname": float("https" in hostname),
        "DoubleSlashInPath": float("//" in path),
        "ScriptExtension": float(bool(_SCRIPT_EXT.search(path))),
        "EmbeddedUrl": float(bool(_EMBEDDED_URL.search(path + "?" + query))),
    }


def extract_url_v2_dataframe(url: str) -> pd.DataFrame:
    return pd.DataFrame([extract_url_v2_features(url)], columns=URL_V2_FEATURE_COLUMNS)
