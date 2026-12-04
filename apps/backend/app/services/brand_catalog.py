"""Brand names that phishing pages impersonate, with their official registrable domains.

The catalog is shared by URL features, the URL heuristics and DOM brand checks.
Turkish brands are listed explicitly because the original lists covered none.
Official domains are registrable domains; any subdomain of them is official.
"""

from __future__ import annotations

import re
import unicodedata

# Brand token -> official registrable domains (or public suffixes such as gov.tr).
TURKISH_BRAND_HOSTS: dict[str, frozenset[str]] = {
    "garanti": frozenset({"garantibbva.com.tr", "garanti.com.tr", "garantibbva.com"}),
    "garantibbva": frozenset({"garantibbva.com.tr", "garanti.com.tr", "garantibbva.com"}),
    "ziraat": frozenset({"ziraatbank.com.tr", "ziraatkatilim.com.tr", "ziraat.com.tr"}),
    "ziraatbank": frozenset({"ziraatbank.com.tr"}),
    "isbank": frozenset({"isbank.com.tr", "isbank.com"}),
    "isbankasi": frozenset({"isbank.com.tr"}),
    "akbank": frozenset({"akbank.com", "akbank.com.tr"}),
    "yapikredi": frozenset({"yapikredi.com.tr"}),
    "halkbank": frozenset({"halkbank.com.tr"}),
    "vakifbank": frozenset({"vakifbank.com.tr"}),
    "qnb": frozenset({"qnb.com.tr", "qnbfinansbank.com"}),
    "finansbank": frozenset({"qnb.com.tr", "qnbfinansbank.com"}),
    "denizbank": frozenset({"denizbank.com", "denizbank.com.tr"}),
    "enpara": frozenset({"enpara.com"}),
    "kuveytturk": frozenset({"kuveytturk.com.tr"}),
    "papara": frozenset({"papara.com"}),
    "edevlet": frozenset({"gov.tr"}),
    "turkiye": frozenset({"gov.tr"}),
    "ptt": frozenset({"gov.tr", "ptt.com.tr", "pttavm.com"}),
    "hgs": frozenset({"gov.tr"}),
    "sgk": frozenset({"gov.tr"}),
    "yurtici": frozenset({"yurticikargo.com"}),
    "yurticikargo": frozenset({"yurticikargo.com"}),
    "araskargo": frozenset({"araskargo.com.tr"}),
    "mngkargo": frozenset({"mngkargo.com.tr"}),
    "suratkargo": frozenset({"suratkargo.com.tr"}),
    "trendyol": frozenset({"trendyol.com"}),
    "hepsiburada": frozenset({"hepsiburada.com"}),
    "sahibinden": frozenset({"sahibinden.com"}),
    "turkcell": frozenset({"turkcell.com.tr"}),
    "vodafone": frozenset({"vodafone.com.tr", "vodafone.com"}),
    "turktelekom": frozenset({"turktelekom.com.tr"}),
    "turkishairlines": frozenset({"turkishairlines.com"}),
}

GLOBAL_BRAND_HOSTS: dict[str, frozenset[str]] = {
    "google": frozenset({"google.com", "google.com.tr", "youtube.com", "gmail.com"}),
    "gmail": frozenset({"google.com", "gmail.com"}),
    "paypal": frozenset({"paypal.com"}),
    "apple": frozenset({"apple.com", "icloud.com"}),
    "icloud": frozenset({"icloud.com", "apple.com"}),
    "microsoft": frozenset({"microsoft.com", "office.com", "live.com", "microsoftonline.com"}),
    "office365": frozenset({"office.com", "office365.com", "microsoft.com", "microsoftonline.com"}),
    "outlook": frozenset({"outlook.com", "live.com", "microsoft.com", "office365.com"}),
    "onedrive": frozenset({"live.com", "microsoft.com"}),
    "sharepoint": frozenset({"sharepoint.com", "microsoft.com"}),
    "amazon": frozenset({"amazon.com", "amazon.com.tr", "amazonaws.com"}),
    "netflix": frozenset({"netflix.com"}),
    "facebook": frozenset({"facebook.com", "fb.com"}),
    "instagram": frozenset({"instagram.com"}),
    "whatsapp": frozenset({"whatsapp.com"}),
    "telegram": frozenset({"telegram.org"}),
    "binance": frozenset({"binance.com", "binance.tr"}),
    "coinbase": frozenset({"coinbase.com"}),
    "metamask": frozenset({"metamask.io"}),
    "docusign": frozenset({"docusign.com", "docusign.net"}),
    "dropbox": frozenset({"dropbox.com"}),
    "adobe": frozenset({"adobe.com"}),
    "steam": frozenset({"steampowered.com", "steamcommunity.com"}),
    "dhl": frozenset({"dhl.com", "dhl.com.tr"}),
    "wellsfargo": frozenset({"wellsfargo.com"}),
    "chase": frozenset({"chase.com"}),
    "yahoo": frozenset({"yahoo.com"}),
    "linkedin": frozenset({"linkedin.com"}),
    # Widely phished global brands (APWG/Mendeley categories): social, marketplace,
    # crypto wallets, games, couriers and banks.
    "meta": frozenset({"meta.com", "facebook.com", "fb.com", "instagram.com", "whatsapp.com"}),
    "ebay": frozenset({"ebay.com", "ebay.co.uk", "ebay.de", "ebay.fr", "ebay.it", "ebay.es"}),
    "roblox": frozenset({"roblox.com"}),
    "trustwallet": frozenset({"trustwallet.com"}),
    "uniswap": frozenset({"uniswap.org"}),
    "trezor": frozenset({"trezor.io"}),
    "ledger": frozenset({"ledger.com"}),
    "phantom": frozenset({"phantom.app", "phantom.com"}),
    "opensea": frozenset({"opensea.io"}),
    "shopee": frozenset({"shopee.com", "shopee.co.id", "shopee.com.my", "shopee.ph", "shopee.vn", "shopee.tw"}),
    "fedex": frozenset({"fedex.com"}),
    "ups": frozenset({"ups.com"}),
    "usps": frozenset({"usps.com"}),
    "itau": frozenset({"itau.com.br"}),
    "santander": frozenset({"santander.com", "santander.co.uk", "santander.com.br", "santander.es"}),
    # Seen in live phishing lists (December 2026): telecom, tax, payment and courier brands.
    "telstra": frozenset({"telstra.com", "telstra.com.au"}),
    "irs": frozenset({"irs.gov"}),
    "klarna": frozenset({"klarna.com"}),
    "bankid": frozenset({"bankid.com", "bankid.no"}),
    "robinhood": frozenset({"robinhood.com"}),
    "aramex": frozenset({"aramex.com"}),
    "dkb": frozenset({"dkb.de"}),
    "spotify": frozenset({"spotify.com"}),
    "comcast": frozenset({"comcast.com", "comcast.net", "xfinity.com"}),
    "xfinity": frozenset({"xfinity.com", "comcast.com", "comcast.net"}),
    "verizon": frozenset({"verizon.com"}),
}

BRAND_HOSTS: dict[str, frozenset[str]] = {**GLOBAL_BRAND_HOSTS, **TURKISH_BRAND_HOSTS}

# Short brands and brands that are ordinary words ("garanti" = warranty, "ziraat" =
# agriculture, "yurtici" = domestic) match only a whole token, never a substring.
EXACT_TOKEN_BRANDS = frozenset({
    "ptt", "hgs", "sgk", "qnb", "dhl", "chase", "steam", "apple", "turkiye",
    "garanti", "ziraat", "yurtici", "papara", "vodafone", "amazon", "outlook",
    "meta", "ups", "ledger", "phantom", "itau", "irs", "dkb",
})

_TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")


def tokens(value: str) -> list[str]:
    return [token for token in _TOKEN_SPLIT.split(value.lower()) if token]


# Multi-word names as written on pages, after Turkish letters are folded to ASCII.
DISPLAY_NAMES: dict[str, str] = {
    "garanti bbva": "garantibbva",
    "ziraat bankasi": "ziraatbank",
    "is bankasi": "isbankasi",
    "turkiye is bankasi": "isbankasi",
    "yapi kredi": "yapikredi",
    "e devlet": "edevlet",
    "vakif bank": "vakifbank",
    "kuveyt turk": "kuveytturk",
    "yurtici kargo": "yurticikargo",
    "aras kargo": "araskargo",
    "mng kargo": "mngkargo",
    "surat kargo": "suratkargo",
    "turk telekom": "turktelekom",
    "turkish airlines": "turkishairlines",
    "trust wallet": "trustwallet",
    "meta for business": "meta",
    "meta business": "meta",
    "meta verified": "meta",
    "internal revenue service": "irs",
}
# Ordinary words on a page ("2 yil garanti", "Turkiye geneli", "yurtici gonderim").
AMBIGUOUS_PAGE_WORDS = frozenset({
    "garanti", "ziraat", "yurtici", "turkiye", "apple", "amazon", "chase", "steam",
    "meta", "ups", "ledger", "phantom",
})
_TURKISH_FOLD = str.maketrans({"ı": "i", "İ": "i", "ş": "s", "Ş": "s", "ğ": "g", "Ğ": "g",
                               "ü": "u", "Ü": "u", "ö": "o", "Ö": "o", "ç": "c", "Ç": "c"})


def fold(value: str) -> str:
    """Lower-case ASCII view: Turkish letters first, then other accents ("Róbinhood")."""
    decomposed = unicodedata.normalize("NFKD", value.translate(_TURKISH_FOLD))
    return "".join(c for c in decomposed if not unicodedata.combining(c)).lower()


def brands_in_page_text(value: str) -> set[str]:
    """Brands named in a title or heading: whole words only, Turkish letters folded."""
    words = tokens(fold(value))
    joined = " ".join(words)
    found = {brand for brand in BRAND_HOSTS if brand in words and brand not in AMBIGUOUS_PAGE_WORDS}
    found |= {brand for name, brand in DISPLAY_NAMES.items() if f" {name} " in f" {joined} "}
    return found


def brands_in_text(value: str) -> set[str]:
    """Brands named in a hostname or path, matched by token (not by raw substring)."""
    found: set[str] = set()
    parts = tokens(value)
    for brand in BRAND_HOSTS:
        if brand in EXACT_TOKEN_BRANDS or len(brand) < 5:
            if brand in parts:
                found.add(brand)
        elif any(brand in part for part in parts):
            found.add(brand)
    return found


def is_official_host(registrable_domain: str, hostname: str, brand: str) -> bool:
    allowed = BRAND_HOSTS.get(brand, frozenset())
    host = hostname.lower().strip(".")
    return any(
        registrable_domain == domain or host == domain or host.endswith(f".{domain}")
        for domain in allowed
    )
