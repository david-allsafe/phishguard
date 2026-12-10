"""TAR02/TAR16 (P1). Extração local de características do nome do servidor.

O caminho só é lido por url_signals(), para as explicações (D02/EVD15).
O esquema da v0.1 mantém a extração original para o modelo publicado.
"""

import ipaddress
import math
from collections import Counter
from typing import NamedTuple
from urllib.parse import parse_qsl, urlsplit

import idna
import tldextract
from fontTools.unicodedata import script
from rapidfuzz.distance import Levenshtein

# Usa a lista de sufixos incluída no tldextract, sem a descarregar da Internet (REQ06).
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
_IDNA_DOTS = str.maketrans("。．｡", "...")

SUSPICIOUS_WORDS = (
    "login", "signin", "verify", "account", "update", "secure", "bank",
    "confirm", "password", "wallet", "webscr", "billing", "support", "auth",
)

# TLDs frequentemente usados em phishing. Lista definida por nós, não exaustiva.
ABUSED_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "link", "info", "online",
    "site", "live", "icu", "buzz", "rest", "shop", "work", "support", "cyou", "sbs",
}

# Correspondência exata com o domínio registado, incluindo o sufixo público.
HOSTING_PLATFORMS = frozenset({
    "blogspot.com", "craftum.io", "firebaseapp.com", "github.io", "gitbook.io",
    "godaddysites.com", "netlify.app", "pages.dev", "square.site", "vercel.app",
    "wasmer.app", "web.app", "weebly.com", "wixsite.com", "workers.dev",
})
BRANDS = (
    "amazon", "apple", "cgd", "ctt", "facebook", "google", "ledger", "mbway",
    "microsoft", "millennium", "millenniumbcp", "netflix", "nexusmutual",
    "novobanco", "paypal", "roblox", "trezor",
)

FEATURE_NAMES_V01 = [
    "has_ip",
    "domain_length",
    "domain_num_hyphens",
    "domain_num_digits",
    "domain_digit_ratio",
    "domain_vowel_ratio",
    "domain_entropy",
    "domain_has_suspicious_word",
    "tld_length",
    "tld_num_labels",
    "tld_abused",
]
TAR16_SIGNAL_NAMES = [
    "has_hosting_subdomain",
    "hosting_subdomain_length",
    "hosting_subdomain_num_digits",
    "hosting_subdomain_has_suspicious_word",
    "has_idn",
    "mixed_script",
    "brand_edit_distance",
]
FEATURE_NAMES = FEATURE_NAMES_V01 + ["brand_edit_distance"]


def _host(url: str) -> str:
    try:
        return (urlsplit(url.strip()).hostname or "").lower()
    except ValueError:
        return ""


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def _split_host(host: str) -> tuple[str, str, str]:
    if not host:
        return "", "", ""
    if _is_ip(host):
        return "", host, ""
    ext = _EXTRACT(host)
    return ext.subdomain, ext.domain, ext.suffix


def split_domain(url: str) -> tuple[str, str, str]:
    """Separação original da v0.1, também usada pela lista de confiança."""
    return _split_host(_host(url))


def extract_features_v01(url: str) -> dict:
    """Reproduz as 11 colunas e o tratamento de Unicode do modelo publicado."""
    host = _host(url)
    _, domain, suffix = _split_host(host)
    return _domain_features(domain, suffix, _is_ip(host))


def _domain_features(domain: str, suffix: str, is_ip: bool) -> dict:
    letters = [c for c in domain if c.isalpha()]
    n_digits = sum(c.isdigit() for c in domain)
    last_tld = suffix.rsplit(".", 1)[-1] if suffix else ""
    return {
        "has_ip": float(is_ip),
        "domain_length": float(len(domain)),
        "domain_num_hyphens": float(domain.count("-")),
        "domain_num_digits": float(n_digits),
        "domain_digit_ratio": n_digits / len(domain) if domain else 0.0,
        "domain_vowel_ratio": sum(c in "aeiou" for c in letters) / len(letters) if letters else 0.0,
        "domain_entropy": _entropy(domain),
        "domain_has_suspicious_word": float(any(w in domain for w in SUSPICIOUS_WORDS)),
        "tld_length": float(len(suffix)),
        "tld_num_labels": float(len(suffix.split("."))) if suffix else 0.0,
        "tld_abused": float(last_tld in ABUSED_TLDS),
    }


def _ascii_label(label: str) -> str:
    if label.isascii():
        return label
    try:
        return idna.encode(label, uts46=True).decode("ascii")
    except idna.IDNAError:
        return label  # Conserva o texto se não for um rótulo IDNA válido.


def _unicode_label(label: str) -> str:
    if label.startswith("xn--"):
        try:
            return idna.decode(label)
        except idna.IDNAError:
            pass
    return label


class _ModelHost(NamedTuple):
    domain: str
    suffix: str
    hosted: str
    is_ip: bool


def _model_host(url: str) -> _ModelHost:
    host = _host(url).translate(_IDNA_DOTS).rstrip(".")
    if _is_ip(host):
        return _ModelHost(str(ipaddress.ip_address(host)), "", "", True)
    ascii_host = ".".join(_ascii_label(label) for label in host.split("."))
    sub, domain, suffix = _split_host(ascii_host)
    hosted = ""
    if f"{domain}.{suffix}" in HOSTING_PLATFORMS:
        hosted = sub.removeprefix("www.") if sub != "www" else ""
    return _ModelHost(domain, suffix, hosted, False)


def model_domain(url: str) -> str:
    """Agrupamento pelo domínio registado, igual ao usado na v0.1."""
    return ".".join(part for part in split_domain(url)[1:] if part)


def _mixed_script(label: str) -> bool:
    scripts = {script(c) for c in label if c.isalpha()}
    return len(scripts - {"Zyyy", "Zinh", "Zzzz"}) > 1


def _brand_distance(names: list[str]) -> float:
    return float(min((Levenshtein.distance(name, brand) for name in names for brand in BRANDS),
                     default=-1))


def extract_features(url: str) -> dict:
    """As 11 colunas originais e a distância à marca no domínio registado.

    O nome do cliente alojado e a normalização IDNA são usados nas explicações.
    As contagens de caracteres mantêm a representação da v0.1.
    """
    features = extract_features_v01(url)
    _, domain, _ = split_domain(url)
    names = [domain.casefold()] if domain and not _is_ip(domain) else []
    features["brand_edit_distance"] = _brand_distance(names)
    return features


def _domain_signals(url: str) -> dict:
    """Sinais descritivos de alojamento e IDN, calculados sem acesso à rede."""
    domain, suffix, hosted, is_ip = _model_host(url)
    labels = ".".join((hosted, domain, suffix)).split(".")
    idn_labels = [_unicode_label(p) for p in labels if p.startswith("xn--") and not is_ip]
    valid_idns = [label for label in idn_labels if not label.isascii()]

    # Nos serviços partilhados, compara-se o nome escolhido pelo utilizador.
    candidates = hosted.split(".") if hosted else [domain]
    names = [_unicode_label(p).casefold() for p in candidates if p and not is_ip]
    return {
        "has_hosting_subdomain": float(bool(hosted)),
        "hosting_subdomain_length": float(len(hosted)),
        "hosting_subdomain_num_digits": float(sum(c.isdigit() for c in hosted)),
        "hosting_subdomain_has_suspicious_word": float(any(w in hosted for w in SUSPICIOUS_WORDS)),
        "has_idn": float(bool(valid_idns)),
        "mixed_script": float(any(_mixed_script(label) for label in valid_idns)),
        "brand_edit_distance": _brand_distance(names),
    }


def url_signals(url: str) -> dict:
    """Sinais do URL completo, para explicar o resultado (não entram no modelo)."""
    url = url.strip()
    try:
        parts = urlsplit(url)
    except ValueError:
        parts = urlsplit("")
    sub, _, suffix = split_domain(url)
    sub_labels = [s for s in sub.split(".") if s and s != "www"]
    lower = url.lower()
    return {
        **_domain_signals(url),
        "has_ip": _is_ip(_host(url)) if _host(url) else False,
        "has_at": "@" in parts.netloc,
        "has_https": parts.scheme.lower() == "https",
        "num_subdomains": len(sub_labels),
        "suspicious_words": [w for w in SUSPICIOUS_WORDS if w in lower],
        "url_length": len(url),
        "num_query_params": len(parse_qsl(parts.query, keep_blank_values=True)),
        "tld_abused": (suffix.rsplit(".", 1)[-1] if suffix else "") in ABUSED_TLDS,
    }
