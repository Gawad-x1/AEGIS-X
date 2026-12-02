"""Defensible lexical and domain feature extraction for URL intelligence (AX-602)."""

from __future__ import annotations

from dataclasses import dataclass
import math
from pathlib import Path
import re

from ai_engine.url.parser import ParsedUrl

KNOWN_SHORTENER_DOMAINS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rb.gy",
        "cutt.ly",
        "tiny.cc",
    }
)

EXECUTABLE_EXTENSIONS: frozenset[str] = frozenset(
    {".apk", ".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".scr", ".dmg", ".jar", ".sh"}
)

_HIGH_VALUE_BRAND_TOKENS: tuple[str, ...] = (
    "paypal",
    "apple",
    "google",
    "microsoft",
    "amazon",
    "netflix",
    "whatsapp",
    "binance",
    "coinbase",
    "chase",
    "hsbc",
    "barclays",
)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = float(len(text))
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _detect_brand_typosquat(ascii_host: str) -> tuple[bool, str | None]:
    """Detect edit-distance-1/2 impersonation of well-known brands in non-official labels."""
    labels = [lbl for lbl in ascii_host.split(".") if lbl and lbl not in {"www", "com", "net", "org"}]
    registrable = ".".join(ascii_host.split(".")[-2:]) if "." in ascii_host else ascii_host
    for brand in _HIGH_VALUE_BRAND_TOKENS:
        official_exact = f"{brand}.com"
        if registrable == official_exact:
            return False, None
        for label in labels:
            clean_lbl = re.sub(r"[^a-z0-9]", "", label)
            if not clean_lbl:
                continue
            if clean_lbl == brand and registrable != official_exact:
                # Brand token used in a different registrable domain (e.g., paypal-verify.example)
                return True, brand
            if brand in clean_lbl and registrable != official_exact and len(clean_lbl) > len(brand):
                return True, brand
            if abs(len(clean_lbl) - len(brand)) <= 1 and len(brand) >= 5:
                if _levenshtein(clean_lbl, brand) == 1:
                    return True, brand
    return False, None


@dataclass(frozen=True)
class UrlLexicalFeatures:
    """Typed lexical and domain indicators (never treats length/HTTPS/keywords alone as malicious)."""

    url_length: int
    host_length: int
    subdomain_count: int
    path_depth: int
    query_param_count: int
    domain_entropy: float
    is_https: bool
    has_embedded_userinfo: bool
    has_non_standard_port: bool
    is_ip_literal: bool
    is_obfuscated_ip: bool
    is_idn_punycode: bool
    mixed_script_homograph: bool
    is_known_shortener: bool
    has_executable_extension: bool
    executable_extension: str | None
    brand_lookalike_detected: bool
    matched_brand_lookalike: str | None


def extract_lexical_features(parsed: ParsedUrl) -> UrlLexicalFeatures:
    """Extract objective domain and lexical features from a ParsedUrl."""
    host = parsed.ascii_host
    labels = [lbl for lbl in host.split(".") if lbl]
    subdomain_count = 0 if parsed.is_ip_literal else max(0, len(labels) - 2)
    path_segments = [seg for seg in parsed.path.split("/") if seg]
    query_params = [q for q in parsed.query.split("&") if q]

    suffix = Path(parsed.path.lower()).suffix
    has_exec = suffix in EXECUTABLE_EXTENSIONS

    brand_hit, matched_brand = (
        (False, None) if parsed.is_ip_literal else _detect_brand_typosquat(host)
    )
    registrable = ".".join(labels[-2:]) if len(labels) >= 2 else host

    return UrlLexicalFeatures(
        url_length=len(parsed.canonical_url),
        host_length=len(host),
        subdomain_count=subdomain_count,
        path_depth=len(path_segments),
        query_param_count=len(query_params),
        domain_entropy=round(_shannon_entropy(host), 4),
        is_https=(parsed.scheme == "https"),
        has_embedded_userinfo=parsed.has_embedded_userinfo,
        has_non_standard_port=(parsed.port is not None),
        is_ip_literal=parsed.is_ip_literal,
        is_obfuscated_ip=parsed.is_obfuscated_ip,
        is_idn_punycode=parsed.is_idn_punycode,
        mixed_script_homograph=parsed.mixed_script_homograph,
        is_known_shortener=(host in KNOWN_SHORTENER_DOMAINS or registrable in KNOWN_SHORTENER_DOMAINS),
        has_executable_extension=has_exec,
        executable_extension=suffix if has_exec else None,
        brand_lookalike_detected=brand_hit,
        matched_brand_lookalike=matched_brand,
    )
