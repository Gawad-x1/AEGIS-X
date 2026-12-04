"""Defensible lexical and domain feature extraction for URL intelligence (AX-602)."""

from __future__ import annotations

from dataclasses import dataclass
import math
from pathlib import Path
import re
import unicodedata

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

HIGH_RISK_TLDS: frozenset[str] = frozenset(
    {
        "sbs",
        "xyz",
        "top",
        "cfd",
        "icu",
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "buzz",
        "click",
        "link",
        "live",
        "shop",
        "online",
        "site",
        "info",
        "biz",
        "club",
        "cyou",
        "vip",
        "work",
        "rest",
        "bar",
        "cam",
        "fit",
        "fun",
        "lat",
        "pro",
    }
)

HIGH_VALUE_BRAND_TOKENS: tuple[str, ...] = (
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
    "icloud",
    "revolut",
    "metamask",
)

# Backwards-compatible alias
_HIGH_VALUE_BRAND_TOKENS = HIGH_VALUE_BRAND_TOKENS

_COMMON_ENGLISH_FALSE_POSITIVE_WORDS: frozenset[str] = frozenset(
    {
        "apply",
        "ample",
        "phase",
        "cease",
        "chose",
        "chaste",
        "chasm",
    }
)

_COMPOUND_BRAND_AFFIXES: frozenset[str] = frozenset(
    {
        "id",
        "login",
        "signin",
        "sign",
        "in",
        "verify",
        "verification",
        "secure",
        "security",
        "auth",
        "account",
        "accounts",
        "pay",
        "support",
        "billing",
        "update",
        "alert",
        "wallet",
        "confirm",
        "check",
        "portal",
        "mail",
        "cloud",
        "help",
        "online",
        "bank",
        "banking",
        "service",
        "services",
        "web",
        "app",
        "user",
        "users",
        "team",
        "official",
        "center",
        "card",
        "cards",
    }
)

_SECOND_LEVEL_CC_TOKENS: frozenset[str] = frozenset({"co", "com", "org", "net"})
_DIRECT_CC_OFFICIAL_TLDS: frozenset[str] = frozenset({"de", "fr", "ca", "uk", "jp"})

# Confusable Cyrillic / Greek / special lowercase characters mapped to ASCII skeleton
_UNICODE_CONFUSABLE_MAP: dict[str, str] = {
    "\u0430": "a",  # Cyrillic а
    "\u0435": "e",  # Cyrillic е
    "\u043e": "o",  # Cyrillic о
    "\u0440": "p",  # Cyrillic р
    "\u0441": "c",  # Cyrillic с
    "\u0443": "y",  # Cyrillic у
    "\u0445": "x",  # Cyrillic х
    "\u0456": "i",  # Cyrillic і
    "\u0457": "i",  # Cyrillic ї
    "\u0458": "j",  # Cyrillic ј
    "\u0455": "s",  # Cyrillic ѕ
    "\u043a": "k",  # Cyrillic к
    "\u043c": "m",  # Cyrillic м
    "\u0442": "t",  # Cyrillic т
    "\u0432": "b",  # Cyrillic в
    "\u043d": "h",  # Cyrillic н
    "\u04cf": "l",  # Cyrillic ӏ (palochka lowercase)
    "\u04c0": "l",  # Cyrillic Ӏ
    "\u043f": "n",  # Cyrillic п
    "\u0433": "r",  # Cyrillic г
    "\u03b1": "a",  # Greek α
    "\u03b2": "b",  # Greek β
    "\u03b5": "e",  # Greek ε
    "\u03b9": "i",  # Greek ι
    "\u03ba": "k",  # Greek κ
    "\u03bc": "m",  # Greek μ
    "\u03bd": "n",  # Greek ν
    "\u03bf": "o",  # Greek ο
    "\u03c1": "p",  # Greek ρ
    "\u03c4": "t",  # Greek τ
    "\u03c5": "u",  # Greek υ
    "\u03c7": "x",  # Greek χ
    "\u0131": "i",  # Latin dotless ı
    "\u017f": "s",  # Latin long ſ
}

_LEET_CHAR_OPTIONS: dict[str, tuple[str, ...]] = {
    "0": ("o",),
    "1": ("l", "i"),
    "2": ("z",),
    "3": ("e",),
    "4": ("a",),
    "5": ("s",),
    "6": ("g",),
    "7": ("t",),
    "8": ("b",),
}

_DIGRAPH_SUBS: tuple[tuple[str, str], ...] = (
    ("rn", "m"),
    ("vv", "w"),
    ("cl", "d"),
)


@dataclass(frozen=True)
class BrandLookalikeMatch:
    """Structured result of deterministic brand typosquatting/impersonation analysis."""

    detected: bool
    matched_brand: str | None = None
    mechanism: str | None = None
    is_homoglyph_brand: bool = False
    is_misleading_subdomain: bool = False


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


def _osa_distance(a: str, b: str) -> int:
    """Optimal String Alignment (restricted Damerau-Levenshtein) distance."""
    la, lb = len(a), len(b)
    if la == 0:
        return lb
    if lb == 0:
        return la
    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            best = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                best = min(best, dp[i - 2][j - 2] + 1)
            dp[i][j] = best
    return dp[la][lb]


def _fold_confusables(label: str) -> tuple[str, bool]:
    """Fold Cyrillic/Greek/accented confusable chars to ASCII and track non-ASCII use."""
    out: list[str] = []
    has_non_ascii = False
    for ch in label.lower():
        if ch in _UNICODE_CONFUSABLE_MAP:
            out.append(_UNICODE_CONFUSABLE_MAP[ch])
            has_non_ascii = True
        elif ord(ch) > 127:
            has_non_ascii = True
            decomposed = unicodedata.normalize("NFKD", ch)
            for d in decomposed:
                if unicodedata.category(d) == "Mn":
                    continue
                if "a" <= d <= "z" or "0" <= d <= "9":
                    out.append(d)
        elif "a" <= ch <= "z" or "0" <= ch <= "9" or ch == "-":
            out.append(ch)
    return "".join(out), has_non_ascii


def _generate_leet_candidates(clean_lbl: str) -> set[str]:
    """Expand leetspeak digit substitutions and visual digraphs into candidate tokens."""
    variants: set[str] = {clean_lbl}
    for src_digraph, dst_char in _DIGRAPH_SUBS:
        if src_digraph in clean_lbl:
            variants.add(clean_lbl.replace(src_digraph, dst_char))

    expanded: set[str] = set()
    for base in variants:
        queue = [base]
        for idx, ch in enumerate(base):
            opts = _LEET_CHAR_OPTIONS.get(ch)
            if not opts:
                continue
            next_queue: list[str] = []
            for item in queue:
                if len(item) == len(base):
                    for rep in opts:
                        next_queue.append(item[:idx] + rep + item[idx + 1 :])
            if next_queue and len(next_queue) <= 32:
                queue = next_queue
        expanded.update(queue)
    return expanded


def _is_affix_chain(chunk: str) -> bool:
    """Return True if chunk is empty or composed strictly of known impersonation affixes."""
    if not chunk:
        return True
    memo: dict[int, bool] = {}

    def _can_split(pos: int) -> bool:
        if pos == len(chunk):
            return True
        if pos in memo:
            return memo[pos]
        for end in range(pos + 1, len(chunk) + 1):
            if chunk[pos:end] in _COMPOUND_BRAND_AFFIXES and _can_split(end):
                memo[pos] = True
                return True
        memo[pos] = False
        return False

    return _can_split(0)


def _matches_compound_brand(raw_label: str, clean_label: str, brand: str) -> bool:
    """Check delimiter-bounded or affix-validated compound brand impersonation."""
    if clean_label in _COMMON_ENGLISH_FALSE_POSITIVE_WORDS:
        return False
    segments = [seg for seg in raw_label.split("-") if seg]
    for seg in segments:
        seg_clean = re.sub(r"[^a-z0-9]", "", seg)
        if not seg_clean or seg_clean in _COMMON_ENGLISH_FALSE_POSITIVE_WORDS:
            continue
        if seg_clean == brand:
            return True
        for cand in _generate_leet_candidates(seg_clean):
            if cand == brand:
                return True
        start = seg_clean.find(brand)
        while start != -1:
            prefix = seg_clean[:start]
            suffix = seg_clean[start + len(brand) :]
            if (prefix or suffix) and _is_affix_chain(prefix) and _is_affix_chain(suffix):
                return True
            start = seg_clean.find(brand, start + 1)

    start = clean_label.find(brand)
    while start != -1:
        prefix = clean_label[:start]
        suffix = clean_label[start + len(brand) :]
        if (prefix or suffix) and _is_affix_chain(prefix) and _is_affix_chain(suffix):
            return True
        start = clean_label.find(brand, start + 1)
    return False


def _registrable_start_index(labels: list[str]) -> int:
    """Return starting index of registrable domain labels (supporting co.uk/com.eg)."""
    if len(labels) >= 3 and labels[-2] in _SECOND_LEVEL_CC_TOKENS and len(labels[-1]) == 2:
        return len(labels) - 3
    if len(labels) >= 2:
        return len(labels) - 2
    return 0


def _official_brand_for_host(labels: list[str]) -> str | None:
    """Identify the official protected brand if the host is an authentic brand domain."""
    if len(labels) < 2:
        return None
    tld = labels[-1]
    sld = labels[-2]
    if tld in {"com", "org"} and sld in HIGH_VALUE_BRAND_TOKENS:
        return sld
    if (
        len(labels) >= 3
        and len(tld) == 2
        and sld in _SECOND_LEVEL_CC_TOKENS
        and labels[-3] in HIGH_VALUE_BRAND_TOKENS
    ):
        return labels[-3]
    if tld in _DIRECT_CC_OFFICIAL_TLDS and sld in HIGH_VALUE_BRAND_TOKENS:
        return sld
    return None


def detect_brand_typosquat(
    ascii_host: str, unicode_host: str | None = None
) -> BrandLookalikeMatch:
    """Detect typosquatting, homoglyph, misleading-subdomain, and compound brand spoofing."""
    ascii_clean = ascii_host.strip().lower()
    unicode_clean = (unicode_host or ascii_clean).strip().lower()
    ascii_labels = [lbl for lbl in ascii_clean.split(".") if lbl]
    unicode_labels = [lbl for lbl in unicode_clean.split(".") if lbl]
    if not ascii_labels:
        return BrandLookalikeMatch(detected=False)

    official_brand = _official_brand_for_host(ascii_labels)
    if official_brand is not None:
        return BrandLookalikeMatch(detected=False)

    reg_start = _registrable_start_index(ascii_labels)
    paired_unicode = (
        unicode_labels
        if len(unicode_labels) == len(ascii_labels)
        else ascii_labels
    )

    # Pass 1: Homoglyph / IDN confusable impersonation (mixed or pure non-ASCII script)
    for idx, u_lbl in enumerate(paired_unicode):
        if idx >= len(ascii_labels) - 1 and len(ascii_labels) >= 2:
            continue  # Skip public suffix TLD itself unless single-label
        folded, has_non_ascii = _fold_confusables(u_lbl)
        if not has_non_ascii:
            continue
        folded_clean = re.sub(r"[^a-z0-9]", "", folded)
        if not folded_clean:
            continue
        for brand in HIGH_VALUE_BRAND_TOKENS:
            if (
                folded_clean == brand
                or _matches_compound_brand(folded, folded_clean, brand)
                or (len(brand) >= 5 and _osa_distance(folded_clean, brand) == 1)
                or brand in _generate_leet_candidates(folded_clean)
            ):
                return BrandLookalikeMatch(
                    detected=True,
                    matched_brand=brand,
                    mechanism="HOMOGLYPH_BRAND_IMPERSONATION",
                    is_homoglyph_brand=True,
                )

    # Pass 2: Misleading subdomain impersonation (e.g. paypal.com.verify-user.example)
    subdomain_indices = [
        i
        for i in range(reg_start)
        if ascii_labels[i] not in {"www", "com", "net", "org"}
    ]
    for i in subdomain_indices:
        raw_lbl = ascii_labels[i]
        clean_lbl = re.sub(r"[^a-z0-9]", "", raw_lbl)
        if not clean_lbl or clean_lbl in _COMMON_ENGLISH_FALSE_POSITIVE_WORDS:
            continue
        for brand in HIGH_VALUE_BRAND_TOKENS:
            if clean_lbl == brand or _matches_compound_brand(raw_lbl, clean_lbl, brand):
                return BrandLookalikeMatch(
                    detected=True,
                    matched_brand=brand,
                    mechanism="MISLEADING_SUBDOMAIN_IMPERSONATION",
                    is_misleading_subdomain=True,
                )

    # Pass 3: Substitution / Transposition / Insertion-Deletion / Compound in registrable or remaining labels
    candidate_indices = [reg_start] + [
        i for i in range(len(ascii_labels) - 1) if i != reg_start and ascii_labels[i] not in {"www", "com", "net", "org"}
    ]
    seen_indices: set[int] = set()
    for i in candidate_indices:
        if i in seen_indices or i < 0 or i >= len(ascii_labels):
            continue
        seen_indices.add(i)
        raw_lbl = ascii_labels[i]
        if raw_lbl in {"www", "com", "net", "org"}:
            continue
        clean_lbl = re.sub(r"[^a-z0-9]", "", raw_lbl)
        if not clean_lbl or clean_lbl in _COMMON_ENGLISH_FALSE_POSITIVE_WORDS:
            continue

        for brand in HIGH_VALUE_BRAND_TOKENS:
            if clean_lbl == brand:
                return BrandLookalikeMatch(
                    detected=True,
                    matched_brand=brand,
                    mechanism="BRAND_IMPERSONATION_LOOKALIKE",
                )
            # Leetspeak / digraph / Hamming-1 character substitution
            leet_variants = _generate_leet_candidates(clean_lbl)
            if brand in leet_variants:
                return BrandLookalikeMatch(
                    detected=True,
                    matched_brand=brand,
                    mechanism="TYPOSQUAT_SUBSTITUTION",
                )
            if len(brand) >= 5 and len(clean_lbl) == len(brand):
                lev = _levenshtein(clean_lbl, brand)
                if lev == 1:
                    return BrandLookalikeMatch(
                        detected=True,
                        matched_brand=brand,
                        mechanism="TYPOSQUAT_SUBSTITUTION",
                    )
                if lev == 2 and _osa_distance(clean_lbl, brand) == 1:
                    return BrandLookalikeMatch(
                        detected=True,
                        matched_brand=brand,
                        mechanism="TYPOSQUAT_TRANSPOSITION",
                    )
            if (
                len(brand) >= 5
                and abs(len(clean_lbl) - len(brand)) == 1
                and _levenshtein(clean_lbl, brand) == 1
            ):
                return BrandLookalikeMatch(
                    detected=True,
                    matched_brand=brand,
                    mechanism="TYPOSQUAT_INSERTION_DELETION",
                )
            if _matches_compound_brand(raw_lbl, clean_lbl, brand):
                return BrandLookalikeMatch(
                    detected=True,
                    matched_brand=brand,
                    mechanism="BRAND_IMPERSONATION_LOOKALIKE",
                )

    return BrandLookalikeMatch(detected=False)


def _detect_brand_typosquat(
    ascii_host: str, unicode_host: str | None = None
) -> tuple[bool, str | None]:
    """Backwards-compatible wrapper returning (detected, matched_brand)."""
    res = detect_brand_typosquat(ascii_host, unicode_host)
    return res.detected, res.matched_brand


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
    brand_lookalike_mechanism: str | None = None
    is_homoglyph_brand: bool = False
    is_high_risk_tld: bool = False


def extract_lexical_features(parsed: ParsedUrl) -> UrlLexicalFeatures:
    """Extract objective domain and lexical features from a ParsedUrl."""
    host = parsed.ascii_host
    labels = [lbl for lbl in host.split(".") if lbl]
    subdomain_count = 0 if parsed.is_ip_literal else max(0, len(labels) - 2)
    path_segments = [seg for seg in parsed.path.split("/") if seg]
    query_params = [q for q in parsed.query.split("&") if q]

    suffix = Path(parsed.path.lower()).suffix
    has_exec = suffix in EXECUTABLE_EXTENSIONS

    brand_match = (
        BrandLookalikeMatch(detected=False)
        if parsed.is_ip_literal
        else detect_brand_typosquat(host, parsed.unicode_host)
    )
    registrable = ".".join(labels[-2:]) if len(labels) >= 2 else host
    tld = "" if parsed.is_ip_literal or not labels else labels[-1]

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
        brand_lookalike_detected=brand_match.detected,
        matched_brand_lookalike=brand_match.matched_brand,
        brand_lookalike_mechanism=brand_match.mechanism,
        is_homoglyph_brand=brand_match.is_homoglyph_brand,
        is_high_risk_tld=(tld in HIGH_RISK_TLDS),
    )
