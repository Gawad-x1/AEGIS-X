"""Strict URL parsing, canonicalization, IDN/punycode, and homograph indicators (AX-601)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
import ipaddress
import posixpath
import re
import unicodedata
from urllib.parse import urlsplit, urlunsplit

ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
MAX_URL_LENGTH = 2048

_DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}
_CONTROL_OR_WHITESPACE_RE = re.compile(r"[\x00-\x1f\x7f\s]")
_OBFUSCATED_IPV4_INT_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|\d+)$", re.IGNORECASE)


class UrlParseErrorCode(StrEnum):
    EMPTY_URL = "EMPTY_URL"
    URL_TOO_LONG = "URL_TOO_LONG"
    CONTROL_CHARACTERS = "CONTROL_CHARACTERS"
    UNSUPPORTED_SCHEME = "UNSUPPORTED_SCHEME"
    MISSING_HOST = "MISSING_HOST"
    INVALID_PORT = "INVALID_PORT"
    INVALID_IDN = "INVALID_IDN"
    MALFORMED_URL = "MALFORMED_URL"


class UrlParseError(ValueError):
    """Typed error raised when a submitted URL fails strict parsing."""

    def __init__(self, code: UrlParseErrorCode, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ParsedUrl:
    """Canonicalized URL plus IDN, homograph, and obfuscation metadata."""

    raw_url: str
    canonical_url: str
    scheme: str
    unicode_host: str
    ascii_host: str
    port: int | None
    path: str
    query: str
    has_embedded_userinfo: bool
    is_idn_punycode: bool
    mixed_script_homograph: bool
    is_ip_literal: bool
    normalized_ip_literal: str | None
    is_obfuscated_ip: bool


def _detect_mixed_script_labels(unicode_host: str) -> bool:
    """Detect whether any single domain label mixes Latin with Cyrillic/Greek scripts."""
    for label in unicode_host.split("."):
        scripts: set[str] = set()
        for ch in label:
            if not ch.isalpha():
                continue
            name = unicodedata.name(ch, "")
            if "LATIN" in name:
                scripts.add("LATIN")
            elif "CYRILLIC" in name:
                scripts.add("CYRILLIC")
            elif "GREEK" in name:
                scripts.add("GREEK")
            else:
                scripts.add("OTHER")
        if len(scripts) > 1:
            return True
    return False


def _try_parse_ip_or_obfuscated(host: str) -> tuple[bool, str | None, bool]:
    """Identify standard IPv4/IPv6 literals as well as integer/hex/octal IPv4 forms."""
    clean = host.strip("[]")
    try:
        ip_obj = ipaddress.ip_address(clean)
        return True, str(ip_obj), False
    except ValueError:
        pass

    # Check single-integer or hex/octal IPv4 obfuscation (e.g., 2130706433 or 0x7f000001)
    if _OBFUSCATED_IPV4_INT_RE.match(clean):
        try:
            val = int(clean, 0)
            if 0 <= val <= 0xFFFFFFFF:
                ip_obj = ipaddress.IPv4Address(val)
                return True, str(ip_obj), True
        except ValueError:
            pass

    # Check dotted segments containing hex/octal (e.g., 0x7f.0.0.1)
    parts = clean.split(".")
    if len(parts) == 4 and all(_OBFUSCATED_IPV4_INT_RE.match(p) for p in parts):
        try:
            octets = [int(p, 0) for p in parts]
            if all(0 <= o <= 255 for o in octets):
                ip_obj = ipaddress.IPv4Address(".".join(str(o) for o in octets))
                return True, str(ip_obj), True
        except ValueError:
            pass

    return False, None, False


def _normalize_path(raw_path: str) -> str:
    if not raw_path:
        return "/"
    trailing_slash = raw_path.endswith("/")
    collapsed = posixpath.normpath(raw_path)
    if not collapsed.startswith("/"):
        collapsed = "/" + collapsed
    if trailing_slash and not collapsed.endswith("/"):
        collapsed += "/"
    return collapsed


def parse_and_canonicalize_url(raw_url: str) -> ParsedUrl:
    """Strictly validate and canonicalize a URL without making network requests."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise UrlParseError(UrlParseErrorCode.EMPTY_URL, "URL cannot be empty.")

    stripped = raw_url.strip()
    if len(stripped) > MAX_URL_LENGTH:
        raise UrlParseError(
            UrlParseErrorCode.URL_TOO_LONG,
            f"URL exceeds maximum length of {MAX_URL_LENGTH} characters.",
        )
    if _CONTROL_OR_WHITESPACE_RE.search(stripped):
        raise UrlParseError(
            UrlParseErrorCode.CONTROL_CHARACTERS,
            "URL contains invalid whitespace or control characters.",
        )

    try:
        parts = urlsplit(stripped)
    except ValueError as exc:
        raise UrlParseError(UrlParseErrorCode.MALFORMED_URL, f"Malformed URL: {exc}") from exc

    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise UrlParseError(
            UrlParseErrorCode.UNSUPPORTED_SCHEME,
            f"Unsupported or unsafe URL scheme '{scheme or '<none>'}'; only http/https allowed.",
        )

    if not parts.hostname:
        raise UrlParseError(UrlParseErrorCode.MISSING_HOST, "URL must include a hostname.")

    has_userinfo = parts.username is not None or parts.password is not None

    try:
        port = parts.port
    except ValueError as exc:
        raise UrlParseError(UrlParseErrorCode.INVALID_PORT, f"Invalid port: {exc}") from exc

    if port is not None and (port < 1 or port > 65535):
        raise UrlParseError(UrlParseErrorCode.INVALID_PORT, f"Port out of range: {port}")

    raw_host = parts.hostname.rstrip(".").lower()
    if not raw_host:
        raise UrlParseError(UrlParseErrorCode.MISSING_HOST, "Hostname cannot be empty.")

    is_ip, norm_ip, is_obfuscated_ip = _try_parse_ip_or_obfuscated(raw_host)
    if is_ip and norm_ip is not None:
        ascii_host = norm_ip
        unicode_host = norm_ip
        is_idn = False
        mixed_script = False
    else:
        try:
            ascii_host = raw_host.encode("idna").decode("ascii").lower()
            unicode_host = ascii_host.encode("ascii").decode("idna")
        except UnicodeError as exc:
            raise UrlParseError(
                UrlParseErrorCode.INVALID_IDN,
                f"Invalid IDN/punycode hostname: {exc}",
            ) from exc
        is_idn = "xn--" in ascii_host or ascii_host != raw_host or unicode_host != ascii_host
        mixed_script = _detect_mixed_script_labels(unicode_host)

    # Strip default port & embedded credentials from canonical representation
    effective_port = None if port == _DEFAULT_PORTS.get(scheme) else port
    if ":" in ascii_host and not ascii_host.startswith("["):
        netloc_host = f"[{ascii_host}]"
    else:
        netloc_host = ascii_host
    netloc = f"{netloc_host}:{effective_port}" if effective_port is not None else netloc_host

    norm_path = _normalize_path(parts.path)
    # Strip fragment (#...) as it is client-side only
    canonical = urlunsplit((scheme, netloc, norm_path, parts.query, ""))

    return ParsedUrl(
        raw_url=raw_url,
        canonical_url=canonical,
        scheme=scheme,
        unicode_host=unicode_host,
        ascii_host=ascii_host,
        port=effective_port,
        path=norm_path,
        query=parts.query,
        has_embedded_userinfo=has_userinfo,
        is_idn_punycode=is_idn,
        mixed_script_homograph=mixed_script,
        is_ip_literal=is_ip,
        normalized_ip_literal=norm_ip,
        is_obfuscated_ip=is_obfuscated_ip,
    )
