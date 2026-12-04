"""Bounded short-link and redirect-chain resolver with per-hop SSRF checks (AX-603 / AX-604)."""

from __future__ import annotations

from dataclasses import dataclass
import ssl
from typing import Protocol
from urllib.parse import urljoin

import httpcore
import httpx
from pydantic import BaseModel, ConfigDict, Field

from ai_engine.url.parser import ParsedUrl, UrlParseError, parse_and_canonicalize_url
from ai_engine.url.ssrf import (
    SsrfBlockedError,
    SsrfGuard,
    create_pinned_httpx_client,
)

_BLOCKED_EXECUTABLE_MIME_TYPES: frozenset[str] = frozenset(
    {
        "application/vnd.android.package-archive",
        "application/x-msdownload",
        "application/x-dosexec",
        "application/x-executable",
        "application/x-sh",
        "application/x-apple-diskimage",
    }
)

_ALLOWED_TEXT_MIME_PREFIXES: tuple[str, ...] = (
    "text/html",
    "text/plain",
    "application/xhtml+xml",
    "application/json",
)


class RedirectResolutionConfig(BaseModel):
    """Strict safety limits on redirect expansion and response inspection."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    max_redirects: int = Field(default=5, ge=0, le=10)
    timeout_seconds: float = Field(default=4.0, gt=0.1, le=15.0)
    max_content_bytes: int = Field(default=512 * 1024, gt=0, le=5 * 1024 * 1024)
    allowed_mime_prefixes: tuple[str, ...] = _ALLOWED_TEXT_MIME_PREFIXES


@dataclass(frozen=True)
class HttpHopResponse:
    """Single HTTP hop response returned by an isolated HttpTransport."""

    status_code: int
    headers: dict[str, str]
    content_length_bytes: int


class HttpTransport(Protocol):
    """Transport abstraction enabling isolated HTTP fetches or deterministic test stubs."""

    def fetch_hop(
        self,
        *,
        url: str,
        pinned_ip: str,
        timeout_seconds: float,
        max_content_bytes: int,
    ) -> HttpHopResponse:
        """Issue a single non-redirecting request with strict timeout and byte limit."""


class HttpxPinnedTransport:
    """Safe httpx transport disabling automatic redirects and pinning validated IP."""

    def __init__(
        self,
        *,
        ssrf_guard: SsrfGuard | None = None,
        verify: ssl.SSLContext | str | bool = True,
        network_backend: httpcore.NetworkBackend | None = None,
    ) -> None:
        self._ssrf = ssrf_guard or SsrfGuard()
        self._verify = verify
        self._network_backend = network_backend

    def fetch_hop(
        self,
        *,
        url: str,
        pinned_ip: str,
        timeout_seconds: float,
        max_content_bytes: int,
    ) -> HttpHopResponse:
        with create_pinned_httpx_client(
            url=url,
            pinned_ip=pinned_ip,
            ssrf_guard=self._ssrf,
            timeout_seconds=timeout_seconds,
            verify=self._verify,
            network_backend=self._network_backend,
        ) as client:
            with client.stream("GET", url) as resp:
                headers = {k.lower(): v for k, v in resp.headers.items()}
                content_len = 0
                for chunk in resp.iter_bytes():
                    content_len += len(chunk)
                    if content_len > max_content_bytes:
                        break
                return HttpHopResponse(
                    status_code=resp.status_code,
                    headers=headers,
                    content_length_bytes=content_len,
                )


@dataclass(frozen=True)
class RedirectHop:
    """Recorded hop in a resolved redirect chain."""

    url: str
    status_code: int | None
    resolved_ip: str | None
    mime_type: str | None


@dataclass(frozen=True)
class RedirectResolutionResult:
    """Complete redirect-expansion outcome including SSRF/MIME/size blocks."""

    final_parsed: ParsedUrl | None
    redirect_chain: tuple[RedirectHop, ...]
    blocked_by_ssrf: bool
    block_reason: str | None
    executable_payload_detected: bool
    content_limit_exceeded: bool
    unsupported_mime_type: str | None
    truncated_max_redirects: bool
    fetch_error: str | None
    redirect_loop_detected: bool = False


class SafeRedirectResolver:
    """Expands shortened URLs hop-by-hop while revalidating SSRF at every step."""

    def __init__(
        self,
        *,
        ssrf_guard: SsrfGuard | None = None,
        transport: HttpTransport | None = None,
        config: RedirectResolutionConfig | None = None,
        allow_test_transport: bool = False,
    ) -> None:
        self._ssrf = ssrf_guard or SsrfGuard()
        if transport is not None and not allow_test_transport:
            if not (
                isinstance(transport, HttpxPinnedTransport)
                and type(transport).fetch_hop is HttpxPinnedTransport.fetch_hop
            ):
                raise TypeError(
                    "SafeRedirectResolver requires HttpxPinnedTransport in production; "
                    "custom HttpTransport injection requires allow_test_transport=True."
                )
        self._allow_test_transport = allow_test_transport
        self._transport = transport or HttpxPinnedTransport(ssrf_guard=self._ssrf)
        self._config = config or RedirectResolutionConfig()

    def resolve(self, initial_parsed: ParsedUrl) -> RedirectResolutionResult:
        """Follow redirects up to max_redirects, revalidating DNS/IP on every hop."""
        hops: list[RedirectHop] = []
        current = initial_parsed
        visited_urls: set[str] = set()

        for hop_index in range(self._config.max_redirects + 1):
            try:
                ssrf_res = self._ssrf.validate_parsed_url(current, resolve_dns=True)
            except SsrfBlockedError as exc:
                hops.append(
                    RedirectHop(
                        url=current.canonical_url,
                        status_code=None,
                        resolved_ip=None,
                        mime_type=None,
                    )
                )
                return RedirectResolutionResult(
                    final_parsed=None,
                    redirect_chain=tuple(hops),
                    blocked_by_ssrf=True,
                    block_reason=f"{exc.reason.value}: {exc.message}",
                    executable_payload_detected=False,
                    content_limit_exceeded=False,
                    unsupported_mime_type=None,
                    truncated_max_redirects=False,
                    fetch_error=None,
                )

            pinned_ip = ssrf_res.resolved_ips[0]
            if not self._allow_test_transport and not (
                isinstance(self._transport, HttpxPinnedTransport)
                and type(self._transport).fetch_hop is HttpxPinnedTransport.fetch_hop
            ):
                raise TypeError(
                    "SafeRedirectResolver blocked unpinned transport execution."
                )
            try:
                resp = self._transport.fetch_hop(
                    url=current.canonical_url,
                    pinned_ip=pinned_ip,
                    timeout_seconds=self._config.timeout_seconds,
                    max_content_bytes=self._config.max_content_bytes,
                )
            except SsrfBlockedError as exc:
                hops.append(
                    RedirectHop(
                        url=current.canonical_url,
                        status_code=None,
                        resolved_ip=pinned_ip,
                        mime_type=None,
                    )
                )
                return RedirectResolutionResult(
                    final_parsed=None,
                    redirect_chain=tuple(hops),
                    blocked_by_ssrf=True,
                    block_reason=f"{exc.reason.value}: {exc.message}",
                    executable_payload_detected=False,
                    content_limit_exceeded=False,
                    unsupported_mime_type=None,
                    truncated_max_redirects=False,
                    fetch_error=None,
                )
            except Exception as exc:
                hops.append(
                    RedirectHop(
                        url=current.canonical_url,
                        status_code=None,
                        resolved_ip=pinned_ip,
                        mime_type=None,
                    )
                )
                return RedirectResolutionResult(
                    final_parsed=current,
                    redirect_chain=tuple(hops),
                    blocked_by_ssrf=False,
                    block_reason=None,
                    executable_payload_detected=False,
                    content_limit_exceeded=False,
                    unsupported_mime_type=None,
                    truncated_max_redirects=False,
                    fetch_error=f"Hop fetch failed: {exc}",
                )

            raw_ct = resp.headers.get("content-type", "")
            mime_type = raw_ct.split(";", 1)[0].strip().lower() or None
            hops.append(
                RedirectHop(
                    url=current.canonical_url,
                    status_code=resp.status_code,
                    resolved_ip=pinned_ip,
                    mime_type=mime_type,
                )
            )

            if mime_type in _BLOCKED_EXECUTABLE_MIME_TYPES:
                return RedirectResolutionResult(
                    final_parsed=current,
                    redirect_chain=tuple(hops),
                    blocked_by_ssrf=False,
                    block_reason=None,
                    executable_payload_detected=True,
                    content_limit_exceeded=False,
                    unsupported_mime_type=mime_type,
                    truncated_max_redirects=False,
                    fetch_error=None,
                )

            location = resp.headers.get("location")
            is_redirect = resp.status_code in {301, 302, 303, 307, 308} and bool(location)
            if not is_redirect:
                size_exceeded = resp.content_length_bytes > self._config.max_content_bytes
                unsupported_mime = (
                    mime_type
                    if (
                        mime_type is not None
                        and not any(
                            mime_type.startswith(prefix)
                            for prefix in self._config.allowed_mime_prefixes
                        )
                    )
                    else None
                )
                return RedirectResolutionResult(
                    final_parsed=current,
                    redirect_chain=tuple(hops),
                    blocked_by_ssrf=False,
                    block_reason=None,
                    executable_payload_detected=False,
                    content_limit_exceeded=size_exceeded,
                    unsupported_mime_type=unsupported_mime,
                    truncated_max_redirects=False,
                    fetch_error=None,
                )

            if hop_index >= self._config.max_redirects:
                return RedirectResolutionResult(
                    final_parsed=current,
                    redirect_chain=tuple(hops),
                    blocked_by_ssrf=False,
                    block_reason=None,
                    executable_payload_detected=False,
                    content_limit_exceeded=False,
                    unsupported_mime_type=None,
                    truncated_max_redirects=True,
                    fetch_error=None,
                )

            visited_urls.add(current.canonical_url)
            next_raw = urljoin(current.canonical_url, location or "")
            try:
                next_parsed = parse_and_canonicalize_url(next_raw)
            except UrlParseError as exc:
                return RedirectResolutionResult(
                    final_parsed=None,
                    redirect_chain=tuple(hops),
                    blocked_by_ssrf=True,
                    block_reason=f"UNSAFE_REDIRECT_TARGET: {exc.code.value}",
                    executable_payload_detected=False,
                    content_limit_exceeded=False,
                    unsupported_mime_type=None,
                    truncated_max_redirects=False,
                    fetch_error=None,
                )

            if next_parsed.canonical_url in visited_urls:
                return RedirectResolutionResult(
                    final_parsed=current,
                    redirect_chain=tuple(hops),
                    blocked_by_ssrf=False,
                    block_reason=None,
                    executable_payload_detected=False,
                    content_limit_exceeded=False,
                    unsupported_mime_type=None,
                    truncated_max_redirects=True,
                    fetch_error="Redirect loop detected.",
                    redirect_loop_detected=True,
                )
            current = next_parsed

        return RedirectResolutionResult(
            final_parsed=current,
            redirect_chain=tuple(hops),
            blocked_by_ssrf=False,
            block_reason=None,
            executable_payload_detected=False,
            content_limit_exceeded=False,
            unsupported_mime_type=None,
            truncated_max_redirects=True,
            fetch_error=None,
        )
