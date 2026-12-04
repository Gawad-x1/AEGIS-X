"""Disposable isolated sandbox interface for optional URL page inspection (AX-607)."""

from __future__ import annotations

from dataclasses import dataclass
import re
import ssl
from typing import Protocol, runtime_checkable

import httpcore
import httpx
from pydantic import BaseModel, ConfigDict, Field

from ai_engine.url.parser import ParsedUrl
from ai_engine.url.ssrf import (
    SsrfBlockReason,
    SsrfBlockedError,
    SsrfGuard,
    create_pinned_httpx_client,
)

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_PASSWORD_INPUT_RE = re.compile(
    r"<input\b[^>]*type\s*=\s*['\"]?password['\"]?", re.IGNORECASE
)


class SandboxInspectionPolicy(BaseModel):
    """Hard isolation constraints for containerized URL inspection workers."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    execution_disabled: bool = True  # Never execute downloaded APK/EXE/scripts
    timeout_seconds: float = Field(default=6.0, gt=0.5, le=20.0)
    max_download_bytes: int = Field(default=512 * 1024, gt=0)
    allow_internal_network: bool = False
    read_only_root_fs: bool = True


@dataclass(frozen=True)
class SandboxInspectionResult:
    """Result from an isolated URL sandbox worker."""

    executed_in_sandbox: bool
    available: bool
    indicators: tuple[str, ...]
    page_title_redacted: str | None
    form_password_field_detected: bool
    notes: str


@runtime_checkable
class UrlSandboxInterface(Protocol):
    """Interface for isolated Docker-based dynamic page inspection."""

    def inspect_in_sandbox(self, parsed_url: ParsedUrl) -> SandboxInspectionResult:
        """Inspect a pre-SSRF-validated URL inside a disposable container."""


class StubUnavailableSandbox:
    """Safe default when no Docker sandbox worker is attached (never fakes inspection)."""

    def __init__(
        self,
        *,
        ssrf_guard: SsrfGuard | None = None,
        policy: SandboxInspectionPolicy | None = None,
    ) -> None:
        self._ssrf = ssrf_guard or SsrfGuard()
        self._policy = policy or SandboxInspectionPolicy()

    @property
    def policy(self) -> SandboxInspectionPolicy:
        return self._policy

    def inspect_in_sandbox(self, parsed_url: ParsedUrl) -> SandboxInspectionResult:
        try:
            self._ssrf.validate_parsed_url(parsed_url, resolve_dns=False)
        except SsrfBlockedError as exc:
            return SandboxInspectionResult(
                executed_in_sandbox=False,
                available=False,
                indicators=(f"SSRF_BLOCKED:{exc.reason.value}",),
                page_title_redacted=None,
                form_password_field_detected=False,
                notes=exc.message,
            )

        return SandboxInspectionResult(
            executed_in_sandbox=False,
            available=False,
            indicators=(),
            page_title_redacted=None,
            form_password_field_detected=False,
            notes="Isolated Docker URL sandbox worker not connected; returning static inspection only.",
        )


class BoundedHttpSandbox:
    """Bounded read-only HTTP content & form sandbox worker (never executes binaries/scripts)."""

    def __init__(
        self,
        *,
        ssrf_guard: SsrfGuard | None = None,
        policy: SandboxInspectionPolicy | None = None,
        transport: httpx.BaseTransport | None = None,
        verify: ssl.SSLContext | str | bool = True,
        network_backend: httpcore.NetworkBackend | None = None,
    ) -> None:
        if transport is not None and not isinstance(transport, httpx.MockTransport):
            raise TypeError(
                "BoundedHttpSandbox only permits httpx.MockTransport for injected transports; "
                "live network inspection must use create_pinned_httpx_client."
            )
        self._ssrf = ssrf_guard or SsrfGuard()
        self._policy = policy or SandboxInspectionPolicy()
        self._transport = transport
        self._verify = verify
        self._network_backend = network_backend

    @property
    def policy(self) -> SandboxInspectionPolicy:
        return self._policy

    def inspect_in_sandbox(self, parsed_url: ParsedUrl) -> SandboxInspectionResult:
        if self._transport is not None and not isinstance(
            self._transport, httpx.MockTransport
        ):
            raise TypeError(
                "BoundedHttpSandbox cannot execute non-mock injected transports."
            )
        try:
            ssrf_res = self._ssrf.validate_parsed_url(
                parsed_url, resolve_dns=(self._transport is None)
            )
            pinned_ip: str | None = None
            if self._transport is None:
                if not ssrf_res.resolved_ips:
                    raise SsrfBlockedError(
                        SsrfBlockReason.DNS_RESOLUTION_FAILED,
                        f"No validated IP available for '{parsed_url.ascii_host}'.",
                        target=parsed_url.canonical_url,
                    )
                pinned_ip = ssrf_res.resolved_ips[0]
        except SsrfBlockedError as exc:
            return SandboxInspectionResult(
                executed_in_sandbox=False,
                available=True,
                indicators=(f"SSRF_BLOCKED:{exc.reason.value}",),
                page_title_redacted=None,
                form_password_field_detected=False,
                notes=exc.message,
            )

        indicators: list[str] = []
        raw_chunks = bytearray()
        content_type = ""
        content_disp = ""
        try:
            client = (
                httpx.Client(
                    timeout=self._policy.timeout_seconds,
                    follow_redirects=False,
                    trust_env=False,
                    transport=self._transport,
                )
                if self._transport is not None
                else create_pinned_httpx_client(
                    url=parsed_url.canonical_url,
                    pinned_ip=pinned_ip or "",
                    ssrf_guard=self._ssrf,
                    timeout_seconds=self._policy.timeout_seconds,
                    verify=self._verify,
                    network_backend=self._network_backend,
                )
            )
            with client:
                with client.stream("GET", parsed_url.canonical_url) as resp:
                    content_type = resp.headers.get("content-type", "").lower()
                    content_disp = resp.headers.get("content-disposition", "").lower()
                    for chunk in resp.iter_bytes():
                        remaining = self._policy.max_download_bytes - len(raw_chunks)
                        if remaining <= 0:
                            indicators.append("SANDBOX_CONTENT_TRUNCATED")
                            break
                        raw_chunks.extend(chunk[:remaining])
        except SsrfBlockedError as exc:
            return SandboxInspectionResult(
                executed_in_sandbox=False,
                available=True,
                indicators=(f"SSRF_BLOCKED:{exc.reason.value}",),
                page_title_redacted=None,
                form_password_field_detected=False,
                notes=exc.message,
            )
        except Exception as exc:
            return SandboxInspectionResult(
                executed_in_sandbox=True,
                available=True,
                indicators=("SANDBOX_FETCH_FAILED",),
                page_title_redacted=None,
                form_password_field_detected=False,
                notes=f"Isolated HTTP fetch failed safely: {exc}",
            )

        if (
            "application/vnd.android.package-archive" in content_type
            or "application/x-msdownload" in content_type
            or ".apk" in content_disp
            or ".exe" in content_disp
            or raw_chunks.startswith(b"PK\x03\x04")
            or raw_chunks.startswith(b"MZ")
        ):
            indicators.append("SANDBOX_EXECUTABLE_ARTIFACT_DETECTED")

        text_sample = raw_chunks.decode("utf-8", errors="ignore")
        title_match = _TITLE_RE.search(text_sample)
        redacted_title = (
            re.sub(r"\s+", " ", title_match.group(1)).strip()[:80]
            if title_match
            else None
        )
        has_pw = bool(_PASSWORD_INPUT_RE.search(text_sample))
        if has_pw:
            indicators.append("SANDBOX_CREDENTIAL_FORM_DETECTED")

        return SandboxInspectionResult(
            executed_in_sandbox=True,
            available=True,
            indicators=tuple(dict.fromkeys(indicators)),
            page_title_redacted=redacted_title,
            form_password_field_detected=has_pw,
            notes="Bounded read-only inspection completed with execution_disabled=True.",
        )
