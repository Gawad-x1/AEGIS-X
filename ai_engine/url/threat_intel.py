"""Threat-intelligence adapters with source and timestamp provenance (AX-605)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
import time
from typing import Protocol, runtime_checkable
from urllib.parse import urlsplit

import httpx

from ai_engine.url.parser import ParsedUrl


class ThreatIntelVerdict(StrEnum):
    CLEAN = "CLEAN"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS = "MALICIOUS"
    UNKNOWN = "UNKNOWN"
    LOOKUP_FAILED = "LOOKUP_FAILED"


@dataclass(frozen=True)
class ThreatIntelEntry:
    """Provenance-backed lookup result from a single threat-intelligence source."""

    source_name: str
    queried_at_utc: datetime
    verdict: ThreatIntelVerdict
    confidence: float | None
    reference_id: str | None
    feed_timestamp_utc: datetime | None
    error_detail: str | None = None


@runtime_checkable
class ThreatIntelAdapter(Protocol):
    """Adapter interface for URL/domain reputation sources (URLhaus, PhishTank, OpenPhish, etc.)."""

    @property
    def source_name(self) -> str:
        """Identifier of the threat-intelligence feed."""

    def lookup(self, parsed_url: ParsedUrl, *, now_utc: datetime | None = None) -> ThreatIntelEntry:
        """Check canonical URL or host against the reputation source."""


class LocalThreatFeedAdapter:
    """Offline/cached threat-intel feed adapter with explicit provenance timestamps."""

    def __init__(
        self,
        *,
        source_name: str,
        malicious_urls: set[str] | None = None,
        malicious_domains: set[str] | None = None,
        benign_domains: set[str] | None = None,
        feed_timestamp_utc: datetime | None = None,
    ) -> None:
        self._source_name = source_name
        self._malicious_urls = {u.strip() for u in (malicious_urls or set())}
        self._malicious_domains = {d.strip().lower() for d in (malicious_domains or set())}
        self._benign_domains = {d.strip().lower() for d in (benign_domains or set())}
        self._feed_timestamp = (
            feed_timestamp_utc or datetime(2026, 11, 26, 0, 0, 0, tzinfo=timezone.utc)
        ).astimezone(timezone.utc)

    @property
    def source_name(self) -> str:
        return self._source_name

    def lookup(self, parsed_url: ParsedUrl, *, now_utc: datetime | None = None) -> ThreatIntelEntry:
        queried_at = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        host = parsed_url.ascii_host.lower()
        registrable = ".".join(host.split(".")[-2:]) if "." in host else host

        if parsed_url.canonical_url in self._malicious_urls:
            return ThreatIntelEntry(
                source_name=self._source_name,
                queried_at_utc=queried_at,
                verdict=ThreatIntelVerdict.MALICIOUS,
                confidence=0.95,
                reference_id=f"{self._source_name}:exact-url",
                feed_timestamp_utc=self._feed_timestamp,
            )
        if host in self._malicious_domains or registrable in self._malicious_domains:
            return ThreatIntelEntry(
                source_name=self._source_name,
                queried_at_utc=queried_at,
                verdict=ThreatIntelVerdict.MALICIOUS,
                confidence=0.88,
                reference_id=f"{self._source_name}:domain-match",
                feed_timestamp_utc=self._feed_timestamp,
            )
        if host in self._benign_domains or registrable in self._benign_domains:
            return ThreatIntelEntry(
                source_name=self._source_name,
                queried_at_utc=queried_at,
                verdict=ThreatIntelVerdict.CLEAN,
                confidence=0.85,
                reference_id=f"{self._source_name}:allowlist",
                feed_timestamp_utc=self._feed_timestamp,
            )

        return ThreatIntelEntry(
            source_name=self._source_name,
            queried_at_utc=queried_at,
            verdict=ThreatIntelVerdict.UNKNOWN,
            confidence=None,
            reference_id=None,
            feed_timestamp_utc=self._feed_timestamp,
        )


class RemoteTextFeedAdapter:
    """Cached HTTPS plain-text URL/domain reputation feed adapter with timeout & failure safety."""

    def __init__(
        self,
        *,
        source_name: str,
        feed_url: str,
        cache_ttl_seconds: float = 3600.0,
        timeout_seconds: float = 4.0,
        headers: dict[str, str] | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._source_name = source_name
        self._feed_url = feed_url
        self._cache_ttl_seconds = cache_ttl_seconds
        self._timeout_seconds = timeout_seconds
        self._headers = dict(headers or {})
        self._transport = transport
        self._cached_urls: set[str] = set()
        self._cached_hosts: set[str] = set()
        self._last_refresh_monotonic: float | None = None
        self._last_feed_timestamp: datetime | None = None

    @property
    def source_name(self) -> str:
        return self._source_name

    def _refresh_if_needed(self, now_utc: datetime) -> None:
        now_mono = time.monotonic()
        if (
            self._last_refresh_monotonic is not None
            and (now_mono - self._last_refresh_monotonic) < self._cache_ttl_seconds
        ):
            return
        client_kwargs: dict[str, object] = {
            "timeout": self._timeout_seconds,
            "follow_redirects": False,
            "transport": self._transport,
        }
        if self._transport is None:
            client_kwargs["trust_env"] = False
        with httpx.Client(**client_kwargs) as client:  # type: ignore[arg-type]
            resp = client.get(self._feed_url, headers=self._headers)
            resp.raise_for_status()
            lines = resp.text.splitlines()
        urls: set[str] = set()
        hosts: set[str] = set()
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            urls.add(line)
            parsed = urlsplit(line)
            if parsed.hostname:
                hosts.add(parsed.hostname.lower())
        self._cached_urls = urls
        self._cached_hosts = hosts
        self._last_refresh_monotonic = now_mono
        self._last_feed_timestamp = now_utc

    def lookup(self, parsed_url: ParsedUrl, *, now_utc: datetime | None = None) -> ThreatIntelEntry:
        queried_at = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        self._refresh_if_needed(queried_at)
        host = parsed_url.ascii_host.lower()
        if parsed_url.canonical_url in self._cached_urls:
            return ThreatIntelEntry(
                source_name=self._source_name,
                queried_at_utc=queried_at,
                verdict=ThreatIntelVerdict.MALICIOUS,
                confidence=0.94,
                reference_id=f"{self._source_name}:url-hit",
                feed_timestamp_utc=self._last_feed_timestamp,
            )
        if host in self._cached_hosts:
            return ThreatIntelEntry(
                source_name=self._source_name,
                queried_at_utc=queried_at,
                verdict=ThreatIntelVerdict.SUSPICIOUS,
                confidence=0.72,
                reference_id=f"{self._source_name}:host-hit",
                feed_timestamp_utc=self._last_feed_timestamp,
            )
        return ThreatIntelEntry(
            source_name=self._source_name,
            queried_at_utc=queried_at,
            verdict=ThreatIntelVerdict.UNKNOWN,
            confidence=None,
            reference_id=None,
            feed_timestamp_utc=self._last_feed_timestamp,
        )


class UrlHausFeedAdapter(RemoteTextFeedAdapter):
    """abuse.ch URLhaus live online payload feed adapter (supports Auth-Key since Oct 2026)."""

    def __init__(
        self,
        *,
        feed_url: str = "https://urlhaus.abuse.ch/downloads/text_online/",
        auth_key: str | None = None,
        cache_ttl_seconds: float = 3600.0,
        timeout_seconds: float = 4.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        cleaned_key = auth_key.strip() if auth_key is not None else ""
        self._has_auth_key = bool(cleaned_key)
        headers = {"Auth-Key": cleaned_key} if cleaned_key else None
        super().__init__(
            source_name="urlhaus",
            feed_url=feed_url,
            cache_ttl_seconds=cache_ttl_seconds,
            timeout_seconds=timeout_seconds,
            headers=headers,
            transport=transport,
        )

    @property
    def has_auth_key(self) -> bool:
        """Whether an explicit URLhaus Auth-Key was configured (never exposes the key)."""
        return self._has_auth_key

    def __repr__(self) -> str:
        return f"UrlHausFeedAdapter(feed_url={self._feed_url!r}, has_auth_key={self._has_auth_key})"


class OpenPhishFeedAdapter(RemoteTextFeedAdapter):
    """OpenPhish community phishing feed adapter."""

    def __init__(
        self,
        *,
        feed_url: str = "https://openphish.com/feed.txt",
        cache_ttl_seconds: float = 3600.0,
        timeout_seconds: float = 4.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        super().__init__(
            source_name="openphish",
            feed_url=feed_url,
            cache_ttl_seconds=cache_ttl_seconds,
            timeout_seconds=timeout_seconds,
            transport=transport,
        )


class CompositeThreatIntel:
    """Queries multiple ThreatIntelAdapters safely, recording all results and failures."""

    def __init__(self, adapters: list[ThreatIntelAdapter] | None = None) -> None:
        self._adapters = list(adapters or [])

    def query_all(
        self, parsed_url: ParsedUrl, *, now_utc: datetime | None = None
    ) -> tuple[ThreatIntelEntry, ...]:
        queried_at = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        entries: list[ThreatIntelEntry] = []
        for adapter in self._adapters:
            try:
                entries.append(adapter.lookup(parsed_url, now_utc=queried_at))
            except httpx.HTTPStatusError as exc:
                status_code = exc.response.status_code
                if status_code in {401, 403}:
                    safe_detail = (
                        f"HTTP {status_code} from provider '{adapter.source_name}': "
                        "missing or rejected Auth-Key credential."
                    )
                else:
                    safe_detail = f"HTTP {status_code} from provider '{adapter.source_name}'."
                entries.append(
                    ThreatIntelEntry(
                        source_name=adapter.source_name,
                        queried_at_utc=queried_at,
                        verdict=ThreatIntelVerdict.LOOKUP_FAILED,
                        confidence=None,
                        reference_id=None,
                        feed_timestamp_utc=None,
                        error_detail=safe_detail,
                    )
                )
            except Exception as exc:
                entries.append(
                    ThreatIntelEntry(
                        source_name=adapter.source_name,
                        queried_at_utc=queried_at,
                        verdict=ThreatIntelVerdict.LOOKUP_FAILED,
                        confidence=None,
                        reference_id=None,
                        feed_timestamp_utc=None,
                        error_detail=f"{type(exc).__name__}: {str(exc)[:160]}",
                    )
                )
        return tuple(entries)
