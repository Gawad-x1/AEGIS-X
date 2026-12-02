"""SSRF guard blocking private, loopback, link-local, metadata, and rebinding targets (AX-604)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
import ipaddress
import socket
from typing import Protocol

from ai_engine.url.parser import ALLOWED_SCHEMES, ParsedUrl

_BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
        "instance-data",
        "169.254.169.254",
    }
)

_BLOCKED_HOST_SUFFIXES: tuple[str, ...] = (".localhost", ".local", ".internal", ".arpa")

_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")
_AWS_V6_METADATA = ipaddress.IPv6Address("fd00:ec2::254")


class SsrfBlockReason(StrEnum):
    UNSAFE_SCHEME = "UNSAFE_SCHEME"
    BLOCKED_HOSTNAME = "BLOCKED_HOSTNAME"
    DNS_RESOLUTION_FAILED = "DNS_RESOLUTION_FAILED"
    LOOPBACK_IP = "LOOPBACK_IP"
    PRIVATE_IP = "PRIVATE_IP"
    LINK_LOCAL_OR_METADATA_IP = "LINK_LOCAL_OR_METADATA_IP"
    MULTICAST_OR_RESERVED_IP = "MULTICAST_OR_RESERVED_IP"


class SsrfBlockedError(PermissionError):
    """Raised when a URL or redirect destination targets an internal/unsafe destination."""

    def __init__(self, reason: SsrfBlockReason, message: str, *, target: str) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message
        self.target = target


class DnsResolver(Protocol):
    """Injectable DNS resolver for deterministic SSRF & DNS-rebinding tests."""

    def resolve(self, hostname: str) -> list[str]:
        """Resolve a hostname into one or more IPv4/IPv6 string addresses."""


class SystemDnsResolver:
    """Default system DNS resolver using socket.getaddrinfo."""

    def resolve(self, hostname: str) -> list[str]:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        ips: list[str] = []
        for info in infos:
            sockaddr = info[4]
            if sockaddr:
                ip_str = str(sockaddr[0]).split("%", 1)[0]
                if ip_str not in ips:
                    ips.append(ip_str)
        return ips


@dataclass(frozen=True)
class SsrfValidationResult:
    """Validated public IP addresses cleared for safe isolated fetching."""

    hostname: str
    resolved_ips: tuple[str, ...]


class SsrfGuard:
    """Validates schemes, hostnames, IP literals, and DNS resolutions against SSRF."""

    def __init__(self, dns_resolver: DnsResolver | None = None) -> None:
        self._dns = dns_resolver or SystemDnsResolver()

    def validate_ip(self, ip_str: str, *, target: str) -> str:
        """Check whether a single IP address is globally routable and public."""
        try:
            ip_obj = ipaddress.ip_address(ip_str.strip("[]"))
        except ValueError as exc:
            raise SsrfBlockedError(
                SsrfBlockReason.DNS_RESOLUTION_FAILED,
                f"Invalid IP address '{ip_str}': {exc}",
                target=target,
            ) from exc

        # Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped

        if ip_obj.is_loopback:
            raise SsrfBlockedError(
                SsrfBlockReason.LOOPBACK_IP,
                f"Blocked loopback destination IP {ip_obj}.",
                target=target,
            )
        if ip_obj.is_link_local or ip_obj == _AWS_V6_METADATA:
            raise SsrfBlockedError(
                SsrfBlockReason.LINK_LOCAL_OR_METADATA_IP,
                f"Blocked link-local or cloud metadata IP {ip_obj}.",
                target=target,
            )
        if ip_obj.is_private or (
            isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NETWORK
        ):
            raise SsrfBlockedError(
                SsrfBlockReason.PRIVATE_IP,
                f"Blocked private/internal network IP {ip_obj}.",
                target=target,
            )
        if ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified:
            raise SsrfBlockedError(
                SsrfBlockReason.MULTICAST_OR_RESERVED_IP,
                f"Blocked multicast/reserved/unspecified IP {ip_obj}.",
                target=target,
            )
        if not ip_obj.is_global:
            raise SsrfBlockedError(
                SsrfBlockReason.PRIVATE_IP,
                f"Blocked non-global IP {ip_obj}.",
                target=target,
            )
        return str(ip_obj)

    def validate_parsed_url(
        self,
        parsed: ParsedUrl,
        *,
        resolve_dns: bool = True,
    ) -> SsrfValidationResult:
        """Validate a ParsedUrl and optionally resolve & check all DNS records."""
        if parsed.scheme not in ALLOWED_SCHEMES:
            raise SsrfBlockedError(
                SsrfBlockReason.UNSAFE_SCHEME,
                f"Blocked scheme '{parsed.scheme}'.",
                target=parsed.canonical_url,
            )

        host = parsed.ascii_host.lower()
        if host in _BLOCKED_METADATA_HOSTS or host.endswith(_BLOCKED_HOST_SUFFIXES):
            raise SsrfBlockedError(
                SsrfBlockReason.BLOCKED_HOSTNAME,
                f"Blocked internal/metadata hostname '{host}'.",
                target=parsed.canonical_url,
            )

        if parsed.is_ip_literal and parsed.normalized_ip_literal is not None:
            safe_ip = self.validate_ip(
                parsed.normalized_ip_literal, target=parsed.canonical_url
            )
            return SsrfValidationResult(hostname=host, resolved_ips=(safe_ip,))

        if not resolve_dns:
            return SsrfValidationResult(hostname=host, resolved_ips=())

        try:
            raw_ips = self._dns.resolve(host)
        except OSError as exc:
            raise SsrfBlockedError(
                SsrfBlockReason.DNS_RESOLUTION_FAILED,
                f"DNS resolution failed for '{host}': {exc}",
                target=parsed.canonical_url,
            ) from exc

        if not raw_ips:
            raise SsrfBlockedError(
                SsrfBlockReason.DNS_RESOLUTION_FAILED,
                f"DNS returned no addresses for '{host}'.",
                target=parsed.canonical_url,
            )

        # Every returned IP must pass validation (defeats mixed public/private DNS rebinding)
        validated_ips = tuple(
            self.validate_ip(ip, target=parsed.canonical_url) for ip in raw_ips
        )
        return SsrfValidationResult(hostname=host, resolved_ips=validated_ips)
