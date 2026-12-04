"""SSRF guard blocking private, loopback, link-local, metadata, and rebinding targets (AX-604)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
import ipaddress
import socket
import ssl
from typing import Any, Iterable, Protocol

import httpcore
from httpcore._backends.sync import SyncStream
import httpx

from ai_engine.url.parser import ALLOWED_SCHEMES, ParsedUrl, parse_and_canonicalize_url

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


def _unwrap_ip_address(
    ip_str: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Parse an IP string (stripping brackets/zone IDs) and unwrap ::ffff: v4-mapped."""
    clean = ip_str.strip("[]").split("%", 1)[0]
    ip_obj = ipaddress.ip_address(clean)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


class PinnedSsrfNetworkBackend(httpcore.SyncBackend):
    """Network backend pinning TCP sockets to a single pre-validated IP (SEC-01)."""

    def __init__(
        self,
        *,
        expected_host: str,
        pinned_ip: str,
        ssrf_guard: SsrfGuard,
        inner_backend: httpcore.NetworkBackend | None = None,
    ) -> None:
        super().__init__()
        self._expected_host = expected_host.strip("[]").lower()
        self._pinned_ip = ssrf_guard.validate_ip(pinned_ip, target=expected_host)
        self._ssrf_guard = ssrf_guard
        self._inner_backend = inner_backend
        self.connected_endpoints: list[tuple[str, int]] = []

    def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        raise SsrfBlockedError(
            SsrfBlockReason.UNSAFE_SCHEME,
            f"Blocked Unix socket connection '{path}' in pinned SSRF backend.",
            target=path,
        )

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        target = f"{host}:{port}"
        normalized_host = host.strip("[]").lower()
        if normalized_host != self._expected_host:
            raise SsrfBlockedError(
                SsrfBlockReason.BLOCKED_HOSTNAME,
                (
                    f"Blocked unpinned connection target '{host}' "
                    f"(expected '{self._expected_host}')."
                ),
                target=target,
            )

        safe_ip = self._ssrf_guard.validate_ip(self._pinned_ip, target=target)
        ip_obj = _unwrap_ip_address(safe_ip)
        canonical_ip = str(ip_obj)
        family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
        # Validate pure numeric address encoding so OS DNS cannot be invoked.
        socket.inet_pton(family, canonical_ip)

        self.connected_endpoints.append((canonical_ip, port))

        if self._inner_backend is not None:
            stream = self._inner_backend.connect_tcp(
                host=canonical_ip,
                port=port,
                timeout=timeout,
                local_address=local_address,
                socket_options=socket_options,
            )
            self._verify_stream_peer(stream, ip_obj, target)
            return stream

        sock: socket.socket | None = None
        try:
            sock = socket.socket(family, socket.SOCK_STREAM)
            if timeout is not None:
                sock.settimeout(timeout)
            if local_address is not None:
                sock.bind((local_address, 0))
            for option in socket_options or ():
                sock.setsockopt(*option)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            connect_addr: tuple[Any, ...] = (
                (canonical_ip, port, 0, 0)
                if family == socket.AF_INET6
                else (canonical_ip, port)
            )
            sock.connect(connect_addr)
            peer_raw = sock.getpeername()
            self._verify_peer_address(str(peer_raw[0]), ip_obj, target)
            return SyncStream(sock)
        except SsrfBlockedError:
            if sock is not None:
                sock.close()
            raise
        except socket.timeout as exc:
            if sock is not None:
                sock.close()
            raise httpcore.ConnectTimeout(str(exc)) from exc
        except OSError as exc:
            if sock is not None:
                sock.close()
            raise httpcore.ConnectError(str(exc)) from exc

    def _verify_peer_address(
        self,
        peer_ip_raw: str,
        expected_ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
        target: str,
    ) -> None:
        safe_peer = self._ssrf_guard.validate_ip(
            peer_ip_raw.strip("[]").split("%", 1)[0], target=target
        )
        if _unwrap_ip_address(safe_peer) != expected_ip:
            raise SsrfBlockedError(
                SsrfBlockReason.BLOCKED_HOSTNAME,
                f"Connected peer IP {safe_peer} does not match pinned IP {expected_ip}.",
                target=target,
            )

    def _verify_stream_peer(
        self,
        stream: httpcore.NetworkStream,
        expected_ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
        target: str,
    ) -> None:
        peer_addr = stream.get_extra_info("server_addr")
        if not isinstance(peer_addr, tuple) or not peer_addr:
            sock = stream.get_extra_info("socket")
            if sock is not None and hasattr(sock, "getpeername"):
                peer_addr = sock.getpeername()
        if not isinstance(peer_addr, tuple) or not peer_addr:
            stream.close()
            raise SsrfBlockedError(
                SsrfBlockReason.DNS_RESOLUTION_FAILED,
                "Pinned transport could not verify connected peer IP (fail-closed).",
                target=target,
            )
        try:
            self._verify_peer_address(str(peer_addr[0]), expected_ip, target)
        except Exception:
            stream.close()
            raise


class PinnedSsrfTransport(httpx.HTTPTransport):
    """httpx transport pinning connections to a validated IP with TLS SNI preserved."""

    def __init__(
        self,
        *,
        expected_host: str,
        pinned_ip: str,
        ssrf_guard: SsrfGuard | None = None,
        verify: ssl.SSLContext | str | bool = True,
        network_backend: httpcore.NetworkBackend | None = None,
    ) -> None:
        super().__init__(
            verify=verify,
            trust_env=False,
            proxy=None,
            http1=True,
            http2=False,
            limits=httpx.Limits(max_connections=4, max_keepalive_connections=0),
        )
        guard = ssrf_guard or SsrfGuard()
        self._expected_host = expected_host.strip("[]").lower()
        self._backend = PinnedSsrfNetworkBackend(
            expected_host=self._expected_host,
            pinned_ip=pinned_ip,
            ssrf_guard=guard,
            inner_backend=network_backend,
        )
        ssl_context = (
            verify
            if isinstance(verify, ssl.SSLContext)
            else httpx.create_ssl_context(verify=verify, trust_env=False)
        )
        self._pool.close()
        self._pool = httpcore.ConnectionPool(
            ssl_context=ssl_context,
            max_connections=4,
            max_keepalive_connections=0,
            http1=True,
            http2=False,
            network_backend=self._backend,
        )

    @property
    def network_backend(self) -> PinnedSsrfNetworkBackend:
        return self._backend

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        req_host = request.url.host.strip("[]").lower()
        if request.url.scheme not in ("http", "https") or req_host != self._expected_host:
            raise SsrfBlockedError(
                SsrfBlockReason.BLOCKED_HOSTNAME,
                f"Blocked request to unpinned URL host '{request.url.host}'.",
                target=str(request.url),
            )
        return super().handle_request(request)


def create_pinned_httpx_client(
    *,
    url: str,
    pinned_ip: str,
    ssrf_guard: SsrfGuard | None = None,
    timeout_seconds: float = 5.0,
    verify: ssl.SSLContext | str | bool = True,
    network_backend: httpcore.NetworkBackend | None = None,
) -> httpx.Client:
    """Create a redirect-disabled httpx.Client bound to a pre-validated IP."""
    guard = ssrf_guard or SsrfGuard()
    parsed = parse_and_canonicalize_url(url)
    guard.validate_parsed_url(parsed, resolve_dns=False)
    safe_pinned = guard.validate_ip(pinned_ip, target=parsed.canonical_url)

    if parsed.is_ip_literal and parsed.normalized_ip_literal is not None:
        safe_literal = guard.validate_ip(
            parsed.normalized_ip_literal, target=parsed.canonical_url
        )
        if _unwrap_ip_address(safe_literal) != _unwrap_ip_address(safe_pinned):
            raise SsrfBlockedError(
                SsrfBlockReason.BLOCKED_HOSTNAME,
                f"URL IP literal {safe_literal} does not match pinned IP {safe_pinned}.",
                target=parsed.canonical_url,
            )

    transport = PinnedSsrfTransport(
        expected_host=parsed.ascii_host,
        pinned_ip=safe_pinned,
        ssrf_guard=guard,
        verify=verify,
        network_backend=network_backend,
    )
    return httpx.Client(
        follow_redirects=False,
        timeout=timeout_seconds,
        trust_env=False,
        transport=transport,
    )
