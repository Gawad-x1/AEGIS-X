"""SEC-01 tests verifying real socket DNS pinning and SSRF rebinding protection."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import ssl
import threading
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import httpcore
import httpx
import pytest

from ai_engine.url.parser import parse_and_canonicalize_url
from ai_engine.url.resolver import (
    HttpHopResponse,
    HttpxPinnedTransport,
    SafeRedirectResolver,
)
from ai_engine.url.sandbox import BoundedHttpSandbox
from ai_engine.url.ssrf import (
    PinnedSsrfNetworkBackend,
    SsrfBlockedError,
    SsrfBlockReason,
    SsrfGuard,
    create_pinned_httpx_client,
)


class _MutatingDnsResolver:
    """Returns a configured sequence of IP lists per lookup invocation."""

    def __init__(self, mapping: dict[str, list[list[str]]]) -> None:
        self._mapping = mapping
        self.calls: list[str] = []
        self._counts: dict[str, int] = {}

    def resolve(self, hostname: str) -> list[str]:
        self.calls.append(hostname)
        idx = self._counts.get(hostname, 0)
        self._counts[hostname] = idx + 1
        seq = self._mapping.get(hostname)
        if not seq:
            raise OSError(f"Unmapped hostname {hostname}")
        return seq[min(idx, len(seq) - 1)]


class _ControlledSimPublicGuard(SsrfGuard):
    """Test SsrfGuard treating ONLY explicitly designated simulated public IPs (e.g. 127.0.0.2) as public,
    while keeping 127.0.0.1, 169.254.169.254, and all other private/IPv6 local ranges blocked."""

    def __init__(self, *, dns_resolver: Any, simulated_public_ips: set[str]) -> None:
        super().__init__(dns_resolver=dns_resolver)
        self._simulated_public_ips = simulated_public_ips

    def validate_ip(self, ip_str: str, *, target: str) -> str:
        clean = ip_str.strip("[]")
        if clean in self._simulated_public_ips:
            return clean
        return super().validate_ip(ip_str, target=target)


class _RecordingSyncBackend(httpcore.SyncBackend):
    """Wraps real httpcore.SyncBackend to record every TCP connect_tcp(host, port)."""

    def __init__(self, *, fail_connect: bool = False) -> None:
        super().__init__()
        self._fail_connect = fail_connect
        self.connect_calls: list[tuple[str, int]] = []

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.NetworkStream:
        self.connect_calls.append((host, port))
        if self._fail_connect:
            raise httpcore.ConnectError(f"Simulated offline peer {host}:{port}")
        return super().connect_tcp(
            host=host,
            port=port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )


def _start_test_http_server(
    bind_ip: str,
    *,
    status_code: int = 200,
    headers: dict[str, str] | None = None,
    body: bytes = b"<html><title>Legit Page</title><body>ok</body></html>",
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[ThreadingHTTPServer, list[tuple[str, str | None, str]]]:
    recorded_requests: list[tuple[str, str | None, str]] = []
    resp_headers = headers or {"Content-Type": "text/html; charset=utf-8"}

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            local_ip = str(self.connection.getsockname()[0]).split("%", 1)[0]
            recorded_requests.append((self.path, self.headers.get("Host"), local_ip))
            self.send_response(status_code)
            for k, v in resp_headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return None

    server = ThreadingHTTPServer((bind_ip, 0), _Handler)
    if ssl_context is not None:
        server.socket = ssl_context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, recorded_requests


def _write_san_cert_pair(tmp_path: Path, san_dns: str) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, san_dns)]
    )
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(san_dns)]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / f"{san_dns}.crt.pem"
    key_path = tmp_path / f"{san_dns}.key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def test_python_dns_rebinding_uses_single_lookup_and_pins_real_socket() -> None:
    trap_server, trap_hits = _start_test_http_server(
        "127.0.0.1",
        body=b"<html><title>REBIND TRAP HIT</title></html>",
    )
    pub_server, pub_hits = _start_test_http_server(
        "127.0.0.2",
        body=b"<html><title>Pinned Destination</title></html>",
    )
    try:
        pub_port = pub_server.server_address[1]
        dns = _MutatingDnsResolver(
            {
                "rebind-test.example": [
                    ["127.0.0.2"],  # Lookup 1 (validated)
                    ["127.0.0.1"],  # Lookup 2 (rebind attempt if re-resolved!)
                    ["169.254.169.254"],
                ]
            }
        )
        guard = _ControlledSimPublicGuard(
            dns_resolver=dns, simulated_public_ips={"127.0.0.2"}
        )
        spy_backend = _RecordingSyncBackend()
        resolver = SafeRedirectResolver(
            ssrf_guard=guard,
            transport=HttpxPinnedTransport(ssrf_guard=guard, network_backend=spy_backend),
        )
        parsed = parse_and_canonicalize_url(
            f"http://rebind-test.example:{pub_port}/verify"
        )
        res = resolver.resolve(parsed)

        assert res.blocked_by_ssrf is False
        assert res.fetch_error is None
        assert dns.calls == ["rebind-test.example"]
        assert spy_backend.connect_calls == [("127.0.0.2", pub_port)]
        assert trap_hits == []
        assert pub_hits == [("/verify", f"rebind-test.example:{pub_port}", "127.0.0.2")]
        assert res.redirect_chain[0].resolved_ip == "127.0.0.2"
    finally:
        trap_server.shutdown()
        trap_server.server_close()
        pub_server.shutdown()
        pub_server.server_close()


def test_real_default_ssrf_guard_pins_first_ip_without_second_dns_or_trap_hit() -> None:
    trap_server, trap_hits = _start_test_http_server("127.0.0.1")
    try:
        trap_port = trap_server.server_address[1]
        dns = _MutatingDnsResolver(
            {
                "attacker-rebind.example": [
                    ["93.184.216.34"],
                    ["127.0.0.1"],
                    ["169.254.169.254"],
                ]
            }
        )
        guard = SsrfGuard(dns_resolver=dns)
        spy_backend = _RecordingSyncBackend(fail_connect=True)
        resolver = SafeRedirectResolver(
            ssrf_guard=guard,
            transport=HttpxPinnedTransport(ssrf_guard=guard, network_backend=spy_backend),
        )
        parsed = parse_and_canonicalize_url(
            f"http://attacker-rebind.example:{trap_port}/payload"
        )
        res = resolver.resolve(parsed)

        # Must resolve DNS strictly once and attempt TCP connect ONLY to 93.184.216.34.
        assert dns.calls == ["attacker-rebind.example"]
        assert spy_backend.connect_calls == [("93.184.216.34", trap_port)]
        assert trap_hits == []
        assert res.fetch_error is not None
    finally:
        trap_server.shutdown()
        trap_server.server_close()


@pytest.mark.parametrize(
    ("bad_ip", "expected_reason"),
    [
        ("127.0.0.1", SsrfBlockReason.LOOPBACK_IP),
        ("169.254.169.254", SsrfBlockReason.LINK_LOCAL_OR_METADATA_IP),
        ("10.0.0.1", SsrfBlockReason.PRIVATE_IP),
        ("100.64.0.1", SsrfBlockReason.PRIVATE_IP),
        ("::1", SsrfBlockReason.LOOPBACK_IP),
        ("fc00::1", SsrfBlockReason.PRIVATE_IP),
        ("fd00:ec2::254", SsrfBlockReason.LINK_LOCAL_OR_METADATA_IP),
        ("::ffff:127.0.0.1", SsrfBlockReason.LOOPBACK_IP),
        ("not-an-ip.example", SsrfBlockReason.DNS_RESOLUTION_FAILED),
    ],
)
def test_direct_pinned_transport_rejects_non_public_pinned_ips(
    bad_ip: str, expected_reason: SsrfBlockReason
) -> None:
    transport = HttpxPinnedTransport()
    with pytest.raises(SsrfBlockedError) as exc_info:
        transport.fetch_hop(
            url="https://example.com/",
            pinned_ip=bad_ip,
            timeout_seconds=2.0,
            max_content_bytes=1024,
        )
    assert exc_info.value.reason == expected_reason


def test_peer_ip_mismatch_fails_closed_in_transport_and_sandbox() -> None:
    class _MismatchedPeerStream(httpcore.NetworkStream):
        def __init__(self) -> None:
            self.closed = False

        def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
            return b""

        def write(self, buffer: bytes, timeout: float | None = None) -> None:
            return None

        def close(self) -> None:
            self.closed = True

        def get_extra_info(self, info: str) -> Any:
            if info == "server_addr":
                return ("127.0.0.1", 80)
            return None

    class _DishonestBackend(httpcore.NetworkBackend):
        def __init__(self) -> None:
            self.last_stream: _MismatchedPeerStream | None = None

        def connect_tcp(
            self,
            host: str,
            port: int,
            timeout: float | None = None,
            local_address: str | None = None,
            socket_options: Any = None,
        ) -> httpcore.NetworkStream:
            self.last_stream = _MismatchedPeerStream()
            return self.last_stream

    dns = _MutatingDnsResolver({"spoof-peer.example": [["93.184.216.34"]]})
    guard = SsrfGuard(dns_resolver=dns)

    dishonest = _DishonestBackend()
    resolver = SafeRedirectResolver(
        ssrf_guard=guard,
        transport=HttpxPinnedTransport(ssrf_guard=guard, network_backend=dishonest),
    )
    res = resolver.resolve(parse_and_canonicalize_url("http://spoof-peer.example/"))
    assert res.blocked_by_ssrf is True
    assert dishonest.last_stream is not None
    assert dishonest.last_stream.closed is True

    dishonest_sb = _DishonestBackend()
    sandbox = BoundedHttpSandbox(ssrf_guard=guard, network_backend=dishonest_sb)
    sb_res = sandbox.inspect_in_sandbox(parse_and_canonicalize_url("http://spoof-peer.example/"))
    assert sb_res.executed_in_sandbox is False
    assert any(ind.startswith("SSRF_BLOCKED:") for ind in sb_res.indicators)
    assert dishonest_sb.last_stream is not None
    assert dishonest_sb.last_stream.closed is True


def test_tls_sni_and_certificate_hostname_verification_intact_when_pinned(
    tmp_path: Path,
) -> None:
    good_cert, good_key = _write_san_cert_pair(tmp_path, "rebind-tls.example")
    wrong_cert, wrong_key = _write_san_cert_pair(tmp_path, "wrong-host.example")

    server_ctx_good = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx_good.load_cert_chain(certfile=str(good_cert), keyfile=str(good_key))

    recorded_sni: list[str | None] = []

    def _sni_cb(sock: ssl.SSLSocket, server_name: str | None, ctx: ssl.SSLContext) -> None:
        recorded_sni.append(server_name)

    server_ctx_good.sni_callback = _sni_cb

    https_server, https_hits = _start_test_http_server(
        "127.0.0.2",
        ssl_context=server_ctx_good,
        body=b"<html><title>TLS Verified</title><input type='password'></html>",
    )

    server_ctx_wrong = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx_wrong.load_cert_chain(certfile=str(wrong_cert), keyfile=str(wrong_key))
    wrong_server, _ = _start_test_http_server(
        "127.0.0.2",
        ssl_context=server_ctx_wrong,
        body=b"<html><title>Wrong Cert</title></html>",
    )

    try:
        good_port = https_server.server_address[1]
        wrong_port = wrong_server.server_address[1]

        client_verify_ctx = ssl.create_default_context(cafile=str(good_cert))
        assert client_verify_ctx.check_hostname is True
        assert client_verify_ctx.verify_mode == ssl.CERT_REQUIRED

        dns = _MutatingDnsResolver(
            {
                "rebind-tls.example": [["127.0.0.2"], ["127.0.0.1"]],
                "wrong-tls.example": [["127.0.0.2"]],
            }
        )
        guard = _ControlledSimPublicGuard(
            dns_resolver=dns, simulated_public_ips={"127.0.0.2"}
        )

        # 1. Valid cert SAN matching original domain succeeds over IP-pinned socket with SNI.
        sandbox = BoundedHttpSandbox(ssrf_guard=guard, verify=client_verify_ctx)
        sb_res = sandbox.inspect_in_sandbox(
            parse_and_canonicalize_url(f"https://rebind-tls.example:{good_port}/login")
        )
        assert sb_res.executed_in_sandbox is True
        assert sb_res.page_title_redacted == "TLS Verified"
        assert sb_res.form_password_field_detected is True
        assert recorded_sni == ["rebind-tls.example"]
        assert https_hits == [
            ("/login", f"rebind-tls.example:{good_port}", "127.0.0.2")
        ]
        assert dns.calls == ["rebind-tls.example"]

        # 2. Wrong cert SAN MUST fail TLS hostname verification (not bypassed!).
        wrong_verify_ctx = ssl.create_default_context(cafile=str(wrong_cert))
        sandbox_wrong = BoundedHttpSandbox(ssrf_guard=guard, verify=wrong_verify_ctx)
        wrong_res = sandbox_wrong.inspect_in_sandbox(
            parse_and_canonicalize_url(f"https://wrong-tls.example:{wrong_port}/login")
        )
        assert "SANDBOX_FETCH_FAILED" in wrong_res.indicators
    finally:
        https_server.shutdown()
        https_server.server_close()
        wrong_server.shutdown()
        wrong_server.server_close()


@pytest.mark.parametrize(
    "redirect_target",
    [
        "http://127.0.0.1:{trap_port}/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]:80/internal",
        "http://[fc00::1]/internal",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://hop2-rebind.example/secret",
    ],
)
def test_per_hop_redirect_blocks_private_ipv4_ipv6_and_dns_rebind_targets(
    redirect_target: str,
) -> None:
    trap_server, trap_hits = _start_test_http_server("127.0.0.1")
    trap_port = trap_server.server_address[1]
    resolved_target = redirect_target.format(trap_port=trap_port)

    hop1_server, _ = _start_test_http_server(
        "127.0.0.2",
        status_code=302,
        headers={"Location": resolved_target},
        body=b"",
    )
    try:
        hop1_port = hop1_server.server_address[1]
        dns = _MutatingDnsResolver(
            {
                "hop1-public.example": [["127.0.0.2"]],
                "hop2-rebind.example": [["127.0.0.1"]],
            }
        )
        guard = _ControlledSimPublicGuard(
            dns_resolver=dns, simulated_public_ips={"127.0.0.2"}
        )
        resolver = SafeRedirectResolver(
            ssrf_guard=guard,
            transport=HttpxPinnedTransport(ssrf_guard=guard),
        )
        res = resolver.resolve(
            parse_and_canonicalize_url(f"http://hop1-public.example:{hop1_port}/go")
        )
        assert res.blocked_by_ssrf is True
        assert res.final_parsed is None
        assert trap_hits == []
    finally:
        trap_server.shutdown()
        trap_server.server_close()
        hop1_server.shutdown()
        hop1_server.server_close()


def test_proxy_env_variables_do_not_bypass_pinned_socket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    trap_server, trap_hits = _start_test_http_server("127.0.0.1")
    pub_server, pub_hits = _start_test_http_server(
        "127.0.0.2",
        body=b"<html><title>Direct Pinned</title></html>",
    )
    try:
        trap_port = trap_server.server_address[1]
        pub_port = pub_server.server_address[1]
        monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{trap_port}")
        monkeypatch.setenv("HTTPS_PROXY", f"http://127.0.0.1:{trap_port}")

        dns = _MutatingDnsResolver({"proxy-bypass-test.example": [["127.0.0.2"]]})
        guard = _ControlledSimPublicGuard(
            dns_resolver=dns, simulated_public_ips={"127.0.0.2"}
        )
        sandbox = BoundedHttpSandbox(ssrf_guard=guard)
        sb_res = sandbox.inspect_in_sandbox(
            parse_and_canonicalize_url(f"http://proxy-bypass-test.example:{pub_port}/")
        )
        assert sb_res.executed_in_sandbox is True
        assert sb_res.page_title_redacted == "Direct Pinned"
        assert pub_hits == [("/", f"proxy-bypass-test.example:{pub_port}", "127.0.0.2")]
        assert trap_hits == []
    finally:
        trap_server.shutdown()
        trap_server.server_close()
        pub_server.shutdown()
        pub_server.server_close()


def test_create_pinned_client_rejects_mismatched_literal_and_host() -> None:
    guard = SsrfGuard()
    with pytest.raises(SsrfBlockedError):
        create_pinned_httpx_client(
            url="https://93.184.216.34/",
            pinned_ip="151.101.1.69",
            ssrf_guard=guard,
        )

    backend = PinnedSsrfNetworkBackend(
        expected_host="expected.example",
        pinned_ip="93.184.216.34",
        ssrf_guard=guard,
    )
    with pytest.raises(SsrfBlockedError):
        backend.connect_tcp("other-host.example", 80)
    with pytest.raises(SsrfBlockedError):
        backend.connect_unix_socket("/var/run/docker.sock")


def test_sandbox_and_resolver_reject_unpinned_production_transports() -> None:
    # Arbitrary real httpx transport MUST be rejected by BoundedHttpSandbox
    with pytest.raises(TypeError):
        BoundedHttpSandbox(transport=httpx.HTTPTransport())

    # httpx.MockTransport remains explicitly permitted for tests
    mock_sb = BoundedHttpSandbox(
        transport=httpx.MockTransport(
            lambda req: httpx.Response(200, text="<html><title>Mock</title></html>")
        )
    )
    mock_res = mock_sb.inspect_in_sandbox(
        parse_and_canonicalize_url("https://mock.example/page")
    )
    assert mock_res.executed_in_sandbox is True

    # Custom HttpTransport that ignores pinned_ip MUST be rejected unless allow_test_transport=True
    class _UnpinnedCustomTransport:
        def fetch_hop(
            self,
            *,
            url: str,
            pinned_ip: str,
            timeout_seconds: float,
            max_content_bytes: int,
        ) -> HttpHopResponse:
            return HttpHopResponse(status_code=200, headers={}, content_length_bytes=0)

    class _OverriddenPinnedSubclass(HttpxPinnedTransport):
        def fetch_hop(
            self,
            *,
            url: str,
            pinned_ip: str,
            timeout_seconds: float,
            max_content_bytes: int,
        ) -> HttpHopResponse:
            return HttpHopResponse(status_code=200, headers={}, content_length_bytes=0)

    with pytest.raises(TypeError):
        SafeRedirectResolver(transport=_UnpinnedCustomTransport())
    with pytest.raises(TypeError):
        SafeRedirectResolver(transport=_OverriddenPinnedSubclass())

    # Explicit test opt-in remains available for unit stubs
    stub_resolver = SafeRedirectResolver(
        transport=_UnpinnedCustomTransport(), allow_test_transport=True
    )
    assert stub_resolver is not None
