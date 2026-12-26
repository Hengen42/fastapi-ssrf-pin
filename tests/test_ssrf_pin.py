import asyncio
import socket
import pytest

from ssrf_pin import (
    SSRFError,
    SsrfPinnedNetworkBackend,
    create_ssrf_safe_client,
    is_public_routable_ip,
    resolve_and_validate_host,
    validate_webhook_url,
)


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "10.0.0.5",
        "172.16.0.1",
        "192.168.1.10",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "fe80::1",
        "fc00::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.1",
        "not-an-ip",
    ],
)
def test_non_public_ips_rejected(ip: str) -> None:
    assert is_public_routable_ip(ip) is False


@pytest.mark.parametrize(
    "ip",
    [
        "1.1.1.1",
        "8.8.8.8",
        "93.184.216.34",
        "2606:2800:220:1:248:1893:25c8:1946",
    ],
)
def test_public_ips_allowed(ip: str) -> None:
    assert is_public_routable_ip(ip) is True


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://example.com/hook",
        "ftp://example.com/hook",
        "https://user:pass@example.com/hook",
        "https://example.com:8443/hook",
        "https://localhost/hook",
        "https://api.internal/hook",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::ffff:127.0.0.1]/hook",
    ],
)
def test_validate_webhook_url_blocks_unsafe(bad_url: str) -> None:
    with pytest.raises(SSRFError):
        validate_webhook_url(bad_url)


def test_validate_webhook_url_accepts_https_443() -> None:
    url = "https://hooks.example.com/v1/events"
    assert validate_webhook_url(url) == url


def test_mixed_dns_answer_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_run() -> None:
        loop = asyncio.get_running_loop()

        async def fake_getaddrinfo(host, port, **kwargs):
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0)),
            ]

        monkeypatch.setattr(loop, "getaddrinfo", fake_getaddrinfo)
        with pytest.raises(SSRFError):
            await resolve_and_validate_host("rebind.example.com")

    asyncio.run(fake_run())


class _FakeInnerBackend:
    def __init__(self, fail_hosts: set[str] | None = None) -> None:
        self.dialed: list[tuple[str, int]] = []
        self.fail_hosts = fail_hosts or set()

    async def connect_tcp(self, host: str, port: int, **kwargs):
        self.dialed.append((host, port))
        if host in self.fail_hosts:
            raise OSError(f"simulated connect failure for {host}")
        return f"stream:{host}:{port}"

    async def sleep(self, seconds: float) -> None:
        await asyncio.sleep(seconds)


def test_connect_tcp_pins_numeric_ip_and_blocks_rebinding(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_run() -> None:
        loop = asyncio.get_running_loop()
        answers = [
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
        ]

        async def fake_getaddrinfo(host, port, **kwargs):
            return answers.pop(0)

        monkeypatch.setattr(loop, "getaddrinfo", fake_getaddrinfo)
        inner = _FakeInnerBackend()
        backend = SsrfPinnedNetworkBackend(inner=inner)

        # First call resolves to public IP and dials numeric IP directly
        stream = await backend.connect_tcp("rebind.example.com", 443)
        assert stream == "stream:93.184.216.34:443"
        assert inner.dialed == [("93.184.216.34", 443)]

        # Second call simulates DNS rebinding to 127.0.0.1 -> blocked before dialing
        with pytest.raises(SSRFError):
            await backend.connect_tcp("rebind.example.com", 443)
        assert len(inner.dialed) == 1

    asyncio.run(fake_run())


def test_connect_tcp_falls_back_to_second_pinned_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_run() -> None:
        loop = asyncio.get_running_loop()

        async def fake_getaddrinfo(host, port, **kwargs):
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 0)),
            ]

        monkeypatch.setattr(loop, "getaddrinfo", fake_getaddrinfo)
        inner = _FakeInnerBackend(fail_hosts={"93.184.216.34"})
        backend = SsrfPinnedNetworkBackend(inner=inner)
        stream = await backend.connect_tcp("multi.example.com", 443)
        assert stream == "stream:1.1.1.1:443"
        assert inner.dialed == [("93.184.216.34", 443), ("1.1.1.1", 443)]

    asyncio.run(fake_run())


def test_unix_socket_blocked() -> None:
    backend = SsrfPinnedNetworkBackend(inner=_FakeInnerBackend())
    with pytest.raises(SSRFError):
        asyncio.run(backend.connect_unix_socket("/var/run/docker.sock"))


def test_safe_client_disables_redirects() -> None:
    async def check() -> None:
        async with create_ssrf_safe_client() as client:
            assert client.follow_redirects is False

    asyncio.run(check())
