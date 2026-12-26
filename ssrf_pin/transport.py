"""Stop DNS rebinding SSRF by validating and pinning IPs inside httpcore."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from typing import Iterable, Optional
from urllib.parse import urlparse

import httpcore
import httpx

CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
    }
)
BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")


class SSRFError(ValueError):
    """Raised when a URL or resolved IP fails SSRF egress policy."""


def is_public_routable_ip(ip_str: str) -> bool:
    """Return True only if ip_str is a globally routable unicast IP."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if isinstance(addr, ipaddress.IPv4Address) and addr in CGNAT_NET:
        return False

    return bool(
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def validate_webhook_url(
    url: str,
    *,
    require_https: bool = True,
    allowed_ports: Iterable[int] = (443,),
) -> str:
    """Validate URL syntax, scheme, port, credentials, and hostname policy."""
    raw = (url or "").strip()
    parsed = urlparse(raw)
    allowed_schemes = {"https"} if require_https else {"https", "http"}
    if parsed.scheme.lower() not in allowed_schemes:
        raise SSRFError(f"Unsupported URL scheme: {parsed.scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise SSRFError("Credentials in webhook URLs are not allowed")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise SSRFError("Webhook URL must include a hostname")

    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    if port not in set(allowed_ports):
        raise SSRFError(f"Port {port} is not in allowed ports")

    if host in BLOCKED_HOSTNAMES or host.endswith(BLOCKED_SUFFIXES):
        raise SSRFError(f"Blocked internal hostname: {host}")

    # Literal IP check up front
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if not is_public_routable_ip(host):
            raise SSRFError(f"Blocked non-public IP literal: {host}")

    return raw


async def resolve_and_validate_host(host: str) -> list[str]:
    """Resolve host via system DNS and reject if ANY returned IP is non-public."""
    norm = (host or "").strip().lower().rstrip(".")
    if not norm or norm in BLOCKED_HOSTNAMES or norm.endswith(BLOCKED_SUFFIXES):
        raise SSRFError(f"Local or internal domain blocked: {norm!r}")

    # Handle literal IPs without redundant DNS lookup
    try:
        ipaddress.ip_address(norm)
    except ValueError:
        pass
    else:
        if not is_public_routable_ip(norm):
            raise SSRFError(f"Non-public IP blocked: {norm}")
        return [norm]

    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(norm, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SSRFError(f"DNS resolution failed for {norm}: {exc}") from exc

    ips = list(dict.fromkeys(str(info[4][0]) for info in infos if info[4]))
    if not ips:
        raise SSRFError(f"DNS returned no addresses for {norm}")
    if any(not is_public_routable_ip(ip) for ip in ips):
        raise SSRFError(f"Hostname {norm} resolved to a non-public IP")
    return ips


class SsrfPinnedNetworkBackend(httpcore.AsyncNetworkBackend):
    """AsyncNetworkBackend that dials only validated numeric IPs.

    Because httpcore still handles TLS handshake using the original URL host,
    TLS SNI and certificate hostname verification stay intact while the TCP
    socket connects directly to the validated IP (closing the DNS rebinding
    TOCTOU gap).
    """

    def __init__(self, inner: Optional[httpcore.AsyncNetworkBackend] = None) -> None:
        self._inner = inner or httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: Optional[float] = None,
        local_address: Optional[str] = None,
        socket_options: Optional[Iterable[tuple[int, int, int]]] = None,
    ) -> httpcore.AsyncNetworkStream:
        ips = await resolve_and_validate_host(host)
        last_exc: Optional[Exception] = None
        for ip in ips:
            try:
                return await self._inner.connect_tcp(
                    host=ip,
                    port=port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except OSError as exc:
                last_exc = exc
        assert last_exc is not None
        raise last_exc

    async def connect_unix_socket(
        self,
        path: str,
        timeout: Optional[float] = None,
        socket_options: Optional[Iterable[tuple[int, int, int]]] = None,
    ) -> httpcore.AsyncNetworkStream:
        raise SSRFError("Unix domain sockets are blocked for outbound webhooks")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


def create_ssrf_safe_client(
    *,
    timeout: float = 10.0,
    max_connections: int = 20,
    max_keepalive_connections: int = 10,
) -> httpx.AsyncClient:
    """Create an httpx.AsyncClient with IP-pinned SSRF protection and redirects off."""
    transport = httpx.AsyncHTTPTransport(
        limits=httpx.Limits(
            max_connections=max_connections,
            max_keepalive_connections=max_keepalive_connections,
        )
    )
    transport._pool._network_backend = SsrfPinnedNetworkBackend()
    return httpx.AsyncClient(
        transport=transport,
        timeout=httpx.Timeout(timeout),
        follow_redirects=False,
    )
