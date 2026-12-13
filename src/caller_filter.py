# src/caller_filter.py - Client IP allow-list for the Streamable HTTP endpoint
"""Pin who may reach the HTTP endpoint by source address.

`MCP_HTTP_ALLOWED_CLIENT_IPS` is a comma-separated list of IPs or CIDR
networks. Empty (the default) leaves the endpoint open to anyone who can
reach it, exactly as before; when set, every request whose client address is
not in the list is refused with 403 before it reaches any route. This is the
server-side half of "the caller's address does not change": the fixed caller
(the reverse proxy, or the Open Web UI backend behind it) is named once and
every other source is out, including for the OAuth and login routes that have
no authentication of their own.

Client address resolution:

* `X-Forwarded-For` is trusted **only from provable proxies**: the TCP peer
  must be loopback, or an address explicitly configured in
  `MCP_HTTP_TRUSTED_PROXIES` (IPs/CIDRs). SECURITY_REVIEW S-04: the old rule
  trusted *any* private peer — but the private ranges cover every LAN/VPN
  address and every container on a shared Docker network, so any of them
  could set `X-Forwarded-For: <allowed address>` and satisfy the
  allow-list. A proxy whose peer is in the trusted list is expected to
  **overwrite** `X-Forwarded-For` (`proxy_set_header X-Forwarded-For
  $remote_addr`), not append to a client-supplied header.
* When trusted, the **first** `X-Forwarded-For` token is the real client (the
  proxy appends the peer behind it); otherwise the TCP peer address is.
* A peer or `X-Forwarded-For` value that is not an IP address is refused when
  the allow-list is set — fail closed, never guess.

Layering with uvicorn: `run_http` serves the app through `uvicorn.Config`,
whose `proxy_headers` default rewrites `scope["client"]` from
`X-Forwarded-For` when the peer is exactly `127.0.0.1` (uvicorn's default
`forwarded_allow_ips`). That covers the same-host reverse proxy one layer
down; this filter applies the same first-token semantics to the explicitly
configured proxies and keeps the fail-closed rules for everything else. The
two agree on which address ends up being judged, so a request is either
refused or passed by this filter's rules alone.

Browser-facing routes are exempt: `/login`, `/relogin`, `/authorize` and
`/health`. Users sign in from their own browsers, whose addresses are not the
fixed caller this setting pins, and those routes carry no authority without a
transaction this server issued — `/authorize` only mints a short-lived
handoff to `/login`, and the login form only exchanges real DSM credentials.
The endpoints that carry authority — `/mcp`, and in multi-user mode the
OAuth `/token` and `/register` routes — are always filtered.

Trust model: `docker-compose.http.yml` publishes the port on loopback only,
so only a same-host reverse proxy can reach the server and the address it
forwards is the real caller. A proxy running elsewhere on a Docker network
must be named in `MCP_HTTP_TRUSTED_PROXIES` for its `X-Forwarded-For` to be
believed; if the endpoint is reachable directly, run it behind a proxy that
overwrites `X-Forwarded-For`, or expect spoofed peers to be measured by their
TCP address (which the allow-list then judges).
"""

from __future__ import annotations

import ipaddress
import logging
from typing import Awaitable, Callable, Iterable, Optional

logger = logging.getLogger(__name__)

# Browser-facing sign-in pages and the liveness probe. See the module
# docstring for why these carry no authority worth IP-restricting.
EXEMPT_PATHS = frozenset({"/login", "/relogin", "/authorize", "/health"})

_HEADERS = Iterable[tuple[bytes, bytes]]
_Receive = Callable[[], Awaitable[dict]]
_Send = Callable[[dict], Awaitable[None]]


def parse_allowed_networks(entries: Iterable[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parse validated config entries into networks; a bad entry raises ValueError.

    Bare addresses are accepted and become host routes (`10.0.0.5` ->
    `10.0.0.5/32`); CIDR host bits are masked (`10.0.0.5/24` -> `10.0.0.0/24`).
    The config layer validates the same entries at load so a typo aborts
    startup rather than silently widening or narrowing access.
    """
    networks = []
    for entry in entries:
        try:
            networks.append(ipaddress.ip_network(entry.strip(), strict=False))
        except ValueError as exc:
            raise ValueError(f"'{entry}' is not a valid IP address or CIDR network") from exc
    return networks


def _parse_ip(text: Optional[str]) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    if not text:
        return None
    try:
        return ipaddress.ip_address(text.strip())
    except ValueError:
        return None


def _peer_host(scope: dict) -> str:
    """The TCP peer address for log lines; never raises on a missing client."""
    client = scope.get("client")
    if client:
        return str(client[0])
    return "<unknown>"


def _trusted_peer(
    peer_ip: Optional[ipaddress.IPv4Address | ipaddress.IPv6Address],
    trusted_proxies: "list[ipaddress.IPv4Network | ipaddress.IPv6Network]",
) -> bool:
    """May this peer's X-Forwarded-For be believed?

    Loopback, plus the explicitly configured trusted proxies only. The
    previous rule (any `is_private` peer) trusted the whole LAN/VPN and every
    container on a shared Docker network — SECURITY_REVIEW S-04: that is the
    exact population the allow-list is supposed to exclude, and each member
    could spoof its way past it with one header.
    """
    if peer_ip is None:
        return False
    if peer_ip.is_loopback:
        return True
    return any(peer_ip in net for net in trusted_proxies)


class CallerFilter:
    """Pure-ASGI middleware refusing requests from addresses outside a list.

    Wraps the Starlette app returned by `Server.streamable_http_app`, so it
    covers every route the server builds — `/mcp`, the OAuth endpoints and
    the custom login routes — without the SDK exposing a middleware hook.
    """

    def __init__(
        self,
        app: object,
        allowed: Iterable[str],
        *,
        trusted_proxies: Iterable[str] = (),
        exempt_paths: frozenset[str] = EXEMPT_PATHS,
    ):
        self._app = app
        self._networks = parse_allowed_networks(allowed)
        self._trusted_proxies = parse_allowed_networks(trusted_proxies)
        self._exempt_paths = exempt_paths

    async def __call__(self, scope: dict, receive: _Receive, send: _Send) -> None:
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return

        path = scope.get("path", "")
        if path in self._exempt_paths:
            await self._app(scope, receive, send)
            return

        client_ip = self._client_ip(scope)
        if client_ip is not None and any(client_ip in net for net in self._networks):
            await self._app(scope, receive, send)
            return

        logger.warning(
            "caller_filter: refused %s from client %s (peer %s)",
            path or "<no path>",
            client_ip if client_ip is not None else "unparseable",
            _peer_host(scope),
        )
        await _refused(send)

    def _client_ip(self, scope: dict) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        peer = scope.get("client")
        peer_ip = _parse_ip(peer[0] if peer else None)

        forwarded = None
        for name, value in scope.get("headers", ()):
            if name == b"x-forwarded-for":
                forwarded = value.decode("latin-1")
                break

        if forwarded is not None and _trusted_peer(peer_ip, self._trusted_proxies):
            # First token is the original client; the proxy appends behind it.
            # A malformed header from a trusted proxy is refused, not skipped.
            return _parse_ip(forwarded.split(",")[0])
        return peer_ip


async def _refused(send: _Send) -> None:
    body = b'{"success":false,"error":{"code":"client_ip_not_allowed"}}'
    await send(
        {
            "type": "http.response.start",
            "status": 403,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
                (b"cache-control", b"no-store"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})
