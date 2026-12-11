"""Tests for the client IP allow-list middleware (src/caller_filter.py).

The middleware is pure ASGI, so these tests drive it with crafted scopes
instead of starlette's TestClient: the peer address is the one variable under
test, and TestClient pins a non-IP peer ("testclient") that would only
exercise the fail-closed path.
"""

import asyncio

import pytest

from caller_filter import EXEMPT_PATHS, CallerFilter


async def _ok_app(scope, receive, send):
    body = b"ok"
    await send(
        {
            "type": "http.response.start",
            "status": 200,
            "headers": [(b"content-type", b"text/plain"), (b"content-length", str(len(body)).encode())],
        }
    )
    await send({"type": "http.response.body", "body": body})


async def _receive():
    return {"type": "http.request", "body": b"", "more_body": False}


async def _call(app, *, path="/mcp", headers=(), client=("127.0.0.1", 1234)):
    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": [(name.lower().encode(), value.encode()) for name, value in headers],
        "client": client,
        "server": ("testserver", 80),
    }
    statuses = []
    body = bytearray()

    async def send(message):
        if message["type"] == "http.response.start":
            statuses.append(message["status"])
        elif message["type"] == "http.response.body":
            body.extend(message.get("body", b""))

    await app(scope, _receive, send)
    assert len(statuses) == 1
    return statuses[0], bytes(body)


def _run(coro):
    return asyncio.run(coro)


def _filtered(allowed, **kwargs):
    app = CallerFilter(_ok_app, allowed)
    return _run(_call(app, **kwargs))


class TestAllowListMatching:
    def test_peer_ip_allowed(self):
        status, _ = _filtered(["10.0.0.5"], client=("10.0.0.5", 1234))
        assert status == 200

    def test_peer_ip_refused(self):
        status, body = _filtered(["10.0.0.5"], client=("10.0.0.6", 1234))
        assert status == 403
        assert b"client_ip_not_allowed" in body

    def test_cidr_allowed(self):
        status, _ = _filtered(["10.0.0.0/24"], client=("10.0.0.99", 1234))
        assert status == 200

    def test_cidr_refused_outside(self):
        status, _ = _filtered(["10.0.0.0/24"], client=("10.0.1.1", 1234))
        assert status == 403

    def test_ipv6_exact(self):
        status, _ = _filtered(["2001:db8::1"], client=("2001:db8::1", 1234))
        assert status == 200

    def test_ipv6_cidr(self):
        status, _ = _filtered(["fd00::/8"], client=("fd00::5", 1234))
        assert status == 200

    def test_multiple_entries(self):
        allowed = ["127.0.0.1", "10.0.0.0/24", "2001:db8::1"]
        assert _filtered(allowed, client=("127.0.0.1", 1))[0] == 200
        assert _filtered(allowed, client=("10.0.0.7", 1))[0] == 200
        assert _filtered(allowed, client=("2001:db8::1", 1))[0] == 200
        assert _filtered(allowed, client=("192.168.1.1", 1))[0] == 403


class TestForwardedFor:
    def test_private_peer_xff_trusted(self):
        status, _ = _filtered(
            ["10.0.0.5"], headers=[("X-Forwarded-For", "10.0.0.5")], client=("127.0.0.1", 1234)
        )
        assert status == 200

    def test_private_peer_xff_refused(self):
        status, _ = _filtered(
            ["10.0.0.5"], headers=[("X-Forwarded-For", "10.0.0.6")], client=("127.0.0.1", 1234)
        )
        assert status == 403

    def test_first_xff_token_is_the_client(self):
        # A proxy appends the peer behind it: the leftmost token is the origin.
        status, _ = _filtered(
            ["203.0.113.7"],
            headers=[("X-Forwarded-For", "203.0.113.7, 10.0.0.1")],
            client=("127.0.0.1", 1234),
        )
        assert status == 200
        status, _ = _filtered(
            ["10.0.0.1"],
            headers=[("X-Forwarded-For", "203.0.113.7, 10.0.0.1")],
            client=("127.0.0.1", 1234),
        )
        assert status == 403

    def test_public_peer_xff_ignored(self):
        # Spoofing attempt: a direct public peer cannot XFF its way in.
        status, _ = _filtered(
            ["10.0.0.5"],
            headers=[("X-Forwarded-For", "10.0.0.5")],
            client=("93.184.216.34", 1234),
        )
        assert status == 403

    def test_public_peer_in_list_allowed_without_xff(self):
        status, _ = _filtered(["93.184.216.34"], client=("93.184.216.34", 1234))
        assert status == 200

    def test_docker_network_peer_xff_trusted(self):
        status, _ = _filtered(
            ["10.0.0.5"],
            headers=[("X-Forwarded-For", "10.0.0.5")],
            client=("172.18.0.2", 1234),
        )
        assert status == 200

    def test_malformed_xff_from_private_peer_refused(self):
        status, _ = _filtered(
            ["10.0.0.5"], headers=[("X-Forwarded-For", "garbage")], client=("127.0.0.1", 1234)
        )
        assert status == 403

    def test_non_ip_peer_without_xff_refused(self):
        status, _ = _filtered(["10.0.0.5"], client=("testclient", 50000))
        assert status == 403

    def test_non_ip_peer_xff_not_trusted(self):
        # The peer is not a provable proxy, so its XFF is ignored and the
        # unparseable peer address fails closed.
        status, _ = _filtered(
            ["10.0.0.5"], headers=[("X-Forwarded-For", "10.0.0.5")], client=("testclient", 50000)
        )
        assert status == 403

    def test_missing_client_refused(self):
        status, _ = _filtered(["10.0.0.5"], client=None)
        assert status == 403


class TestExemptPaths:
    @pytest.mark.parametrize("path", sorted(EXEMPT_PATHS))
    def test_browser_routes_pass_from_anywhere(self, path):
        status, _ = _filtered(["10.0.0.5"], path=path, client=("203.0.113.9", 1234))
        assert status == 200

    def test_non_exempt_path_still_filtered(self):
        status, _ = _filtered(["10.0.0.5"], path="/token", client=("203.0.113.9", 1234))
        assert status == 403

    def test_health_exempt(self):
        status, _ = _filtered(["10.0.0.5"], path="/health", client=("93.184.216.34", 1234))
        assert status == 200


class TestParsing:
    def test_bare_address_becomes_host_route(self):
        import ipaddress

        from caller_filter import parse_allowed_networks

        networks = parse_allowed_networks(["10.0.0.5"])
        assert networks == [ipaddress.ip_network("10.0.0.5/32")]

    def test_cidr_host_bits_masked(self):
        import ipaddress

        from caller_filter import parse_allowed_networks

        networks = parse_allowed_networks(["10.0.0.5/24"])
        assert networks == [ipaddress.ip_network("10.0.0.0/24")]

    def test_invalid_entry_raises(self):
        from caller_filter import parse_allowed_networks

        with pytest.raises(ValueError, match="not a valid IP address or CIDR"):
            parse_allowed_networks(["not-an-ip"])

    def test_entries_are_stripped(self):
        status, _ = _filtered([" 10.0.0.5 "], client=("10.0.0.5", 1234))
        assert status == 200


class TestNonHttp:
    def test_lifespan_scope_passes_through(self):
        seen = {}

        async def recorder(scope, receive, send):
            seen["type"] = scope["type"]

        app = CallerFilter(recorder, ["10.0.0.5"])
        _run(app({"type": "lifespan"}, _receive, _collect()))
        assert seen["type"] == "lifespan"


def _collect():
    async def send(message):
        return None

    return send
