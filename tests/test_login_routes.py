"""Offline tests for the multi-user login/relogin/health routes (phase 3).

Raw-ASGI convention (no httpx in the environment, so starlette's TestClient
cannot be instantiated): every case drives the built routes through a crafted
scope, the same way tests/test_caller_filter.py drives the CallerFilter. The
OAuth provider, state store and session registry are the real ones (all
offline); only the DSM login itself is faked via the injectable auth_factory.
"""

import asyncio
import re
from types import SimpleNamespace
from urllib.parse import urlencode

import pytest
from cryptography.fernet import Fernet
from mcp.server.auth.provider import AuthorizationParams
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyUrl
from starlette.applications import Starlette

from caller_filter import EXEMPT_PATHS
from multiuser.crypto import StateEncryption
from multiuser.login_routes import build_login_routes
from multiuser.oauth_provider import SynologyOAuthProvider
from multiuser.settings import MultiUserSettings
from multiuser.state import StateStore
from multiuser.user_sessions import ReauthRequiredError, UserSessionRegistry

SECRET_PASSWORD = "SUP3R-S3CRET-never-leak"
NAS1 = "http://nas1.test:5000"
NAS2 = "http://nas2.test:5000"
FLEET = {
    "nas1": {"base_url": NAS1, "verify_ssl": False},
    "nas2": {"base_url": NAS2, "verify_ssl": False},
}


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------


class FakeAuth:
    """Stands in for SynologyAuth: scripted per-NAS results, logout tracking,
    and the post-login session state (current_session_id / current_syno_token
    / current_device_id / _cached_device_id) the warm-scope builder and
    silent relogin read — exactly what the real instance holds after a
    successful login."""

    def __init__(self, base_url, verify_ssl=False, results=None):
        self.base_url = base_url
        self.verify_ssl = verify_ssl
        self.results = results or {}
        self.login_calls = []
        self.logged_out = False
        self.current_session_id = None
        self.current_syno_token = None
        self.current_device_id = None
        self._cached_device_id = None

    def login(self, username, password, otp_code=None, device_id=None):
        self.login_calls.append((username, password, otp_code, device_id))
        if otp_code and "with_otp" in self.results:
            result = self.results["with_otp"]
        else:
            result = self.results.get("default", {"success": False, "error": {"code": "unknown"}})
        if isinstance(result, dict) and result.get("success"):
            data = result.get("data") or {}
            self.current_session_id = data.get("sid")
            self.current_syno_token = data.get("synotoken")
            # The real SynologyAuth falls back to the INPUT device_id when
            # the response does not echo one (steady-state path).
            did = data.get("device_id") or data.get("did") or device_id
            self.current_device_id = did
            self._cached_device_id = did
        return result

    def remember_device_id(self, device_id):
        if device_id and not self._cached_device_id:
            self._cached_device_id = device_id

    def logout(self):
        self.logged_out = True
        return {"success": True}


def make_factory(results_by_nas=None, broken=()):
    """auth_factory(base_url, verify_ssl) -> FakeAuth, tracking every instance."""
    results_by_nas = results_by_nas or {}
    created = []

    def factory(base_url, verify_ssl=False):
        if base_url in broken:
            raise RuntimeError("connection refused")
        auth = FakeAuth(base_url, verify_ssl, results_by_nas.get(base_url, {}))
        created.append(auth)
        return auth

    factory.created = created
    return factory


def ok(did_key="device_id", did="DID-1"):
    data = {"sid": "SID-abc", "synotoken": "tok-abc"}
    if did is not None:
        data[did_key] = did
    return {"success": True, "data": data}


def fail(code=400):
    return {"success": False, "error": {"code": code}}


# ---------------------------------------------------------------------------
# Environment
# ---------------------------------------------------------------------------


@pytest.fixture
def env(tmp_path):
    made = _make_env(tmp_path)
    yield made
    made.state.close()


def _make_env(base, settings=None):
    base.mkdir(parents=True, exist_ok=True)
    settings = settings or MultiUserSettings(public_url="https://mcp.test")
    state = StateStore(base / "state.db", StateEncryption(Fernet.generate_key()))
    registry = UserSessionRegistry(settings, state)
    provider = SynologyOAuthProvider(settings, state, registry)
    return SimpleNamespace(settings=settings, state=state, registry=registry, provider=provider)


def make_client(client_id="client-1"):
    return OAuthClientInformationFull(
        client_id=client_id,
        client_secret="secret",
        redirect_uris=[AnyUrl("https://owui.test/oauth/clients/mcp:x/callback")],
        token_endpoint_auth_method="client_secret_post",
        grant_types=["authorization_code", "refresh_token"],
        response_types=["code"],
    )


def make_params():
    return AuthorizationParams(
        state="st-123",
        scopes=["mcp"],
        code_challenge="challenge",
        redirect_uri=AnyUrl("https://owui.test/oauth/clients/mcp:x/callback"),
        redirect_uri_provided_explicitly=True,
        resource="https://mcp.test/mcp",
    )


async def new_transaction(provider):
    await provider.register_client(make_client())
    url = await provider.authorize(make_client(), make_params())
    return url.split("tx=")[1]


def build_app(env, auth_factory, settings=None):
    routes = build_login_routes(
        env.provider,
        env.registry,
        settings or env.settings,
        FLEET,
        auth_factory=auth_factory,
    )
    return Starlette(routes=routes), routes


# ---------------------------------------------------------------------------
# Raw-ASGI driver
# ---------------------------------------------------------------------------


async def _request(app, method, path, query="", body=b"", headers=()):
    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": query.encode(),
        "root_path": "",
        "headers": [
            (name.lower().encode(), value.encode()) for name, value in headers
        ]
        + [(b"content-length", str(len(body)).encode())],
        "client": ("127.0.0.1", 1234),
        "server": ("testserver", 80),
    }
    sent = {"status": None, "headers": {}, "body": bytearray()}

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message):
        if message["type"] == "http.response.start":
            sent["status"] = message["status"]
            sent["headers"] = {k.decode(): v.decode() for k, v in message.get("headers", [])}
        elif message["type"] == "http.response.body":
            sent["body"].extend(message.get("body", b""))

    await app(scope, receive, send)
    return SimpleNamespace(
        status=sent["status"],
        headers=sent["headers"],
        text=sent["body"].decode(),
    )


def run(coro):
    return asyncio.run(coro)


def login_body(env, tx, **overrides):
    transaction = env.provider.get_transaction(tx)
    fields = {
        "tx": tx,
        "csrf": transaction.csrf,
        "username": "Alice",
        "password": SECRET_PASSWORD,
    }
    fields.update(overrides)
    return urlencode(fields).encode()


# ---------------------------------------------------------------------------
# GET /login
# ---------------------------------------------------------------------------


def test_get_login_without_tx_is_400(env):
    app, _ = build_app(env, make_factory())
    response = run(_request(app, "GET", "/login"))
    assert response.status == 400


def test_get_login_with_unknown_tx_is_400(env):
    app, _ = build_app(env, make_factory())
    response = run(_request(app, "GET", "/login", query="tx=nope"))
    assert response.status == 400
    assert "start again" in response.text.lower() or "expired" in response.text.lower()


def test_get_login_renders_form_with_no_store(env):
    app, _ = build_app(env, make_factory())
    tx = run(new_transaction(env.provider))
    response = run(_request(app, "GET", "/login", query=f"tx={tx}"))
    assert response.status == 200
    assert response.headers["cache-control"] == "no-store"
    transaction = env.provider.get_transaction(tx)
    assert f'value="{transaction.csrf}"' in response.text
    assert 'name="username"' in response.text
    assert 'name="password"' in response.text
    assert 'type="password"' in response.text
    # The plain form does not show the OTP field until DSM asks for it.
    assert "otp_code" not in response.text


# ---------------------------------------------------------------------------
# POST /login
# ---------------------------------------------------------------------------


def test_post_login_wrong_csrf_is_400(env):
    app, _ = build_app(env, make_factory())
    tx = run(new_transaction(env.provider))
    body = login_body(env, tx, csrf="wrong")
    response = run(_request(app, "POST", "/login", body=body,
                            headers=[("Content-Type", "application/x-www-form-urlencoded")]))
    assert response.status == 400


def test_post_login_missing_fields_never_touches_the_nas(env):
    factory = make_factory()
    app, _ = build_app(env, factory)
    tx = run(new_transaction(env.provider))
    body = login_body(env, tx, password="")
    response = run(_request(app, "POST", "/login", body=body,
                            headers=[("Content-Type", "application/x-www-form-urlencoded")]))
    assert response.status == 200
    assert "required" in response.text.lower()
    assert factory.created == []


def test_post_login_all_fail_rerenders_and_stores_nothing(env):
    factory = make_factory({NAS1: {"default": fail(400)}, NAS2: {"default": fail(400)}})
    app, _ = build_app(env, factory)
    tx = run(new_transaction(env.provider))
    body = login_body(env, tx)
    response = run(_request(app, "POST", "/login", body=body,
                            headers=[("Content-Type", "application/x-www-form-urlencoded")]))
    assert response.status == 200
    assert "No configured Synology accepted" in response.text
    assert "otp_code" not in response.text  # no 403 -> no OTP re-prompt
    with pytest.raises(ReauthRequiredError):
        env.registry.credentials_for("alice")
    # The transaction survives a failed attempt: the user can retry in place.
    assert env.provider.get_transaction(tx) is not None


def test_post_login_403_prompts_for_otp_then_succeeds(env):
    factory = make_factory(
        {
            NAS1: {
                "default": fail(403),
                "with_otp": ok(did_key="did", did="DID-V6"),
            }
        }
    )
    app, _ = build_app(env, factory)
    tx = run(new_transaction(env.provider))
    headers = [("Content-Type", "application/x-www-form-urlencoded")]

    first = run(_request(app, "POST", "/login", body=login_body(env, tx), headers=headers))
    assert first.status == 200
    assert 'name="otp_code"' in first.text

    # Same transaction, now with the code — the retry path must still work.
    second = run(
        _request(
            app,
            "POST",
            "/login",
            body=login_body(env, tx, otp_code="123456"),
            headers=headers,
        )
    )
    assert second.status == 302
    record = env.state.load_user_session("alice")
    assert record["nass"]["nas1"] == {"device_id": "DID-V6", "last_error": None}
    # The OTP success warms the scope too: the session, the per-NAS did, and
    # the did carried into the auth's silent-relogin cache.
    scope = env.registry.cached_scope("alice")
    assert scope.sessions == {NAS1: "SID-abc"}
    assert scope.pending_logins[NAS1].device_id == "DID-V6"
    assert scope.auth_instances[NAS1]._cached_device_id == "DID-V6"


def test_post_login_success_redirects_stores_record_and_warms_scope(env):
    factory = make_factory(
        {NAS1: {"default": ok(did_key="device_id", did="DID-1")}, NAS2: {"default": fail(400)}}
    )
    app, _ = build_app(env, factory)
    tx = run(new_transaction(env.provider))
    body = login_body(env, tx)
    response = run(_request(app, "POST", "/login", body=body,
                            headers=[("Content-Type", "application/x-www-form-urlencoded")]))

    assert response.status == 302
    location = response.headers["location"]
    assert location.startswith("https://owui.test/oauth/clients/mcp:x/callback?")
    assert "code=" in location and "state=st-123" in location
    assert response.headers["cache-control"] == "no-store"

    # D2: subject is the lowercased username; the record keeps the original.
    assert env.state.load_user_session("alice") == {
        "username": "Alice",
        "password": None,  # store_passwords defaults to False (S-09 amendment)
        "nass": {
            "nas1": {"device_id": "DID-1", "last_error": None},
            "nas2": {"device_id": None, "last_error": "DSM error code 400"},
        },
    }
    # The transaction is single-use.
    assert env.provider.get_transaction(tx) is None
    # The validated sessions WARM the caller's scope: with store_passwords
    # off, this is the caller's live credential until the process restarts —
    # the first tool calls ride these sessions instead of looping on a
    # password that will never be stored.
    scope = env.registry.cached_scope("alice")
    assert scope is not None
    assert scope.sessions == {NAS1: "SID-abc"}
    assert scope.syno_tokens == {NAS1: "tok-abc"}
    assert scope.nas_errors == {"nas2": "DSM error code 400"}
    assert scope.pending_logins[NAS1].device_id == "DID-1"
    assert scope.auth_instances[NAS1].on_relogin == scope.resync
    by_url = {auth.base_url: auth for auth in factory.created}
    assert by_url[NAS1].logged_out is False  # the session is now IN USE


def test_warm_scope_satisfies_scope_for_without_a_stored_password(env):
    """The re-auth-loop regression: store_passwords=False leaves the record
    password-less, so _build_scope_for would raise — scope_for must instead
    serve the warm scope the login cached, and the builder must never run."""
    factory = make_factory({NAS1: {"default": ok()}, NAS2: {"default": fail(400)}})
    app, _ = build_app(env, factory)
    tx = run(new_transaction(env.provider))
    response = run(_request(app, "POST", "/login", body=login_body(env, tx),
                            headers=[("Content-Type", "application/x-www-form-urlencoded")]))
    assert response.status == 302

    def builder():
        raise AssertionError("the warm scope must be served without rebuilding")

    scope = env.registry.scope_for("alice", builder)
    assert scope.sessions == {NAS1: "SID-abc"}
    # …and nothing was persisted: the password is still not on disk.
    assert env.state.load_user_session("alice")["password"] is None


def test_second_sign_in_logs_out_the_first_warm_scope(env):
    """F-1 integrated: save_login pops the cached scope WITHOUT logging it
    out, and cache_warm_scope can never see it afterwards — the routes must
    capture the old scope before signing in and log it out after. Without
    that, every re-sign-in dangles a live DSM session on the NAS."""
    factory = make_factory({NAS1: {"default": ok()}, NAS2: {"default": ok()}})
    app, _ = build_app(env, factory)
    headers = [("Content-Type", "application/x-www-form-urlencoded")]

    tx1 = run(new_transaction(env.provider))
    first = run(_request(app, "POST", "/login", body=login_body(env, tx1), headers=headers))
    assert first.status == 302
    first_scope = env.registry.cached_scope("alice")
    first_auths = list(first_scope.auth_instances.values())
    assert first_auths and not any(a.logged_out for a in first_auths)

    tx2 = run(new_transaction(env.provider))
    second = run(_request(app, "POST", "/login", body=login_body(env, tx2), headers=headers))
    assert second.status == 302

    second_scope = env.registry.cached_scope("alice")
    assert second_scope is not first_scope
    assert all(a.logged_out for a in first_auths), "the first sign-in's sessions dangle on the NAS"
    assert not any(a.logged_out for a in second_scope.auth_instances.values())


def test_fleet_login_presents_the_stored_device_token(env):
    """F-2: a 2FA account's stored did is presented at sign-in, so DSM
    skips the OTP re-prompt instead of demanding a fresh code every time."""
    env.registry.save_login(
        "alice",
        "alice",
        None,
        {
            "nas1": {"device_id": "DID-STORED-1", "last_error": None},
            "nas2": {"device_id": "DID-STORED-2", "last_error": None},
        },
    )
    factory = make_factory({NAS1: {"default": ok()}, NAS2: {"default": ok()}})
    app, _ = build_app(env, factory)
    get = run(_request(app, "GET", "/relogin"))
    cookie = _cookie_value(get)
    body = urlencode({"username": "alice", "password": SECRET_PASSWORD, "csrf": cookie}).encode()
    response = run(
        _request(
            app,
            "POST",
            "/relogin",
            body=body,
            headers=[
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Cookie", f"synology_mcp_relogin_csrf={cookie}"),
            ],
        )
    )
    assert response.status == 200
    by_url = {auth.base_url: auth for auth in factory.created}
    assert by_url[NAS1].login_calls[0][3] == "DID-STORED-1"
    assert by_url[NAS2].login_calls[0][3] == "DID-STORED-2"


def test_otp_entry_takes_precedence_over_the_stored_token(env):
    """The stored did is NEVER sent alongside a user-entered code:
    login_with_session sends device_id INSTEAD of otp_code, so a stale token
    plus a fresh code would loop on 403 forever."""
    env.registry.save_login(
        "alice", "alice", None, {"nas1": {"device_id": "DID-STORED", "last_error": None}}
    )
    factory = make_factory(
        {NAS1: {"default": fail(403), "with_otp": ok()}, NAS2: {"default": ok()}}
    )
    app, _ = build_app(env, factory)
    get = run(_request(app, "GET", "/relogin"))
    cookie = _cookie_value(get)
    body = urlencode(
        {
            "username": "alice",
            "password": SECRET_PASSWORD,
            "otp_code": "123456",
            "csrf": cookie,
        }
    ).encode()
    response = run(
        _request(
            app,
            "POST",
            "/relogin",
            body=body,
            headers=[
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Cookie", f"synology_mcp_relogin_csrf={cookie}"),
            ],
        )
    )
    assert response.status == 200
    by_url = {auth.base_url: auth for auth in factory.created}
    # nas1: the code went, the stored token did NOT.
    assert by_url[NAS1].login_calls[0] == ("alice", SECRET_PASSWORD, "123456", None)


def test_fresh_login_merges_stored_device_ids(env):
    """F-3: /login merges like /relogin — a transient NAS outage during a
    fresh sign-in must not destroy the stored device tokens."""
    env.registry.save_login(
        "alice",
        "Alice",
        None,
        {"nas2": {"device_id": "DID-OLD-2", "last_error": None}},
    )
    factory = make_factory({NAS1: {"default": ok()}}, broken=(NAS2,))
    app, _ = build_app(env, factory)
    tx = run(new_transaction(env.provider))
    response = run(
        _request(
            app,
            "POST",
            "/login",
            body=login_body(env, tx),
            headers=[("Content-Type", "application/x-www-form-urlencoded")],
        )
    )
    assert response.status == 302
    record = env.state.load_user_session("alice")
    assert record["nass"]["nas2"] == {
        "device_id": "DID-OLD-2",  # kept despite the outage
        "last_error": "DSM error code unreachable",
    }
    assert record["nass"]["nas1"]["device_id"] == "DID-1"


def test_warm_scope_resync_on_session_refresh(env):
    """The warm scope's auths are wired to scope.resync: a silent relogin
    (DSM 106/107/119 recovery) refreshes the scope's session and evicts the
    stale service clients — the mid-process expiry path."""
    factory = make_factory({NAS1: {"default": ok()}, NAS2: {"default": fail(400)}})
    app, _ = build_app(env, factory)
    tx = run(new_transaction(env.provider))
    run(
        _request(
            app,
            "POST",
            "/login",
            body=login_body(env, tx),
            headers=[("Content-Type", "application/x-www-form-urlencoded")],
        )
    )
    scope = env.registry.cached_scope("alice")
    scope.filestation_instances[NAS1] = object()  # a cached service client

    auth = scope.auth_instances[NAS1]
    auth.on_relogin(NAS1, "sid-fresh", "tok-fresh")

    assert scope.sessions[NAS1] == "sid-fresh"
    assert scope.syno_tokens[NAS1] == "tok-fresh"
    assert NAS1 not in scope.filestation_instances


def test_success_without_sid_is_dropped_from_the_warm_scope(env):
    """A 'success' carrying no sid has no session to warm: the NAS is
    dropped from the scope (fail-closed later via pending_logins, never a
    half-live scope) and is not mistaken for a refusal."""
    factory = make_factory(
        {NAS1: {"default": {"success": True, "data": {}}}, NAS2: {"default": ok()}}
    )
    app, _ = build_app(env, factory)
    tx = run(new_transaction(env.provider))
    response = run(
        _request(
            app,
            "POST",
            "/login",
            body=login_body(env, tx),
            headers=[("Content-Type", "application/x-www-form-urlencoded")],
        )
    )
    assert response.status == 302
    scope = env.registry.cached_scope("alice")
    assert NAS1 not in scope.sessions
    assert NAS1 not in scope.nas_errors  # dropped, not failed
    assert scope.sessions == {NAS2: "SID-abc"}


def test_post_login_persists_password_when_enabled(tmp_path):
    """Password persistence is the registry's decision (_persistable), so the
    whole env is rebuilt with the opt-in — mirroring production, where config
    feeds both."""
    scoped = _make_env(
        tmp_path / "optin",
        MultiUserSettings(public_url="https://mcp.test", store_passwords=True),
    )
    factory = make_factory({NAS1: {"default": ok()}, NAS2: {"default": ok()}})
    app, _ = build_app(scoped, factory, settings=scoped.settings)
    tx = run(new_transaction(scoped.provider))
    response = run(_request(app, "POST", "/login", body=login_body(scoped, tx),
                            headers=[("Content-Type", "application/x-www-form-urlencoded")]))
    assert response.status == 302
    assert scoped.state.load_user_session("alice")["password"] == SECRET_PASSWORD
    scoped.state.close()


def test_post_login_is_single_use(env):
    factory = make_factory({NAS1: {"default": ok()}, NAS2: {"default": ok()}})
    app, _ = build_app(env, factory)
    tx = run(new_transaction(env.provider))
    body = login_body(env, tx)
    headers = [("Content-Type", "application/x-www-form-urlencoded")]
    assert run(_request(app, "POST", "/login", body=body, headers=headers)).status == 302
    # Same tx+csrf again: the transaction was burned by the first success.
    assert run(_request(app, "POST", "/login", body=body, headers=headers)).status == 400


def test_post_login_unreachable_nas_is_recorded_as_such(env):
    factory = make_factory({NAS1: {"default": ok()}}, broken=(NAS2,))
    app, _ = build_app(env, factory)
    tx = run(new_transaction(env.provider))
    response = run(_request(app, "POST", "/login", body=login_body(env, tx),
                            headers=[("Content-Type", "application/x-www-form-urlencoded")]))
    assert response.status == 302
    record = env.state.load_user_session("alice")
    assert record["nass"]["nas2"]["last_error"] == "DSM error code unreachable"


def test_credentials_never_appear_in_any_response(env):
    factory = make_factory({NAS1: {"default": ok()}, NAS2: {"default": fail(400)}})
    app, _ = build_app(env, factory)
    tx = run(new_transaction(env.provider))
    body = login_body(env, tx)
    headers = [("Content-Type", "application/x-www-form-urlencoded")]

    success = run(_request(app, "POST", "/login", body=body, headers=headers))
    for response in (success,):
        assert SECRET_PASSWORD not in response.text
        assert SECRET_PASSWORD not in response.headers.get("location", "")

    # And on a failure re-render too.
    tx2 = run(new_transaction(env.provider))
    bad_factory = make_factory({NAS1: {"default": fail(401)}, NAS2: {"default": fail(401)}})
    app2, _ = build_app(env, bad_factory)
    failure = run(_request(app2, "POST", "/login", body=login_body(env, tx2), headers=headers))
    assert SECRET_PASSWORD not in failure.text


def test_username_is_not_reflected_into_the_page(env):
    factory = make_factory({NAS1: {"default": fail(401)}, NAS2: {"default": fail(401)}})
    app, _ = build_app(env, factory)
    tx = run(new_transaction(env.provider))
    body = login_body(env, tx, username='<script>alert("x")</script>')
    response = run(_request(app, "POST", "/login", body=body,
                            headers=[("Content-Type", "application/x-www-form-urlencoded")]))
    assert "<script>" not in response.text


# ---------------------------------------------------------------------------
# /relogin
# ---------------------------------------------------------------------------


def _cookie_value(response):
    set_cookie = response.headers.get("set-cookie", "")
    match = re.search(r"synology_mcp_relogin_csrf=([^;]+)", set_cookie)
    assert match, f"no CSRF cookie in {set_cookie!r}"
    return match.group(1)


def test_relogin_get_sets_csrf_cookie_and_renders_form(env):
    app, _ = build_app(env, make_factory())
    response = run(_request(app, "GET", "/relogin"))
    assert response.status == 200
    assert 'name="csrf"' in response.text
    cookie = _cookie_value(response)
    assert f'value="{cookie}"' in response.text
    assert "httponly" in response.headers["set-cookie"].lower()
    assert "samesite=strict" in response.headers["set-cookie"].lower()
    assert response.headers["cache-control"] == "no-store"


def test_relogin_post_without_matching_cookie_is_400(env):
    app, _ = build_app(env, make_factory())
    body = urlencode({"username": "alice", "password": SECRET_PASSWORD, "csrf": "forged"}).encode()
    response = run(_request(app, "POST", "/relogin", body=body,
                            headers=[("Content-Type", "application/x-www-form-urlencoded")]))
    assert response.status == 400


def test_relogin_success_updates_the_record_and_merges_device_ids(env):
    # A prior sign-in stored device tokens for both NASes.
    env.registry.save_login(
        "alice",
        "alice",
        None,
        {
            "nas1": {"device_id": "DID-OLD-1", "last_error": None},
            "nas2": {"device_id": "DID-OLD-2", "last_error": None},
        },
    )
    # nas1 is unreachable this time (keep its known-good did), nas2 succeeds
    # without echoing a did (keep the old one).
    factory = make_factory({NAS2: {"default": ok(did=None)}}, broken=(NAS1,))
    app, _ = build_app(env, factory)

    get = run(_request(app, "GET", "/relogin"))
    cookie = _cookie_value(get)
    body = urlencode(
        {"username": "alice", "password": SECRET_PASSWORD, "csrf": cookie}
    ).encode()
    response = run(
        _request(
            app,
            "POST",
            "/relogin",
            body=body,
            headers=[
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Cookie", f"synology_mcp_relogin_csrf={cookie}"),
            ],
        )
    )

    assert response.status == 200
    assert "Credentials updated" in response.text
    assert "code=" not in response.text  # /relogin never mints an OAuth code
    record = env.state.load_user_session("alice")
    assert record["username"] == "alice"
    assert record["password"] is None  # store_passwords=False
    assert record["nass"]["nas1"] == {
        "device_id": "DID-OLD-1",
        "last_error": "DSM error code unreachable",
    }
    assert record["nass"]["nas2"] == {"device_id": "DID-OLD-2", "last_error": None}
    # The fresh nas2 session warms the scope; the unreachable nas1 lands in
    # nas_errors but has no session to carry.
    scope = env.registry.cached_scope("alice")
    assert scope is not None
    assert scope.sessions == {NAS2: "SID-abc"}
    assert scope.nas_errors == {"nas1": "DSM error code unreachable"}
    assert scope.pending_logins[NAS2].device_id == "DID-OLD-2"  # merged did kept
    # The merged did is carried into the auth's silent-relogin cache, even
    # though the fresh login response echoed no did.
    assert scope.auth_instances[NAS2]._cached_device_id == "DID-OLD-2"


def test_relogin_failure_writes_nothing_and_does_not_enumerate(env):
    factory = make_factory({NAS1: {"default": fail(400)}, NAS2: {"default": fail(400)}})
    app, _ = build_app(env, factory)
    get = run(_request(app, "GET", "/relogin"))
    cookie = _cookie_value(get)
    body = urlencode(
        {"username": "nobody-here", "password": SECRET_PASSWORD, "csrf": cookie}
    ).encode()
    response = run(
        _request(
            app,
            "POST",
            "/relogin",
            body=body,
            headers=[
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Cookie", f"synology_mcp_relogin_csrf={cookie}"),
            ],
        )
    )
    assert response.status == 200
    assert "were not accepted" in response.text
    # Uniform text: the response must not name the NASes or hint at the account.
    assert "nas1" not in response.text and "nas2" not in response.text
    with pytest.raises(ReauthRequiredError):
        env.registry.credentials_for("nobody-here")


def test_relogin_403_shows_otp_field(env):
    factory = make_factory(
        {NAS1: {"default": fail(403)}, NAS2: {"default": fail(403)}}
    )
    app, _ = build_app(env, factory)
    get = run(_request(app, "GET", "/relogin"))
    cookie = _cookie_value(get)
    body = urlencode(
        {"username": "alice", "password": SECRET_PASSWORD, "csrf": cookie}
    ).encode()
    response = run(
        _request(
            app,
            "POST",
            "/relogin",
            body=body,
            headers=[
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Cookie", f"synology_mcp_relogin_csrf={cookie}"),
            ],
        )
    )
    assert 'name="otp_code"' in response.text


# ---------------------------------------------------------------------------
# /health and route/policy consistency
# ---------------------------------------------------------------------------


def test_health_returns_ok(env):
    app, _ = build_app(env, make_factory())
    response = run(_request(app, "GET", "/health"))
    assert response.status == 200
    assert response.text == '{"status":"ok"}'
    assert response.headers["cache-control"] == "no-store"


def test_route_paths_match_the_caller_filter_exemptions(env):
    """Every route this module registers must be a path caller_filter exempts
    (browser-facing sign-in pages and the health probe) — or, if a new route
    ever carries authority, it must be added to the filtered set on purpose."""
    _, routes = build_app(env, make_factory())
    paths = {route.path for route in routes}
    assert paths == {"/login", "/relogin", "/health"}
    assert paths <= set(EXEMPT_PATHS)


class TestStorageNotice:
    """The forms disclose the active password-storage policy and how stored
    credentials are deleted — on every render, in both modes."""

    def test_login_form_states_storage_off_by_default(self, env):
        app, _ = build_app(env, make_factory())
        tx = run(new_transaction(env.provider))
        response = run(_request(app, "GET", "/login", query=f"tx={tx}"))
        assert response.status == 200
        assert "Password storage: <b>off</b>" in response.text
        assert "not kept on this server" in response.text
        # The device-token disclosure appears in both modes.
        assert "trusted-device token" in response.text

    def test_login_error_rerender_keeps_the_notice(self, env):
        app, _ = build_app(env, make_factory())
        tx = run(new_transaction(env.provider))
        body = login_body(env, tx, password="")
        response = run(_request(app, "POST", "/login", body=body,
                                headers=[("Content-Type", "application/x-www-form-urlencoded")]))
        assert response.status == 200
        assert "Password storage: <b>off</b>" in response.text

    def test_relogin_form_states_storage_on_when_enabled(self, tmp_path):
        settings = MultiUserSettings(public_url="https://mcp.test", store_passwords=True)
        enabled_env = _make_env(tmp_path / "on", settings)
        try:
            app, _ = build_app(enabled_env, make_factory(), settings=settings)
            response = run(_request(app, "GET", "/relogin"))
            assert response.status == 200
            assert "Password storage: <b>on</b>" in response.text
            assert "encrypted" in response.text
            assert "revoke this connection" in response.text.lower()
            assert "overwrites the stored password" in response.text
            assert "trusted-device token" in response.text
        finally:
            enabled_env.state.close()
