"""Phase-5 wiring tests: withholding, guards, D4 targets, subject-bound
dispatch isolation, and the OAuth-protected HTTP stack.

Everything is offline: the fleet login is faked via the injectable
`SynologyAuth`, the OAuth flow runs against the real provider/state/registry
and the real SDK app, driven through raw ASGI scopes (no httpx in the
environment, so starlette's TestClient cannot be instantiated).
"""

import asyncio
import base64
import hashlib
import json
import secrets as pysecrets
from types import SimpleNamespace
from urllib.parse import parse_qs, urlencode

import pytest
from cryptography.fernet import Fernet
from mcp import types
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken

import auth.synology_auth as auth_mod
from audit import AuditLog
from confirm import ConfirmationTokens
from mcp_server import SynologyMCPServer, ToolFailureError
from multiuser.crypto import StateEncryption
from multiuser.sessions import CURRENT_SCOPE, PendingLogin
from multiuser.settings import MultiUserSettings
from multiuser.state import StateStore
from multiuser.user_sessions import ReauthRequiredError, UserSessionRegistry
from tools import ADDITIVE, DOMAINS, LOGIN_TOOL, LOGOUT_TOOL, READ_ONLY, ToolSpec

BASE = "http://nas1.test:5000"
FLEET_CONFIGS = {
    "nas1": {"base_url": BASE, "verify_ssl": False},
    "nas2": {"base_url": "http://nas2.test:5000", "verify_ssl": False},
}


# ---------------------------------------------------------------------------
# Fixtures and fakes
# ---------------------------------------------------------------------------


def _configs(monkeypatch):
    """Every config singleton the server might read (test_config reloads the
    module, after which they are different objects)."""
    import config as config_module
    import mcp_server

    configs = [mcp_server.config]
    if config_module.config is not mcp_server.config:
        configs.append(config_module.config)
    return configs


@pytest.fixture
def multi_user(monkeypatch):
    for cfg in _configs(monkeypatch):
        monkeypatch.setattr(cfg, "multi_user", True)


@pytest.fixture
def fleet(monkeypatch):
    for cfg in _configs(monkeypatch):
        monkeypatch.setattr(cfg, "nas_configs", dict(FLEET_CONFIGS))


@pytest.fixture(autouse=True)
def clean_auth_context():
    auth_context_var.set(None)
    yield
    auth_context_var.set(None)


class FakeAuth:
    """Stands in for SynologyAuth: sid echoes the username so two scopes are
    observably disjoint. Mirrors the real instance's post-login state
    (current_session_id / current_syno_token / current_device_id) because the
    warm-scope builder reads it."""

    def __init__(self, base_url, verify_ssl=False):
        self.base_url = base_url
        self.verify_ssl = verify_ssl
        self.on_relogin = None
        self.login_calls = []
        self.logged_out = False
        self.current_session_id = None
        self.current_syno_token = None
        self.current_device_id = None
        self.result = None  # per-test override

    def login(self, username, password, otp_code=None, device_id=None):
        self.login_calls.append((username, password, otp_code, device_id))
        if self.result is not None:
            return self.result
        return {
            "success": True,
            "data": {"sid": f"sid-{username}", "synotoken": "tok", "device_id": "DID-NEW"},
        }

    def logout(self):
        self.logged_out = True
        return {"success": True}


class FakeRegistry:
    def __init__(self):
        self.saved_dids = {}
        self.errors = {}

    def save_device_id(self, subject, nas_name, did):
        self.saved_dids[(subject, nas_name)] = did

    def record_nas_error(self, subject, nas_name, error):
        self.errors[(subject, nas_name)] = error

    def relogin_message(self, detail):
        return f"{detail} Sign in at https://mcp.test/relogin."


def make_server(tmp_path, registry=None):
    """A __new__-built server with just the attributes the tested paths read."""
    from multiuser.sessions import SessionScope

    srv = SynologyMCPServer.__new__(SynologyMCPServer)
    srv._global_scope = SessionScope()  # what __init__ sets first
    srv._tool_registry = {}
    srv.run_id = "test"
    srv.audit = AuditLog(tmp_path / "audit.jsonl", run_id="test")
    srv.confirm = ConfirmationTokens(b"0" * 32, ttl_seconds=300)
    srv.tool_profile = "full"
    srv._registry = registry
    srv._login_locks = {}
    srv.nas_name_map = {}
    return srv


def set_caller(subject):
    token = AccessToken(token="at", client_id="c", scopes=[], subject=subject)
    auth_context_var.set(AuthenticatedUser(token))


# ---------------------------------------------------------------------------
# Catalog withholding (D1/D3)
# ---------------------------------------------------------------------------


class TestWithholding:
    def test_multi_user_withholds_users_domain_and_session_tools(self, multi_user, monkeypatch):
        for cfg in _configs(monkeypatch):
            monkeypatch.setattr(cfg, "auto_login", True)
            monkeypatch.setattr(cfg, "has_synology_credentials", lambda: False)
        srv = SynologyMCPServer()
        registered = set(srv._tool_registry)
        assert LOGIN_TOOL.name not in registered
        assert LOGOUT_TOOL.name not in registered
        for spec in DOMAINS["users"]:
            assert spec.name not in registered, spec.name
        # The rest of the catalog survives.
        assert "synology_status" in registered
        assert "list_directory" in registered
        expected = len(DOMAINS["users"]) + 2  # users domain + login/logout
        assert srv._withheld_by_multi_user == expected

    def test_single_user_keeps_them(self, monkeypatch):
        # The login/logout tools register when auto-login cannot establish a
        # session (AUTO_LOGIN=false here); in single-user the users domain and
        # that pair are all present and nothing is withheld for mode reasons.
        for cfg in _configs(monkeypatch):
            monkeypatch.setattr(cfg, "auto_login", False)
            monkeypatch.setattr(cfg, "has_synology_credentials", lambda: True)
        srv = SynologyMCPServer()
        registered = set(srv._tool_registry)
        assert LOGIN_TOOL.name in registered
        assert LOGOUT_TOOL.name in registered
        assert "synology_create_user" in registered
        assert srv._withheld_by_multi_user == 0


# ---------------------------------------------------------------------------
# Handler guards and auto-login skip (D1)
# ---------------------------------------------------------------------------


class TestGuards:
    def test_login_tool_refused(self, multi_user, tmp_path):
        srv = make_server(tmp_path)
        with pytest.raises(ToolFailureError) as excinfo:
            asyncio.run(srv._handle_login({"base_url": BASE, "username": "u", "password": "p"}))
        assert excinfo.value.payload["error"]["code"] == "not_available"

    def test_logout_tool_refused(self, multi_user, tmp_path):
        srv = make_server(tmp_path)
        with pytest.raises(ToolFailureError) as excinfo:
            asyncio.run(srv._handle_logout({}))
        assert excinfo.value.payload["error"]["code"] == "not_available"

    def test_auto_login_never_opens_a_shared_session(self, multi_user, tmp_path, monkeypatch):
        srv = make_server(tmp_path)

        def boom(*args, **kwargs):
            raise AssertionError("multi-user must not auto-login")

        monkeypatch.setattr(srv, "_login_nas", boom)
        asyncio.run(srv._auto_login_if_configured())  # must return quietly


# ---------------------------------------------------------------------------
# D4: configured-NAS-only target resolution + lazy per-scope login
# ---------------------------------------------------------------------------


class TestTargetResolution:
    def _srv(self, tmp_path):
        srv = make_server(tmp_path, registry=FakeRegistry())
        srv._global_scope.pending_logins[BASE] = PendingLogin("nas1", "alice", "pw", "DID-OLD")
        auth = FakeAuth(BASE)
        srv._global_scope.auth_instances[BASE] = auth
        srv._global_scope.pending_logins["http://nas2.test:5000"] = PendingLogin(
            "nas2", "alice", "pw", None
        )
        srv._global_scope.auth_instances["http://nas2.test:5000"] = FakeAuth("http://nas2.test:5000")
        return srv

    def test_unknown_nas_name_refused(self, multi_user, fleet, tmp_path):
        srv = self._srv(tmp_path)
        with pytest.raises(ToolFailureError) as excinfo:
            srv._get_base_url({"nas_name": "nas9"})
        assert excinfo.value.payload["error"]["code"] == "unknown_nas"

    def test_unconfigured_base_url_refused(self, multi_user, fleet, tmp_path):
        """D4: the server holds no credentials for arbitrary URLs and must
        never dial one on a caller's behalf."""
        srv = self._srv(tmp_path)
        with pytest.raises(ToolFailureError) as excinfo:
            srv._get_base_url({"base_url": "http://evil.example.com:5000"})
        assert excinfo.value.payload["error"]["code"] == "unknown_nas"

    def test_configured_nas_name_lazy_logs_in(self, multi_user, fleet, tmp_path):
        srv = self._srv(tmp_path)
        target = srv._get_base_url({"nas_name": "nas1"})
        assert target == BASE
        assert srv._global_scope.sessions[BASE] == "sid-alice"
        # The refreshed device token went through the registry (D5), and the
        # login carried the stored did.
        assert srv._registry.saved_dids[("alice", "nas1")] == "DID-NEW"
        assert srv._global_scope.auth_instances[BASE].login_calls[0][3] == "DID-OLD"

    def test_base_url_matches_after_normalization(self, multi_user, fleet, tmp_path):
        srv = self._srv(tmp_path)
        target = srv._get_base_url({"base_url": "http://NAS1.test:5000/"})
        assert target == BASE

    def test_fallback_prefers_the_callers_own_session(self, multi_user, fleet, tmp_path):
        srv = self._srv(tmp_path)
        srv._global_scope.sessions["http://nas2.test:5000"] = "sid-existing"
        assert srv._get_base_url({}) == "http://nas2.test:5000"

    def test_fallback_skips_a_refusing_nas(self, multi_user, fleet, tmp_path):
        srv = self._srv(tmp_path)
        srv._global_scope.nas_errors["nas1"] = "DSM error code 400"
        assert srv._get_base_url({}) == "http://nas2.test:5000"

    def test_explicit_refusing_nas_is_reported(self, multi_user, fleet, tmp_path):
        srv = self._srv(tmp_path)
        srv._global_scope.nas_errors["nas1"] = "DSM error code 400"
        with pytest.raises(ToolFailureError) as excinfo:
            srv._get_base_url({"nas_name": "nas1"})
        assert excinfo.value.payload["error"]["code"] == "nas_unavailable"

    def test_no_usable_nas_at_all(self, multi_user, fleet, tmp_path):
        srv = self._srv(tmp_path)
        srv._global_scope.nas_errors = {"nas1": "DSM error code 400", "nas2": "DSM error code 401"}
        with pytest.raises(ToolFailureError) as excinfo:
            srv._get_base_url({})
        assert excinfo.value.payload["error"]["code"] == "no_nas_available"

    def test_dsm_403_raises_reauth_required(self, multi_user, fleet, tmp_path):
        srv = self._srv(tmp_path)
        srv._global_scope.auth_instances[BASE].result = {"success": False, "error": {"code": 403}}
        with pytest.raises(ReauthRequiredError, match="/relogin"):
            srv._get_base_url({"nas_name": "nas1"})

    def test_other_dsm_failure_is_recorded_and_refused(self, multi_user, fleet, tmp_path):
        srv = self._srv(tmp_path)
        srv._global_scope.auth_instances[BASE].result = {"success": False, "error": {"code": 401}}
        with pytest.raises(ToolFailureError) as excinfo:
            srv._get_base_url({"nas_name": "nas1"})
        assert excinfo.value.payload["error"]["code"] == "nas_login_failed"
        assert srv._registry.errors[("alice", "nas1")] == "DSM error code 401"

    def test_allow_login_false_without_session(self, multi_user, fleet, tmp_path):
        srv = self._srv(tmp_path)
        with pytest.raises(Exception, match="No active session"):
            srv._get_base_url({"nas_name": "nas1"}, allow_login=False)

    def test_confirmation_target_requires_a_configured_nas(self, multi_user, fleet, tmp_path):
        srv = self._srv(tmp_path)
        with pytest.raises(ToolFailureError) as excinfo:
            srv._confirmation_target("delete", {"base_url": "http://evil.example.com"})
        assert excinfo.value.payload["error"]["code"] == "confirmation_required"

    def test_confirmation_target_resolves_configured_nas(self, multi_user, fleet, tmp_path):
        srv = self._srv(tmp_path)
        assert srv._confirmation_target("delete", {"nas_name": "nas1"}) == BASE


# ---------------------------------------------------------------------------
# Dispatch: subject resolution, scope isolation, audit attribution (D7)
# ---------------------------------------------------------------------------


class TestDispatchSubjectIntegration:
    def _server(self, tmp_path, monkeypatch):
        settings = MultiUserSettings(public_url="https://mcp.test")
        state = StateStore(tmp_path / "state.db", StateEncryption(Fernet.generate_key()))
        registry = UserSessionRegistry(settings, state)
        registry.save_login("alice", "alice", "pw-alice", {})
        registry.save_login("bob", "bob", "pw-bob", {})
        monkeypatch.setattr("mcp_server.SynologyAuth", FakeAuth)

        srv = make_server(tmp_path, registry=registry)
        seen = {}

        async def whoami(arguments):
            # Inside dispatch: the active scope is the caller's. Resolve a
            # target (lazy login) and report the SID from the ACTIVE scope.
            target = srv._get_base_url({"nas_name": "nas1"})
            seen["sid"] = srv.sessions.get(target)
            return [types.TextContent(type="text", text=seen["sid"] or "none")]

        srv._register_tool(
            ToolSpec("whoami", "Test", {"type": "object", "properties": {}}, whoami, READ_ONLY)
        )
        return SimpleNamespace(srv=srv, registry=registry, state=state, seen=seen)

    def test_two_subjects_get_disjoint_sessions_and_attribution(self, multi_user, fleet, tmp_path, monkeypatch):
        env = self._server(tmp_path, monkeypatch)

        set_caller("alice")
        result = asyncio.run(env.srv._dispatch_tool("whoami", {}))
        assert result[0].text == "sid-alice"

        set_caller("bob")
        result = asyncio.run(env.srv._dispatch_tool("whoami", {}))
        assert result[0].text == "sid-bob"

        # Each scope holds only its own session; the device token was stored
        # per subject through the encrypted registry.
        alice_scope = env.registry.cached_scope("alice")
        bob_scope = env.registry.cached_scope("bob")
        assert alice_scope.sessions == {BASE: "sid-alice"}
        assert bob_scope.sessions == {BASE: "sid-bob"}
        assert env.state.load_user_session("alice")["nass"]["nas1"]["device_id"] == "DID-NEW"
        assert env.state.load_user_session("bob")["nass"]["nas1"]["device_id"] == "DID-NEW"

        # Audit attribution (D7): every record names the human.
        lines = [json.loads(x) for x in (tmp_path / "audit.jsonl").read_text().splitlines()]
        subjects = [line.get("subject") for line in lines]
        assert "alice" in subjects and "bob" in subjects
        assert None not in subjects

    def test_missing_subject_fails_closed(self, multi_user, fleet, tmp_path, monkeypatch):
        env = self._server(tmp_path, monkeypatch)
        auth_context_var.set(None)
        with pytest.raises(ReauthRequiredError):
            asyncio.run(env.srv._dispatch_tool("whoami", {}))

    def test_scope_is_reset_after_dispatch(self, multi_user, fleet, tmp_path, monkeypatch):
        env = self._server(tmp_path, monkeypatch)
        set_caller("alice")
        asyncio.run(env.srv._dispatch_tool("whoami", {}))
        assert CURRENT_SCOPE.get() is None


class TestReauthRequiredRendering:
    """The structured refusal a client without a usable DSM session gets —
    and the audit trace it must leave (the dev-stack log review found the
    refusals were invisible: they died before _dispatch_in_scope records)."""

    def test_missing_subject_renders_structured(self, multi_user, tmp_path):
        from mcp.types import CallToolRequestParams

        srv = make_server(tmp_path)
        srv.server = srv._create_server()
        entry = srv.server._request_handlers["tools/call"]
        result = asyncio.run(
            entry.handler(None, CallToolRequestParams(name="anything", arguments={}))
        )
        assert result.is_error is True
        payload = json.loads("".join(block.text for block in result.content))
        assert payload["error"]["code"] == "reauth_required"

    def test_unbuildable_scope_refusal_is_structured_and_audited(
        self, multi_user, fleet, tmp_path
    ):
        """A subject with a record but no stored password (store_passwords
        off + restart) gets the relogin URL, and the refusal is audited
        under that subject."""
        from mcp.types import CallToolRequestParams

        settings = MultiUserSettings(public_url="https://mcp.test")
        state = StateStore(tmp_path / "state.db", StateEncryption(Fernet.generate_key()))
        registry = UserSessionRegistry(settings, state)
        registry.save_login("alice", "alice", None, {})  # no password on disk
        try:
            srv = make_server(tmp_path, registry=registry)
            srv.server = srv._create_server()
            set_caller("alice")
            entry = srv.server._request_handlers["tools/call"]
            result = asyncio.run(
                entry.handler(None, CallToolRequestParams(name="anything", arguments={}))
            )
            assert result.is_error is True
            payload = json.loads("".join(block.text for block in result.content))
            assert payload["error"]["code"] == "reauth_required"
            assert "https://mcp.test/relogin" in payload["error"]["message"]

            line = json.loads((tmp_path / "audit.jsonl").read_text().strip().splitlines()[-1])
            # "anything" is not a registered tool: the scope failure happens
            # before the dispatch body's unknown-tool check, and the trail
            # keeps the accurate label.
            assert line["outcome"] == "unknown_tool"
            assert line["subject"] == "alice"
        finally:
            state.close()

    def test_reauth_refusal_of_a_registered_tool_keeps_its_label_and_risk(
        self, multi_user, tmp_path
    ):
        """A refusal for a REGISTERED tool is labelled reauth_required, and
        the recorded risk includes the argument escalations the call was
        going to make (copy_file + overwrite=true -> DESTRUCTIVE)."""

        settings = MultiUserSettings(public_url="https://mcp.test")
        state = StateStore(tmp_path / "state.db", StateEncryption(Fernet.generate_key()))
        registry = UserSessionRegistry(settings, state)
        registry.save_login("alice", "alice", None, {})  # no password on disk
        try:
            srv = make_server(tmp_path, registry=registry)

            async def stub(arguments):  # never reached: the scope fails first
                raise AssertionError("must not run")

            srv._register_tool(
                ToolSpec(
                    "copy_file",
                    "Copy",
                    {"type": "object", "properties": {"overwrite": {"type": "boolean"}}},
                    stub,
                    ADDITIVE,
                )
            )
            set_caller("alice")
            with pytest.raises(ReauthRequiredError):
                asyncio.run(
                    srv._dispatch_tool(
                        "copy_file",
                        {"source_path": "/a", "destination_folder": "/b", "overwrite": True},
                    )
                )
            line = json.loads((tmp_path / "audit.jsonl").read_text().strip().splitlines()[-1])
            assert line["outcome"] == "reauth_required"
            assert line["risk"] == "destructive"  # escalated by overwrite=true
            assert line["subject"] == "alice"
        finally:
            state.close()

    def test_reauth_raised_inside_a_handler_is_labelled_too(
        self, multi_user, fleet, tmp_path, monkeypatch
    ):
        """F-4b: the 403 branch of _login_scope_nas raises ReauthRequiredError
        DEEP inside dispatch (via a handler's lazy login) — the audit must
        say reauth_required, not the generic error."""
        settings = MultiUserSettings(public_url="https://mcp.test")
        state = StateStore(tmp_path / "state.db", StateEncryption(Fernet.generate_key()))
        registry = UserSessionRegistry(settings, state)
        registry.save_login("alice", "alice", "pw-alice", {})
        try:

            def factory_403(base_url, verify_ssl=False):
                auth = FakeAuth(base_url, verify_ssl)
                auth.result = {"success": False, "error": {"code": 403}}
                return auth

            monkeypatch.setattr("mcp_server.SynologyAuth", factory_403)
            srv = make_server(tmp_path, registry=registry)

            async def whoami(arguments):
                srv._get_base_url({"nas_name": "nas1"})
                return [types.TextContent(type="text", text="ok")]

            srv._register_tool(
                ToolSpec(
                    "whoami", "T", {"type": "object", "properties": {}}, whoami, READ_ONLY
                )
            )
            set_caller("alice")
            with pytest.raises(ReauthRequiredError):
                asyncio.run(srv._dispatch_tool("whoami", {}))
            line = json.loads((tmp_path / "audit.jsonl").read_text().strip().splitlines()[-1])
            assert line["outcome"] == "reauth_required"
            assert line["subject"] == "alice"
        finally:
            state.close()


# ---------------------------------------------------------------------------
# The OAuth-protected HTTP stack (phase 5 wiring)
# ---------------------------------------------------------------------------

REDIRECT_URI = "https://owui.test/oauth/clients/mcp:x/callback"


async def _asgi(app, method, path, *, query="", body=b"", headers=(), content_type=None):
    hdrs = [(name.lower().encode(), value.encode()) for name, value in headers]
    hdrs.append((b"host", b"mcp.test"))  # the allow-list derives from public_url
    if content_type:
        hdrs.append((b"content-type", content_type.encode()))
    hdrs.append((b"content-length", str(len(body)).encode()))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method,
        "scheme": "https",
        "path": path,
        "raw_path": path.encode(),
        "query_string": query.encode(),
        "root_path": "",
        "headers": hdrs,
        "client": ("127.0.0.1", 1234),
        "server": ("mcp.test", 443),
    }
    sent = {"status": None, "headers": {}, "body": bytearray()}
    body_delivered = False
    # A real ASGI server blocks in receive() after the request body and only
    # returns http.disconnect when the connection closes. Returning instantly
    # forever starves the loop: sse_starlette's disconnect listener busy-spins
    # on it and nothing else ever runs.
    gone = asyncio.Event()

    async def receive():
        nonlocal body_delivered
        if not body_delivered:
            body_delivered = True
            return {"type": "http.request", "body": body, "more_body": False}
        await gone.wait()
        return {"type": "http.disconnect"}

    async def send(message):
        if message["type"] == "http.response.start":
            sent["status"] = message["status"]
            sent["headers"] = {k.decode().lower(): v.decode() for k, v in message.get("headers", [])}
        elif message["type"] == "http.response.body":
            sent["body"].extend(message.get("body", b""))

    try:
        await app(scope, receive, send)
    finally:
        gone.set()  # unblock any listener still parked in receive()
    return SimpleNamespace(
        status=sent["status"], headers=sent["headers"], body=bytes(sent["body"])
    )


def run(coro):
    return asyncio.run(coro)


class TestOAuthHttpStack:
    @pytest.fixture
    def stack(self, tmp_path, multi_user, fleet, monkeypatch):
        for cfg in _configs(monkeypatch):
            monkeypatch.setattr(cfg, "public_url", "https://mcp.test")
            monkeypatch.setattr(cfg, "http_path", "/mcp")
            monkeypatch.setattr(cfg, "http_host", "127.0.0.1")
            monkeypatch.setattr(cfg, "http_port", 8765)
            monkeypatch.setattr(cfg, "state_dir", tmp_path / "state")
            monkeypatch.setattr(cfg, "store_passwords", False)
            monkeypatch.setattr(cfg, "access_token_ttl", 3600)
            monkeypatch.setattr(cfg, "refresh_token_ttl", 2592000)
            monkeypatch.setattr(cfg, "http_allowed_hosts", [])
            monkeypatch.setattr(cfg, "http_allowed_origins", [])
            monkeypatch.setattr(cfg, "http_allowed_client_ips", [])
        srv = SynologyMCPServer()
        app, shutdown = srv._multi_user_http_stack()
        yield SimpleNamespace(srv=srv, app=app, shutdown=shutdown, provider=srv._oauth_provider)
        shutdown()

    def test_mcp_endpoint_requires_a_bearer(self, stack):
        response = run(
            _asgi(
                stack.app,
                "POST",
                "/mcp",
                body=json.dumps(
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
                ).encode(),
                content_type="application/json",
                headers=[("Accept", "application/json, text/event-stream")],
            )
        )
        assert response.status == 401
        assert "www-authenticate" in response.headers

    def test_health_and_login_pages_are_public(self, stack):
        health = run(_asgi(stack.app, "GET", "/health"))
        assert health.status == 200
        assert json.loads(health.body) == {"status": "ok"}

        login = run(_asgi(stack.app, "GET", "/login"))
        assert login.status == 400  # no transaction: no form to farm

    def test_discovery_advertises_the_issuer(self, stack):
        response = run(_asgi(stack.app, "GET", "/.well-known/oauth-authorization-server"))
        assert response.status == 200
        metadata = json.loads(response.body)
        # AnyHttpUrl canonicalises the issuer; compare the normalised form.
        assert metadata["issuer"].rstrip("/") == "https://mcp.test"

    def test_full_oauth_flow_yields_a_subject_bound_token(self, stack):
        verifier = pysecrets.token_urlsafe(48)
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .decode()
            .rstrip("=")
        )

        async def flow():
            # The streamable-HTTP session manager only runs inside the app's
            # lifespan; raw ASGI calls bypass it, so enter it explicitly.
            async with stack.app.router.lifespan_context(stack.app):
                # 1. Dynamic client registration (Open Web UI's path).
                registered = await _asgi(
                    stack.app,
                    "POST",
                    "/register",
                    body=json.dumps(
                        {
                            "client_name": "Open Web UI",
                            "redirect_uris": [REDIRECT_URI],
                            "grant_types": ["authorization_code", "refresh_token"],
                            "response_types": ["code"],
                            "token_endpoint_auth_method": "none",
                        }
                    ).encode(),
                    content_type="application/json",
                )
                assert registered.status in (200, 201), registered.body
                client_id = json.loads(registered.body)["client_id"]

                # 2. /authorize hands the browser to the login page with a tx.
                query = urlencode(
                    {
                        "client_id": client_id,
                        "redirect_uri": REDIRECT_URI,
                        "response_type": "code",
                        "state": "st-1",
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                        "resource": "https://mcp.test/mcp",
                    }
                )
                authorize = await _asgi(stack.app, "GET", "/authorize", query=query)
                assert authorize.status == 302, authorize.body
                location = authorize.headers["location"]
                assert location.startswith("https://mcp.test/login?tx=")
                tx = location.split("tx=")[1]

                # 3. The login page's fleet validation is exercised in its own
                #    tests; here the transaction completes in-process with a
                #    recorded result (no DSM involved).
                transaction = stack.provider.get_transaction(tx)
                assert transaction is not None
                redirect = await stack.provider.complete_login(
                    transaction, "Alice", None, {"nas1": {"device_id": "DID-A", "last_error": None}}
                )
                code = parse_qs(redirect.split("?", 1)[1])["code"][0]

                # 4. /token exchanges the code (PKCE) for tokens.
                tokens = await _asgi(
                    stack.app,
                    "POST",
                    "/token",
                    body=urlencode(
                        {
                            "grant_type": "authorization_code",
                            "code": code,
                            "client_id": client_id,
                            "code_verifier": verifier,
                            "redirect_uri": REDIRECT_URI,
                        }
                    ).encode(),
                    content_type="application/x-www-form-urlencoded",
                )
                assert tokens.status == 200, tokens.body
                payload = json.loads(tokens.body)
                assert payload["token_type"] == "Bearer"

                # 5. The issued token verifies to the subject, bound to this
                #    resource (validate_token_resource=True).
                access = await stack.provider.load_access_token(payload["access_token"])
                assert access is not None
                assert access.subject == "alice"
                assert access.resource == "https://mcp.test/mcp"

                # 6. /mcp accepts the bearer: auth passes and the request
                #    reaches the session manager (not 401/403).
                mcp = await _asgi(
                    stack.app,
                    "POST",
                    "/mcp",
                    body=json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "initialize",
                            "params": {
                                "protocolVersion": "2026-07-28",
                                "capabilities": {},
                                "clientInfo": {"name": "owui", "version": "1"},
                            },
                        }
                    ).encode(),
                    headers=[
                        ("Authorization", f"Bearer {payload['access_token']}"),
                        ("Accept", "application/json, text/event-stream"),
                    ],
                    content_type="application/json",
                )
                assert mcp.status not in (401, 403), mcp.status

        run(flow())

    def test_shutdown_removes_the_auth_resolver(self, stack):
        # The resolver is installed by the stack build; shutdown must remove
        # it so a later single-user process/registry is never crossed.
        assert auth_mod._REGISTRY_RESOLVER is not None
        stack.shutdown()
        assert auth_mod._REGISTRY_RESOLVER is None
