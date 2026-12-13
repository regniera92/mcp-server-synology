"""Phase-4 tests: SessionScope isolation and the single-user identity gate.

The regression gate for the scope refactor is the existing suite running
UNMODIFIED (single-user must be byte-identical). These tests pin the seam
itself: the active-scope resolution, the CURRENT_SCOPE contextvar, per-scope
locks/resync/logout, and `_build_scope_for`'s fail-closed record handling.
"""

import threading

import pytest
from cryptography.fernet import Fernet

from multiuser.crypto import StateEncryption
from multiuser.sessions import CURRENT_SCOPE, PendingLogin, SessionScope
from multiuser.settings import MultiUserSettings
from multiuser.state import StateStore
from multiuser.user_sessions import ReauthRequiredError, UserSessionRegistry
from mcp_server import SynologyMCPServer


class FakeAuth:
    def __init__(self, base_url, verify_ssl=False):
        self.base_url = base_url
        self.verify_ssl = verify_ssl
        self.on_relogin = None
        self.logged_out = False

    def logout(self):
        self.logged_out = True
        return {"success": True}


@pytest.fixture
def server():
    return SynologyMCPServer()


@pytest.fixture
def fleet(monkeypatch):
    """A two-NAS fleet in config.nas_configs (both test classes need it).

    Patched on BOTH config singletons: tests/test_config.py reloads the
    config module, after which `config.config` and mcp_server's binding are
    different objects (the same trap conftest's hermetic fixtures handle).
    """
    import config as config_module
    import mcp_server

    targets = [mcp_server.config]
    if config_module.config is not mcp_server.config:
        targets.append(config_module.config)
    for cfg in targets:
        monkeypatch.setattr(
            cfg,
            "nas_configs",
            {
                "nas1": {"base_url": "http://nas1.test:5000", "verify_ssl": False},
                "nas2": {"base_url": "http://nas2.test:5000", "verify_ssl": True},
            },
        )


class TestSingleUserIdentity:
    """The byte-identity proof: without CURRENT_SCOPE, every property is the
    global scope's dict — the same objects __init__ used to create."""

    def test_properties_are_the_global_scope(self, server):
        assert server.sessions is server._global_scope.sessions
        assert server.syno_tokens is server._global_scope.syno_tokens
        assert server.auth_instances is server._global_scope.auth_instances
        assert server.filestation_instances is server._global_scope.filestation_instances
        assert server._service_instance_dicts() == server._global_scope.service_instance_dicts()

    def test_mutation_is_visible_through_both_names(self, server):
        server.sessions["http://nas:5000"] = "sid"
        assert server._global_scope.sessions["http://nas:5000"] == "sid"

    def test_rebinding_replaces_the_active_scope_dict(self, server):
        replacement = {"http://nas:5000": "rebound"}
        server.sessions = replacement
        assert server._global_scope.sessions is replacement
        assert server.sessions is replacement

    def test_new_built_server_gets_a_lazy_global_scope(self):
        srv = SynologyMCPServer.__new__(SynologyMCPServer)
        assert srv.sessions == {}
        assert srv._global_scope is not None
        assert srv.sessions is srv._global_scope.sessions

    def test_session_lock_is_stable_within_a_scope(self, server):
        import _thread

        assert server._session_lock("http://nas:5000/") is server._session_lock("http://nas:5000")
        # threading.RLock is a factory function, not a type; the object it
        # returns is _thread.RLock.
        assert isinstance(server._session_lock("http://nas:5000"), _thread.RLock)


class TestContextScopeResolution:
    """Multi-user dispatch sets CURRENT_SCOPE; everything inside resolves to
    that scope and everything outside it is unaffected."""

    def test_current_scope_wins_while_set(self, server):
        other = SessionScope()
        other.sessions["http://nas:5000"] = "other-sid"

        token = CURRENT_SCOPE.set(other)
        try:
            assert server.sessions is other.sessions
            assert server._global_scope.sessions == {}
        finally:
            CURRENT_SCOPE.reset(token)

        assert server.sessions is server._global_scope.sessions

    def test_two_scopes_never_see_each_other(self, server):
        alice, bob = SessionScope(), SessionScope()
        seen = {}
        for name, scope in (("alice", alice), ("bob", bob)):
            token = CURRENT_SCOPE.set(scope)
            try:
                server.sessions["http://nas:5000"] = f"sid-{name}"
                seen[name] = dict(server.sessions)
            finally:
                CURRENT_SCOPE.reset(token)
        assert seen["alice"] == {"http://nas:5000": "sid-alice"}
        assert seen["bob"] == {"http://nas:5000": "sid-bob"}
        assert alice.sessions is not bob.sessions

    def test_resync_hits_only_the_active_scope(self, server):
        active = SessionScope()
        active.sessions["http://nas:5000"] = "stale"
        server._global_scope.sessions["http://nas:5000"] = "global"

        token = CURRENT_SCOPE.set(active)
        try:
            server._resync_session_after_relogin("http://nas:5000", "fresh", "tok")
        finally:
            CURRENT_SCOPE.reset(token)

        assert active.sessions["http://nas:5000"] == "fresh"
        assert active.syno_tokens["http://nas:5000"] == "tok"
        assert server._global_scope.sessions["http://nas:5000"] == "global"

    def test_session_locks_are_per_scope(self, server):
        other = SessionScope()
        token = CURRENT_SCOPE.set(other)
        try:
            assert server._session_lock("http://nas:5000") is not server._global_scope._session_locks.get("http://nas:5000")
        finally:
            CURRENT_SCOPE.reset(token)


class TestScopeObject:
    def test_logout_all_logs_out_and_clears(self):
        scope = SessionScope()
        auth = FakeAuth("http://nas:5000")
        scope.auth_instances["http://nas:5000"] = auth
        scope.sessions["http://nas:5000"] = "sid"
        scope.syno_tokens["http://nas:5000"] = "tok"
        scope.pending_logins["http://nas:5000"] = PendingLogin("nas1", "alice", "pw")
        scope.filestation_instances["http://nas:5000"] = object()

        scope.logout_all()

        assert auth.logged_out is True
        assert scope.sessions == {} and scope.syno_tokens == {}
        assert scope.auth_instances == {} and scope.pending_logins == {}
        assert scope.filestation_instances == {}

    def test_logout_all_survives_a_failing_auth(self):
        class Dead(FakeAuth):
            def logout(self):
                raise RuntimeError("NAS unreachable")

        scope = SessionScope()
        scope.auth_instances["http://nas:5000"] = Dead("http://nas:5000")
        scope.sessions["http://nas:5000"] = "sid"
        scope.logout_all()  # must not raise
        assert scope.sessions == {}

    def test_service_instance_dicts_covers_every_domain(self):
        scope = SessionScope()
        dicts = scope.service_instance_dicts()
        assert len(dicts) == 10
        for name in (
            "filestation_instances", "downloadstation_instances", "health_instances",
            "container_instances", "nfs_instances", "iscsi_instances",
            "reverse_proxy_instances", "usermgr_instances", "update_instances",
            "security_instances",
        ):
            assert getattr(scope, name) in dicts


class FakeRegistry:
    """Stands in for UserSessionRegistry in _build_scope_for."""

    def __init__(self, username, password, per_nas):
        self._record = (username, password, per_nas)

    def credentials_for(self, subject):
        return self._record

    def relogin_message(self, detail):
        return f"{detail} Sign in at https://mcp.test/relogin."


class TestBuildScopeFor:
    def test_builds_auth_and_pending_logins_per_nas(self, server, fleet, monkeypatch):
        created = []

        def factory(base_url, verify_ssl=False):
            auth = FakeAuth(base_url, verify_ssl)
            created.append(auth)
            return auth

        monkeypatch.setattr("mcp_server.SynologyAuth", factory)
        server._registry = FakeRegistry(
            "alice",
            "pw",
            {"nas1": {"device_id": "DID-1", "last_error": None}},
        )

        scope = server._build_scope_for("alice")

        assert set(scope.auth_instances) == {"http://nas1.test:5000", "http://nas2.test:5000"}
        assert scope.auth_instances["http://nas1.test:5000"].on_relogin == scope.resync
        pending = scope.pending_logins["http://nas1.test:5000"]
        assert (pending.nas_name, pending.username, pending.password, pending.device_id) == (
            "nas1", "alice", "pw", "DID-1",
        )
        assert scope.nas_errors == {}

    def test_failed_nas_is_recorded_and_skipped(self, server, fleet, monkeypatch):
        monkeypatch.setattr(
            "mcp_server.SynologyAuth", lambda base_url, verify_ssl=False: FakeAuth(base_url, verify_ssl)
        )
        server._registry = FakeRegistry(
            "alice", "pw", {"nas2": {"device_id": None, "last_error": "DSM error code 400"}}
        )

        scope = server._build_scope_for("alice")

        assert scope.nas_errors == {"nas2": "DSM error code 400"}
        assert set(scope.auth_instances) == {"http://nas1.test:5000"}
        assert "http://nas2.test:5000" not in scope.pending_logins

    def test_missing_password_fails_closed_with_relogin_guidance(self, server, fleet, monkeypatch):
        # store_passwords=False (the default): the record carries no password,
        # so the scope cannot re-authenticate — never guess, point at /relogin.
        monkeypatch.setattr("mcp_server.SynologyAuth", FakeAuth)
        server._registry = FakeRegistry("alice", None, {})

        with pytest.raises(ReauthRequiredError, match="no saved password"):
            server._build_scope_for("alice")

    def test_registry_relogin_message_is_carried(self, server, fleet, monkeypatch):
        monkeypatch.setattr("mcp_server.SynologyAuth", FakeAuth)
        server._registry = FakeRegistry("alice", None, {})
        with pytest.raises(ReauthRequiredError) as excinfo:
            server._build_scope_for("alice")
        assert "https://mcp.test/relogin" in str(excinfo.value)


class TestRegistryScopeCacheIntegration:
    """The real UserSessionRegistry caches scopes per subject and evicts on
    save_login — the seam _dispatch_tool rides on in phase 5."""

    def test_two_subjects_get_disjoint_cached_scopes(self, tmp_path, fleet):
        settings = MultiUserSettings(public_url="https://mcp.test")
        state = StateStore(tmp_path / "state.db", StateEncryption(Fernet.generate_key()))
        try:
            registry = UserSessionRegistry(settings, state)
            registry.save_login("alice", "alice", "pw-a", {"nas1": {"device_id": "DA"}})
            registry.save_login("bob", "bob", "pw-b", {"nas1": {"device_id": "DB"}})

            server = SynologyMCPServer()
            server._registry = registry

            alice_scope = registry.scope_for("alice", lambda: server._build_scope_for("alice"))
            bob_scope = registry.scope_for("bob", lambda: server._build_scope_for("bob"))

            assert alice_scope is not bob_scope
            assert (
                alice_scope.pending_logins["http://nas1.test:5000"].device_id == "DA"
            )
            assert (
                bob_scope.pending_logins["http://nas1.test:5000"].device_id == "DB"
            )
        finally:
            state.close()
