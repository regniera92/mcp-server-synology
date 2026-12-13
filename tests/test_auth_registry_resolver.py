"""Tests for the multi-user auth-registry resolver (SECURITY_REVIEW S-09).

The plain `_AUTH_REGISTRY` is keyed by base_url alone. With per-user scopes,
two `SynologyAuth` instances for the SAME NAS both write to it and the last
one wins — so user A's session-recovery relogin could re-authenticate with
user B's cached credentials. The injectable resolver (installed once by the
multi-user wiring) resolves the CURRENT request's subject instead, and the
global registry is never consulted while it is set: a resolver that returns
None means "no relogin", failing closed rather than crossing users.
"""

from types import SimpleNamespace

import pytest
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken

import auth.synology_auth as auth_mod
from auth.synology_auth import SynologyAuth, get_auth_for_url, set_auth_registry_resolver
from mcp_server import SynologyMCPServer
from multiuser.sessions import SessionScope
from utils.synology_api import _try_relogin

BASE = "http://nas.example:5000"


@pytest.fixture(autouse=True)
def clean_state():
    """No resolver or registry entry may leak into or out of a test."""
    saved = dict(auth_mod._AUTH_REGISTRY)
    auth_context_var.set(None)
    set_auth_registry_resolver(None)
    yield
    set_auth_registry_resolver(None)
    auth_mod._AUTH_REGISTRY.clear()
    auth_mod._AUTH_REGISTRY.update(saved)
    auth_context_var.set(None)


def set_caller(subject):
    """Pretend the request carries an access token for the given subject."""
    token = AccessToken(token="at", client_id="c", scopes=[], subject=subject)
    auth_context_var.set(AuthenticatedUser(token))


class SpyAuth:
    """Stands in for SynologyAuth in recovery-path tests."""

    def __init__(self, sid="old"):
        self.current_session_id = sid
        self.current_syno_token = "tok"
        self.relogin_calls = []

    def relogin(self, stale=None):
        self.relogin_calls.append(stale)
        self.current_session_id = "fresh"
        return True


class TestResolverMechanism:
    def test_no_resolver_uses_the_global_registry(self):
        auth = SynologyAuth(BASE)
        assert get_auth_for_url(BASE) is auth
        assert get_auth_for_url(BASE + "/") is auth  # normalized on lookup

    def test_resolver_takes_over_even_when_the_registry_has_another_user(self):
        # The hazard in one test: bob's auth is registered globally (last
        # writer wins), alice's request must still resolve to alice's.
        SynologyAuth(BASE)  # the wrong-user global entry
        alice_marker = object()
        set_auth_registry_resolver(lambda url: alice_marker)
        assert get_auth_for_url(BASE) is alice_marker

    def test_resolver_returning_none_fails_closed(self):
        # No subject / no built scope: the lookup must NOT fall back to the
        # global registry (that would hand back another user's credentials).
        SynologyAuth(BASE)
        set_auth_registry_resolver(lambda url: None)
        assert get_auth_for_url(BASE) is None

    def test_resolver_receives_the_normalized_url(self):
        seen = []
        set_auth_registry_resolver(lambda url: seen.append(url) or None)
        get_auth_for_url(BASE + "/")
        assert seen == [BASE]

    def test_removing_the_resolver_restores_the_registry(self):
        auth = SynologyAuth(BASE)
        set_auth_registry_resolver(lambda url: None)
        assert get_auth_for_url(BASE) is None
        set_auth_registry_resolver(None)
        assert get_auth_for_url(BASE) is auth


class TestServerResolver:
    def make_server_with_scopes(self):
        server = SynologyMCPServer.__new__(SynologyMCPServer)
        server._registry = None
        alice_scope, bob_scope = SessionScope(), SessionScope()
        alice_auth, bob_auth = SpyAuth("alice-sid"), SpyAuth("bob-sid")
        alice_scope.auth_instances[BASE] = alice_auth
        bob_scope.auth_instances[BASE] = bob_auth
        scopes = {"alice": alice_scope, "bob": bob_scope}
        server._registry = SimpleNamespace(cached_scope=scopes.get)
        return server, alice_auth, bob_auth

    def test_resolves_the_callers_own_auth(self):
        server, alice_auth, bob_auth = self.make_server_with_scopes()
        set_caller("alice")
        assert server._auth_resolver_for(BASE) is alice_auth
        set_caller("bob")
        assert server._auth_resolver_for(BASE) is bob_auth
        assert server._auth_resolver_for(BASE + "/") is bob_auth

    def test_without_a_subject_returns_none(self):
        server, _, _ = self.make_server_with_scopes()
        auth_context_var.set(None)
        assert server._auth_resolver_for(BASE) is None

    def test_without_a_cached_scope_returns_none(self):
        server, _, _ = self.make_server_with_scopes()
        set_caller("carol")  # signed in at the OAuth layer, scope never built
        assert server._auth_resolver_for(BASE) is None

    def test_without_a_registry_returns_none(self):
        server = SynologyMCPServer.__new__(SynologyMCPServer)
        server._registry = None
        set_caller("alice")
        assert server._auth_resolver_for(BASE) is None


class TestReloginRecoveryPath:
    """The end-to-end property: a session-expiry recovery resolves through
    the installed resolver and never touches another user's instance."""

    def test_try_relogin_uses_the_resolved_auth_only(self):
        alice, bob = SpyAuth("alice-sid"), SpyAuth("bob-sid")
        auth_mod._AUTH_REGISTRY[BASE] = bob  # the wrong-user global entry
        set_auth_registry_resolver(lambda url: alice if url == BASE else None)

        new_sid, new_token = _try_relogin(BASE, "alice-sid")

        assert (new_sid, new_token) == ("fresh", "tok")
        assert alice.relogin_calls == ["alice-sid"]
        assert bob.relogin_calls == [], "bob's auth was used for alice's recovery"

    def test_try_relogin_without_resolver_result_does_not_recover(self):
        bob = SpyAuth("bob-sid")
        auth_mod._AUTH_REGISTRY[BASE] = bob
        set_auth_registry_resolver(lambda url: None)

        assert _try_relogin(BASE, "dead-sid") == (None, None)
        assert bob.relogin_calls == []
