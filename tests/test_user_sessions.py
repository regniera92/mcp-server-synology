"""Tests for the multi-user session registry and caller resolution."""

import pytest
from cryptography.fernet import Fernet
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken

from multiuser.crypto import StateEncryption
from multiuser.settings import MultiUserSettings
from multiuser.state import StateStore
from multiuser.user_sessions import ReauthRequiredError, UserSessionRegistry, current_subject


@pytest.fixture(autouse=True)
def clean_auth_context():
    """The caller identity is a contextvar; never leak one test's caller into the next."""
    auth_context_var.set(None)
    yield
    auth_context_var.set(None)


@pytest.fixture
def settings():
    return MultiUserSettings(public_url="https://mcp.test")


@pytest.fixture
def state(tmp_path):
    store = StateStore(tmp_path / "state.db", StateEncryption(Fernet.generate_key()))
    yield store
    store.close()


@pytest.fixture
def registry(settings, state):
    return UserSessionRegistry(settings, state)


class FakeScope:
    """Stands in for a SessionScope (phase 3): counts logout_all calls."""

    def __init__(self, name="scope"):
        self.name = name
        self.logged_out = 0

    def logout_all(self):
        self.logged_out += 1


class FailingScope(FakeScope):
    def logout_all(self):
        raise RuntimeError("NAS unreachable")


def sign_in(registry, subject="alice", username="alice", password="pw", per_nas=None):
    registry.save_login(subject, username, password, per_nas if per_nas is not None else {})


def set_caller(subject):
    """Pretend the request carries an access token for the given subject."""
    token = AccessToken(token="at", client_id="c", scopes=[], subject=subject)
    auth_context_var.set(AuthenticatedUser(token))


class TestCurrentSubject:
    def test_reads_subject_from_access_token(self):
        set_caller("alice")
        assert current_subject() == "alice"

    def test_missing_token_raises(self):
        auth_context_var.set(None)
        with pytest.raises(ReauthRequiredError, match="sign in through Open Web UI"):
            current_subject()

    def test_token_without_subject_raises(self):
        token = AccessToken(token="at", client_id="c", scopes=[])
        auth_context_var.set(AuthenticatedUser(token))
        with pytest.raises(ReauthRequiredError):
            current_subject()


class TestCredentials:
    def test_missing_record_raises_with_relogin_url(self, registry):
        with pytest.raises(ReauthRequiredError, match="https://mcp.test/relogin"):
            registry.credentials_for("nobody")

    def test_round_trip(self, registry):
        per_nas = {"nas1": {"device_id": "did-1", "last_error": None}}
        sign_in(registry, per_nas=per_nas)

        username, password, nass = registry.credentials_for("alice")

        assert (username, password) == ("alice", "pw")
        assert nass == per_nas

    def test_record_survives_restart(self, state):
        """With the operator's explicit opt-in to password storage, the whole
        record (including the password) survives a restart."""
        settings = MultiUserSettings(public_url="https://mcp.test", store_passwords=True)
        sign_in(UserSessionRegistry(settings, state), password="pw", per_nas={"nas1": {"device_id": "d"}})

        restarted = UserSessionRegistry(settings, state)
        username, password, nass = restarted.credentials_for("alice")

        assert (username, password) == ("alice", "pw")
        assert nass["nas1"]["device_id"] == "d"

    def test_record_without_username_raises(self, registry, state):
        state.save_user_session("alice", {"username": "", "password": None, "nass": {}})

        with pytest.raises(ReauthRequiredError, match="carries no username"):
            registry.credentials_for("alice")

    def test_password_not_persisted_by_default(self, registry, state):
        """SECURITY_REVIEW S-09 amends plan D5: store_passwords defaults to
        False, so a stored record carries password: null unless the operator
        opts in explicitly."""
        sign_in(registry, password="pw")

        assert state.load_user_session("alice")["password"] is None

    def test_password_persisted_when_enabled(self, state):
        settings = MultiUserSettings(public_url="https://mcp.test", store_passwords=True)
        registry = UserSessionRegistry(settings, state)

        sign_in(registry, password="pw")

        assert state.load_user_session("alice")["password"] == "pw"

    def test_password_not_persisted_when_disabled(self, state, tmp_path):
        settings = MultiUserSettings(public_url="https://mcp.test", store_passwords=False)
        registry = UserSessionRegistry(settings, state)

        sign_in(registry, password="secret")

        assert state.load_user_session("alice")["password"] is None
        # In-memory the login still holds it, so the live session keeps working.
        assert registry.credentials_for("alice")[1] == "secret"

    def test_password_gone_after_restart_when_disabled(self, settings, state):
        settings = MultiUserSettings(public_url="https://mcp.test", store_passwords=False)
        sign_in(UserSessionRegistry(settings, state), password="secret")

        restarted = UserSessionRegistry(settings, state)
        assert restarted.credentials_for("alice")[1] is None


class TestNasRecords:
    def test_save_device_id_updates_and_persists(self, registry, state):
        sign_in(registry, per_nas={"nas1": {"device_id": "old"}})

        registry.save_device_id("alice", "nas1", "new")

        assert registry.credentials_for("alice")[2]["nas1"]["device_id"] == "new"
        assert state.load_user_session("alice")["nass"]["nas1"]["device_id"] == "new"

    def test_save_device_id_for_unknown_nas_creates_the_entry(self, registry):
        sign_in(registry)

        registry.save_device_id("alice", "nas2", "did-2")

        assert registry.credentials_for("alice")[2]["nas2"]["device_id"] == "did-2"

    def test_save_device_id_ignores_empty_values(self, registry):
        sign_in(registry)

        registry.save_device_id("alice", "nas1", "")
        registry.save_device_id("alice", "nas1", "   ")

        assert registry.credentials_for("alice")[2] == {}

    def test_save_device_id_unknown_subject_is_noop(self, registry, state):
        registry.save_device_id("nobody", "nas1", "did")
        assert state.load_user_session("nobody") is None

    def test_record_nas_error_updates_and_persists(self, registry, state):
        sign_in(registry)

        registry.record_nas_error("alice", "nas2", "error 403: account not usable here")

        assert registry.credentials_for("alice")[2]["nas2"]["last_error"] == "error 403: account not usable here"
        assert state.load_user_session("alice")["nass"]["nas2"]["last_error"] == "error 403: account not usable here"

    def test_login_replaces_the_whole_record(self, registry):
        sign_in(registry, per_nas={"nas1": {"last_error": "stale"}})

        sign_in(registry, per_nas={"nas1": {"device_id": "fresh"}})

        assert registry.credentials_for("alice")[2] == {"nas1": {"device_id": "fresh"}}


class TestScopeCache:
    def test_scope_for_builds_once_and_caches(self, registry):
        built = []

        def builder():
            built.append(1)
            return FakeScope()

        first = registry.scope_for("alice", builder)
        second = registry.scope_for("alice", builder)

        assert first is second
        assert len(built) == 1

    def test_cache_warm_scope_is_served_without_building(self, registry):
        """The login routes install a pre-built scope right after a fleet
        validation; scope_for must hand it back without ever calling the
        builder (which would demand a stored password)."""
        warm = FakeScope("warm")
        registry.cache_warm_scope("alice", warm)

        def boom():
            raise AssertionError("the warm scope must not trigger a rebuild")

        assert registry.cached_scope("alice") is warm
        assert registry.scope_for("alice", boom) is warm

    def test_cache_warm_scope_logs_out_the_previous_one(self, registry):
        """A second sign-in for the same subject replaces the warm scope; the
        evicted one's DSM sessions must not dangle on the NAS."""
        old = FakeScope("old")
        registry.cache_warm_scope("alice", old)
        registry.cache_warm_scope("alice", FakeScope("new"))

        assert old.logged_out == 1
        assert registry.cached_scope("alice").name == "new"

    def test_save_login_evicts_a_warm_scope(self, registry):
        registry.cache_warm_scope("alice", FakeScope("warm"))
        sign_in(registry)  # save_login evicts the cached scope
        assert registry.cached_scope("alice") is None

    def test_scopes_are_per_subject(self, registry):
        alice = registry.scope_for("alice", lambda: FakeScope("alice"))
        bob = registry.scope_for("bob", lambda: FakeScope("bob"))

        assert alice is not bob
        assert (alice.name, bob.name) == ("alice", "bob")

    def test_save_login_evicts_the_cached_scope(self, registry):
        sign_in(registry)
        stale = registry.scope_for("alice", lambda: FakeScope("stale"))

        sign_in(registry, password="new-pw")
        rebuilt = registry.scope_for("alice", lambda: FakeScope("fresh"))

        assert rebuilt is not stale

    def test_scope_builder_may_read_credentials(self, registry):
        """scope_for holds the lock while building; the builder must be able to
        call back into credentials_for without deadlocking (RLock)."""
        sign_in(registry, username="alice")

        def builder():
            username, _, _ = registry.credentials_for("alice")
            return FakeScope(username)

        assert registry.scope_for("alice", builder).name == "alice"


class TestLifecycle:
    def test_shutdown_logs_out_every_scope(self, registry):
        alice = registry.scope_for("alice", lambda: FakeScope("alice"))
        bob = registry.scope_for("bob", lambda: FakeScope("bob"))

        registry.shutdown()

        assert alice.logged_out == 1
        assert bob.logged_out == 1

    def test_shutdown_survives_a_failing_scope(self, registry):
        broken = registry.scope_for("alice", lambda: FailingScope("alice"))
        healthy = registry.scope_for("bob", lambda: FakeScope("bob"))

        registry.shutdown()

        assert broken.logged_out == 0
        assert healthy.logged_out == 1

    def test_forget_deletes_record_and_logs_out_scope(self, registry, state):
        sign_in(registry)
        scope = registry.scope_for("alice", lambda: FakeScope())

        registry.forget("alice")

        assert scope.logged_out == 1
        assert state.load_user_session("alice") is None
        with pytest.raises(ReauthRequiredError):
            registry.credentials_for("alice")

    def test_forget_logs_out_a_scope_rebuilt_from_storage(self, settings, state):
        sign_in(UserSessionRegistry(settings, state))
        restarted = UserSessionRegistry(settings, state)

        restarted.forget("alice")

        assert state.load_user_session("alice") is None

    def test_forget_unknown_subject_is_noop(self, registry):
        registry.forget("nobody")

    def test_relogin_message_points_at_the_public_url(self, registry):
        message = registry.relogin_message("Session expired.")

        assert "Session expired." in message
        assert "https://mcp.test/relogin" in message
        assert "never ask for the password or a 2FA code in chat" in message
