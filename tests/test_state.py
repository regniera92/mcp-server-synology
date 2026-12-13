"""Tests for the multi-user SQLite state store."""

import sqlite3
import stat

import pytest
from cryptography.fernet import Fernet

from multiuser.crypto import StateEncryption
from multiuser.state import StateStore


@pytest.fixture
def encryption():
    return StateEncryption(Fernet.generate_key())


@pytest.fixture
def store(tmp_path, encryption):
    store = StateStore(tmp_path / "state.db", encryption)
    yield store
    store.close()


@pytest.fixture
def store_path(tmp_path):
    return tmp_path / "state.db"


class TestOAuthClients:
    def test_round_trip(self, store):
        info = {"client_id": "abc", "client_secret": "s3cret", "redirect_uris": ["https://c/cb"]}
        store.save_client("abc", info)
        assert store.get_client("abc") == info

    def test_missing_returns_none(self, store):
        assert store.get_client("nope") is None

    def test_delete(self, store):
        store.save_client("abc", {"client_id": "abc"})
        store.delete_client("abc")
        assert store.get_client("abc") is None

    def test_persists_across_instances(self, store_path, encryption):
        first = StateStore(store_path, encryption)
        first.save_client("abc", {"client_id": "abc", "client_secret": "s3cret"})
        first.close()

        second = StateStore(store_path, encryption)
        try:
            assert second.get_client("abc") == {"client_id": "abc", "client_secret": "s3cret"}
        finally:
            second.close()

    def test_values_encrypted_at_rest(self, store_path, encryption):
        store = StateStore(store_path, encryption)
        store.save_client("abc", {"client_id": "abc", "client_secret": "s3cret"})
        store.close()

        raw = sqlite3.connect(store_path).execute(
            "SELECT info_enc FROM oauth_clients WHERE client_id = ?", ("abc",)
        ).fetchone()[0]
        assert b"s3cret" not in raw

    def test_database_file_is_owner_only(self, store_path, encryption):
        """SECURITY_REVIEW S-09: SQLite creates the database with the process
        umask; the store must restrict it to 0600."""
        StateStore(store_path, encryption).close()

        assert stat.S_IMODE(store_path.stat().st_mode) == 0o600


class TestRefreshTokens:
    def test_round_trip(self, store):
        payload = {
            "token": "rt",
            "client_id": "abc",
            "scopes": ["mcp"],
            "expires_at": None,
            "resource": "https://m/mcp",
            "subject": "alice",
        }
        store.save_refresh_token("rt", "abc", "alice", payload)
        loaded = store.load_refresh_token("rt")
        assert loaded is not None
        assert loaded["client_id"] == "abc"
        assert loaded["subject"] == "alice"
        assert loaded["scopes"] == ["mcp"]

    def test_missing_returns_none(self, store):
        assert store.load_refresh_token("nope") is None

    def test_delete(self, store):
        store.save_refresh_token("rt", "abc", "alice", {"token": "rt"})
        store.delete_refresh_token("rt")
        assert store.load_refresh_token("rt") is None

    def test_delete_by_owner(self, store):
        store.save_refresh_token("rt1", "abc", "alice", {"token": "rt1"})
        store.save_refresh_token("rt2", "abc", "alice", {"token": "rt2"})
        store.save_refresh_token("rt3", "abc", "bob", {"token": "rt3"})
        store.delete_refresh_tokens("abc", "alice")
        assert store.load_refresh_token("rt1") is None
        assert store.load_refresh_token("rt2") is None
        assert store.load_refresh_token("rt3") is not None

    def test_token_not_stored_in_clear(self, store_path, encryption):
        store = StateStore(store_path, encryption)
        store.save_refresh_token(
            "super-secret-token", "abc", "alice", {"token": "super-secret-token"}
        )
        store.close()

        raw = sqlite3.connect(store_path).execute(
            "SELECT token_hash, payload_enc FROM refresh_tokens"
        ).fetchone()
        assert "super-secret-token" not in raw[0]
        assert b"super-secret-token" not in raw[1]


class TestUserSessions:
    def test_round_trip(self, store):
        session = {"username": "alice", "password": "pw", "nass": {}}
        store.save_user_session("alice", session)
        assert store.load_user_session("alice") == session

    def test_synology_session_shape_round_trips(self, store):
        """Pins the payload shape the session registry writes (plan §4.2)."""
        session = {
            "username": "alice",
            "password": "s3cret",
            "nass": {
                "nas1": {"device_id": "did-1", "last_error": None},
                "nas2": {"device_id": None, "last_error": "400: no such account"},
            },
        }
        store.save_user_session("alice", session)
        assert store.load_user_session("alice") == session

    def test_password_null_when_not_stored(self, store):
        session = {"username": "alice", "password": None, "nass": {}}
        store.save_user_session("alice", session)
        loaded = store.load_user_session("alice")
        assert loaded == session
        assert loaded["password"] is None

    def test_missing_returns_none(self, store):
        assert store.load_user_session("nobody") is None

    def test_delete_and_list(self, store):
        store.save_user_session("bob", {"username": "bob"})
        store.save_user_session("alice", {"username": "alice"})
        assert store.list_user_sessions() == ["alice", "bob"]
        store.delete_user_session("alice")
        assert store.list_user_sessions() == ["bob"]
        assert store.load_user_session("alice") is None

    def test_session_values_encrypted_at_rest(self, store_path, encryption):
        store = StateStore(store_path, encryption)
        store.save_user_session("alice", {"username": "alice", "password": "s3cret"})
        store.close()

        raw = sqlite3.connect(store_path).execute(
            "SELECT payload_enc FROM user_sessions WHERE subject = ?", ("alice",)
        ).fetchone()[0]
        assert b"s3cret" not in raw
