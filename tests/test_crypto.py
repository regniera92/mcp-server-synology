"""Tests for the multi-user state encryption helpers."""

import stat
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

from multiuser.crypto import StateEncryption, load_or_create_encryption


class TestStateEncryption:
    def test_round_trip(self):
        encryption = StateEncryption(Fernet.generate_key())
        token = encryption.encrypt("secret value")
        assert token != b"secret value"
        assert encryption.decrypt(token) == "secret value"

    def test_accepts_str_key(self):
        key = Fernet.generate_key().decode()
        encryption = StateEncryption(key)
        assert encryption.decrypt(encryption.encrypt("x")) == "x"

    def test_invalid_key_rejected(self):
        with pytest.raises(ValueError, match="Invalid encryption key"):
            StateEncryption("not-a-fernet-key")

    def test_wrong_key_fails(self):
        encrypted = StateEncryption(Fernet.generate_key()).encrypt("data")
        other = StateEncryption(Fernet.generate_key())
        with pytest.raises(ValueError, match="cannot be decrypted"):
            other.decrypt(encrypted)

    def test_key_not_in_repr(self):
        key = Fernet.generate_key()
        assert key.decode() not in repr(StateEncryption(key))


class TestLoadOrCreateEncryption:
    def test_creates_key_file_with_restricted_mode(self, tmp_path, monkeypatch):
        monkeypatch.delenv("MCP_STATE_KEY", raising=False)
        monkeypatch.delenv("SYNOLOGY_STATE_KEY", raising=False)
        state_dir = tmp_path / "state"

        encryption = load_or_create_encryption(state_dir)

        key_file = state_dir / "key"
        assert key_file.exists()
        assert stat.S_IMODE(key_file.stat().st_mode) == 0o600
        assert encryption.decrypt(encryption.encrypt("x")) == "x"

    def test_state_dir_is_restricted_to_owner(self, tmp_path, monkeypatch):
        """SECURITY_REVIEW S-09: the generated key lives in the state
        directory, so the directory itself must be 0700."""
        monkeypatch.delenv("MCP_STATE_KEY", raising=False)
        monkeypatch.delenv("SYNOLOGY_STATE_KEY", raising=False)
        state_dir = tmp_path / "state"

        load_or_create_encryption(state_dir)

        assert stat.S_IMODE(state_dir.stat().st_mode) == 0o700

    def test_reuses_existing_key_file(self, tmp_path, monkeypatch):
        monkeypatch.delenv("MCP_STATE_KEY", raising=False)
        monkeypatch.delenv("SYNOLOGY_STATE_KEY", raising=False)
        state_dir = tmp_path / "state"

        first = load_or_create_encryption(state_dir)
        second = load_or_create_encryption(state_dir)

        assert second.decrypt(first.encrypt("x")) == "x"

    def test_env_key_takes_precedence(self, tmp_path, monkeypatch):
        key = Fernet.generate_key().decode()
        monkeypatch.setenv("MCP_STATE_KEY", key)

        encryption = load_or_create_encryption(tmp_path / "state", env_key=None)

        assert not (tmp_path / "state" / "key").exists()
        assert encryption.decrypt(encryption.encrypt("x")) == "x"

    def test_legacy_env_key_still_accepted(self, tmp_path, monkeypatch, caplog):
        """SYNOLOGY_STATE_KEY is the deprecated alias kept for zimbra parity;
        MCP_STATE_KEY (MULTI_USER_PLAN §7) is the documented name."""
        key = Fernet.generate_key().decode()
        monkeypatch.setenv("SYNOLOGY_STATE_KEY", key)
        monkeypatch.delenv("MCP_STATE_KEY", raising=False)

        with caplog.at_level("WARNING", logger="multiuser.crypto"):
            encryption = load_or_create_encryption(tmp_path / "state")

        assert not (tmp_path / "state" / "key").exists()
        assert encryption.decrypt(encryption.encrypt("x")) == "x"
        assert "deprecated" in caplog.text

    def test_mcp_state_key_wins_over_legacy_alias(self, tmp_path, monkeypatch):
        primary = Fernet.generate_key().decode()
        legacy = Fernet.generate_key().decode()
        monkeypatch.setenv("MCP_STATE_KEY", primary)
        monkeypatch.setenv("SYNOLOGY_STATE_KEY", legacy)

        encryption = load_or_create_encryption(tmp_path / "state")

        # The key must decrypt as the primary one; a token encrypted with the
        # legacy key would fail to decrypt.
        probe = StateEncryption(legacy).encrypt("x")
        with pytest.raises(ValueError, match="cannot be decrypted"):
            encryption.decrypt(probe)

    def test_explicit_env_key_argument_wins_over_environment(self, tmp_path, monkeypatch):
        monkeypatch.setenv("MCP_STATE_KEY", Fernet.generate_key().decode())
        explicit = Fernet.generate_key().decode()

        encryption = load_or_create_encryption(tmp_path / "state", env_key=explicit)

        assert not (tmp_path / "state" / "key").exists()
        assert encryption.decrypt(encryption.encrypt("x")) == "x"

    def test_invalid_env_key_raises(self, tmp_path, monkeypatch):
        monkeypatch.setenv("MCP_STATE_KEY", "garbage")
        with pytest.raises(ValueError, match="Invalid encryption key"):
            load_or_create_encryption(Path(tmp_path) / "state")

    def test_env_key_still_creates_the_state_dir(self, tmp_path, monkeypatch):
        """Regression (live-start smoke): the state directory must exist
        whatever the key's source — the caller opens SQLite inside it next."""
        key = Fernet.generate_key().decode()
        state_dir = tmp_path / "state"
        assert not state_dir.exists()

        encryption = load_or_create_encryption(state_dir, env_key=key)

        assert state_dir.is_dir()
        assert stat.S_IMODE(state_dir.stat().st_mode) == 0o700
        assert encryption.decrypt(encryption.encrypt("x")) == "x"
        assert not (state_dir / "key").exists()  # the key came from outside

    def test_invalid_key_file_raises(self, tmp_path, monkeypatch):
        monkeypatch.delenv("MCP_STATE_KEY", raising=False)
        monkeypatch.delenv("SYNOLOGY_STATE_KEY", raising=False)
        state_dir = tmp_path / "state"
        state_dir.mkdir()
        (state_dir / "key").write_text("not-a-key")
        with pytest.raises(ValueError, match="Invalid encryption key"):
            load_or_create_encryption(state_dir)
