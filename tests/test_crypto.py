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
        monkeypatch.delenv("SYNOLOGY_STATE_KEY", raising=False)
        state_dir = tmp_path / "state"

        encryption = load_or_create_encryption(state_dir)

        key_file = state_dir / "key"
        assert key_file.exists()
        assert stat.S_IMODE(key_file.stat().st_mode) == 0o600
        assert encryption.decrypt(encryption.encrypt("x")) == "x"

    def test_reuses_existing_key_file(self, tmp_path, monkeypatch):
        monkeypatch.delenv("SYNOLOGY_STATE_KEY", raising=False)
        state_dir = tmp_path / "state"

        first = load_or_create_encryption(state_dir)
        second = load_or_create_encryption(state_dir)

        assert second.decrypt(first.encrypt("x")) == "x"

    def test_env_key_takes_precedence(self, tmp_path, monkeypatch):
        key = Fernet.generate_key().decode()
        monkeypatch.setenv("SYNOLOGY_STATE_KEY", key)

        encryption = load_or_create_encryption(tmp_path / "state", env_key=None)

        assert not (tmp_path / "state" / "key").exists()
        assert encryption.decrypt(encryption.encrypt("x")) == "x"

    def test_explicit_env_key_argument_wins_over_environment(self, tmp_path, monkeypatch):
        monkeypatch.setenv("SYNOLOGY_STATE_KEY", Fernet.generate_key().decode())
        explicit = Fernet.generate_key().decode()

        encryption = load_or_create_encryption(tmp_path / "state", env_key=explicit)

        assert not (tmp_path / "state" / "key").exists()
        assert encryption.decrypt(encryption.encrypt("x")) == "x"

    def test_invalid_env_key_raises(self, tmp_path, monkeypatch):
        monkeypatch.setenv("SYNOLOGY_STATE_KEY", "garbage")
        with pytest.raises(ValueError, match="Invalid encryption key"):
            load_or_create_encryption(Path(tmp_path) / "state")

    def test_invalid_key_file_raises(self, tmp_path, monkeypatch):
        monkeypatch.delenv("SYNOLOGY_STATE_KEY", raising=False)
        state_dir = tmp_path / "state"
        state_dir.mkdir()
        (state_dir / "key").write_text("not-a-key")
        with pytest.raises(ValueError, match="Invalid encryption key"):
            load_or_create_encryption(state_dir)
