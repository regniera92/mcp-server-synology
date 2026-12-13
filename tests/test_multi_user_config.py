"""Multi-user configuration tests (MULTI_USER_PLAN §5.1, phase 5).

The refusal matrix must abort startup (SECURITY_REVIEW S-01: the mode flag
must never be silently ignored), and the fleet loader must accept NAS entries
without credentials while single-user behaviour stays byte-identical.
"""

import sys
from pathlib import Path
from unittest.mock import patch

import pytest

# The config module is reloaded per test (its global singleton caches state);
# these helpers mirror tests/test_config.py's.


def reload_config():
    for name in [k for k in sys.modules if k.startswith("config")]:
        del sys.modules[name]


_HOME_VARS = ("USERPROFILE", "HOMEDRIVE", "HOMEPATH", "HOME", "SYSTEMROOT", "SystemRoot")


def clear_env(**overrides):
    import os
    from unittest.mock import patch as _patch

    preserved = {k: os.environ[k] for k in _HOME_VARS if k in os.environ}
    preserved.update(overrides)
    return _patch.dict(os.environ, preserved, clear=True)


def load_config(**env):
    """A fresh SynologyConfig with no settings.json on disk."""
    import config as config_module

    reload_config()
    with clear_env(**env):
        with patch.object(config_module.os.path, "exists", return_value=False):
            with patch.object(Path, "exists", return_value=False):
                return config_module.SynologyConfig()


def load_config_with_settings(settings: dict, tmp_path, **env):
    """A fresh SynologyConfig reading `settings` from a written settings.json."""
    import json

    import config as config_module

    reload_config()
    settings_file = tmp_path / "settings.json"
    settings_file.write_text(json.dumps(settings))
    settings_file.chmod(0o600)
    with clear_env(**env):
        with patch.object(config_module, "SETTINGS_FILE", settings_file):
            return config_module.SynologyConfig()


FLEET = {
    "nas1": {"host": "nas1.test", "port": 5001},
    "nas2": {"url": "https://nas2.example.com", "verify_ssl": True},
}


class TestEnvParsing:
    def test_defaults_are_single_user(self):
        cfg = load_config()
        assert cfg.multi_user is False
        assert cfg.public_url == ""
        assert cfg.store_passwords is False
        assert cfg.access_token_ttl == 3600
        assert cfg.refresh_token_ttl == 30 * 24 * 3600
        assert cfg.state_dir == Path.home() / ".local" / "state" / "synology-mcp"

    def test_env_values_parsed(self):
        cfg = load_config(
            MCP_MULTI_USER="true",
            MCP_PUBLIC_URL="https://mcp.test/",
            MCP_STATE_DIR="/tmp/x/state",
            MCP_STORE_PASSWORDS="true",
            MCP_ACCESS_TOKEN_TTL="600",
            MCP_REFRESH_TOKEN_TTL="86400",
        )
        assert cfg.multi_user is True
        assert cfg.public_url == "https://mcp.test"  # trailing slash stripped
        assert cfg.state_dir == Path("/tmp/x/state")
        assert cfg.store_passwords is True
        assert cfg.access_token_ttl == 600
        assert cfg.refresh_token_ttl == 86400

    def test_store_passwords_defaults_off(self):
        """SECURITY_REVIEW S-09 amends plan D5/§12.1: the default must be off."""
        cfg = load_config(MCP_MULTI_USER="true", MCP_PUBLIC_URL="https://mcp.test")
        assert cfg.store_passwords is False


class TestSettingsJsonOverrides:
    def test_server_multi_user_section(self, tmp_path):
        cfg = load_config_with_settings(
            {
                "synology": FLEET,
                "server": {
                    "multi_user": {
                        "enabled": True,
                        "public_url": "https://mcp.test/",
                        "store_passwords": True,
                        "access_token_ttl": 900,
                        "refresh_token_ttl": 3600,
                        "state_dir": str(tmp_path / "state"),
                    }
                },
            },
            tmp_path,
            MCP_MULTI_USER="false",  # env off, settings.json on
        )
        assert cfg.multi_user is True
        assert cfg.public_url == "https://mcp.test"
        assert cfg.store_passwords is True
        assert cfg.access_token_ttl == 900
        assert cfg.refresh_token_ttl == 3600
        assert cfg.state_dir == tmp_path / "state"


class TestRefusalMatrix:
    """Every entry aborts startup — validate_config surfaces them all."""

    def _cfg(self, **env):
        return load_config(**env)

    def test_requires_http_transport(self):
        cfg = self._cfg(MCP_MULTI_USER="true", MCP_PUBLIC_URL="https://mcp.test")
        errors = cfg.validate_multi_user()
        assert any("MCP_HTTP=true" in e for e in errors)

    def test_http_transport_ok(self):
        cfg = self._cfg(
            MCP_MULTI_USER="true", MCP_PUBLIC_URL="https://mcp.test", MCP_HTTP="true"
        )
        assert not any("MCP_HTTP" in e for e in cfg.validate_multi_user())

    def test_requires_public_url(self):
        cfg = self._cfg(MCP_MULTI_USER="true", MCP_HTTP="true")
        assert any("MCP_PUBLIC_URL" in e for e in cfg.validate_multi_user())

    @pytest.mark.parametrize(
        "url",
        ["not-a-url", "ftp://mcp.test", "https://"],
    )
    def test_invalid_public_url(self, url):
        cfg = self._cfg(MCP_MULTI_USER="true", MCP_HTTP="true", MCP_PUBLIC_URL=url)
        assert any("MCP_PUBLIC_URL" in e for e in cfg.validate_multi_user())

    def test_plain_http_requires_localhost(self):
        cfg = self._cfg(
            MCP_MULTI_USER="true", MCP_HTTP="true", MCP_PUBLIC_URL="http://synology.example.com"
        )
        assert any("https" in e for e in cfg.validate_multi_user())
        for local in ("http://localhost:8765", "http://127.0.0.1:8765", "http://[::1]:8765"):
            cfg = self._cfg(MCP_MULTI_USER="true", MCP_HTTP="true", MCP_PUBLIC_URL=local)
            assert not any("https" in e for e in cfg.validate_multi_user()), local

    def test_ttl_floor(self):
        cfg = self._cfg(
            MCP_MULTI_USER="true",
            MCP_HTTP="true",
            MCP_PUBLIC_URL="https://mcp.test",
            MCP_ACCESS_TOKEN_TTL="0",
            MCP_REFRESH_TOKEN_TTL="-5",
        )
        errors = cfg.validate_multi_user()
        assert any("MCP_ACCESS_TOKEN_TTL" in e for e in errors)
        assert any("MCP_REFRESH_TOKEN_TTL" in e for e in errors)

    def test_requires_a_fleet(self):
        cfg = self._cfg(
            MCP_MULTI_USER="true", MCP_HTTP="true", MCP_PUBLIC_URL="https://mcp.test"
        )
        assert any("NAS entry" in e for e in cfg.validate_config())

    def test_fleet_satisfies_credentials_requirement(self, tmp_path):
        cfg = load_config_with_settings(
            {"synology": FLEET, "server": {"multi_user": {"enabled": True}}},
            tmp_path,
            MCP_MULTI_USER="true",
            MCP_HTTP="true",
            MCP_PUBLIC_URL="https://mcp.test",
        )
        assert cfg.validate_multi_user() == [] or all(
            "MCP_PUBLIC_URL" not in e for e in cfg.validate_multi_user()
        )
        assert not any("credentials" in e for e in cfg.validate_config())


class TestFleetLoading:
    def test_entries_load_without_credentials(self, tmp_path):
        cfg = load_config_with_settings(
            {"synology": FLEET, "server": {"multi_user": {"enabled": True}}},
            tmp_path,
            MCP_MULTI_USER="true",
        )
        assert set(cfg.nas_configs) == {"nas1", "nas2"}
        assert cfg.nas_configs["nas1"]["base_url"] == "https://nas1.test:5001"
        assert cfg.nas_configs["nas2"]["base_url"] == "https://nas2.example.com"
        assert cfg.nas_configs["nas1"]["password"] is None

    def test_username_not_required_in_multi_user(self, tmp_path):
        cfg = load_config_with_settings(
            {
                "synology": {"nas1": {"host": "nas1.test"}},
                "server": {"multi_user": {"enabled": True}},
            },
            tmp_path,
            MCP_MULTI_USER="true",
        )
        assert "nas1" in cfg.nas_configs

    def test_credential_material_is_ignored_with_a_warning(self, tmp_path, caplog):
        import logging

        settings = {
            "synology": {
                "nas1": {
                    "host": "nas1.test",
                    "username": "admin",
                    "password": "s3cret",
                    "otp_code": "123456",
                    "device_id": "DID",
                }
            },
            "server": {"multi_user": {"enabled": True}},
        }
        with caplog.at_level(logging.WARNING):
            cfg = load_config_with_settings(settings, tmp_path, MCP_MULTI_USER="true")
        entry = cfg.nas_configs["nas1"]
        assert entry["password"] is None
        assert entry["otp_code"] is None
        assert entry["device_id"] is None
        assert "browser sign-in" in caplog.text

    def test_single_user_still_requires_credentials(self, tmp_path):
        """The byte-identity gate: without the mode on, the old rules hold."""
        cfg = load_config_with_settings(
            {"synology": {"nas1": {"host": "nas1.test", "username": "u"}}},
            tmp_path,
        )
        assert cfg.nas_configs == {}  # password-less entry skipped, as before
