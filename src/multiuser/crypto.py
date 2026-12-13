"""Encryption of data persisted on disk by the multi-user server.

Ported from the sibling zimbra-mcp multi-user work; the state store keeps
OAuth clients, refresh tokens and per-user DSM sessions, and every value in
it goes through this module first.

Key resolution order (SECURITY_REVIEW S-09): the explicit argument, then
`MCP_STATE_KEY` (the name MULTI_USER_PLAN §7 documents), then the deprecated
`SYNOLOGY_STATE_KEY` alias kept for zimbra parity, then a generated key file
inside the state directory. A generated key beside the ciphertext protects
against disk leaks, not against readers of the state directory itself — the
docs say so, and `store_passwords` defaults to False for the same reason.

File hardening (SECURITY_REVIEW S-09): the state directory is forced to 0700
and the key file is created 0600 from the start (O_EXCL + mode, never
write-then-chmod, so the secret never exists with looser permissions).
"""

import logging
import os
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

logger = logging.getLogger(__name__)

_KEY_ENV = "MCP_STATE_KEY"
_LEGACY_KEY_ENV = "SYNOLOGY_STATE_KEY"  # deprecated alias, kept for zimbra parity
_KEY_ERROR = "Invalid encryption key: expected a 32-byte url-safe base64 Fernet key"


class StateEncryption:
    """Fernet encryptor for the state store.

    The key is never included in ``repr()``, log lines or error messages.
    """

    def __init__(self, key: bytes | str):
        try:
            self._fernet = Fernet(key if isinstance(key, bytes) else key.encode())
        except (ValueError, TypeError) as e:
            raise ValueError(_KEY_ERROR) from e

    def __repr__(self) -> str:
        return "StateEncryption()"

    def encrypt(self, plaintext: str) -> bytes:
        """Encrypt a string, returning the Fernet token bytes."""
        return self._fernet.encrypt(plaintext.encode())

    def decrypt(self, data: bytes | str) -> str:
        """Decrypt a Fernet token, raising ValueError when the key or data is wrong."""
        try:
            return self._fernet.decrypt(data if isinstance(data, bytes) else data.encode()).decode()
        except InvalidToken as e:
            raise ValueError("Encrypted data cannot be decrypted: wrong key or corrupted store") from e


def _environment_key() -> str | None:
    """MCP_STATE_KEY wins; the legacy SYNOLOGY_STATE_KEY is a documented alias."""
    key = os.getenv(_KEY_ENV)
    if key:
        return key
    legacy = os.getenv(_LEGACY_KEY_ENV)
    if legacy:
        logger.warning(
            "%s is deprecated; rename it to %s (MULTI_USER_PLAN §7).",
            _LEGACY_KEY_ENV,
            _KEY_ENV,
        )
    return legacy


def load_or_create_encryption(state_dir: Path, env_key: str | None = None) -> StateEncryption:
    """Return the state encryption, from ``env_key``/MCP_STATE_KEY or a key file.

    On first use a new key is generated and saved as ``state_dir/key`` created
    0600 from the start; the state directory itself is forced to 0700. An
    explicit key (argument or environment) always takes precedence.
    """
    key = env_key if env_key is not None else _environment_key()
    # The state directory must exist whatever the key's source: the caller
    # opens the SQLite store inside it right after this returns (a live-start
    # smoke test caught the env-key path skipping the mkdir).
    state_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    if key:
        return StateEncryption(key)
    key_file = state_dir / "key"
    if key_file.exists():
        return StateEncryption(key_file.read_text().strip())

    generated = Fernet.generate_key()
    try:
        fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        # Another process won the race; use its secret.
        return StateEncryption(key_file.read_text().strip())
    try:
        os.write(fd, generated)
    finally:
        os.close(fd)
    return StateEncryption(generated)
