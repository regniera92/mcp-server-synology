"""Encryption of data persisted on disk by the multi-user server.

Ported from the sibling zimbra-mcp multi-user work; the state store keeps
OAuth clients, refresh tokens and per-user DSM sessions, and every value in
it goes through this module first.
"""

import os
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

_KEY_ENV = "SYNOLOGY_STATE_KEY"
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


def load_or_create_encryption(state_dir: Path, env_key: str | None = None) -> StateEncryption:
    """Return the state encryption, from ``env_key``/SYNOLOGY_STATE_KEY or a key file.

    On first use a new key is generated and saved as ``state_dir/key`` with mode
    0600. An explicit key (argument or environment) always takes precedence.
    """
    key = env_key if env_key is not None else os.getenv(_KEY_ENV)
    if key:
        return StateEncryption(key)

    state_dir.mkdir(parents=True, exist_ok=True)
    key_file = state_dir / "key"
    if key_file.exists():
        return StateEncryption(key_file.read_text().strip())

    key = Fernet.generate_key()
    key_file.write_bytes(key)
    os.chmod(key_file, 0o600)
    return StateEncryption(key)
