"""SQLite persistence for the multi-user OAuth state.

Ported from the sibling zimbra-mcp multi-user work. Every value is encrypted
at rest; refresh tokens are looked up by hash so the tokens themselves are
never stored in clear.
"""

import hashlib
import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from multiuser.crypto import StateEncryption

_SCHEMA = """
CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id TEXT PRIMARY KEY,
    info_enc BLOB NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS refresh_tokens (
    token_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    subject TEXT NOT NULL,
    payload_enc BLOB NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS refresh_tokens_owner ON refresh_tokens(client_id, subject);
CREATE TABLE IF NOT EXISTS user_sessions (
    subject TEXT PRIMARY KEY,
    payload_enc BLOB NOT NULL,
    updated_at REAL NOT NULL
);
"""


class StateStore:
    """Persistent store for OAuth clients, refresh tokens and user sessions.

    A user session payload is opaque JSON here; the multi-user session
    registry defines its shape (username, optional password, per-NAS device
    tokens).
    """

    def __init__(self, path: Path, encryption: StateEncryption):
        self._encryption = encryption
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(_SCHEMA)
        self._conn.commit()
        # SECURITY_REVIEW S-09: SQLite creates the database with the process
        # umask (commonly 0644). Every value in it is encrypted, but the
        # schema, subjects and timestamps are not, and a world-readable store
        # invites tampering and offline analysis — restrict the file and the
        # WAL sidecars it creates alongside it.
        for suffix in ("", "-wal", "-shm"):
            candidate = Path(str(path) + suffix)
            try:
                os.chmod(candidate, 0o600)
            except OSError:
                pass  # sidecars may not exist yet on some platforms/configs

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def save_client(self, client_id: str, info: dict[str, Any]) -> None:
        self._execute(
            "INSERT OR REPLACE INTO oauth_clients (client_id, info_enc, created_at) VALUES (?, ?, ?)",
            (client_id, self._encryption.encrypt(json.dumps(info)), time.time()),
        )

    def get_client(self, client_id: str) -> dict[str, Any] | None:
        row = self._fetch_one("SELECT info_enc FROM oauth_clients WHERE client_id = ?", (client_id,))
        if row is None:
            return None
        return json.loads(self._encryption.decrypt(row[0]))

    def delete_client(self, client_id: str) -> None:
        self._execute("DELETE FROM oauth_clients WHERE client_id = ?", (client_id,))

    def save_refresh_token(self, token: str, client_id: str, subject: str, payload: dict[str, Any]) -> None:
        self._execute(
            "INSERT OR REPLACE INTO refresh_tokens (token_hash, client_id, subject, payload_enc, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (
                self._hash(token),
                client_id,
                subject,
                self._encryption.encrypt(json.dumps(payload)),
                time.time(),
            ),
        )

    def load_refresh_token(self, token: str) -> dict[str, Any] | None:
        row = self._fetch_one(
            "SELECT client_id, subject, payload_enc FROM refresh_tokens WHERE token_hash = ?",
            (self._hash(token),),
        )
        if row is None:
            return None
        client_id, subject, payload_enc = row
        payload = json.loads(self._encryption.decrypt(payload_enc))
        payload["client_id"] = client_id
        payload["subject"] = subject
        return payload

    def delete_refresh_token(self, token: str) -> None:
        self._execute("DELETE FROM refresh_tokens WHERE token_hash = ?", (self._hash(token),))

    def delete_refresh_tokens(self, client_id: str, subject: str) -> None:
        self._execute("DELETE FROM refresh_tokens WHERE client_id = ? AND subject = ?", (client_id, subject))

    def save_user_session(self, subject: str, session: dict[str, Any]) -> None:
        self._execute(
            "INSERT OR REPLACE INTO user_sessions (subject, payload_enc, updated_at) VALUES (?, ?, ?)",
            (subject, self._encryption.encrypt(json.dumps(session)), time.time()),
        )

    def load_user_session(self, subject: str) -> dict[str, Any] | None:
        row = self._fetch_one("SELECT payload_enc FROM user_sessions WHERE subject = ?", (subject,))
        if row is None:
            return None
        return json.loads(self._encryption.decrypt(row[0]))

    def delete_user_session(self, subject: str) -> None:
        self._execute("DELETE FROM user_sessions WHERE subject = ?", (subject,))

    def list_user_sessions(self) -> list[str]:
        rows = self._fetch_all("SELECT subject FROM user_sessions ORDER BY subject")
        return [row[0] for row in rows]

    @staticmethod
    def _hash(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def _execute(self, sql: str, params: tuple) -> None:
        with self._lock:
            self._conn.execute(sql, params)
            self._conn.commit()

    def _fetch_one(self, sql: str, params: tuple) -> tuple | None:
        with self._lock:
            return self._conn.execute(sql, params).fetchone()

    def _fetch_all(self, sql: str, params: tuple = ()) -> list[tuple]:
        with self._lock:
            return self._conn.execute(sql, params).fetchall()
