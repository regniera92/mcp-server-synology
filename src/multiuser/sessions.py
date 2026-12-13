"""Per-caller NAS session state (MULTI_USER_PLAN phase 4).

`SessionScope` holds everything keyed by `base_url` that used to live
directly on `SynologyMCPServer`: DSM sessions, synotokens, `SynologyAuth`
instances, the ten per-domain service clients, the per-NAS locks, and (for
multi-user) the pending per-NAS logins and last-known NAS errors.

Single-user mode runs on one **global** scope, so every read/write lands
exactly where it landed before the refactor — that byte-identity is the
regression gate (the whole existing suite, unmodified). Multi-user dispatch
sets `CURRENT_SCOPE` around `_dispatch_tool`, so everything inside a request
resolves to the caller's own scope; `asyncio.to_thread` copies the context,
so the offloaded DSM calls (and the relogin recovery they trigger) see it
too. Outside a request (startup, shutdown, single-user) the global scope is
used.

`logout_all` satisfies the `Logoutable` protocol `UserSessionRegistry`
expects for shutdown/revocation: best-effort logout of every live DSM
session in the scope, then forget everything about it.
"""

from __future__ import annotations

import threading
from contextvars import ContextVar
from typing import TYPE_CHECKING, Any, Dict, Optional

if TYPE_CHECKING:  # pragma: no cover - typing only, avoids an import cycle
    from auth.synology_auth import SynologyAuth

# The scope the current request executes in. Set by SynologyMCPServer's
# multi-user dispatch wrapper; None everywhere else (single-user, startup,
# shutdown), which resolves to the global scope.
CURRENT_SCOPE: ContextVar[Optional["SessionScope"]] = ContextVar(
    "synology_scope", default=None
)


class PendingLogin:
    """One NAS inside a multi-user scope: what the scope needs to log this
    subject in lazily on first use (D2: one account set per subject; the
    per-NAS `device_id` is the stored trusted-device token, if any)."""

    __slots__ = ("nas_name", "username", "password", "device_id")

    def __init__(
        self,
        nas_name: str,
        username: str,
        password: Optional[str],
        device_id: Optional[str] = None,
    ):
        self.nas_name = nas_name
        self.username = username
        self.password = password
        self.device_id = device_id


class SessionScope:
    """One caller's per-NAS DSM state. Single-user = one global instance."""

    def __init__(self) -> None:
        self.sessions: Dict[str, str] = {}  # base_url -> session_id
        self.syno_tokens: Dict[str, str] = {}  # base_url -> SynoToken (CSRF)
        self.auth_instances: Dict[str, "SynologyAuth"] = {}
        self.filestation_instances: Dict[str, Any] = {}
        self.downloadstation_instances: Dict[str, Any] = {}
        self.health_instances: Dict[str, Any] = {}
        self.container_instances: Dict[str, Any] = {}
        self.nfs_instances: Dict[str, Any] = {}
        self.iscsi_instances: Dict[str, Any] = {}
        self.reverse_proxy_instances: Dict[str, Any] = {}
        self.update_instances: Dict[str, Any] = {}
        self.security_instances: Dict[str, Any] = {}
        self.usermgr_instances: Dict[str, Any] = {}
        # Multi-user additions (single-user never touches these):
        self.pending_logins: Dict[str, PendingLogin] = {}  # base_url -> creds
        self.nas_errors: Dict[str, str] = {}  # nas_name -> last_error (D2)
        self._session_locks: Dict[str, threading.RLock] = {}
        self._session_locks_guard = threading.Lock()

    def service_instance_dicts(self) -> tuple:
        """Canonical set of per-domain instance caches, in the server's order.

        Session login/relogin/logout/cleanup all evict the same set; adding a
        new service means updating this one place.
        """
        return (
            self.filestation_instances,
            self.downloadstation_instances,
            self.health_instances,
            self.container_instances,
            self.nfs_instances,
            self.iscsi_instances,
            self.reverse_proxy_instances,
            self.usermgr_instances,
            self.update_instances,
            self.security_instances,
        )

    def session_lock(self, base_url: str) -> threading.RLock:
        """Return the shared re-entrant lock for one normalized NAS URL.

        Per scope, so two subjects never contend on the same NAS lock and a
        slow first login for one user cannot block another.
        """
        normalized = base_url.rstrip("/")
        with self._session_locks_guard:
            return self._session_locks.setdefault(normalized, threading.RLock())

    def resync(self, base_url: str, session_id: Optional[str], syno_token: Optional[str]) -> None:
        """Update cached session state after a transparent relogin.

        Moved verbatim from `_resync_session_after_relogin`: without it the
        scope keeps the dead SID — logout would target the expired session
        (leaking the new one) and lazily-created subsystems would start with
        a stale session.
        """
        if not session_id:
            return
        self.sessions[base_url] = session_id
        if syno_token:
            self.syno_tokens[base_url] = syno_token
        else:
            self.syno_tokens.pop(base_url, None)
        # Drop cached service instances so they rebuild with the refreshed session.
        for inst in self.service_instance_dicts():
            inst.pop(base_url, None)

    def logout_all(self) -> None:
        """Best-effort logout of every live DSM session in this scope.

        A NAS that cannot be reached never turns shutdown/revocation into an
        error; the local state is discarded either way. Satisfies the
        `Logoutable` protocol `UserSessionRegistry.forget/shutdown` call.
        """
        for auth in list(self.auth_instances.values()):
            try:
                auth.logout()
            except Exception:
                pass  # best effort by design
        self.sessions.clear()
        self.syno_tokens.clear()
        self.auth_instances.clear()
        self.pending_logins.clear()
        self.nas_errors.clear()
        for inst in self.service_instance_dicts():
            inst.clear()
