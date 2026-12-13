"""Per-user DSM sessions and caller resolution for multi-user mode.

Ported from the sibling zimbra-mcp multi-user work. The registry owns the
stored record of every signed-in user - DSM username, the password when
`store_passwords` is on, and per-NAS login results (trusted-device tokens,
last error) - plus the cache of the live `SessionScope`s built from those
records. Sessions survive restarts: the encrypted state store reloads them,
so a restarted server does not ask everyone to sign in again.

The stored payload shape (see `multiuser.state`):

    {"username": "alice", "password": null,
     "nass": {"nas1": {"device_id": "...", "last_error": null}}}
"""

import logging
import threading
from typing import Any, Callable, Protocol

from mcp.server.auth.middleware.auth_context import get_access_token

from multiuser.settings import MultiUserSettings
from multiuser.state import StateStore

logger = logging.getLogger(__name__)


class ReauthRequiredError(Exception):
    """The caller has no usable DSM session.

    The message carries the relogin guidance (`relogin_message`), so handlers
    can surface it to the model unchanged: sign in at the public /relogin page,
    never collect credentials in chat.
    """


def current_subject() -> str:
    """Return the DSM account of the caller, from the OAuth access token.

    Raises `ReauthRequiredError` when the request carries no token or the
    token is not bound to a user - in multi-user mode there is no shared
    fallback session to fall back to.
    """
    token = get_access_token()
    if token is None or not token.subject:
        raise ReauthRequiredError(
            "No signed-in Synology session for this request; sign in through Open Web UI first."
        )
    return token.subject


class Logoutable(Protocol):
    """What the registry needs from a cached scope to end its DSM sessions.

    `SessionScope` (phase 3) implements `logout_all`; anything else cached is
    simply skipped, which keeps this module independent of the scope type.
    """

    def logout_all(self) -> None: ...


class UserSessionRegistry:
    """Stored credentials and device tokens per subject, and the scope cache.

    `save_login` persists the record an interactive fleet login produced and
    evicts the subject's cached scope, so the next tool call rebuilds it from
    the fresh credentials. `scope_for` is the seam the server builds scopes
    through: the builder reads the record back with `credentials_for` and
    constructs the `SynologyAuth`/client instances for each configured NAS
    (lazy login on first use per NAS).
    """

    def __init__(self, settings: MultiUserSettings, state: StateStore):
        self.settings = settings
        self.state = state
        self._records: dict[str, dict[str, Any]] = {}
        self._scopes: dict[str, Any] = {}
        # RLock, not Lock: scope_for() holds the lock while the builder runs,
        # and the builder reads the record through credentials_for(), which
        # takes the same lock.
        self._lock = threading.RLock()

    # --- stored records ---

    def save_login(self, subject: str, username: str, password: str | None, per_nas: dict[str, Any]) -> None:
        """Persist the record a successful fleet login produced and evict the cached scope.

        `per_nas` maps NAS name to that NAS's login result
        (`{"device_id": ..., "last_error": ...}`); failed NASes are recorded
        with `last_error` set so tools can name them (MULTI_USER_PLAN D2/D6).
        """
        record: dict[str, Any] = {"username": username, "password": password, "nass": dict(per_nas or {})}
        with self._lock:
            self._records[subject] = record
            self.state.save_user_session(subject, self._persistable(record))
            self._scopes.pop(subject, None)

    def credentials_for(self, subject: str) -> tuple[str, str | None, dict[str, Any]]:
        """Return `(username, password or None, per-NAS records)` for a subject.

        Loads the encrypted record from the state store on first use after a
        restart. Raises `ReauthRequiredError` when nothing is stored (or the
        stored record carries no username): the user must sign in again.
        """
        with self._lock:
            record = self._records.get(subject)
            if record is None:
                record = self.state.load_user_session(subject)
                if record is None:
                    raise ReauthRequiredError(
                        self.relogin_message(f"No Synology session is stored for {subject}.")
                    )
                self._records[subject] = record
            username = record.get("username")
            if not username:
                raise ReauthRequiredError(
                    self.relogin_message(f"The stored session for {subject} carries no username.")
                )
            return username, record.get("password"), dict(record.get("nass") or {})

    def save_device_id(self, subject: str, nas_name: str, device_id: str) -> None:
        """Persist a refreshed DSM trusted-device token into the subject's record.

        DSM can hand back a fresh `did` on a login that already presented one;
        a token kept only in memory survives exactly one process. No-op when
        the subject has no record or the value is unchanged.
        """
        if not isinstance(device_id, str) or not device_id.strip():
            return
        with self._lock:
            record = self._record_locked(subject)
            if record is None:
                return
            entry = self._nas_entry_locked(record, nas_name)
            if entry.get("device_id") == device_id:
                return
            entry["device_id"] = device_id
            self.state.save_user_session(subject, self._persistable(record))

    def record_nas_error(self, subject: str, nas_name: str, error: str) -> None:
        """Record why the caller's account failed on one NAS, encrypted.

        The scope build surfaces it (the tool error names the NAS and says the
        account is not usable there). No-op when the subject has no record.
        """
        with self._lock:
            record = self._record_locked(subject)
            if record is None:
                return
            entry = self._nas_entry_locked(record, nas_name)
            if entry.get("last_error") == error:
                return
            entry["last_error"] = error
            self.state.save_user_session(subject, self._persistable(record))

    # --- scope cache ---

    def cached_scope(self, subject: str) -> Any:
        """Return the subject's already-built scope, or None.

        Unlike `scope_for`, this never builds: the session-recovery resolver
        (SECURITY_REVIEW S-09) must only ever hand back the auth instance of
        the scope that is actually in use — rebuilding mid-relogin would
        resync a *new* scope while the running dispatch holds the old one.
        """
        with self._lock:
            return self._scopes.get(subject)

    def logout_scope(self, scope: Any) -> None:
        """Best-effort logout of one scope's DSM sessions (public wrapper).

        The login routes use it for the scope an earlier sign-in cached and
        `save_login` popped: the pop happens inside the registry lock and must
        not carry network I/O, so the routes capture the old scope BEFORE
        signing in and log it out here afterwards. None is a no-op.
        """
        self._logout_scope(scope)

    def cache_warm_scope(self, subject: str, scope: Any) -> None:
        """Install a pre-built scope for `subject`, logging out any previous one.

        The login routes use this right after a successful fleet validation:
        the DSM sessions that validation opened become the caller's live
        session, so the first tool calls ride them instead of demanding a
        stored password (which `store_passwords=False` never keeps). A scope
        evicted this way — a second sign-in for the same subject — is logged
        out best-effort so its DSM sessions do not dangle on the NAS.
        """
        with self._lock:
            previous = self._scopes.pop(subject, None)
            self._scopes[subject] = scope
        self._logout_scope(previous)

    def scope_for(self, subject: str, builder: Callable[[], Any]) -> Any:
        """Return the caller's cached scope, building it through `builder` on first use.

        The builder runs under the registry lock (RLock, so it may call back
        into `credentials_for`); concurrent callers for the same subject share
        the one scope it produces.
        """
        with self._lock:
            scope = self._scopes.get(subject)
            if scope is None:
                scope = builder()
                self._scopes[subject] = scope
            return scope

    # --- lifecycle ---

    def forget(self, subject: str) -> None:
        """Discard everything known about a user: stored record, cached scope, DSM sessions.

        Called on OAuth revocation - a full logout. Best effort on the DSM
        side: a NAS that cannot be reached never turns revocation into an
        error; the stored data is erased either way.
        """
        with self._lock:
            scope = self._scopes.pop(subject, None)
            self._records.pop(subject, None)
            self.state.delete_user_session(subject)
        self._logout_scope(scope)

    def shutdown(self) -> None:
        """Best-effort logout of every live scope's DSM sessions."""
        with self._lock:
            scopes = list(self._scopes.values())
            self._scopes.clear()
            self._records.clear()
        for scope in scopes:
            self._logout_scope(scope)

    def relogin_message(self, detail: str) -> str:
        """Error text sent to the model: what happened and where the user must sign in again."""
        base = (self.settings.public_url or "").rstrip("/")
        return (
            f"{detail} The user must sign in again at {base}/relogin "
            "(never ask for the password or a 2FA code in chat)."
        )

    # --- internals ---

    def _record_locked(self, subject: str) -> dict[str, Any] | None:
        """The in-memory record, or the stored one loaded on demand; None when neither exists."""
        record = self._records.get(subject)
        if record is not None:
            return record
        record = self.state.load_user_session(subject)
        if record is not None:
            self._records[subject] = record
        return record

    @staticmethod
    def _nas_entry_locked(record: dict[str, Any], nas_name: str) -> dict[str, Any]:
        nass = record.setdefault("nass", {})
        entry = nass.get(nas_name)
        if not isinstance(entry, dict):
            entry = {}
            nass[nas_name] = entry
        return entry

    def _persistable(self, record: dict[str, Any]) -> dict[str, Any]:
        """Strip the password when `store_passwords` is off (opt-out, MULTI_USER_PLAN D5)."""
        if self.settings.store_passwords:
            return dict(record)
        return {**record, "password": None}

    def _logout_scope(self, scope: Any) -> None:
        logout_all = getattr(scope, "logout_all", None)
        if logout_all is None:
            return
        try:
            logout_all()
        except Exception as exc:  # best effort: a dead NAS must not break logout/shutdown
            logger.debug("Best-effort scope logout failed: %s", exc)
