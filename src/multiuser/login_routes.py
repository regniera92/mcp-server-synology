"""Browser sign-in routes for multi-user mode (MULTI_USER_PLAN phase 3).

Three Starlette routes, registered only in multi-user mode via
`custom_starlette_routes`:

* `GET/POST /login?tx=` — the DSM login page Open Web UI hands the browser
  over to. The `tx` + hidden `csrf` pair comes from the OAuth transaction the
  provider minted at `/authorize`; `consume_transaction` validates both
  (constant-time) and only `complete_login` burns it. The submitted account is
  tried against **every configured NAS** (D6, concurrently in worker threads);
  at least one success is required, per-NAS results (trusted-device `did`s,
  failure codes) are stored in the record, and DSM 403 re-prompts the OTP
  field only. On success the browser is redirected with the authorization
  code — credentials never travel in a URL — and the DSM sessions the
  validation opened **warm the caller's scope** (`cache_warm_scope`), so the
  first tool calls ride them even when `store_passwords` keeps no password on
  disk. A second sign-in for the same subject logs the previous warm scope's
  sessions out, so nothing dangles.
* `GET/POST /relogin` — the page `ReauthRequiredError` messages point at.
  There is no token context in a browser, so the subject is the form's
  username (D2: lowercased DSM account name) — but the stored record is only
  ever rewritten **after** those credentials are verified against the fleet,
  so posting to /relogin grants nothing beyond what knowing the password
  already grants, and a wrong guess writes nothing. A double-submit CSRF
  cookie guards the form (there is no tx here). Errors are uniform: the page
  is not a username-enumeration oracle.
* `GET /health` — liveness probe.

Every response carries `Cache-Control: no-store`; every dynamic value goes
through `html.escape`. No new dependencies: Starlette (already required by the
MCP SDK) plus the standard library.

Credentials travel browser → this server → DSM `auth.cgi` POST body only.
They are never logged, never echoed into a response, never placed in a
redirect URL.
"""

from __future__ import annotations

import asyncio
import html
import logging
import secrets
from typing import Any, Callable, Optional
from urllib.parse import parse_qsl

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from multiuser.oauth_provider import SynologyOAuthProvider
from multiuser.sessions import PendingLogin, SessionScope
from multiuser.settings import MultiUserSettings
from multiuser.user_sessions import UserSessionRegistry
from utils.synology_api import scrub_secrets

# The double-submit cookie for /relogin (there is no OAuth transaction there).
# SameSite=Strict means a cross-site form post never carries the cookie, so
# the hidden form field (which an attacker's page cannot read) must match.
_RELOGIN_COOKIE = "synology_mcp_relogin_csrf"

logger = logging.getLogger(__name__)

_NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}

_PAGE_CSS = (
    "body{font-family:system-ui,sans-serif;background:#f5f6f8;color:#222;"
    "display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0}"
    "main{background:#fff;padding:2rem 2.5rem;border-radius:10px;box-shadow:0 2px 12px rgba(0,0,0,.08);"
    "max-width:26rem;width:100%}"
    "h1{font-size:1.2rem;margin-top:0}"
    "label{display:block;margin:.8rem 0 .2rem;font-weight:600;font-size:.9rem}"
    "input{width:100%;padding:.5rem;box-sizing:border-box;border:1px solid #ccc;border-radius:6px}"
    "button{margin-top:1.2rem;width:100%;padding:.6rem;border:0;border-radius:6px;"
    "background:#2563eb;color:#fff;font-weight:600;cursor:pointer}"
    ".error{background:#fee2e2;color:#991b1b;padding:.6rem;border-radius:6px;font-size:.9rem}"
    ".note{color:#666;font-size:.85rem}"
)


def _page(title: str, body: str, status: int = 200) -> HTMLResponse:
    document = (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        f"<title>{html.escape(title)}</title><style>{_PAGE_CSS}</style></head>"
        f"<body><main>{body}</main></body></html>"
    )
    return HTMLResponse(document, status_code=status, headers=dict(_NO_STORE))


_STORAGE_NOTE_OFF = (
    "Password storage: <b>off</b> — your password is not kept on this server; it "
    "only opens this session (held in memory until restart), and you will sign in "
    "again after a restart. The NAS trusted-device token (which skips the one-time "
    "code on later sign-ins) IS stored encrypted; revoking this connection in "
    "Open Web UI removes it."
)
_STORAGE_NOTE_ON = (
    "Password storage: <b>on</b> — your password is stored encrypted on this server "
    "so it can re-authenticate you silently after restarts or session expiry. To "
    "delete stored credentials: revoke this connection in Open Web UI (removes your "
    "whole record), or sign in again on a server configured with storage off "
    "(overwrites the stored password). The NAS trusted-device token is stored "
    "encrypted in both modes."
)


def _login_form(
    *,
    action: str,
    tx: str = "",
    csrf: str = "",
    error: str = "",
    otp: bool = False,
    storage_note: str = "",
) -> str:
    """The sign-in form. Every dynamic value is escaped; credentials are never
    echoed back into the fields."""
    error_html = f'<p class="error">{html.escape(error)}</p>' if error else ""
    otp_html = (
        '<label for="otp_code">One-time code (2FA)</label>'
        '<input id="otp_code" name="otp_code" inputmode="numeric" autocomplete="one-time-code" '
        'placeholder="123456">'
        if otp
        else ""
    )
    hidden = ""
    if tx:
        hidden += f'<input type="hidden" name="tx" value="{html.escape(tx)}">'
    if csrf:
        hidden += f'<input type="hidden" name="csrf" value="{html.escape(csrf)}">'
    return (
        f'<h1>Synology sign-in</h1>{error_html}'
        f'<form method="post" action="{html.escape(action)}">{hidden}'
        '<label for="username">Username</label>'
        '<input id="username" name="username" autocomplete="username" required>'
        '<label for="password">Password</label>'
        '<input id="password" name="password" type="password" autocomplete="current-password" required>'
        f"{otp_html}"
        "<button type=\"submit\">Sign in</button></form>"
        + (f'<p class="note">{storage_note}</p>' if storage_note else "")
        + '<p class="note">Credentials go only to your Synology NAS. Never share them in chat.</p>'
    )


def _expired_page() -> HTMLResponse:
    return _page(
        "Sign-in session expired",
        '<h1>Sign-in session expired</h1>'
        '<p class="error">This sign-in link is unknown or has expired. '
        "Start again from Open Web UI.</p>",
        status=400,
    )


async def _fleet_login(
    auth_factory: Callable[..., Any],
    fleet: dict[str, dict],
    username: str,
    password: str,
    otp_code: Optional[str],
    stored: Optional[dict[str, Any]] = None,
) -> tuple[dict[str, Any], bool, bool, dict[str, Any]]:
    """Try the account against every configured NAS (D6).

    Returns `(per_nas, any_ok, otp_needed, auths)`. `per_nas` maps every NAS
    name to `{"device_id": ..., "last_error": ...}` so failed NASes are
    surfaced by name (D2) instead of vanishing. `auths` holds the validated
    auth instances; the caller hands their sessions to the caller's warm
    scope.

    `stored` is the record's existing per-NAS entries: their trusted-device
    tokens are presented so 2FA accounts skip the OTP re-prompt on sign-in
    (review F-2) — but never alongside a user-entered code, because
    `login_with_session` sends `device_id` INSTEAD of `otp_code`, and a stale
    token plus a fresh code would loop on 403 forever.
    """
    auths: dict[str, Any] = {}
    stored = stored or {}

    async def one(name: str, cfg: dict) -> tuple[str, dict]:
        try:
            auth = auth_factory(cfg["base_url"], cfg.get("verify_ssl", False))
            auths[name] = auth
            entry = stored.get(name)
            stored_did = entry.get("device_id") if isinstance(entry, dict) else None
            did = None if otp_code else stored_did
            result = await asyncio.to_thread(auth.login, username, password, otp_code, did)
            if not isinstance(result, dict):
                raise TypeError("login did not return a dict")
            return name, result
        except Exception as exc:  # a dead NAS must not sink the whole login
            return name, {
                "success": False,
                "error": {"code": "unreachable", "message": scrub_secrets(type(exc).__name__)},
            }

    results = await asyncio.gather(*(one(name, cfg) for name, cfg in fleet.items()))

    per_nas: dict[str, Any] = {}
    any_ok = False
    otp_needed = False
    for name, result in results:
        if result.get("success"):
            any_ok = True
            data = result.get("data") or {}
            auth = auths.get(name)
            # DSM names the trusted-device field differently per API version
            # (v7 -> device_id, v6/v3 -> did; see mcp_server._handle_login).
            did = data.get("device_id") or data.get("did") or getattr(auth, "current_device_id", None)
            per_nas[name] = {"device_id": did, "last_error": None}
        else:
            code = (result.get("error") or {}).get("code", "unknown")
            if str(code) == "403":
                otp_needed = True  # DSM 2FA required: re-prompt the OTP field only
            per_nas[name] = {"device_id": None, "last_error": f"DSM error code {code}"}
    return per_nas, any_ok, otp_needed, auths


def _warm_scope(
    fleet: dict[str, dict],
    per_nas: dict[str, Any],
    auths: dict[str, Any],
    username: str,
    password: str,
) -> SessionScope:
    """Build the caller's scope from the sessions the fleet login just opened.

    With `store_passwords=False` the record never carries a password, so the
    first tool calls must ride the DSM sessions this sign-in already
    validated — otherwise every call would demand a credential that will
    never exist (an infinite re-auth loop). The scope holds those sessions
    and their auth instances (which cache the credentials **in memory only**,
    for silent re-login until the process restarts), plus the pending-login
    records for lazy connects. It is never persisted; a restart falls back to
    the documented "sign in again" behaviour.
    """
    scope = SessionScope()
    for name, cfg in fleet.items():
        raw_entry = per_nas.get(name)
        entry: dict[str, Any] = raw_entry if isinstance(raw_entry, dict) else {}
        if entry.get("last_error") is not None:
            scope.nas_errors[name] = str(entry["last_error"])
            continue
        auth = auths.get(name)
        sid = getattr(auth, "current_session_id", None)
        if auth is None or not sid:
            continue
        base_url = str(cfg.get("base_url", "")).rstrip("/")
        scope.sessions[base_url] = sid
        syno_token = getattr(auth, "current_syno_token", None)
        if syno_token:
            scope.syno_tokens[base_url] = syno_token
        auth.on_relogin = scope.resync
        scope.auth_instances[base_url] = auth
        did = entry.get("device_id")
        if did:
            # The record's trusted-device token is what relogin() presents
            # when the session expires; the steady-state login path does not
            # echo it back. remember_device_id only fills an empty cache, so
            # a token the login itself obtained wins.
            remember = getattr(auth, "remember_device_id", None)
            if callable(remember):
                remember(did)
            elif not getattr(auth, "current_device_id", None):
                auth._cached_device_id = did  # noqa: SLF001 - fake without the setter
        scope.pending_logins[base_url] = PendingLogin(
            name, username, password, did
        )
    return scope


def _stored_per_nas(registry: UserSessionRegistry, subject: str) -> dict[str, Any]:
    """The subject's stored per-NAS entries, or {} (no record yet)."""
    try:
        return registry.credentials_for(subject)[2] or {}
    except Exception:
        return {}


def _merge_per_nas(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """Merge a fresh fleet login into the stored record.

    A NAS that succeeded keeps its fresh entry (its `did` when DSM echoed or
    the auth instance carried one, else the previously stored one). A NAS
    that failed this time — e.g. transiently unreachable — keeps its
    known-good `did` and records the fresh error, so one outage does not
    destroy a trusted-device token.
    """
    merged: dict[str, Any] = {}
    for name in set(old) | set(new):
        raw_previous = old.get(name)
        raw_fresh = new.get(name)
        previous: dict[str, Any] = raw_previous if isinstance(raw_previous, dict) else {}
        fresh: dict[str, Any] = raw_fresh if isinstance(raw_fresh, dict) else {}
        if fresh.get("last_error") is None:
            merged[name] = {
                "device_id": fresh.get("device_id") or previous.get("device_id"),
                "last_error": None,
            }
        else:
            merged[name] = {
                "device_id": previous.get("device_id"),
                "last_error": fresh.get("last_error"),
            }
    return merged


def build_login_routes(
    provider: SynologyOAuthProvider,
    registry: UserSessionRegistry,
    settings: MultiUserSettings,
    fleet: dict[str, dict],
    auth_factory: Optional[Callable[..., Any]] = None,
) -> list[Route]:
    """Build the /login, /relogin and /health routes.

    `fleet` is `config.nas_configs` (name -> entry with `base_url`,
    `verify_ssl`, ...). `auth_factory(base_url, verify_ssl)` defaults to
    `SynologyAuth`; tests inject a fake.
    """
    if auth_factory is None:
        from auth.synology_auth import SynologyAuth

        def auth_factory(base_url: str, verify_ssl: bool) -> SynologyAuth:  # noqa: D401
            return SynologyAuth(base_url, verify_ssl=verify_ssl)

    # Disclosed on every render of the form: whether the submitted password is
    # kept for silent re-authentication, and how stored credentials are removed.
    storage_note = _STORAGE_NOTE_ON if settings.store_passwords else _STORAGE_NOTE_OFF

    async def login(request: Request) -> Response:
        if request.method == "GET":
            tx = request.query_params.get("tx", "")
            transaction = provider.get_transaction(tx) if tx else None
            if transaction is None:
                return _expired_page()
            return _page(
                "Synology sign-in",
                _login_form(
                    action="/login",
                    tx=transaction.tx,
                    csrf=transaction.csrf,
                    storage_note=storage_note,
                ),
            )

        form = {key: value for key, value in parse_qsl((await request.body()).decode("utf-8", "replace"))}
        tx = form.get("tx", "")
        csrf = form.get("csrf", "")
        try:
            transaction = provider.consume_transaction(tx, csrf)
        except ValueError:
            return _expired_page()

        username = (form.get("username") or "").strip()
        password = form.get("password") or ""
        otp_code = (form.get("otp_code") or "").strip() or None
        if not username or not password:
            return _page(
                "Synology sign-in",
                _login_form(
                    action="/login",
                    tx=transaction.tx,
                    csrf=transaction.csrf,
                    error="Username and password are required.",
                    storage_note=storage_note,
                ),
            )

        subject = username.lower()
        old_per_nas = _stored_per_nas(registry, subject)
        per_nas, any_ok, otp_needed, auths = await _fleet_login(
            auth_factory, fleet, username, password, otp_code, old_per_nas
        )
        if not any_ok:
            return _page(
                "Synology sign-in",
                _login_form(
                    action="/login",
                    tx=transaction.tx,
                    csrf=transaction.csrf,
                    error="No configured Synology accepted these credentials."
                    + (" Your account requires a one-time code." if otp_needed else ""),
                    otp=otp_needed,
                    storage_note=storage_note,
                ),
            )

        # F-3: merge instead of clobber — a transient NAS outage during a
        # fresh sign-in must not destroy the stored device tokens.
        per_nas = _merge_per_nas(old_per_nas, per_nas)
        # F-1: capture the scope an earlier sign-in cached BEFORE
        # complete_login -> save_login pops it; the pop never logs out, so
        # the old sessions must be ended here or they dangle on the NAS.
        evicted = registry.cached_scope(subject)
        redirect = await provider.complete_login(
            transaction,
            username,
            password if settings.store_passwords else None,
            per_nas,
        )
        # The validated sessions become the caller's live scope: the first
        # tool calls ride them instead of demanding a stored password. A
        # failure here degrades to "sign in again on the first tool call" —
        # never a 500 after the transaction is already burned.
        try:
            registry.cache_warm_scope(
                subject, _warm_scope(fleet, per_nas, auths, username, password)
            )
        except Exception:
            logger.exception(
                "warm scope failed after a successful sign-in; the first tool "
                "call will ask for relogin"
            )
        await asyncio.to_thread(registry.logout_scope, evicted)
        return RedirectResponse(redirect, status_code=302, headers=dict(_NO_STORE))

    async def relogin(request: Request) -> Response:
        if request.method == "GET":
            csrf = secrets.token_urlsafe(32)
            body = _login_form(action="/relogin", csrf=csrf, storage_note=storage_note)
            response = _page("Re-authenticate", body)
            response.set_cookie(
                _RELOGIN_COOKIE,
                csrf,
                max_age=600,
                httponly=True,
                samesite="strict",
                path="/",
            )
            return response

        raw = (await request.body()).decode("utf-8", "replace")
        form = dict(parse_qsl(raw))
        submitted = form.get("csrf", "")
        cookie = request.cookies.get(_RELOGIN_COOKIE, "")
        if not submitted or not cookie or not secrets.compare_digest(cookie, submitted):
            return _page(
                "Re-authenticate",
                '<h1>Re-authenticate</h1><p class="error">Form expired or invalid; '
                "reload /relogin and try again.</p>",
                status=400,
            )

        username = (form.get("username") or "").strip()
        password = form.get("password") or ""
        otp_code = (form.get("otp_code") or "").strip() or None
        failure = (
            '<h1>Re-authenticate</h1>'
            '<p class="error">These credentials were not accepted by any configured '
            "Synology. Nothing was stored.</p>"
        )
        if not username or not password:
            return _page(
                "Re-authenticate",
                failure + _login_form(action="/relogin", csrf=cookie, storage_note=storage_note),
                status=400,
            )

        subject = username.lower()
        old_per_nas = _stored_per_nas(registry, subject)
        per_nas, any_ok, otp_needed, auths = await _fleet_login(
            auth_factory, fleet, username, password, otp_code, old_per_nas
        )
        if not any_ok:
            # Uniform error text: /relogin is unauthenticated and must not
            # become a username-enumeration oracle. The OTP re-prompt is the
            # one exception — it only appears when DSM itself asked for 2FA.
            body = failure + _login_form(
                action="/relogin", csrf=cookie, otp=otp_needed, storage_note=storage_note
            )
            return _page("Re-authenticate", body)

        merged = _merge_per_nas(old_per_nas, per_nas)
        # F-1: capture before save_login pops the cached scope (the pop
        # never logs out); end the old sessions after the warm one is in.
        evicted = registry.cached_scope(subject)
        registry.save_login(
            subject,
            username,
            password if settings.store_passwords else None,
            merged,
        )
        # Same contract as /login: the freshly validated sessions warm the
        # caller's scope, so the next tool call works immediately. The merged
        # per-NAS results feed the warm scope, keeping known-good device
        # tokens for NASes this sign-in could not reach. A warm-scope failure
        # degrades to "sign in again on the first tool call", never a 500
        # after the record is already stored.
        try:
            registry.cache_warm_scope(
                subject, _warm_scope(fleet, merged, auths, username, password)
            )
        except Exception:
            logger.exception(
                "warm scope failed after a successful relogin; the first tool "
                "call will ask for relogin"
            )
        await asyncio.to_thread(registry.logout_scope, evicted)
        return _page(
            "Re-authenticated",
            "<h1>Credentials updated</h1>"
            '<p class="note">You can return to Open Web UI and retry your last request.</p>',
        )

    async def health(request: Request) -> Response:
        return JSONResponse({"status": "ok"}, headers=dict(_NO_STORE))

    return [
        Route("/login", endpoint=login, methods=["GET", "POST"]),
        Route("/relogin", endpoint=relogin, methods=["GET", "POST"]),
        Route("/health", endpoint=health, methods=["GET"]),
    ]
