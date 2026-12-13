# Multi-user mode (OAuth 2.1) — implementation plan

Status: **implemented** (2026-12-13). Phases 1–2 landed as commits `41d0949` /
`248649e`; phases 3–6 plus the SECURITY_REVIEW.md §8 gating fixes landed after.
Deviations from the original plan are recorded in §14 (Amendments) — read that
section before trusting §5/§7/§12 verbatim. Baseline at time of writing: `mcp>=2.2.0`
stack, 946 unit tests passing (11 skipped, 39 deselected: `real_nas`/`destructive`/`slow`).

Companion reading: the privacy inspection that motivated this plan (single-tenant
sessions, no caller attribution, no endpoint auth) and the sibling zimbra-mcp
multi-user work (staged in that repo: `oauth_provider.py`, `login.py`,
`user_sessions.py`, `state.py`, `crypto.py`, `toolshim.py`).

## 1. Goal

Let OpenWebUI (or any MCP 2026-client) serve **multiple humans** from one
deployment, where each human:

- signs in through a login page with **their own DSM account** (OAuth 2.1,
  OpenWebUI `oauth_2.1` connection type),
- gets tool calls executed **as their own DSM session**, so DSM's per-account
  ACLs are the rights engine ("different access and rights" for free),
- is **attributed** in the audit trail, and
- never puts a password, OTP or device token into the model's chat context.

Single-user mode (stdio or unauthenticated HTTP, settings.json account) stays
the default and must behave **byte-identically** — the whole existing suite is
the regression gate.

## 2. Architecture — mapping from the zimbra sibling

| zimbra-mcp (mcp 1.x, FastMCP) | mcp-server-synology (mcp 2.x, low-level `Server`) | notes |
|---|---|---|
| `FastMCP(auth_server_provider=..., auth=AuthSettings(...))` | `Server.streamable_http_app(auth=..., token_verifier=..., auth_server_provider=..., custom_starlette_routes=...)` | verified in the installed SDK: same provider ABC, same middleware; `BearerAuthBackend` returns `None` (not 401) without a bearer header, so the login page stays public while `RequireAuthMiddleware` guards only `/mcp` |
| `mcp.custom_route("/login")` | Starlette `Route` objects in `custom_starlette_routes` | low-level server has no `custom_route` |
| `ProviderTokenVerifier` implicit in FastMCP | must be passed explicitly: `token_verifier=ProviderTokenVerifier(provider)` | verified: 2.x does not auto-build it |
| `get_access_token()` contextvar | identical (`mcp.server.auth.middleware.auth_context`) | verified: `asyncio.to_thread` copies the context, so subject resolution works inside the offloaded DSM calls |
| `PerUserClientProxy` wrapping one captured `client` | `SessionScope` per subject holding the per-`base_url` state | synology state is keyed by NAS, not a single client — see §4.4 |
| `ThreadedToolRegistrar` (FastMCP calls sync tools on the loop) | not needed | synology handlers are already `async` and offload via `asyncio.to_thread` |
| `ZimbraClient.authenticate(totp)` | `SynologyAuth.login_with_session(..., otp_code, device_id)` | already implements the 2FA bootstrap (v6-first + `enable_device_token`), cached-credential `relogin()`, redirect refusal, POST-body creds, `scrub_secrets` |

Verified SDK facts this plan relies on (mcp 2.2+, inspected in a scratch venv):

- `OAuthAuthorizationServerProvider` ABC is the same shape as 1.x:
  `get_client`, `register_client`, `authorize`, `load/exchange_authorization_code`,
  `load/exchange_refresh_token`, `load_access_token`, `revoke_token`.
- `AuthSettings` fields: `issuer_url`, `service_documentation_url`,
  `client_registration_options`, `revocation_options`, `required_scopes`,
  `identity_assertion_enabled`, `resource_server_url`, `validate_token_resource`.
- `create_auth_routes` / `create_protected_resource_routes` are wired by
  `streamable_http_app` when `auth` + `auth_server_provider` are given.

## 3. Design decisions

**D1 — Mode switch.** `MCP_MULTI_USER=true` (env) or
`server.multi_user.enabled` in settings.json. When on:

- HTTP transport required (`MCP_HTTP=true`); stdio + multi-user aborts at startup.
- Xiaozhi bridge refused (no request context → no subject).
- settings.json supplies the **NAS fleet** (names, hosts/urls, `verify_ssl`,
  write paths) and global policies — **not** accounts. Per-NAS `password` /
  `password_env` / `otp_code` / `device_id` entries are ignored (documented,
  and the config loader must stop skipping password-less entries, see §5.1).
- `AUTO_LOGIN` is irrelevant; no shared session is ever opened.
- `synology_login` / `synology_logout` are withheld from the catalog (auth is
  the browser flow; a password in a tool argument is exactly what this removes).
  `synology_status` / `synology_list_nas` stay and report **the caller's**
  connection state.
- `MCP_PUBLIC_URL` required (https, except localhost — same validation as
  zimbra). DNS-rebinding allowlist defaults to the public URL's host/origin
  instead of loopback (env overrides still win).

**D2 — Subject.** OAuth `sub` = lowercased DSM account name. One identity per
human across the fleet; per-NAS login results and device tokens are stored
inside the subject's record. A human whose account exists on only some NASes
gets those; failed NASes are recorded and surfaced (tool error names the NAS
and says the account is not usable there). Limitation accepted: one account
set per subject (different usernames on different NASes → use two deployments
or the single-user instances; documented).

**D3 — Rights.** No per-subject tool policy is added. `MCP_TOOL_PROFILE`,
`MCP_DISABLED_TOOL_DOMAINS`, `MCP_FILESTATION_WRITE_PATHS` and the
confirmation/audit machinery stay **global**; what scopes a user's actions is
their DSM account's own permissions (DSM answers 105 otherwise). **Decided:**
the `users` domain is withheld automatically in multi-user mode (composed with
`MCP_DISABLED_TOOL_DOMAINS`; counted in the startup log under the multi-user
reason). `synology_create_user`/`synology_set_user` take passwords as tool
arguments — withholding the domain removes them from the catalog entirely, so
no password can travel through chat in multi-user.

**D4 — Targets.** In multi-user, tool `base_url` arguments that do not match a
configured NAS are refused (`unknown_nas`): the server holds no credentials for
arbitrary URLs. `nas_name` remains the way to target; the no-argument fallback
picks the subject's first *successfully connected* NAS.

**D5 — Persistence.** Mirror zimbra: SQLite (WAL) with every value Fernet-
encrypted at rest; refresh tokens stored by SHA-256 hash; key from
`MCP_STATE_KEY` or generated `key` file (0600) in the state dir. Default state
dir `$XDG_STATE_HOME/synology-mcp` (fallback `~/.local/state/synology-mcp`),
override `MCP_STATE_DIR`. Docker: mount it (new compose example, §8).
Passwords stored encrypted iff `MCP_STORE_PASSWORDS` (default **true**, same as
zimbra, opt-out documented); device tokens stored per NAS regardless (they are
the 2FA bypass the login page collects).

**D6 — Login validates against the whole fleet.** The `/login` form tries the
submitted account against every configured NAS (in worker threads), requires at
least one success, and stores per-NAS `did`s. DSM 403 → re-prompt for the OTP
field only (the existing v6-first bootstrap path in `SynologyAuth` applies).
This gives immediate, honest feedback and avoids first-tool-call surprises.

**D7 — Attribution and binding.** Audit records gain `subject` in multi-user.
Confirmation tokens become subject-bound (signature message gains the subject,
version bumps v2 → v3; tokens are process-local anyway, so the bump costs
nothing). `tool_intent` fail-closed records carry the subject too.

## 4. New modules

All new code lives in one subpackage, `src/multiuser/` (matches the repo's
domain-subpackage pattern — `auth/`, `utils/`, `tools/` — and keeps the flat
top-level namespace free of generic names). Discovered by
`[tool.setuptools.packages.find]`; no `py-modules` change needed.

### 4.1 `src/multiuser/crypto.py` (~60 lines, port of zimbra)

`StateEncryption` (Fernet wrapper, `__repr__` hides the key, clear ValueError
messages) + `load_or_create_encryption(state_dir, env_key)` generating a 0600
key file. Dependency: add `cryptography>=44` to `pyproject.toml`.

### 4.2 `src/multiuser/state.py` (~135 lines, port of zimbra)

`StateStore` over SQLite: `oauth_clients`, `refresh_tokens` (by hash),
`user_sessions` (subject → encrypted payload). Synology session payload shape:

```json
{"username": "alice", "password": null,
 "nass": {"nas1": {"device_id": "...", "last_error": null}}}
```

`password` is null when `MCP_STORE_PASSWORDS` is off. Same API surface as
zimbra's (`save_user_session`, `load_user_session`, `list_user_sessions`, …).

### 4.3 `src/multiuser/oauth_provider.py` (~220 lines, near-verbatim port)

`SynologyOAuthProvider(config, state, registry, access_token_ttl)` implementing
the 2.x ABC: transaction (tx + csrf, 600 s TTL), `complete_login` →
subject = `username.lower()`, code binding (PKCE fields carried through),
access/refresh issuance with RFC 8707 resource, sweep on access. Only the
`complete_login` signature changes (`username`/`password`/`device_ids` instead
of `email`/`token`).

### 4.4 `src/multiuser/user_sessions.py` (~180 lines)

- `current_subject()` — `get_access_token()` → `token.subject`, else
  `ReauthRequiredError` with the relogin message (port of zimbra).
- `ReauthRequiredError` — new error class; handlers translate it into the
  structured `{"success": false, "error": {"code": "reauth_required", ...}}`
  payload so clients see `isError` (mirror `ToolFailureError` usage).
- `UserSessionRegistry(config, state)`:
  - `save_login(subject, username, password|None, per_nas)` — persists + evicts
    the cached scope so the next call rebuilds it.
  - `credentials_for(subject)` → `(username, password|None, per_nas)`; raises
    `ReauthRequiredError` when nothing is stored.
  - `save_device_id(subject, nas_name, did)` / `record_nas_error(...)` —
    encrypted write-back (replaces the settings.json `save_device_id` path,
    which stays for single-user).
  - `shutdown()` — best-effort logout of every live scope's sessions.
  - `relogin_message(detail)` — same text pattern as zimbra: point at
    `{public_url}/relogin`, "never ask for the password or a 2FA code in chat".

### 4.5 `src/multiuser/login_routes.py` (~230 lines, port of zimbra `login.py`)

Starlette `Route`s (returned as a list for `custom_starlette_routes`):

- `GET/POST /login?tx=` — form: username, password, otp_code (shown after
  DSM 403). Validates the tx + csrf, authenticates against the fleet (D6),
  calls `provider.complete_login`, redirects with the code. `no-store`,
  HTML-escaped, single-use form tokens.
- `GET/POST /relogin` — same form without tx; updates the stored record for
  the posting subject… note: `/relogin` has no token context (browser), so it
  keys on the form's username field (zimbra does the same with email).
- `GET /health` — `{"status": "ok"}`.

Credentials travel browser → this server → DSM `auth.cgi` POST only. Never
logged, never echoed, never in a redirect URL.

### 4.6 `src/multiuser/sessions.py` (~120 lines) — the `SessionScope` seam

```python
class SessionScope:
    sessions: dict[str, str]            # base_url -> sid
    syno_tokens: dict[str, str]
    auth_instances: dict[str, SynologyAuth]
    service_instances: dict[str, dict]  # the 13 per-domain caches
    login_locks: dict[str, lock]
    def service_instance_dicts(self) -> tuple[dict, ...]
```

`SynologyMCPServer` gains:

- `self._global_scope = SessionScope()` (single-user; today's dicts move here),
- `self._scopes: dict[subject, SessionScope]` + lock (multi-user),
- `@property scope` — returns the global scope when
  `not config.multi_user`; otherwise resolves `current_subject()` and builds
  the scope on first use from `UserSessionRegistry` (credentials →
  `SynologyAuth` per configured NAS, lazy login on first tool call per NAS,
  reusing `_login_nas`'s machinery per scope).

All existing reads/writes of `self.sessions`, `self.syno_tokens`,
`self.auth_instances`, `self._login_locks`, `self._service_instance_dicts()`
become `self.scope.*` (~40 mechanical sites in `mcp_server.py`; domain modules
are untouched — they receive explicit instances). `cleanup_sessions()` iterates
every scope. `_handle_login`/`_handle_logout` are single-user only (withheld
tools, D1) so they keep using the scope like everything else.

## 5. Modified modules

### 5.1 `src/config.py`

New fields + env/settings.json parsing (`server.multi_user.*`): `multi_user`,
`public_url`, `state_dir`, `store_passwords`, `access_token_ttl`. Validation in
`__post_init__`-equivalent: public_url required + https-unless-localhost,
port range, multi_user ⇒ http_enabled. **Fleet loading change:** when
`multi_user`, NAS entries load without requiring `password`/`password_env`
(keep every other field; skip malformed entries as today). `validate_config()`:
multi_user requires ≥1 NAS entry instead of credentials.

### 5.2 `src/mcp_server.py`

- `__init__`: build scopes/registry per mode; withhold `LOGIN_TOOL`/
  `LOGOUT_TOOL` from the catalog in multi-user, and compose the `users` domain
  into the withheld set (D3); both counted in the existing "withheld" startup
  log line under a `multi_user` reason.
- `_get_base_url` / `_login_nas`: multi-user path resolves credentials from the
  scope's registry record; refuses unconfigured `base_url` (D4); records
  per-NAS failures; stores refreshed `did`s back through the registry.
- `_auto_login_if_configured`: skipped in multi-user.
- `_dispatch_tool` / `_record_audit`: pass `subject` to audit + confirmation.
- `_confirm_destructive`: subject-bound tokens.
- `run_http`: when multi_user — build provider/registry/state, derive
  transport-security defaults from `public_url`, call
  `streamable_http_app(auth=AuthSettings(...), token_verifier=ProviderTokenVerifier(provider), auth_server_provider=provider, custom_starlette_routes=login_routes(...))`;
  log the public URL and issuer at startup. Shutdown: `registry.shutdown()`,
  `state.close()`.
- `main()`/`cli()`: refuse `MCP_MULTI_USER` with Xiaozhi or stdio.

### 5.3 `src/audit.py`

`record(..., subject: str | None = None)` → `"subject"` key when set. Redaction
unchanged (a username is not a secret; it is the point of the field).

### 5.4 `src/confirm.py`

`VERSION = "v3"`; `_signature` message gains the subject line;
`issue/verify/consume` take `subject: str`. Single-user passes `""`.

### 5.5 `src/tools/session.py`

No schema changes; the withholding happens at registration (D1). Descriptions
of `synology_status`/`synology_list_nas` gain one sentence for multi-user
("shows your account's connections").

### 5.6 `pyproject.toml`

Add `cryptography>=44`. (Docker picks it up via `pip install .`.)

## 6. Security invariants (acceptance criteria)

1. A tool call in multi-user executes **only** against the caller's own DSM
   session; there is no shared fallback, and a missing/invalid subject fails
   closed with `reauth_required`.
2. No password, OTP, SID, synotoken or `did` appears in tool results, audit
   args, chat, or new log lines. (Existing single-user surfaces unchanged.)
3. Credentials at rest: Fernet-encrypted SQLite; key 0600 or env; password
   storage opt-out honored (null in the store, not just unused).
4. Confirmation state and audit intent are bound to the subject; one user
   cannot consume another's `requestState` or ride another's intent record.
5. Login/relogin pages: `no-store`, escaped output, single-use form tokens,
   tx+csrf on `/login`, credentials never in URLs or logs, DSM redirects
   refused (existing guard reused).
6. Multi-user refuses to start with: stdio, Xiaozhi enabled, missing/invalid
   `MCP_PUBLIC_URL`, or an empty NAS fleet.
7. Single-user mode is untouched: full existing suite green without edits
   (baseline 946 passed), and `MCP_MULTI_USER` unset changes no behavior.
8. OAuth hygiene: DCR enabled for OpenWebUI, PKCE carried through, RFC 8707
   resource validated (`validate_token_resource=True`), access tokens
   short-lived, refresh tokens stored hashed and rotated on use.

## 7. Configuration reference (new)

| Env | settings.json (`server.multi_user.`) | Default | Meaning |
|---|---|---|---|
| `MCP_MULTI_USER` | `enabled` | `false` | enable multi-user HTTP mode |
| `MCP_PUBLIC_URL` | `public_url` | — | required; issuer + login/relogin base |
| `MCP_STATE_DIR` | `state_dir` | `$XDG_STATE_HOME/synology-mcp` | SQLite + key location |
| `MCP_STATE_KEY` | — | generated 0600 file | Fernet key (env only, like zimbra). `SYNOLOGY_STATE_KEY` is a deprecated alias (§14.3) |
| `MCP_STORE_PASSWORDS` | `store_passwords` | **`false`** (amended, §14.1) | encrypt+store passwords for silent reauth |
| `MCP_ACCESS_TOKEN_TTL` | `access_token_ttl` | `3600` | access token lifetime (s) |
| `MCP_REFRESH_TOKEN_TTL` | `refresh_token_ttl` | `2592000` (30 d) | refresh token lifetime (s); §14.2 |

`env.example` + README ("Multi-user mode (OpenWebUI)") + CHANGELOG entry ship
with the last phase. New compose example `docker-compose.multiuser.yml`:
loopback publish, state volume, `MCP_MULTI_USER=true`, reverse-proxy auth note
(the endpoint itself is now OAuth-protected, unlike today's HTTP mode).

## 8. OpenWebUI connection

Admin → External Tools → add MCP server: URL `https://synology-mcp.example.com/mcp`,
auth type **OAuth 2.1** (OpenWebUI performs DCR + PKCE + resource indicator),
`access_grants` per group as today. Each chat request then carries that user's
own access token; the server executes as their DSM account. `ENABLE_FORWARD_USER_INFO_HEADERS`
stays **off** (the server neither needs nor reads it).

## 9. Test plan (no network; fakes per `tests/fakes.py`)

New: `test_crypto.py`, `test_state.py`, `test_oauth_provider.py`,
`test_login_routes.py`, `test_user_sessions.py`, `test_multi_user_scope.py`
(two subjects never see each other's sessions; scope rebuild after restart
from the store), `test_audit_subject.py`, `test_confirm_subject.py` (v3 +
cross-subject rejection), `test_multi_user_config.py` (validation matrix).
Regression: the existing 946-test suite unmodified. Marker style follows
`pytest.ini`; confirmation-gate tests use the existing `@pytest.mark.confirmation`.

## 10. Phases (each ends green + committed separately)

1. `crypto.py` + `state.py` + tests (pure additions, no wiring).
2. `user_sessions.py` + `oauth_provider.py` + tests.
3. `login_routes.py` + tests (Starlette test client, fake DSM).
4. `sessions.py` + `mcp_server.py` scope refactor — **riskiest phase**;
   single-user only, no multi-user yet; whole suite must stay green.
5. Multi-user wiring: config, `run_http` auth, catalog withholding, audit
   subject, confirm v3, D4 target rules + tests.
6. Docs, compose example, `env.example`, CHANGELOG, full-suite run.

Estimate: ~1,800–2,400 lines including tests (comparable to the sibling's
2,186), 6 commits, conventional-commit style per this repo's history.

## 11. Non-goals / limitations (document in README)

- No per-user tool policy beyond DSM account rights (D3).
- One account set per subject (D2 limitation).
- The `users` domain is withheld automatically in multi-user (D3), so
  `synology_create_user`/`synology_set_user` — and user listing — do not exist
  there; single-user deployments keep them.
- DSM SSO/Kerberos/LDAP-backed accounts work as long as `auth.cgi` password
  login is enabled for them; domain-only accounts without a local password
  cannot use the login page.
- Xiaozhi bridge remains single-user.

## 12. Decisions (confirmed 2026-12-11)

1. `MCP_STORE_PASSWORDS` defaults to **true** (zimbra parity); opt-out documented.
2. Login validates against the **whole fleet** at sign-in (D6).
3. The `users` domain is **hard-refused in multi-user** (withheld automatically, D3).
4. Subject = **lowercased DSM username**, one account set per subject (D2).

## 13. Caller pinning — implemented 2026-12-11 (requested mid-phase-1, mode-independent)

The operator's callers (reverse proxy / Open Web UI backend) have fixed URLs and
IPs, so the endpoint can be pinned by source address. Shipped as
`MCP_HTTP_ALLOWED_CLIENT_IPS` (IPs or CIDRs, comma-separated; empty = today's
open behaviour; malformed entries abort startup):

- `src/caller_filter.py` — pure-ASGI `CallerFilter` wrapping the app returned
  by `streamable_http_app`, so `/mcp`, the OAuth routes and the login pages are
  all covered. `X-Forwarded-For` (first token) is trusted only from
  loopback/private peers — a direct public client cannot spoof into the list;
  non-IP peers fail closed. Browser-facing routes (`/login`, `/relogin`,
  `/authorize`, `/health`) are exempt: users' browsers are not the fixed
  caller, and those routes carry no authority without a server-issued
  transaction. Refusals are `403 client_ip_not_allowed`, logged with the peer.
- `src/config.py` — `http_allowed_client_ips`, validated at load via
  `parse_allowed_networks` (fail closed, same philosophy as the write roots).
- `src/mcp_server.py` — `run_http` wraps the app when the list is non-empty
  and logs the active list + exemptions.
- Docs: README Security section, `env.example`, `docker-compose.http.yml`,
  this changelog entry. Tests: `tests/test_caller_filter.py` (raw-ASGI scopes:
  exact/CIDR/IPv6, XFF trust + spoof rejection, first-token semantics,
  malformed/non-IP fail-closed, exemptions, lifespan passthrough) and
  `TestClientIpAllowList` in `tests/test_config.py`. Suite: 1005 passed.

Interaction with the multi-user phases: the filter is orthogonal to OAuth — it
gates by network address, OAuth gates by identity. Phase 3's login routes must
keep their exempt paths stable (they are the `EXEMPT_PATHS` set), and the
`/token` + `/register` routes the SDK creates for the provider are filtered
automatically. `MCP_HTTP_ALLOWED_ORIGINS`/`_HOSTS` (DNS-rebinding protection,
`/mcp` only) remain the URL-based half; the IP list is the address-based half.

## 14. Amendments (security review, 2026-12-13)

The implementation deviates from the plan text above where `SECURITY_REVIEW.md`
required it. These amendments are normative; the sections they touch are marked.

1. **`store_passwords` defaults to `false`** (amends D5 and §12 decision 1). The
   generated Fernet key lives beside the ciphertext, so encrypting user passwords
   under it protects against disk leaks but not against readers of the state
   directory. With the default, a stored record carries `password: null` and a
   restarted server asks the user to sign in again (`/relogin` or a fresh OAuth
   login). Opting in (`MCP_STORE_PASSWORDS=true`) without `MCP_STATE_KEY` logs a
   loud startup warning. Consequence documented in the README: silent re-login
   after a restart requires the opt-in **and** an external key.
2. **Refresh tokens expire** (`MCP_REFRESH_TOKEN_TTL`, default 30 days) and a
   refresh request may not change the scopes of the original authorization
   (`invalid_scope` otherwise). The plan stored them with `expires_at: None` —
   forever.
3. **`MCP_STATE_KEY` is the canonical env name** (§7 already documented it; the
   phase-1 port used the zimbra name). `SYNOLOGY_STATE_KEY` keeps working as a
   deprecated alias with a startup warning.
4. **At-rest file hardening**: the state directory is forced `0700`, the key file
   is created `0600` via `O_EXCL` (no write-then-chmod window), and the SQLite
   database plus its WAL sidecars are chmod `0600` on every open.
5. **`/relogin` verifies credentials before writing** (upgrades §4.5's
   "keys on the form's username field, zimbra does the same with email"). The
   browser has no token context, so the subject is still the form username — but
   the stored record is rewritten only after a successful fleet login with the
   submitted password, a wrong guess writes nothing, the error text is uniform
   (not a username-enumeration oracle), and a double-submit CSRF cookie
   (SameSite=Strict, HttpOnly) guards the form since there is no tx here.
   Device tokens merge: a NAS that failed transiently keeps its known-good `did`.
6. **Fleet-login validation sessions are logged out** best-effort after
   `complete_login` (D6's throwaway SIDs would otherwise dangle on the NAS until
   expiry). Failures are swallowed; the record stores device tokens, not SIDs.
7. **`_AUTH_REGISTRY` made subject-safe** (the plan's phase 4 did not address
   it): the module-global registry is keyed by `base_url` alone, so per-user
   `SynologyAuth` instances for the same NAS would collide and a relogin
   recovery could use another user's cached credentials. A resolver installed by
   the multi-user wiring resolves the CURRENT request's subject and returns only
   that subject's scope instance; the global registry is never consulted while
   it is installed, and `None` fails closed. Single-user is untouched.
8. **Phase 4 landed as property indirection, not a rewrite of ~40 sites**: the
   per-NAS attributes on `SynologyMCPServer` are views onto the *active* scope
   (`CURRENT_SCOPE` contextvar during multi-user dispatch, the one global scope
   otherwise). This keeps the entire pre-existing suite passing **unmodified** —
   the plan's own regression gate (§10 phase 4) — including the three test sites
   that rebind `srv.sessions`.
9. **XFF trust narrowed** (extends §13): `X-Forwarded-For` is believed only from
   loopback or addresses in the new `MCP_HTTP_TRUSTED_PROXIES`, not from every
   private peer — the private ranges cover the whole LAN/VPN and every container
   on a shared Docker network, each able to spoof its way into
   `MCP_HTTP_ALLOWED_CLIENT_IPS`. Proxies should overwrite the header.
10. **The OAuth provider explicitly subclasses the SDK's provider protocol**,
    and the phase-5 `AuthSettings` sets `validate_token_resource=True` (plan §6
    invariant 8), enables DCR and revocation, and derives its DNS-rebinding
    defaults from `MCP_PUBLIC_URL`.
11. **Confirmation state is v3**: the signed message gains the subject line
    (§4.6/D7 anticipated subject binding; the version bump and the
    `subject=""` single-user path are the implementation). Audit records carry
    `subject` only when set, keeping single-user lines byte-identical.
12. **Shared prerequisites landed first** (SECURITY_REVIEW §8 items 4–5):
    `scrub_secrets` at the File Station / Download Station boundaries and the two
    generic error sinks (S-03), and the loud-failure guard for `MCP_MULTI_USER`
    (S-01: the mode refuses stdio, Xiaozhi, and any misconfiguration instead of
    being silently ignored).
13. **Deployables**: `docker-compose.multiuser.yml` (loopback publish, named
    state volume, `no-new-privileges` + `cap_drop: ALL`); the Dockerfile
    pre-creates the state directory with container ownership so the named volume
    initialises writable by the unprivileged user.
14. **A successful `/login`/`/relogin` warms the caller's scope** (found by live
    testing, not by the plan or the review): with `store_passwords=False` the
    record carries no password, `_build_scope_for` refuses to build without one,
    and the login routes logged the validation sessions out — so the first tool
    call looped forever on `reauth_required`. The validated sessions now become
    the caller's live scope (`UserSessionRegistry.cache_warm_scope`), carrying
    their auth instances (in-memory credentials for silent refresh) and the
    merged device tokens; a second sign-in logs the evicted scope's sessions
    out. `reauth_required` refusals are now audited under the subject and
    rendered as structured tool errors.
15. **Review follow-ups (both adversarial reviewers agreed on the core):**
    - The evicted-scope logout happens at the **route level**: the routes
      capture the cached scope *before* `complete_login`/`save_login` pops it
      (the pop itself never logs out, and `cache_warm_scope` can never see the
      previous one in the real flow), then log it out — off the event loop —
      after the warm scope is installed. Public wrapper:
      `UserSessionRegistry.logout_scope`.
    - Fleet login **presents the record's stored trusted-device tokens** so 2FA
      accounts skip the OTP re-prompt at sign-in — but never alongside a
      user-entered code, because `login_with_session` sends `device_id`
      INSTEAD of `otp_code` (a stale token plus a fresh code would loop on 403).
    - A fresh `/login` **merges** the fleet results like `/relogin` does: a
      transient NAS outage no longer destroys stored `did`s.
    - `reauth_required` refusals raised **deep inside a handler** (the 403
      branch of `_login_scope_nas`) are audited with that label, not `"error"`;
      the scope-build refusal records the tool's **argument-escalated** risk
      (`copy_file` + `overwrite=true` → destructive) or `unknown_tool` when the
      name is not registered.
    - Warm-scope build failures degrade to "sign in again on the first tool
      call" (logged) instead of a 500 after the OAuth transaction is burned.
    - `SynologyAuth.remember_device_id()` replaces the private-attribute
      reach-in for carrying a stored `did` into the warm auth's cache.
