# Security Review — mcp-server-synology

> **Status update (2026-12-13):** Option B of this review's verdict has been
> implemented on the `multi-user` branch (commits `efe9a36`…): MULTI_USER_PLAN
> phases 3–6 are wired and functional, with the §8 gating fixes landed
> (S-03 scrubbing, S-04 trusted proxies, S-09 state layer + registry resolver,
> S-17 docs). The findings below are kept as the point-in-time record; the
> amendments are normative in `MULTI_USER_PLAN.md` §14. S-02's conditions
> (proxy auth / internal-only URL for `syno-mcp.example.com`) and the OWUI
> elicitation check remain operator-side deployment requirements.

**Date:** 2026-12-13
**Repository state:** commit `248649e` (main), package version 1.10.0, MCP SDK 2.3.0 (installed in `.venv`)
**Scope:** privacy, security, and cautions for deploying the server for **multiple users**
**Planned topology (operator-supplied, corrected 2026-12-13):**

- Synology MCP server at `https://syno-mcp.example.com` (Streamable HTTP), **LAN/VPN only**
- Sibling Zimbra MCP server at `https://zimbra-mcp.example.com` (same pattern, separate repo)
- Open Web UI at `https://owui.example.com` connecting as the MCP client, **same machine / Docker network**
- The Synology **NAS (DSM interface)** lives at `https://nas.example.com` — it is the *fleet* target the MCP server talks to, a different hostname from the MCP endpoint. (Earlier revisions of this document conflated the two; every MCP-endpoint reference has been corrected to `syno-mcp.example.com`.)
- Requirement: **multiple humans, each acting with their own Synology DSM account** (per-user rights + attribution)
- Current work runs on a **local development stack** (localhost: Open Web UI `:8080`, zimbra-mcp `:8000`, synology-mcp `:8766`); the production URLs above are the deployment targets, not in use yet.

## Methodology

Three independent security reviews were conducted and then **confronted against each other and against the code**:

1. **Reviewer A** — Qwen4-35B-A3B (findings `Q4-01…Q4-20` + deployment assessment)
2. **Reviewer B** — Qwen3.8-Flash-Next (findings `F-01…F-19`)
3. **Reviewer C** — lead auditor baseline (this document's author)

Every load-bearing claim in all three reviews was re-verified against the source files and the installed MCP SDK before being merged. Findings below carry the merged ID (`S-xx`), the two reviewers' IDs, a severity adjudicated for the *planned topology* (not the generic case), and a Confirmed/Suspected status. Where the reviewers disagreed, §4 records the disagreement and the adjudication. No file in the repository was modified by any reviewer.

---

## 1. Executive verdict

**Can this tool be deployed securely for multiple users?**

> **Not as a single shared instance — no. Not today, under any configuration.**
> **Yes, by one of two paths: (A) one isolated instance per human (workable now, after the fixes in §7), or (B) completing the multi-user plan phases 3–6 with the gating fixes in §8 (the designed end state).**

The decisive facts, all confirmed in code:

1. **Multi-user mode does not exist in the shipped runtime.** `src/multiuser/` (OAuth provider, encrypted state store, session registry) is phases 1–2 of `MULTI_USER_PLAN.md` — committed, tested, and **never wired in**. No `MCP_MULTI_USER` flag is parsed anywhere, `run_http` passes no `auth`/`token_verifier` to the SDK (`src/mcp_server.py:2568-2572`), there are no login routes, no per-subject session scopes, and no `subject` field in audit records. Every Open Web UI user would execute tools as the **single shared DSM account** from `settings.json`, with **no per-user rights and no attribution** — in the MCP audit trail *and* in DSM's own logs.
2. **The HTTP endpoint has zero application-level authentication** (README states this plainly, `README.md:306`; SDK verified: auth middleware exists only when `auth`/`token_verifier` are passed, `mcp/server/lowlevel/server.py:782-832`). Anyone who can reach `https://syno-mcp.example.com/mcp` — i.e. every LAN/VPN user — gets every tool as the shared account **without ever logging into Open Web UI**. Open Web UI's login and per-connection access grants gate the *UI path*, not the URL.
3. **The planned compensating control (IP allow-list) is bypassable** by exactly that population: `CallerFilter` trusts `X-Forwarded-For` from *any* loopback/private peer (`src/caller_filter.py:102-104`), and the README's own nginx example *appends* rather than overwrites the header (`README.md:285`), so a spoofed first token survives (`S-04`).
4. **A zero-confirmation privilege-escalation chain exists in the default tool profile:** `synology_create_user` and `synology_add_user_to_group` are both classified ADDITIVE (`src/tools/users.py`), so neither triggers the MRTR confirmation round-trip — an agent (directly, or driven by prompt-injected NAS content) can silently create a DSM account and add it to `administrators` (`S-05`).
5. **Live session IDs leak into chat transcripts** through unscrubbed exception paths in the File Station and Download Station domains (`S-03`). Open Web UI persists chat history server-side; with a shared account, one leak compromises the account for everyone.

The codebase's *defences* are, by and large, genuinely good (§9) — fail-closed audit, HMAC-bound confirmations, path admission, permission-checked config, honest README text. The problem is not sloppy engineering; it is that **the multi-human security model is the one thing that was designed but not built**, and the shipped single-user design (one shared DSM identity, no endpoint auth) cannot be extended to multiple humans by configuration alone.

---

## 2. Architecture summary (verified)

- **Identity & sessions.** `SynologyConfig` (`src/config.py`) loads DSM account(s) from `~/.config/synology-mcp/settings.json`; the loader refuses insecure files (POSIX owner-only check `config.py:148-191`; exhaustive Windows DACL audit that fails closed `config.py:193-402`). `SynologyAuth` (`src/auth/synology_auth.py`) POSTs credentials in a form body (never URL query), refuses 3xx redirects so a 307/308 cannot replay the password to another host (`:33-67`), and caches `(username, password)` in process memory for silent re-login on DSM 106/107/119 (`:95`). Instances register in a process-global `_AUTH_REGISTRY` keyed by `base_url` (`:23`). TLS verification to the NAS defaults to **off** (`config.py:50`).
- **Tool dispatch.** A declarative catalog (`src/tools/*.py`; every tool carries MCP safety annotations) is filtered at registration by `MCP_TOOL_PROFILE` / `MCP_DISABLED_TOOL_DOMAINS`. `_dispatch_tool` (`mcp_server.py:929-1035`) derives a risk tier (`tool_policy.py`, including `overwrite:true` and `password` escalations); DESTRUCTIVE calls must complete the MCP 2026-07-28 confirmation round-trip (HMAC-signed, single-use, argument-bound, process-derived key — `confirm.py`) **and** have a flushed `tool_intent` audit record written first, fail-closed (`audit.py:256-279`). File Station writes pass a canonical/protected-path/allow-list admission seam (`paths.py`); deletes prefer a trash folder (`trash.py`). NAS-sourced result text is fenced as untrusted data with a random per-call fence id (`tool_safety.py:29-58`).
- **Transports.** stdio (default) and Streamable HTTP (`run_http`, `mcp_server.py:2519-2616`). HTTP adds the SDK's DNS-rebinding Host/Origin guard (always constructed with loopback defaults, `:2557-2566`) and, if configured, the `CallerFilter` IP allow-list. **No authentication of any kind.** A Xiaozhi WebSocket bridge (`multiclient_bridge.py`) multiplexes a third-party cloud client onto the same shared session (disabled in the planned topology).
- **No local code-execution surface.** Grep-verified: no `subprocess`, `os.system`, `eval`, `exec`, `pickle`, or `yaml.load` anywhere in `src/` or `main.py`. All NAS interaction is HTTPS/HTTP API calls via `requests`.

---

## 3. Consolidated findings

Severity is adjudicated for the planned topology (LAN/VPN-only, same-host Open Web UI, multiple humans). "C" = Confirmed in code by re-verification; "S" = Suspected/plausible but unverified.

| ID | Sev | C/S | Title | Reviewer refs |
|----|-----|-----|-------|---------------|
| S-01 | **Critical (blocker)** | C | Multi-user mode not wired; shared single DSM account; no per-user rights or attribution | Q4-01 / F-01 |
| S-02 | **Critical as planned** (Medium–Low if §6 conditions met) | C | Unauthenticated `/mcp`; every LAN/VPN user becomes the shared NAS account | Q4-02 / F-02 |
| S-03 | **High** | C | Live SIDs leak into transcripts + audit free-text via unscrubbed exceptions | Q4-03 / F-04 |
| S-04 | **High** | C | IP allow-list bypassable: XFF trusted from any private peer; proxy append-default passes spoofed first token | Q4-08 / F-06 |
| S-05 | **High** | C | Zero-confirmation privilege escalation: `create_user` + `add_user_to_group` (ADDITIVE); cross-user escalation via shared session + injectable NAS content | Q4-04 / F-11+F-19 |
| S-06 | **High** | C | `VERIFY_SSL=false` default → MITM on the NAS leg captures password/`did` | Q4-06 / F-03 |
| S-07 | **Medium-High** | C | Credentials & long-lived `did` tokens transit chat transcripts (persisted in Open Web UI DB) | Q4-10 / F-05 |
| S-08 | Medium | C | Audit trail: no subject attribution, not tamper-evident, bounded retention | Q4-09 / F-07 |
| S-09 | Medium (latent, pre-launch) | C | Multi-user state-layer defects: refresh tokens never expire, no 0600 on SQLite, `SYNOLOGY_STATE_KEY` vs planned `MCP_STATE_KEY`, `store_passwords=true` default with key beside ciphertext, arbitrary scopes accepted on refresh | Q4-11 / F-10+F-15 |
| S-10 | Medium | C | `ds_create_task` SSRF filter is a bypassable string-prefix check; NAS-side fetch; ADDITIVE (no confirmation) | F-09 |
| S-11 | Medium | C | Full admin tool surface gated only by global profile + client-advisory confirm; Open Web UI elicitation support unverified → destructive calls may fail closed | F-11 / F-16 (ops) |
| S-12 | Low | C | Compose template puts credentials in `docker-compose.http.yml` environment → visible via `docker inspect` | F-14 |
| S-13 | Low | C | Reads unconfined by the write allow-list; no read-path canonicalization; `get_file_content` streams up to 8 MiB of any readable file into model context | F-12 |
| S-14 | Low | C | Unpinned dependencies; unused `pycryptodome`; no hash-pinned/locked Docker build | F-13 |
| S-15 | Low | C | `synology_status` / `synology_list_nas` disclose admin username, NAS URLs, SID prefixes | F-17 |
| S-16 | Low | C | `MCP_AUDIT=false` / `MCP_CONFIRM=off` silently disarm the fail-closed controls | F-16 |
| S-17 | Low | C | README claims "RSA encrypted password transmission" — **no RSA code exists anywhere in the repo** | baseline only |
| S-18 | Low (privacy) | C | Soft-delete trash retains "deleted" data on the NAS indefinitely; no purge path or retention schedule | baseline only |
| S-19 | Info (this topology) | C | Xiaozhi bridge routes every tool call through third-party relay `api.xiaozhi.me`; N/A while `ENABLE_XIAOZHI=false` | F-08 |

### S-01 — Critical (blocker) · Confirmed · Per-user DSM accounts are unachievable with shipped code

**Evidence.** `MULTI_USER_PLAN.md:3` ("Status: proposed, not started"); git log shows only phase 1–2 commits (`41d0949`, `248649e`); `grep -r "multi_user\|MultiUser" src/` matches only docstrings inside `src/multiuser/` and nothing in `config.py`/`mcp_server.py`; `mcp_server.py:2568-2572` passes no auth to `streamable_http_app`; `audit.py:180-191` record fields contain no `subject`; all DSM sessions live in one dict keyed by `base_url` (`mcp_server.py:165`). The OAuth provider in `src/multiuser/` is imported only by tests.

**Impact (planned topology).** Every Open Web UI human executes as the one `settings.json` account: identical DSM rights for all, no MCP-side attribution, DSM's own logs show one account. User A's agent can read user B's files (reads are unconfined, S-13) and, via S-05, escalate. This is simultaneously a functional blocker on the stated requirement and the root cause that amplifies S-02/S-03/S-05/S-07.

**Remediation.** Option A or B (§6/§7). Additionally, add a **loud-failure guard**: if `MCP_MULTI_USER` is ever set but the wiring is absent, abort startup — today the flag would be silently ignored, the dangerous failure mode.

### S-02 — Critical as planned · Confirmed · Unauthenticated endpoint reachable by every LAN/VPN user

**Evidence.** No auth wiring (see S-01); README:306 admits it; SDK verified (`lowlevel/server.py:782-832` builds auth middleware only with `auth`/`token_verifier`). `docker-compose.http.yml` publishes `127.0.0.1:8765` and comments "Keep that reverse proxy adding authentication" — the control lives entirely outside this codebase.

**Impact.** If `syno-mcp.example.com` is fronted by a reverse proxy without proxy-level auth (nothing in the plan states otherwise), **every device on the LAN/VPN can call every tool as the shared NAS account without touching Open Web UI**: read/write/delete files, create users, deploy Docker projects, rewrite reverse-proxy config. Open Web UI's `access_grants` are irrelevant to this path.

**Adjudication note.** Reviewer A rated this Medium-conditional; Reviewer B rated it Critical. Adjudicated **Critical for the planned topology** because (a) the hostname is by definition reachable by all VPN users, and (b) the planned in-server compensating control (IP allow-list) is bypassable (S-04). It reduces to Medium/Low only when §6's conditions hold (proxy auth, or `/mcp` never fronted by a human-reachable hostname).

**Remediation.** Best: make Open Web UI reach the server **only** on an unpublished internal URL (loopback/Docker DNS), never proxied under `syno-mcp.example.com` for humans; "who may use it" is then decided solely by OWUI access grants + network isolation. If the hostname must front `/mcp`: enforce real authentication at the proxy (mTLS / OAuth2-proxy / DSM access profile) **and** have the proxy overwrite `X-Forwarded-For`. A minimal server-side fix worth requesting upstream: a static per-instance bearer token compared with `hmac.compare_digest`.

### S-03 — High · Confirmed · Live SIDs leak into transcripts and audit free-text

**Evidence (re-verified line by line).**

- `SynologyFileStation._send` (`src/filestation/synology_filestation.py:125-153`) has **no exception handling**: `requests` exceptions propagate verbatim. GET calls carry `_sid=<live session>` in the query string, and urllib3 exception messages embed the full URL ("Max retries exceeded with url: /webapi/entry.cgi?...&_sid=...").
- `src/downloadstation/synology_downloadstation.py:124-125`: `except requests.exceptions.RequestException as e: raise Exception(f"Network error: {e}")` — same unscrubbed propagation.
- Two unscrubbed sinks render them onward: `mcp_server.py:276-280` (`f"Error executing {params.name}: {e!s}"` → tool result → chat transcript) and `mcp_server.py:1022-1028` (`error=f"{type(exc).__name__}: {exc}"` → `audit.jsonl`; `redact()` masks **dict keys only**, not free text inside an error string).
- Contrast: the shared client `utils/synology_api.py:25-37` scrubs exactly these patterns (`scrub_secrets`), and `SynologyAuth` scrubs its logout errors. File Station and Download Station are the two domains with their own request stacks that bypass the scrubber.

**Impact.** A routine NAS outage or timeout puts a live ~1-hour admin SID into the MCP result and the audit trail. In this topology, Open Web UI persists chat history server-side (visible to chat sharers and admins), and the same LAN/VPN population that can read the chats can also reach `/mcp` and replay the SID. With a shared account, one leak compromises **everyone**.

**Remediation.** Apply `scrub_secrets` at the two module boundaries (catch `requests.RequestException` in `_send` and re-raise scrubbed; scrub in downloadstation's handler), and scrub the `error` string at `mcp_server.py:278` and `:1025`. Fix **before** any networked multi-human use, under either option.

### S-04 — High · Confirmed · IP allow-list is spoofable by the exact threat population

**Evidence.** `src/caller_filter.py:102-104`: `_trusted_peer` returns true for any `is_loopback or is_private` peer — which covers RFC1918, CGNAT, Docker networks, i.e. every LAN address, every VPN-assigned address, every co-tenant container. `:159-163` then trusts the **first** `X-Forwarded-For` token from such a peer. The README's own nginx example (`README.md:285`) uses `proxy_add_x_forwarded_for`, which **appends** the real client to any client-supplied header — the spoofed first token survives, the proxy peer is loopback (trusted), and `MCP_HTTP_ALLOWED_CLIENT_IPS` is satisfied by `X-Forwarded-For: 127.0.0.1` from any LAN/VPN client. Exempt routes (`/login`, `/relogin`, `/authorize`, `/health`, `caller_filter.py:61`) are harmless today only because those routes do not exist yet.

**Adjudication note.** Reviewer A downgraded this to Low assuming a first-party-only Docker network; Reviewer B kept High. Adjudicated **High**: while `syno-mcp.example.com` is fronted by a proxy, LAN/VPN clients *are* in the trusted-peer class via the proxy, and the default nginx header semantics pass the spoof through. The control is cosmetic unless the proxy unconditionally overwrites XFF.

**Remediation.** Trust XFF only from an explicitly configured proxy address/CIDR (uvicorn's `forwarded_allow_ips` model), never the whole private space; require the reverse proxy to overwrite `X-Forwarded-For` (`proxy_set_header X-Forwarded-For $remote_addr`); treat network isolation (unpublished ports, dedicated Docker network with first-party containers only) as the real boundary.

### S-05 — High · Confirmed · Zero-confirmation privilege escalation + cross-user escalation via shared session

**Evidence.** Annotation audit of the catalog (verified programmatically):

- `synology_create_user` — **ADDITIVE** (`src/tools/users.py:52-82`): creates a DSM account, password as a tool argument.
- `synology_add_user_to_group` — **ADDITIVE** (`users.py:177-201`): adds any user to any group.
- `synology_reverse_proxy_create` — **ADDITIVE** (`reverse_proxy.py`): rewrites the NAS's nginx config (redirect/exfil path).
- `ds_create_task` — ADDITIVE (see S-10); `synology_target_create`, `synology_lun_create`, `synology_create_share`, `synology_container_network_create`, `synology_container_image_pull` — ADDITIVE.

ADDITIVE tools do **not** trigger the MRTR confirmation gate (only DESTRUCTIVE does, `mcp_server.py:966`). In the default `full` profile, the chain *create_user → add_user_to_group(administrators)* executes with **no confirmation form shown to any human**.

**Impact (planned topology).** Combined with S-01/S-02: any Open Web UI user — or any prompt-injected NAS content riding into any user's chat (the `<untrusted-data>` fence in `tool_safety.py:22-43` is a *hint to the model*, not enforcement) — can silently escalate to NAS-admin-equivalent access on the shared session, with no attribution (S-08). Reviewer B isolated this composite as F-19 (cross-user escalation); merged here because it is the concrete attack that makes S-01 Critical rather than merely inconvenient.

**Remediation.** Withhold the `users` domain now (`MCP_DISABLED_TOOL_DOMAINS=users` — the multi-user plan already auto-withholds it, D3) unless the deployment genuinely needs user management; reclassify `add_user_to_group`/`create_user` as DESTRUCTIVE (or escalate group membership containing `administrators`); prefer a **dedicated non-admin DSM account** so DSM's own ACLs (error 105) stop the chain — noting that a crippled account also limits legitimate tools, so scope per need.

### S-06 — High · Confirmed · TLS verification to the NAS defaults to off

**Evidence.** `config.py:50` (`VERIFY_SSL` default `"false"`); `env.example` ships `VERIFY_SSL=false`; `mcp_server.py:141-157` suppresses `InsecureRequestWarning` process-wide when off. README:919-923 warns correctly, but the default is the unsafe one.

**Impact.** The `https://syno-mcp.example.com` front door does nothing for the MCP↔NAS leg. Any compromised LAN/VPN device can MITM that leg and capture the account password (login POST), SIDs, synotokens, and `did` device tokens — which are long-lived 2FA bypasses persisted to `settings.json` (`config.py:736-794`).

**Remediation.** `VERIFY_SSL=true` (or per-NAS `verify_ssl`) with the NAS certificate trusted (pin the CA / install DSM's cert), never the plaintext `http://` default form.

### S-07 — Medium-High · Confirmed · Credentials and device tokens transit chat transcripts

**Evidence.** `synology_login` takes `username`/`password`/`otp_code`/`device_id` as tool arguments (`src/tools/session.py:31-60`) — but is **not registered** when `AUTO_LOGIN=true` with stored credentials (`mcp_server.py:379-385`), so keep it that way. Still live: `ds_create_task` accepts `username`/`password` (`mcp_server.py:1698-1715`), `synology_create_user`/`synology_set_user` take passwords (`tools/users.py:67,100`), and the 2FA-bootstrap path prints the long-lived `did` into the result (`mcp_server.py:1289-1296`, plus a full-`did` warning log at `:480-483` for legacy .env). Open Web UI persists all of this in its database and backups.

**Mitigation already present.** Audit redaction masks these keys (`audit.py:46-51`); login results avoid echoing SID/synotoken (`mcp_server.py:1257-1297`). The residual is the *client-side* transcript (OWUI DB), which this server cannot control.

**Remediation.** Keep auto-login on (login tool unregistered); withhold `users` (S-05); avoid `ds_create_task` password arguments where DSM allows; accept that OWUI history is a secret store and protect it accordingly.

### S-08 — Medium · Confirmed · Audit trail: no attribution, no tamper evidence, bounded retention

**Evidence.** `audit.py:180-191`: records carry `ts/event/run/pid/tool/risk/target/args/outcome/duration_ms` — no `subject` (impossible while one shared account serves everyone, S-01). The file is append-only in spirit (O_APPEND, 0600, fsync, rotation `:236-252`) but nothing chains or signs records: anyone with write access to `logs/` can edit or delete lines. Retention is bounded (10 MiB × 5 by default). The fail-closed *intent* pre-flight (`:256-279`) is excellent but proves only that a record existed at intent time.

**Impact.** For a multi-human deployment this is the difference between "what did the agent do" and "what did *alice* do" — currently unanswerable. Under Option A (instance per human), separate log volumes give instance-level attribution, which maps to person-level in practice.

**Remediation.** Option B phase 5 adds `subject` (plan D7); consider hash-chaining records and shipping `logs/audit.jsonl` off-host for tamper evidence; size rotation to the compliance horizon.

### S-09 — Medium (latent) · Confirmed · Multi-user state-layer defects to fix before phase 3+ ships

**Evidence (all in the inert `src/multiuser/` code).**

- Refresh tokens stored with `"expires_at": None` — forever (`oauth_provider.py:213-225`); rotation exists (`:167-174`) but no lifetime.
- `exchange_refresh_token` accepts arbitrary caller-supplied `scopes` (`oauth_provider.py:167-174`) — harmless only while scopes gate nothing.
- SQLite file created with default umask — no `chmod 0600` (`state.py:48-54`); the Fernet key lives beside it (`crypto.py:54-61`).
- Key env var is `SYNOLOGY_STATE_KEY` (`crypto.py:13`) but the plan documents `MCP_STATE_KEY` (`MULTI_USER_PLAN.md` §7) — a rename waiting to bite operators.
- `store_passwords` defaults to **true** (`settings.py:24`): every user's DSM password is encrypted at rest with a key stored in the same directory unless `MCP_STATE_KEY` is supplied; opt-out strips the password only on persist (`user_sessions.py:225-229`) but the in-memory cache keeps it (`:92-96`).
- Positive: the SDK-side OAuth mechanics the provider relies on **are** correct in mcp 2.3.0 — redirect_uri validated against registration (`auth/handlers/authorize.py:174-176`), redirect pinned between /authorize and /token and PKCE S256 enforced (`auth/handlers/token.py:164-194`); tx+csrf uses constant-time compare (`oauth_provider.py:101-106`); refresh tokens hashed for lookup (`state.py:126-128`).

**Forward-looking hazard (baseline finding, not in either reviewer's list).** `SynologyAuth` registers itself in a module-global `_AUTH_REGISTRY` keyed by `base_url` (`auth/synology_auth.py:23,109`), and `SynologyAPIClient._try_relogin` resolves through it (`utils/synology_api.py:153-166`). When phase 4 builds **per-user** `SynologyAuth` instances for the same NAS, the last-constructed instance per URL wins the registry — session-recovery relogins could then re-authenticate as the *wrong user's* cached credentials. Phase 4 must make the registry per-scope (or key it by `(base_url, subject)`).

**Remediation.** Fix all of the above before phase 5 goes live: refresh-token expiry, scope validation (or reject non-empty scopes), 0600 SQLite + 0700 state dir, rename the env var (or document both), default `store_passwords=False` with a documented opt-in, `validate_token_resource=True` in the phase-5 `AuthSettings`, and the registry fix.

### S-10 — Medium · Confirmed · `ds_create_task` SSRF filter is a bypassable string check

**Evidence.** `src/downloadstation/synology_downloadstation.py:39-70`: blocks literal `localhost`/`127.0.0.1` and string prefixes `10.`, `192.168.`, `172.`, `169.254.`, `0.0.0.0`, `224.`. Bypasses: DNS names resolving to private IPs, `127.0.0.2`, `100.64.0.0/10` (CGNAT), IPv6 (`::1`, `fd00::/8`), alternate encodings. The fetch is performed **by the NAS's Download Station service**, and the tool is ADDITIVE (no confirmation).

**Impact.** The blast radius is exactly the LAN/VPN segment this deployment isolates itself with: a task can be pointed at internal services (routers, DSM itself on other ports, cloud metadata if ever routable). Note the prefix check also *over*-blocks legitimate public `172.32+` addresses.

**Remediation.** Resolve-then-check (reject hosts resolving to private ranges), cover CGNAT/IPv6, or drop the tool's URL arbitrary-host capability; at minimum classify `ds_create_task` DESTRUCTIVE-adjacent or gate it behind `MCP_TOOL_PROFILE`.

### S-11 — Medium · Confirmed · Admin tool surface + confirmation uncertainty

**Evidence.** The default `full` profile exposes 100+ tools spanning user management, containers, iSCSI, NFS, reverse proxy, and DSM update/install — gated only by process-global profiles decided at registration (`mcp_server.py:308-323`) and the client-advisory confirmation round-trip. Whether Open Web UI answers MCP 2026-07-28 form elicitation is **unverified from this repo**; if it does not, destructive tools fail closed over HTTP (`mcp_server.py:895-927`) — the safe outcome, but operationally broken.

**Remediation.** Verify OWUI elicitation support before go-live; set `MCP_TOOL_PROFILE`/`MCP_DISABLED_TOOL_DOMAINS` to the minimum each deployment needs (e.g. `read_only` or `no_destructive` for monitoring-only use); **never** "fix" refusals with `MCP_CONFIRM=off` (S-16) — use profiles and DSM privileges instead.

### S-12 — Low · Confirmed · Credentials in the compose template

**Evidence.** `docker-compose.http.yml:49-51` ships `SYNOLOGY_URL/USERNAME/PASSWORD` placeholder entries in the `environment:` block; operators who fill them in make the password visible via `docker inspect` and to anyone who can read the compose file. (The stdio compose correctly uses `env_file`/settings.json instead.)

**Remediation.** Use the `settings.json` mount or `password_env` references in the HTTP compose too; treat the file as a template, not a config store.

### S-13 — Low · Confirmed · Reads unconfined; bulk content into model context

**Evidence.** `MCP_FILESTATION_WRITE_PATHS` confines **writes** only (`paths.py:95-104`); reads (`list_directory`, `get_file_content`, `search_files`) are unrestricted within the DSM account's ACLs, and read paths receive no `..`/canonicalization (only writes go through `_canonical`, `paths.py:37-43`; DSM interprets reads as given). `get_file_content` streams up to 8 MiB per call into the model context.

**Impact.** In a shared-account multi-human deployment this is the data-exfiltration half of S-05/F-19: user A's agent can read anything user B's files the shared account touches. With per-user accounts (A/B options), DSM ACLs become the correct boundary and this reduces to normal "the account can read it" behaviour.

**Remediation.** Per-user accounts (the real fix); keep write-roots tight; be deliberate about which shares the MCP account can read at all.

### S-14 — Low · Confirmed · Dependency hygiene

**Evidence.** `pyproject.toml:45-53`: `requests`, `python-dotenv`, `cryptography`, `filelock` unpinned (no upper bounds, no hashes); `pycryptodome` declared but **imported nowhere** in `src/` (grep-verified) — dead supply-chain surface; `Dockerfile:43` `pip install .` resolves at build time with no lockfile/hash pinning (mitigated by the digest-pinned base image `Dockerfile:12` and CI Trivy scans `.github/workflows/docker-ci.yml:143-171`).

**Remediation.** Remove `pycryptodome`; add bounds or a lock (pip-tools/uv) for reproducible builds.

### S-15 — Low · Confirmed · Information disclosure in session tools

**Evidence.** `_handle_status` prints the configured NAS names/URLs, the admin **username**, and 10-char SID prefixes (`mcp_server.py:1373-1406`); `_handle_list_nas` returns usernames per NAS (`:1408-1458`). Truncated SIDs are correlation-useful, not replayable; usernames + URLs are reconnaissance value for anyone who can reach the endpoint (S-02).

### S-16 — Low · Confirmed · Security controls are silently disarmable

**Evidence.** `MCP_AUDIT=false` disables the trail **and** the fail-closed destructive pre-flight (`audit.py:178-179`, `config.py:100`); `MCP_CONFIRM=off` disables the confirmation gate (`mcp_server.py:862-863`). Both are documented, neither warns at startup beyond a log line. In a multi-human deployment these become the first things a compromised or careless operator (or an injected instruction telling the model to "fix" a refusal) reaches for.

**Remediation.** Require an explicit acknowledgement (e.g. `MCP_AUDIT=disabled_i_understand`) or refuse to start HTTP multi-client mode with both off; at minimum, log a prominent startup warning.

### S-17 — Low · Confirmed · False security claim in README

**Evidence.** `README.md:1040` (Features): "✅ **Secure Authentication** - RSA encrypted password transmission". **No RSA, PKCS, or public-key code exists anywhere in the repository** (grep-verified). Passwords are sent in a plaintext form body over whatever TLS the (default-off, S-06) verification allows. The claim appears to be a stale carry-over from an earlier design.

**Impact.** Operators may believe passwords are protected even on an unverified TLS leg. Documentation integrity matters for a security-relevant tool.

**Remediation.** Delete or correct the feature line.

### S-18 — Low (privacy) · Confirmed · Trash retention

**Evidence.** Deletes move targets into `<share>/#trash/<date>/` by default with **no automatic purge or retention schedule** (README:477, `trash.py`); the trash-root self-delete guard is good (`mcp_server.py:1618-1625`). "Deleted" content therefore persists on the NAS indefinitely, readable by the account and by File Station.

**Impact.** Privacy/compliance: users expecting deletion will find data retained; backups of the share include "deleted" files.

**Remediation.** Document the retention expectation; add an operator-run purge procedure (the README already says removal must be an explicitly approved operation — make that a scheduled runbook item).

### S-19 — Info (this topology) · Confirmed · Xiaozhi bridge

**Evidence.** When enabled, the bridge connects to `api.xiaozhi.me` with the token as a **URL query parameter** (`multiclient_bridge.py:325`), exposes **every** tool (including destructive ones) to the third-party service, and `main.py:105` logs an 8-char token preview. **N/A in the planned topology** (`docker-compose.http.yml:59` sets `ENABLE_XIAOZHI=false`; the multi-user plan also refuses the bridge). If ever enabled: treat it as a data egress channel to a third party and rotate the token if leaked via logs.

---

## 4. Confrontation of the three reviews

**Unanimous (all three agree, all verified):** S-01, S-02 (fact), S-03, S-06, S-07, S-08, S-11, the Option A/B recommendation, and the explicit rejection of a single shared instance for multiple humans.

**Disagreements and adjudication:**

| Topic | Reviewer A (Qwen4) | Reviewer B (Flash) | Adjudication |
|---|---|---|---|
| Severity of unauthenticated endpoint (S-02) | Medium — conditional; High if conditions unmet | Critical (was High) | **Critical as planned**: hostname reachable by all VPN users + the planned compensating control is bypassable (S-04). Reduction conditions stated in S-02. |
| Severity of XFF/IP allow-list (S-04) | Low — assumes first-party-only Docker network | High | **High**: while a proxy fronts `syno-mcp.example.com`, LAN/VPN clients are in the trusted-peer class, and the README's nginx example passes spoofed first tokens through. A's assumption does not hold for the planned topology. |
| Cross-user escalation as a standalone finding | folded into Q4-04 | standalone F-19 (High) | **Accepted as part of S-05**: it is the composite (shared session + injectable content + no attribution) that makes S-01 Critical in practice. |
| Host-header/421 behaviour | "allow-list mandatory, else 421" | adds nginx nuance: default `$proxy_host` sends `127.0.0.1:8765` which *passes*; README's `$host` example requires the allow-list | **Both correct, complementary** — merged into §6 config notes: set `MCP_HTTP_ALLOWED_HOSTS` to exactly what the proxy sends (or use `syno-mcp.example.com:*`). |

**Baseline-only contributions (found by Reviewer C, not in either model report):** S-17 (false RSA claim), S-18 (trash retention), the `_AUTH_REGISTRY` per-user collision hazard in S-09, `network_mode: host` in the stdio compose (§7 hardening list), and the explicit note that audit `error` free-text bypasses `redact()` (part of S-03).

**Reviewer coverage gaps worth recording:** neither model reviewer initially flagged the README's RSA claim or the registry hazard; Reviewer A's severity downgrades for S-02/S-04 rested on an isolation assumption the operator's topology does not satisfy. This is why every severity in §3 was re-derived here rather than copied.

---

## 5. Privacy analysis — where data flows

| Data | Path | Persistence | Notes |
|---|---|---|---|
| Tool results (file names, contents up to 8 MiB, logs, download names) | NAS → MCP server → OWUI chat → **model provider** | OWUI database (server-side, visible to chat sharers + admins); model-provider logs per its policy | Fenced as `<untrusted-data>` (`tool_safety.py`) — a model hint, not enforcement |
| DSM passwords | `settings.json` (0600, permission-checked) → process memory (`SynologyAuth._credentials`, for silent relogin) → DSM login POST (form body) | settings.json on disk; memory for process lifetime; OWUI DB **only if** passed as a tool argument (S-07) | Never in URLs (POST body, `synology_auth.py:192-204`); redacted in audit by key name |
| SIDs / synotokens / `did` device tokens | memory; `did` also written back to `settings.json` (`config.py:736-794`, atomic 0600) | audit.jsonl redacts them **by key**, but exception free-text can carry SIDs (S-03); OWUI DB per S-07 | `did` is a long-lived 2FA bypass — treat as a password |
| Audit trail | `logs/audit.jsonl` (0600, rotated, fsync'd) | host-mounted volume; bounded retention; no hash chain (S-08) | No subject attribution while single-account |
| Deleted files | `<share>/#trash/<date>/` | indefinite, no purge (S-18) | "Deleted" ≠ gone |
| Xiaozhi (if enabled) | all tool traffic → `api.xiaozhi.me`; token in URL query | third-party service logs | Disabled in planned topology (S-19) |
| Telemetry / phone-home | **none found** | — | Positive: no analytics, no update checks, no third-party calls outside the configured NAS and (optionally) Xiaozhi |

---

## 6. The planned topology — what must be true before go-live

Regardless of Option A or B:

1. **`MCP_HTTP_ALLOWED_HOSTS` is mandatory.** The SDK requires an exact Host match (or `host:*` wildcard) and answers **421** otherwise (`transport_security.py:50-70,113-116`); the server's defaults are loopback-only (`mcp_server.py:2557-2566`). Set it to exactly what the reverse proxy sends as `Host` — if the proxy forwards the public hostname, that is `syno-mcp.example.com` (use `syno-mcp.example.com:*` if a port may be appended). An absent `Origin` passes; if anything injects one, it must be listed (`https://owui.example.com`) or you get 403.
2. **The reverse proxy must overwrite `X-Forwarded-For`** (`proxy_set_header X-Forwarded-For $remote_addr`), never `$proxy_add_x_forwarded_for` (S-04).
3. **Decide who may reach `/mcp`.** Either the proxy enforces authentication (mTLS / OAuth2-proxy / DSM access profile), or the hostname never fronts `/mcp` and Open Web UI reaches the server only on loopback/Docker-internal URL (preferred — S-02).
4. **`AUTO_LOGIN=true` + settings.json (0600)** so `synology_login` stays unregistered and no password travels through OWUI chats (S-07).
5. **`VERIFY_SSL=true`** with the NAS cert trusted, or per-NAS `verify_ssl` (S-06).
6. **`MCP_CONFIRM=mrtr` kept on**; verify Open Web UI answers 2026-07-28 form elicitation; expect destructive tools to fail closed until then — do **not** set `MCP_CONFIRM=off` (S-11/S-16).
7. **Least privilege at registration:** `MCP_TOOL_PROFILE` / `MCP_DISABLED_TOOL_DOMAINS` set to the minimum; at minimum withhold `users` until S-05 is fixed; consider withholding `container`, `reverse_proxy`, `update_security` where not needed.
8. **Fix S-03 (exception scrubbing)** before any networked multi-human use — under either option.
9. **Dedicated Docker network with first-party containers only**; do not publish instance ports; keep the compose `127.0.0.1` publish if the proxy is same-host.
10. **Dedicated non-admin DSM account** for the MCP identity (README already recommends this) — it caps S-05's blast radius via DSM's own ACLs; per-instance accounts under Option A make this per-person.
11. **Container hardening the compose template omits:** `security_opt: [no-new-privileges:true]`, `cap_drop: [ALL]`, read-only rootfs where feasible; avoid `network_mode: host` (stdio compose) unless a bridge network cannot reach the NAS.
12. **Protect `logs/` volumes** (audit + `.confirm-secret`): host-side permissions, no sharing of log dirs between instances (Option A), off-host copy for tamper evidence (S-08).

---

## 7. Option A — one MCP instance per human (works today, with fixes)

Each human gets their own container/process: own `settings.json` (their DSM account, 0600), own `logs/` volume (per-person audit trail), own OWUI "External Tools" connection granted only to that person's OWUI user/group (`access_grants` — the mechanism `MULTI_USER_PLAN.md` §8 already assumes).

**Delivers:** per-user DSM rights (DSM ACLs are the rights engine) ✓ · attribution at instance granularity ✓ (instance == person) · blast-radius containment ✓ · per-person tool profiles ✓ · sidesteps the password-at-rest design entirely (S-09 moot) ✓.

**Costs / residual risks:** N× operational surface; OWUI becomes the **only** enforcement point (an OWUI misconfiguration or compromise exposes every person's account); mis-grouping in OWUI silently grants the wrong account's tools; same-host co-tenant containers on the internal network can still reach an instance directly (S-02 residual — mitigate by unpublished ports; S-04 makes IP pinning cosmetic there); N credential files to manage.

**Must land first:** S-03 fix, S-05 mitigation (withhold `users`), §6 checklist.

## 8. Option B — finish `MULTI_USER_PLAN.md` phases 3–6 (the designed end state)

Phases 1–2 exist and are tested; missing: `login_routes.py` (phase 3), the `SessionScope` refactor of `mcp_server.py` (phase 4 — the plan's own "riskiest phase"), multi-user wiring incl. audit `subject` + confirm-v3 + target rules (phase 5), docs (phase 6). Open Web UI's `oauth_2.1` connection type is the intended client. The SDK-side OAuth mechanics are verified correct (S-09 positives).

**Gating fixes before it ships (consolidated):**

1. S-09 items: refresh-token expiry, scope validation on refresh, 0600 SQLite + 0700 state dir, env-var rename (or document both names), **default `store_passwords=False`** with documented opt-in, `validate_token_resource=True` in phase-5 `AuthSettings`.
2. `_AUTH_REGISTRY` must become per-scope (or keyed by `(base_url, subject)`) — otherwise per-user relogin recovery can use the wrong user's cached credentials (§S-09 hazard).
3. D4 target rule enforced with tests: refuse unconfigured `base_url` tool arguments (today `_get_base_url` accepts any caller-supplied URL, `mcp_server.py:1163-1166`; the damage is currently bounded by "No active session", but the rule should be explicit).
4. S-04 XFF trust fix (explicit proxy addresses, not all-private) and proxy-overwrite requirement documented.
5. S-03 scrubbing fix (shared prerequisite).
6. Loud-failure guard: `MCP_MULTI_USER=true` without complete wiring aborts startup.
7. Audit `subject` + subject-bound confirmations (plan D7) — the attribution half of the requirement.

Note what B still will **not** provide (plan D3, accepted): per-user *tool policy* — DSM account rights are the only rights engine; the `users` domain is auto-withheld in multi-user mode.

## Option C — one shared low-privilege account (rejected)

Cheap, but structurally violates the requirement: no differential rights, no attribution anywhere (S-01/S-08 stand), and OWUI access grants become the entire security model for data DSM itself cannot tell apart. All three reviews reject it.

---

## 9. Verified strengths (what the codebase does right)

- **Fail-closed audit for destructive calls**: intent record written and flushed before execution; refusal when the trail is unwritable (`audit.py:256-279`, `mcp_server.py:993-1013`).
- **Confirmation machinery**: HMAC over tool + canonical args + expiry + nonce, single-use, process-derived key, constant-time compare, restart-invalidated (`confirm.py`); refusal for clients that cannot answer (`mcp_server.py:923-927`).
- **Secret hygiene infrastructure**: key-name redaction incl. `{name, value}` header pairs, URL-userinfo masking, truncation (`audit.py:43-124`); `scrub_secrets` on the shared client and auth paths; login results avoid echoing SID/synotoken; redirect refusal on auth calls prevents 307/308 credential replay (`synology_auth.py:33-67`); POST-body credentials, never query strings.
- **Config protection**: POSIX owner-only enforcement; Windows DACL audit that fails closed without pywin32 (documented opt-out); atomic 0600 rewrite for `device_id` persistence.
- **Least privilege at registration**: profiles + domain withholding happen before `tools/list`, so withheld tools are uncallable; strict-argument rejection on iSCSI/update tools prevents silent credential drops (`mcp_server.py:727-766`).
- **Path admission**: canonical-only writes, share/volume-root refusal, protected-prefix list, write-root allow-list with fail-closed normalization, trash-root delete guard (`paths.py`, `mcp_server.py:1595-1678`).
- **Prompt-injection surface treatment**: random-id untrusted-data fencing on every successful result (`tool_safety.py`); container env values sanitized to names only.
- **Container/build hygiene**: digest-pinned base image, non-root user, `.env` excluded from image and build context, Trivy scans with CRITICAL gating in CI, Dependabot, OIDC PyPI publishing.
- **Honest documentation**: the README's security sections (no-auth admission, XFF trust rules, exempt routes, VERIFY_SSL warning) are accurate — with the single exception of the stale RSA claim (S-17).
- **No local code-execution or deserialization surface** anywhere in `src/`.

---

## 10. Bottom line

For the stated requirement — **multiple humans via Open Web UI at `owui.example.com`, each acting with their own DSM account against `syno-mcp.example.com`** — the honest answer today is:

- **Single shared instance: NO.** It cannot deliver per-user rights or attribution (S-01), its endpoint is unauthenticated for every LAN/VPN user (S-02) with a bypassable in-server allow-list (S-04), it leaks live SIDs into persisted chats (S-03), and it carries a zero-confirmation escalation chain (S-05).
- **One instance per human (Option A): YES, conditionally** — after the S-03 fix, the S-05 `users`-domain withholding, and the §6 checklist (especially proxy XFF overwrite + either proxy auth or an internal-only URL). Accept that OWUI becomes the sole enforcement point.
- **Finish the multi-user plan (Option B): the right end state** — phases 3–6 plus the §8 gating fixes. The foundation (phases 1–2) is solid and the SDK-side OAuth mechanics are verified correct; the wiring and the listed fixes are what stand between this codebase and a genuine multi-human deployment.

*Report generated 2026-12-13 from three independent reviews (Qwen4-35B-A3B, Qwen3.8-Flash-Next, lead-auditor baseline), all findings re-verified against commit `248649e` and MCP SDK 2.3.0. No repository files were modified.*
