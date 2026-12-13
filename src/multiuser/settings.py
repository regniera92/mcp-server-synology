"""The settings slice the multi-user package consumes.

Kept apart from `SynologyConfig` so the multi-user modules stay testable
without the env/settings.json machinery: the multi-user wiring maps
`SynologyConfig` (`MCP_MULTI_USER`, `MCP_PUBLIC_URL`, `MCP_ACCESS_TOKEN_TTL`,
`MCP_REFRESH_TOKEN_TTL`, `MCP_STORE_PASSWORDS`) onto this dataclass once, at
startup.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class MultiUserSettings:
    """Public URL and token/password policy for multi-user mode.

    `public_url` is the base URL clients and browsers reach the server at; it
    is the OAuth issuer base, the resource indicator base (`<public_url>/mcp`)
    and the base of the login/relogin pages. Plain `http://` is acceptable
    only for localhost (the same rule the single-user HTTP transport applies).

    `store_passwords` defaults to **False** (amends MULTI_USER_PLAN D5/§12.1,
    per SECURITY_REVIEW S-09): the encryption key sits beside the ciphertext
    in the state directory unless `MCP_STATE_KEY` supplies it from outside, so
    encrypting user passwords at rest with that key protects them from a disk
    leak but not from anyone who can read the state directory. With the
    default, a stored record carries `password: null` and a restarted server
    asks the user to sign in again instead of silently reauthenticating with a
    stored password. Operators who accept the trade-off (and who protect the
    state directory, or supply `MCP_STATE_KEY`) can opt in explicitly.

    `refresh_token_ttl` bounds how long a refresh token stays usable
    (SECURITY_REVIEW S-09: refresh tokens used to be stored with no expiry at
    all). Access tokens are short-lived and in-memory only; refresh tokens are
    persisted (hashed for lookup, encrypted in the payload), so they need a
    lifetime.
    """

    public_url: str
    access_token_ttl: int = 3600
    refresh_token_ttl: int = 30 * 24 * 3600  # 30 days
    store_passwords: bool = False
