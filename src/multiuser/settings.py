"""The settings slice the multi-user package consumes.

Kept apart from `SynologyConfig` so the multi-user modules stay testable
without the env/settings.json machinery: the multi-user wiring maps
`SynologyConfig` (`MCP_MULTI_USER`, `MCP_PUBLIC_URL`, `MCP_ACCESS_TOKEN_TTL`,
`MCP_STORE_PASSWORDS`) onto this dataclass once, at startup.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class MultiUserSettings:
    """Public URL and token/password policy for multi-user mode.

    `public_url` is the base URL clients and browsers reach the server at; it
    is the OAuth issuer base, the resource indicator base (`<public_url>/mcp`)
    and the base of the login/relogin pages. Plain `http://` is acceptable
    only for localhost (the same rule the single-user HTTP transport applies).
    """

    public_url: str
    access_token_ttl: int = 3600
    store_passwords: bool = True