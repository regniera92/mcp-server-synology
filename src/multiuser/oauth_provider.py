"""OAuth 2.1 authorization server issuing tokens to DSM-authenticated users.

Ported from the sibling zimbra-mcp multi-user work. The provider hands the
browser over to the DSM login page (see `login_routes.py`, phase 3); once the
user's account is accepted against the configured NAS fleet, an authorization
code binds the OAuth client (Open Web UI) to that user. Access tokens are
short-lived and kept in memory; refresh tokens and clients are persisted
encrypted so restarts do not sign everyone out.

Implements the `mcp.server.auth.provider.OAuthAuthorizationServerProvider`
protocol (mcp 2.x); the SDK wires it into /authorize, /token, /register and
the discovery documents.
"""

import secrets
import time
from dataclasses import dataclass
from typing import Any

import anyio
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    OAuthAuthorizationServerProvider,
    RefreshToken,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

from multiuser.settings import MultiUserSettings
from multiuser.state import StateStore
from multiuser.user_sessions import UserSessionRegistry

_TRANSACTION_TTL = 600
_CODE_TTL = 600


@dataclass
class LoginTransaction:
    """One pending browser handoff from /authorize to the DSM login page."""

    tx: str
    client_id: str
    params: AuthorizationParams
    csrf: str
    expires_at: float


class SynologyOAuthProvider(
    OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]
):
    """OAuth 2.1 provider whose login page authenticates against the DSM fleet.

    Explicitly subclasses the SDK's provider protocol (mcp 2.x): the wiring in
    `run_http` passes this instance to `ProviderTokenVerifier` and
    `streamable_http_app`, both of which type against the protocol, and the
    subclass inherits the SDK's default rejection of SEP-990 identity-assertion
    grants (this deployment keeps `identity_assertion_enabled=False`; DSM
    accounts sign in through the browser form, never an ID-JAG).

    The SDK wires the provider into /authorize, /token, /register and the
    discovery documents.
    """

    def __init__(self, settings: MultiUserSettings, state: StateStore, registry: UserSessionRegistry):
        self.settings = settings
        self.state = state
        self.registry = registry
        self.access_token_ttl = settings.access_token_ttl
        self.refresh_token_ttl = settings.refresh_token_ttl
        self._codes: dict[str, AuthorizationCode] = {}
        self._access_tokens: dict[str, AccessToken] = {}
        self._transactions: dict[str, LoginTransaction] = {}

    @property
    def resource_url(self) -> str | None:
        """The RFC 8707 resource indicator this server advertises, if configured."""
        if not self.settings.public_url:
            return None
        return f"{self.settings.public_url.rstrip('/')}/mcp"

    # --- OAuth clients ---

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        info = self.state.get_client(client_id)
        if info is None:
            return None
        return OAuthClientInformationFull.model_validate(info)

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        self.state.save_client(
            client_info.client_id or "",
            client_info.model_dump(mode="json"),
        )

    # --- Browser handoff to the DSM login page ---

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        self._sweep()
        tx = secrets.token_urlsafe(32)
        self._transactions[tx] = LoginTransaction(
            tx=tx,
            client_id=client.client_id or "",
            params=params,
            csrf=secrets.token_urlsafe(32),
            expires_at=time.time() + _TRANSACTION_TTL,
        )
        return f"{self.settings.public_url.rstrip('/')}/login?tx={tx}"

    def get_transaction(self, tx: str) -> LoginTransaction | None:
        self._sweep()
        return self._transactions.get(tx)

    def consume_transaction(self, tx: str, csrf: str) -> LoginTransaction:
        """Return the transaction, or raise ValueError when it is unknown or expired."""
        transaction = self.get_transaction(tx)
        if transaction is None or not secrets.compare_digest(transaction.csrf, csrf):
            raise ValueError("Sign-in session expired or invalid; start again from Open Web UI.")
        return transaction

    def discard_transaction(self, tx: str) -> None:
        self._transactions.pop(tx, None)

    async def complete_login(
        self,
        transaction: LoginTransaction,
        username: str,
        password: str | None,
        per_nas: dict[str, Any],
    ) -> str:
        """Record a successful fleet login and return the redirect URL carrying the code.

        The subject is the lowercased DSM username (MULTI_USER_PLAN D2);
        `per_nas` carries the per-NAS login results the registry stores.
        """
        subject = username.lower()
        self.registry.save_login(subject, username, password, per_nas)
        code = secrets.token_urlsafe(32)
        self._codes[code] = AuthorizationCode(
            code=code,
            scopes=transaction.params.scopes or [],
            expires_at=time.time() + _CODE_TTL,
            client_id=transaction.client_id,
            code_challenge=transaction.params.code_challenge,
            redirect_uri=transaction.params.redirect_uri,
            redirect_uri_provided_explicitly=transaction.params.redirect_uri_provided_explicitly,
            resource=transaction.params.resource,
            subject=subject,
        )
        self.discard_transaction(transaction.tx)
        return construct_redirect_uri(
            str(transaction.params.redirect_uri), code=code, state=transaction.params.state
        )

    # --- Token endpoint ---

    async def load_authorization_code(self, client, authorization_code: str) -> AuthorizationCode | None:
        code = self._codes.get(authorization_code)
        if code is None or code.client_id != (client.client_id or ""):
            return None
        return code

    async def exchange_authorization_code(self, client, authorization_code: AuthorizationCode) -> OAuthToken:
        if not authorization_code.subject:
            raise TokenError(error="invalid_grant", error_description="authorization is not bound to a user")
        self._codes.pop(authorization_code.code, None)
        return self._issue_tokens(
            client.client_id or "",
            authorization_code.subject,
            authorization_code.scopes,
            authorization_code.resource,
        )

    async def load_refresh_token(self, client, refresh_token: str) -> RefreshToken | None:
        payload = self.state.load_refresh_token(refresh_token)
        if payload is None or payload["client_id"] != (client.client_id or ""):
            return None
        # SECURITY_REVIEW S-09: refresh tokens used to be stored with no
        # expiry at all — a leaked token was valid forever. Enforce the
        # configured lifetime here (the token endpoint goes through this
        # method), deleting the expired row so it cannot come back.
        expires_at = payload.get("expires_at")
        if expires_at is not None and expires_at <= int(time.time()):
            self.state.delete_refresh_token(refresh_token)
            return None
        return RefreshToken.model_validate(payload)

    async def exchange_refresh_token(self, client, refresh_token: RefreshToken, scopes: list[str]) -> OAuthToken:
        # SECURITY_REVIEW S-09: a refresh request may narrow but never widen
        # (or change) the scopes of the original authorization. The old code
        # issued whatever the caller asked for, which would let a stolen
        # refresh token mint tokens for scopes the user never granted.
        stored = refresh_token.scopes or []
        if scopes and sorted(scopes) != sorted(stored):
            raise TokenError(
                error="invalid_scope",
                error_description="refresh scopes must match the scopes of the original authorization",
            )
        self.state.delete_refresh_token(refresh_token.token)
        return self._issue_tokens(
            client.client_id or "",
            refresh_token.subject or "",
            stored,
            refresh_token.resource,
        )

    async def load_access_token(self, token: str) -> AccessToken | None:
        self._sweep()
        return self._access_tokens.get(token)

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        if isinstance(token, AccessToken):
            self._access_tokens.pop(token.token, None)
            self.state.delete_refresh_tokens(token.client_id, token.subject or "")
            subject = token.subject
        else:
            self.state.delete_refresh_token(token.token)
            subject = token.subject
            stale = [
                key
                for key, value in self._access_tokens.items()
                if value.client_id == token.client_id and value.subject == subject
            ]
            for key in stale:
                self._access_tokens.pop(key, None)
        if subject:
            await anyio.to_thread.run_sync(self.registry.forget, subject)

    # --- Internals ---

    def _issue_tokens(self, client_id: str, subject: str, scopes: list[str], resource: str | None) -> OAuthToken:
        access = secrets.token_urlsafe(32)
        refresh = secrets.token_urlsafe(32)
        expires_at = int(time.time()) + self.access_token_ttl
        resource = resource or self.resource_url
        self._access_tokens[access] = AccessToken(
            token=access,
            client_id=client_id,
            scopes=scopes,
            expires_at=expires_at,
            resource=resource,
            subject=subject,
        )
        self.state.save_refresh_token(
            refresh,
            client_id,
            subject,
            {
                "token": refresh,
                "client_id": client_id,
                "scopes": scopes,
                # Bounded lifetime (SECURITY_REVIEW S-09); load_refresh_token
                # enforces it and deletes the row once it lapses.
                "expires_at": int(time.time()) + self.refresh_token_ttl,
                "resource": resource,
                "subject": subject,
            },
        )
        return OAuthToken(
            access_token=access,
            token_type="Bearer",
            expires_in=self.access_token_ttl,
            scope=" ".join(scopes) if scopes else None,
            refresh_token=refresh,
        )

    def _sweep(self) -> None:
        now = time.time()
        self._codes = {code: value for code, value in self._codes.items() if value.expires_at > now}
        self._access_tokens = {
            token: value for token, value in self._access_tokens.items() if (value.expires_at or 0) > now
        }
        self._transactions = {
            tx: value for tx, value in self._transactions.items() if value.expires_at > now
        }
