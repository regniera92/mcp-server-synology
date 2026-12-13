"""Tests for the multi-user OAuth 2.1 provider."""

import time

import pytest
from cryptography.fernet import Fernet
from mcp.server.auth.provider import AuthorizationParams, TokenError
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyUrl

from multiuser.crypto import StateEncryption
from multiuser.oauth_provider import SynologyOAuthProvider
from multiuser.settings import MultiUserSettings
from multiuser.state import StateStore
from multiuser.user_sessions import UserSessionRegistry


@pytest.fixture
def settings():
    return MultiUserSettings(public_url="https://mcp.test", access_token_ttl=3600)


@pytest.fixture
def state(tmp_path):
    store = StateStore(tmp_path / "state.db", StateEncryption(Fernet.generate_key()))
    yield store
    store.close()


@pytest.fixture
def registry(settings, state):
    return UserSessionRegistry(settings, state)


@pytest.fixture
def provider(settings, state, registry):
    return SynologyOAuthProvider(settings, state, registry)


def make_client(client_id="client-1"):
    return OAuthClientInformationFull(
        client_id=client_id,
        client_secret="secret",
        redirect_uris=[AnyUrl("https://owui.test/oauth/clients/mcp:x/callback")],
        token_endpoint_auth_method="client_secret_post",
        grant_types=["authorization_code", "refresh_token"],
        response_types=["code"],
    )


def make_params(**overrides):
    values = {
        "state": "st-123",
        "scopes": ["mcp"],
        "code_challenge": "challenge",
        "redirect_uri": AnyUrl("https://owui.test/oauth/clients/mcp:x/callback"),
        "redirect_uri_provided_explicitly": True,
        "resource": "https://mcp.test/mcp",
    }
    values.update(overrides)
    return AuthorizationParams(**values)


async def authorized_code(provider, resource="https://mcp.test/mcp", username="alice"):
    """Run a full authorize + login and return the (client, code) pair."""
    await provider.register_client(make_client())
    url = await provider.authorize(make_client(), make_params(resource=resource))
    tx = url.split("tx=")[1]
    transaction = provider.get_transaction(tx)
    await provider.complete_login(transaction, username, "pw", {"nas1": {"device_id": "did-1"}})
    code = next(iter(provider._codes.values()))
    client = await provider.get_client("client-1")
    return client, code


class TestResourceUrl:
    def test_resource_url_is_public_url_plus_mcp(self, provider):
        assert provider.resource_url == "https://mcp.test/mcp"

    def test_trailing_slash_in_public_url_is_tolerated(self, state, registry):
        settings = MultiUserSettings(public_url="https://mcp.test/")
        provider = SynologyOAuthProvider(settings, state, registry)
        assert provider.resource_url == "https://mcp.test/mcp"


class TestClientRegistration:
    @pytest.mark.asyncio
    async def test_round_trip(self, provider):
        client = make_client()
        await provider.register_client(client)
        loaded = await provider.get_client("client-1")
        assert loaded is not None
        assert loaded.client_id == "client-1"
        assert loaded.client_secret == "secret"

    @pytest.mark.asyncio
    async def test_unknown_client(self, provider):
        assert await provider.get_client("nope") is None


class TestAuthorizeHandoff:
    @pytest.mark.asyncio
    async def test_authorize_returns_login_url(self, provider):
        url = await provider.authorize(make_client(), make_params())
        assert url.startswith("https://mcp.test/login?tx=")
        tx = url.split("tx=")[1]
        transaction = provider.get_transaction(tx)
        assert transaction is not None
        assert transaction.client_id == "client-1"
        assert transaction.params.state == "st-123"

    @pytest.mark.asyncio
    async def test_consume_transaction_with_csrf(self, provider):
        url = await provider.authorize(make_client(), make_params())
        tx = url.split("tx=")[1]
        transaction = provider.get_transaction(tx)
        consumed = provider.consume_transaction(tx, transaction.csrf)
        assert consumed.tx == tx

    @pytest.mark.asyncio
    async def test_consume_with_wrong_csrf_raises(self, provider):
        url = await provider.authorize(make_client(), make_params())
        tx = url.split("tx=")[1]
        with pytest.raises(ValueError, match="expired or invalid"):
            provider.consume_transaction(tx, "wrong")

    @pytest.mark.asyncio
    async def test_consume_unknown_tx_raises(self, provider):
        with pytest.raises(ValueError, match="expired or invalid"):
            provider.consume_transaction("unknown", "csrf")

    @pytest.mark.asyncio
    async def test_expired_transaction_is_swept(self, provider):
        url = await provider.authorize(make_client(), make_params())
        tx = url.split("tx=")[1]
        provider._transactions[tx].expires_at = time.time() - 1
        assert provider.get_transaction(tx) is None


class TestLoginCompletion:
    @pytest.mark.asyncio
    async def test_complete_login_stores_record_and_redirects(self, provider, state):
        url = await provider.authorize(make_client(), make_params())
        tx = url.split("tx=")[1]
        transaction = provider.get_transaction(tx)

        redirect = await provider.complete_login(
            transaction, "Alice", "pw", {"nas1": {"device_id": "did-1"}}
        )

        assert redirect.startswith("https://owui.test/oauth/clients/mcp:x/callback?")
        assert "code=" in redirect
        assert "state=st-123" in redirect
        # The subject is the lowercased DSM username; the record keeps the
        # original. store_passwords defaults to False (SECURITY_REVIEW S-09),
        # so the persisted record carries no password.
        stored = state.load_user_session("alice")
        assert stored == {"username": "Alice", "password": None, "nass": {"nas1": {"device_id": "did-1"}}}
        assert provider.get_transaction(tx) is None

    @pytest.mark.asyncio
    async def test_complete_login_persists_password_when_enabled(self, state):
        settings = MultiUserSettings(public_url="https://mcp.test", store_passwords=True)
        registry = UserSessionRegistry(settings, state)
        provider = SynologyOAuthProvider(settings, state, registry)

        url = await provider.authorize(make_client(), make_params())
        await provider.complete_login(provider.get_transaction(url.split("tx=")[1]), "alice", "pw", {})

        assert state.load_user_session("alice")["password"] == "pw"

    @pytest.mark.asyncio
    async def test_code_is_bound_to_the_subject(self, provider):
        url = await provider.authorize(make_client(), make_params())
        transaction = provider.get_transaction(url.split("tx=")[1])
        await provider.complete_login(transaction, "bob", None, {})
        code = next(iter(provider._codes.values()))
        assert code.subject == "bob"


class TestTokenExchange:
    @pytest.mark.asyncio
    async def test_code_exchange_issues_bound_tokens(self, provider):
        client, code = await authorized_code(provider)

        tokens = await provider.exchange_authorization_code(client, code)

        assert tokens.access_token and tokens.refresh_token
        access = await provider.load_access_token(tokens.access_token)
        assert access is not None
        assert access.subject == "alice"
        assert access.client_id == "client-1"
        assert access.resource == "https://mcp.test/mcp"

    @pytest.mark.asyncio
    async def test_code_is_single_use(self, provider):
        client, code = await authorized_code(provider)
        await provider.exchange_authorization_code(client, code)
        assert await provider.load_authorization_code(client, code.code) is None

    @pytest.mark.asyncio
    async def test_code_of_another_client_is_invisible(self, provider):
        client, code = await authorized_code(provider)
        other = make_client("client-2")
        assert await provider.load_authorization_code(other, code.code) is None

    @pytest.mark.asyncio
    async def test_code_without_subject_is_refused(self, provider):
        client, code = await authorized_code(provider)
        code.subject = None
        with pytest.raises(TokenError):
            await provider.exchange_authorization_code(client, code)

    @pytest.mark.asyncio
    async def test_default_resource_when_client_sends_none(self, provider):
        client, code = await authorized_code(provider, resource=None)
        tokens = await provider.exchange_authorization_code(client, code)
        access = await provider.load_access_token(tokens.access_token)
        assert access.resource == "https://mcp.test/mcp"

    @pytest.mark.asyncio
    async def test_refresh_is_persisted_and_rotates(self, provider, state):
        client, code = await authorized_code(provider)
        tokens = await provider.exchange_authorization_code(client, code)

        refreshed = await provider.exchange_refresh_token(
            client, await provider.load_refresh_token(client, tokens.refresh_token), ["mcp"]
        )

        assert refreshed.access_token != tokens.access_token
        assert refreshed.refresh_token != tokens.refresh_token
        new_access = await provider.load_access_token(refreshed.access_token)
        assert new_access.subject == "alice"
        assert state.load_refresh_token(tokens.refresh_token) is None
        assert state.load_refresh_token(refreshed.refresh_token) is not None

    @pytest.mark.asyncio
    async def test_refresh_without_scopes_keeps_the_stored_ones(self, provider):
        client, code = await authorized_code(provider)
        tokens = await provider.exchange_authorization_code(client, code)

        refreshed = await provider.exchange_refresh_token(
            client, await provider.load_refresh_token(client, tokens.refresh_token), None
        )

        access = await provider.load_access_token(refreshed.access_token)
        assert access.scopes == ["mcp"]

    @pytest.mark.asyncio
    async def test_refresh_cannot_widen_scopes(self, provider):
        """SECURITY_REVIEW S-09: a refresh request may not change the scopes
        of the original authorization."""
        client, code = await authorized_code(provider)
        tokens = await provider.exchange_authorization_code(client, code)
        refresh = await provider.load_refresh_token(client, tokens.refresh_token)

        with pytest.raises(TokenError) as excinfo:
            await provider.exchange_refresh_token(client, refresh, ["mcp", "admin"])
        assert excinfo.value.error == "invalid_scope"

        # The refused attempt did not burn the token either.
        assert await provider.load_refresh_token(client, tokens.refresh_token) is not None

    @pytest.mark.asyncio
    async def test_refresh_token_carries_an_expiry(self, provider, state):
        client, code = await authorized_code(provider)
        tokens = await provider.exchange_authorization_code(client, code)

        payload = state.load_refresh_token(tokens.refresh_token)
        assert payload["expires_at"] is not None
        assert payload["expires_at"] > time.time()

    @pytest.mark.asyncio
    async def test_expired_refresh_token_is_refused_and_deleted(self, provider, state):
        client, code = await authorized_code(provider)
        tokens = await provider.exchange_authorization_code(client, code)

        # Age the stored token past its lifetime.
        payload = state.load_refresh_token(tokens.refresh_token)
        payload["expires_at"] = int(time.time()) - 1
        state.save_refresh_token(tokens.refresh_token, payload["client_id"], payload["subject"], payload)

        assert await provider.load_refresh_token(client, tokens.refresh_token) is None
        assert state.load_refresh_token(tokens.refresh_token) is None

    @pytest.mark.asyncio
    async def test_refresh_of_another_client_is_invisible(self, provider):
        client, code = await authorized_code(provider)
        tokens = await provider.exchange_authorization_code(client, code)
        other = make_client("client-2")
        assert await provider.load_refresh_token(other, tokens.refresh_token) is None

    @pytest.mark.asyncio
    async def test_expired_access_token_is_not_returned(self, provider):
        client, code = await authorized_code(provider)
        tokens = await provider.exchange_authorization_code(client, code)
        access = await provider.load_access_token(tokens.access_token)
        access.expires_at = int(time.time()) - 1
        assert await provider.load_access_token(tokens.access_token) is None


class TestRevocation:
    @pytest.mark.asyncio
    async def test_revoking_access_token_removes_user_refresh_tokens(self, provider, state):
        client, code = await authorized_code(provider)
        tokens = await provider.exchange_authorization_code(client, code)
        access = await provider.load_access_token(tokens.access_token)

        await provider.revoke_token(access)

        assert await provider.load_access_token(tokens.access_token) is None
        assert state.load_refresh_token(tokens.refresh_token) is None

    @pytest.mark.asyncio
    async def test_revoking_refresh_token(self, provider, state):
        client, code = await authorized_code(provider)
        tokens = await provider.exchange_authorization_code(client, code)
        refresh = await provider.load_refresh_token(client, tokens.refresh_token)

        await provider.revoke_token(refresh)

        assert state.load_refresh_token(tokens.refresh_token) is None

    @pytest.mark.asyncio
    async def test_revoking_access_token_forgets_the_user_session(self, provider, state):
        client, code = await authorized_code(provider)
        tokens = await provider.exchange_authorization_code(client, code)
        access = await provider.load_access_token(tokens.access_token)
        assert state.load_user_session("alice") is not None

        await provider.revoke_token(access)

        assert state.load_user_session("alice") is None

    @pytest.mark.asyncio
    async def test_revoking_refresh_token_forgets_the_user_session(self, provider, state):
        client, code = await authorized_code(provider)
        tokens = await provider.exchange_authorization_code(client, code)
        refresh = await provider.load_refresh_token(client, tokens.refresh_token)

        await provider.revoke_token(refresh)

        assert state.load_user_session("alice") is None

    @pytest.mark.asyncio
    async def test_revoking_refresh_token_evicts_the_users_access_tokens(self, provider):
        client, code = await authorized_code(provider)
        tokens = await provider.exchange_authorization_code(client, code)
        refresh = await provider.load_refresh_token(client, tokens.refresh_token)
        assert await provider.load_access_token(tokens.access_token) is not None

        await provider.revoke_token(refresh)

        assert await provider.load_access_token(tokens.access_token) is None

    @pytest.mark.asyncio
    async def test_revoking_token_without_subject_keeps_sessions(self, provider, state):
        client, code = await authorized_code(provider)
        tokens = await provider.exchange_authorization_code(client, code)
        access = await provider.load_access_token(tokens.access_token)
        access.subject = None

        await provider.revoke_token(access)

        assert state.load_user_session("alice") is not None
