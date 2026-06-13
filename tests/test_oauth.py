import urllib.parse
import pytest
from httpx import AsyncClient, Response, Request
from sqlalchemy import select
from app.models.user import User


class MockAsyncClient:
    """Minimal httpx.AsyncClient mock that intercepts post/get calls for OAuth."""

    def __init__(self, provider: str):
        self.provider = provider

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        pass

    async def post(self, url: str, **kwargs) -> Response:
        """Mock token exchange — always returns a dummy access token."""
        return Response(
            200,
            json={"access_token": f"mock_{self.provider}_token"},
            request=Request("POST", url),
        )

    async def get(self, url: str, **kwargs) -> Response:
        """Mock profile fetch — returns a fake user profile."""
        if self.provider == "google":
            return Response(
                200,
                json={
                    "sub": "g_id_100",
                    "email": "guser@example.com",
                    "name": "Google User",
                    "picture": "http://g.img/avatar.jpg",
                },
                request=Request("GET", url),
            )
        elif self.provider == "github":
            if "emails" in url:
                return Response(
                    200,
                    json=[{"email": "ghuser@example.com", "primary": True}],
                    request=Request("GET", url),
                )
            return Response(
                200,
                json={
                    "id": 98765,
                    "login": "ghuser",
                    "name": "GitHub User",
                    "email": "ghuser@example.com",
                    "avatar_url": "http://gh.img/avatar.jpg",
                },
                request=Request("GET", url),
            )
        return Response(404, json={}, request=Request("GET", url))


@pytest.mark.asyncio
async def test_oauth_authorize_google(async_client: AsyncClient):
    """GET /auth/oauth/google/authorize should redirect to Google's OAuth endpoint."""
    response = await async_client.get(
        "/api/v1/auth/oauth/google/authorize",
        follow_redirects=False,
    )
    assert response.status_code in (302, 307)
    location = response.headers["location"]
    assert "accounts.google.com" in location
    assert "state=" in location


@pytest.mark.asyncio
async def test_oauth_authorize_github(async_client: AsyncClient):
    """GET /auth/oauth/github/authorize should redirect to GitHub's OAuth endpoint."""
    response = await async_client.get(
        "/api/v1/auth/oauth/github/authorize",
        follow_redirects=False,
    )
    assert response.status_code in (302, 307)
    location = response.headers["location"]
    assert "github.com/login/oauth/authorize" in location
    assert "state=" in location


@pytest.mark.asyncio
async def test_oauth_authorize_invalid_provider(async_client: AsyncClient):
    """Unknown provider should return 400."""
    response = await async_client.get(
        "/api/v1/auth/oauth/facebook/authorize",
        follow_redirects=False,
    )
    assert response.status_code == 400


@pytest.mark.asyncio
async def test_oauth_callback_google_success(
    async_client: AsyncClient,
    test_db,
    monkeypatch,
):
    """Full Google OAuth callback flow: state validation → token exchange → user creation."""
    # Step 1: Get a valid state by calling the authorize endpoint
    auth_resp = await async_client.get(
        "/api/v1/auth/oauth/google/authorize",
        follow_redirects=False,
    )
    assert auth_resp.status_code in (302, 307)
    location = auth_resp.headers["location"]
    parsed = urllib.parse.urlparse(location)
    params = urllib.parse.parse_qs(parsed.query)
    state = params["state"][0]

    # Step 2: Patch httpx.AsyncClient so no real HTTP calls are made
    import httpx
    monkeypatch.setattr(httpx, "AsyncClient", lambda: MockAsyncClient("google"))

    # Step 3: Hit the callback endpoint
    callback_resp = await async_client.get(
        f"/api/v1/auth/oauth/google/callback?code=mock_code&state={state}",
        follow_redirects=False,
    )

    # Should redirect to frontend with access_token
    assert callback_resp.status_code in (302, 307)
    redirect_location = callback_resp.headers["location"]
    assert "oauth-callback" in redirect_location
    assert "access_token=" in redirect_location
    assert "refresh_token" in callback_resp.cookies

    # Step 4: Verify the user was persisted in the DB
    result = await test_db.execute(
        select(User).where(User.email == "guser@example.com")
    )
    user = result.scalar_one_or_none()
    assert user is not None
    assert user.is_verified is True
    assert user.oauth_provider == "google"
    assert user.oauth_provider_id == "g_id_100"


@pytest.mark.asyncio
async def test_oauth_callback_invalid_state(async_client: AsyncClient):
    """Callback with a bogus state should return 401."""
    response = await async_client.get(
        "/api/v1/auth/oauth/google/callback?code=any_code&state=invalid_state_xyz",
        follow_redirects=False,
    )
    assert response.status_code == 401
