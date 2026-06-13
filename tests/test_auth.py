import pytest
from httpx import AsyncClient
from sqlalchemy import select
from app.models.user import User
from app.core import security

@pytest.mark.asyncio
async def test_register_success(async_client: AsyncClient, test_db):
    """Test successful user registration creates an inactive user."""
    response = await async_client.post(
        "/api/v1/auth/register",
        json={
            "email": "register@example.com",
            "password": "Password123!",
            "username": "reguser",
            "full_name": "Reg User"
        }
    )
    assert response.status_code == 201
    data = response.json()
    assert data["email"] == "register@example.com"
    assert data["is_verified"] is False
    assert data["is_active"] is True
    
    # Verify DB insertion
    result = await test_db.execute(select(User).where(User.email == "register@example.com"))
    user = result.scalar_one_or_none()
    assert user is not None
    assert user.username == "reguser"

@pytest.mark.asyncio
async def test_register_duplicate_email(async_client: AsyncClient, create_user):
    """Test duplicate registration returns 409 conflict."""
    await create_user(email="duplicate@example.com")
    
    response = await async_client.post(
        "/api/v1/auth/register",
        json={
            "email": "duplicate@example.com",
            "password": "Password123!"
        }
    )
    assert response.status_code == 409

@pytest.mark.asyncio
async def test_register_weak_password(async_client: AsyncClient):
    """Test register with weak password raises 422 validation error."""
    response = await async_client.post(
        "/api/v1/auth/register",
        json={
            "email": "weak@example.com",
            "password": "weak"
        }
    )
    assert response.status_code == 422

@pytest.mark.asyncio
async def test_login_success(async_client: AsyncClient, create_user):
    """Test successful login returns tokens and sets cookie."""
    user = await create_user(email="login@example.com", password="Password123!", is_verified=True)
    response = await async_client.post(
        "/api/v1/auth/login",
        json={
            "email": "login@example.com",
            "password": "Password123!"
        }
    )
    assert response.status_code == 200
    data = response.json()
    assert "access_token" in data
    assert data["token_type"] == "bearer"
    assert data["user"]["email"] == "login@example.com"
    assert "refresh_token" in response.cookies

@pytest.mark.asyncio
async def test_login_unverified(async_client: AsyncClient, create_user):
    """Test login with unverified email returns 403 forbidden."""
    await create_user(email="unverified@example.com", password="Password123!", is_verified=False)
    response = await async_client.post(
        "/api/v1/auth/login",
        json={
            "email": "unverified@example.com",
            "password": "Password123!"
        }
    )
    assert response.status_code == 403

@pytest.mark.asyncio
async def test_login_wrong_password(async_client: AsyncClient, create_user):
    """Test login with wrong password returns 401 unauthorized."""
    await create_user(email="wrongpass@example.com", password="Password123!", is_verified=True)
    response = await async_client.post(
        "/api/v1/auth/login",
        json={
            "email": "wrongpass@example.com",
            "password": "WrongPassword!"
        }
    )
    assert response.status_code == 401

@pytest.mark.asyncio
async def test_refresh_success(async_client: AsyncClient, create_user):
    """Test refresh token rotation issues new access token and cookies."""
    user = await create_user(email="refresh@example.com", is_verified=True)
    
    # Login to establish a session cookie
    login_resp = await async_client.post(
        "/api/v1/auth/login",
        json={
            "email": "refresh@example.com",
            "password": "Password123!"
        }
    )
    assert login_resp.status_code == 200
    
    response = await async_client.post("/api/v1/auth/refresh")
    assert response.status_code == 200
    data = response.json()
    assert "access_token" in data
    assert "refresh_token" in response.cookies

@pytest.mark.asyncio
async def test_logout_success(async_client: AsyncClient, create_user, get_auth_headers):
    """Test logout revokes the current session."""
    user = await create_user(email="logout@example.com", is_verified=True)
    
    # Login to set cookie
    login_resp = await async_client.post(
        "/api/v1/auth/login",
        json={
            "email": "logout@example.com",
            "password": "Password123!"
        }
    )
    assert login_resp.status_code == 200
    
    headers = get_auth_headers(user)
    response = await async_client.post("/api/v1/auth/logout", headers=headers)
    assert response.status_code == 200
    assert response.cookies.get("refresh_token") in [None, ""]

@pytest.mark.asyncio
async def test_forgot_reset_password_flow(async_client: AsyncClient, create_user, test_db, monkeypatch):
    """Test end-to-end forgot and reset password flow."""
    user = await create_user(email="forgot@example.com", is_verified=True)
    
    # Mock printing to capture console log tokens
    captured_tokens = []
    def mock_print(*args, **kwargs):
        text = " ".join(args)
        if "Token:" in text:
            token = text.split("Token:")[1].strip()
            captured_tokens.append(token)
            
    monkeypatch.setattr("builtins.print", mock_print)
    
    # Trigger forgot-password
    resp = await async_client.post(
        "/api/v1/auth/forgot-password",
        json={"email": "forgot@example.com"}
    )
    assert resp.status_code == 200
    assert len(captured_tokens) == 1
    token = captured_tokens[0]
    
    # Attempt reset with weak password
    resp_weak = await async_client.post(
        "/api/v1/auth/reset-password",
        json={
            "token": token,
            "new_password": "weak"
        }
    )
    assert resp_weak.status_code == 422
    
    # Perform valid reset
    resp_reset = await async_client.post(
        "/api/v1/auth/reset-password",
        json={
            "token": token,
            "new_password": "NewPassword123!"
        }
    )
    assert resp_reset.status_code == 200
    
    # Validate login works with the new password
    login_resp = await async_client.post(
        "/api/v1/auth/login",
        json={
            "email": "forgot@example.com",
            "password": "NewPassword123!"
        }
    )
    assert login_resp.status_code == 200
