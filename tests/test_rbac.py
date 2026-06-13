import pytest
from httpx import AsyncClient

@pytest.mark.asyncio
async def test_require_permission_blocks_unauthorized(
    async_client: AsyncClient,
    create_user,
    get_auth_headers
):
    """Test that standard users with 'viewer' role are forbidden from accessing admin endpoints."""
    user = await create_user(email="viewer@example.com", is_verified=True)
    headers = get_auth_headers(user)
    
    # Attempt list users (requires users:admin)
    response = await async_client.get("/api/v1/users", headers=headers)
    assert response.status_code == 403
    data = response.json()
    assert data["detail"]["error"] == "Insufficient permissions"
    assert data["detail"]["required"] == "users:admin"

@pytest.mark.asyncio
async def test_admin_can_access_users_route(
    async_client: AsyncClient,
    create_admin_user,
    get_auth_headers
):
    """Test that users with 'admin' role can successfully request the users list."""
    admin = await create_admin_user(email="admin@example.com")
    headers = get_auth_headers(admin)
    
    response = await async_client.get("/api/v1/users", headers=headers)
    assert response.status_code == 200
    assert isinstance(response.json(), list)

@pytest.mark.asyncio
async def test_role_assignment_and_revocation_by_admin(
    async_client: AsyncClient,
    create_admin_user,
    create_user,
    get_auth_headers
):
    """Test role assignment and revocation on users by an administrator."""
    admin = await create_admin_user(email="admin-roles@example.com")
    target_user = await create_user(email="target-user@example.com", is_verified=True)
    
    admin_headers = get_auth_headers(admin)
    
    # Assign 'admin' role to target user
    response = await async_client.post(
        f"/api/v1/users/{target_user.id}/roles?role_name=admin",
        headers=admin_headers
    )
    assert response.status_code == 200
    data = response.json()
    role_names = [role["name"] for role in data["roles"]]
    assert "admin" in role_names
    
    # Identify the admin role ID
    admin_role_id = next(role["id"] for role in data["roles"] if role["name"] == "admin")
    
    # Remove 'admin' role from target user
    response_del = await async_client.delete(
        f"/api/v1/users/{target_user.id}/roles/{admin_role_id}",
        headers=admin_headers
    )
    assert response_del.status_code == 200
    data_del = response_del.json()
    role_names_del = [role["name"] for role in data_del["roles"]]
    assert "admin" not in role_names_del
