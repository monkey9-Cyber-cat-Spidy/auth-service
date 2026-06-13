from typing import AsyncGenerator, Callable
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
import redis.asyncio as redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.exceptions import (
    CredentialsException,
    UserInactiveException,
    UserUnverifiedException,
    PermissionDeniedException,
)
from app.db.session import async_session_maker
from app.models.user import User
from app.services.token_service import TokenService

oauth2_scheme = OAuth2PasswordBearer(
    tokenUrl=f"{settings.API_V1_STR}/auth/login"
)

async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """Dependency yielding a database AsyncSession."""
    async with async_session_maker() as session:
        try:
            yield session
        finally:
            await session.close()

async def get_redis() -> AsyncGenerator[redis.Redis, None]:
    """Dependency yielding a Redis connection."""
    client = redis.from_url(settings.REDIS_URL, decode_responses=True)
    try:
        yield client
    finally:
        await client.close()

async def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: AsyncSession = Depends(get_db)
) -> User:
    """Validate access token and retrieve the current user."""
    try:
        payload = TokenService.verify_token(token)
        token_type = payload.get("type")
        if token_type != "access":
            raise CredentialsException("Invalid token type")
        user_id = payload.get("sub")
        if not user_id:
            raise CredentialsException("Token missing user ID")
    except HTTPException as e:
        raise e
    except Exception:
        raise CredentialsException()

    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise CredentialsException("User not found")
    if not user.is_active:
        raise UserInactiveException("User account is inactive")
    return user

async def get_current_verified_user(
    user: User = Depends(get_current_user)
) -> User:
    """Require the current user to have verified their email."""
    if not user.is_verified:
        raise UserUnverifiedException("User email is not verified")
    return user

def require_permission(resource: str, action: str) -> Callable:
    """Dynamic dependency to assert user has a given resource-action permission."""
    async def permission_dependency(
        user: User = Depends(get_current_user)
    ) -> User:
        if user.is_superuser:
            return user
            
        for role in user.roles:
            for permission in role.permissions:
                # Match permission. action 'admin' grants everything for that resource
                if permission.resource == resource and (
                    permission.action == "admin" or permission.action == action
                ):
                    return user
                    
        raise PermissionDeniedException(required=f"{resource}:{action}")
        
    return permission_dependency
