import os
from typing import AsyncGenerator
import pytest
import sqlalchemy as sa
from httpx import AsyncClient, ASGITransport
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine, async_sessionmaker

from app.main import app
from app.db.base import Base
from app.api.deps import get_db, get_redis
from app.models.user import User
from app.models.role import Role, Permission
from app.models.session import Session as UserSession
from app.models.audit_log import AuditLog
from app.core import security

TEST_DB_URL = "sqlite+aiosqlite:///./test.db"

test_engine = create_async_engine(
    TEST_DB_URL,
    connect_args={"check_same_thread": False},
    future=True,
)

TestingSessionLocal = async_sessionmaker(
    bind=test_engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autocommit=False,
    autoflush=False,
)


class MockRedis:
    """In-memory Redis mock for testing OAuth state and other Redis operations."""
    def __init__(self):
        self.store: dict = {}

    async def setex(self, key: str, time: int, value: str):
        self.store[key] = value

    async def exists(self, key: str) -> bool:
        return key in self.store

    async def delete(self, key: str):
        self.store.pop(key, None)

    async def close(self):
        pass


# ── DB Fixtures ────────────────────────────────────────────────────────────────

@pytest.fixture(scope="session", autouse=True)
async def setup_db():
    """Create all tables and seed base roles/permissions once per session."""
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)

    async with TestingSessionLocal() as session:
        perms = [
            Permission(resource="users", action="admin", description="Administer users"),
            Permission(resource="users", action="read",  description="Read users"),
            Permission(resource="posts",  action="read",  description="Read posts"),
        ]
        session.add_all(perms)
        await session.flush()

        admin_role  = Role(name="admin",  description="Admin role",  permissions=[perms[0]])
        viewer_role = Role(name="viewer", description="Viewer role", permissions=[perms[1], perms[2]])
        session.add_all([admin_role, viewer_role])
        await session.commit()

    yield

    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)

    await test_engine.dispose()

    if os.path.exists("./test.db"):
        os.remove("./test.db")


@pytest.fixture
async def test_db() -> AsyncGenerator[AsyncSession, None]:
    """Per-test async session; wipes user/session/audit data after each test."""
    async with TestingSessionLocal() as session:
        yield session
        await session.execute(sa.delete(UserSession))
        await session.execute(sa.delete(AuditLog))
        await session.execute(sa.delete(User))
        await session.commit()


@pytest.fixture
async def async_client(test_db: AsyncSession) -> AsyncGenerator[AsyncClient, None]:
    """Async HTTP test client with DB and Redis dependency overrides."""

    async def override_get_db():
        yield test_db

    mock_redis = MockRedis()

    async def override_get_redis():
        yield mock_redis

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_redis] = override_get_redis

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield client

    app.dependency_overrides.clear()


# ── User Factories ─────────────────────────────────────────────────────────────

@pytest.fixture
def create_user(test_db: AsyncSession):
    """Factory that creates a viewer-role user."""
    async def _create(
        email: str = "user@example.com",
        password: str = "Password123!",
        is_verified: bool = False,
    ) -> User:
        hashed = security.hash_password(password)
        user = User(
            email=email,
            username=email.split("@")[0],
            hashed_password=hashed,
            is_active=True,
            is_verified=is_verified,
        )
        result = await test_db.execute(sa.select(Role).where(Role.name == "viewer"))
        viewer = result.scalar_one()
        user.roles.append(viewer)
        test_db.add(user)
        await test_db.commit()
        await test_db.refresh(user)
        return user

    return _create


@pytest.fixture
def create_admin_user(test_db: AsyncSession):
    """Factory that creates an admin-role user."""
    async def _create(
        email: str = "admin@example.com",
        password: str = "Password123!",
    ) -> User:
        hashed = security.hash_password(password)
        user = User(
            email=email,
            username=email.split("@")[0],
            hashed_password=hashed,
            is_active=True,
            is_verified=True,
            is_superuser=False,
        )
        result = await test_db.execute(sa.select(Role).where(Role.name == "admin"))
        admin_role = result.scalar_one()
        user.roles.append(admin_role)
        test_db.add(user)
        await test_db.commit()
        await test_db.refresh(user)
        return user

    return _create


@pytest.fixture
def get_auth_headers():
    """Helper returning Bearer auth headers for a given User object."""
    def _headers(user: User) -> dict:
        roles = [r.name for r in user.roles]
        token = security.create_access_token(str(user.id), user.email, roles)
        return {"Authorization": f"Bearer {token}"}

    return _headers
