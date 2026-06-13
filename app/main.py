import time
import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from app.core.config import settings
from app.api.v1.router import api_router
from app.db.session import async_session_maker
from app.models.role import Role, Permission, role_permissions

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("auth_microservice")

class RequestLoggingMiddleware(BaseHTTPMiddleware):
    """Middleware to log details (method, path, status code, duration) of each request."""
    async def dispatch(self, request: Request, call_next):
        start_time = time.time()
        response = await call_next(request)
        duration = (time.time() - start_time) * 1000
        logger.info(
            f"{request.method} {request.url.path} - "
            f"Status: {response.status_code} - Duration: {duration:.2f}ms"
        )
        return response

async def seed_database():
    """Seed the database with roles and permissions on startup."""
    logger.info("Checking database for seeding...")
    async with async_session_maker() as session:
        # Define permissions to seed
        permissions_to_seed = [
            ("users", "read", "Read user profiles and list users"),
            ("users", "write", "Create and modify users"),
            ("users", "delete", "Soft delete users"),
            ("users", "admin", "Administer users and assign roles"),
            ("posts", "read", "Read posts content"),
            ("posts", "write", "Create or edit posts"),
            ("posts", "delete", "Delete posts"),
            ("analytics", "read", "View service analytics reports"),
        ]
        
        db_permissions = {}
        for resource, action, desc in permissions_to_seed:
            stmt = select(Permission).options(selectinload(Permission.roles)).where(
                Permission.resource == resource,
                Permission.action == action
            )
            result = await session.execute(stmt)
            perm = result.scalar_one_or_none()
            if not perm:
                perm = Permission(resource=resource, action=action, description=desc)
                session.add(perm)
                await session.flush()
            db_permissions[f"{resource}:{action}"] = perm
            
        # Define roles to seed
        roles_to_seed = [
            ("admin", "Administrator with full access", [
                "users:admin", "posts:write", "posts:read", "posts:delete", "analytics:read"
            ]),
            ("editor", "Editor who can manage content", [
                "posts:write", "posts:read", "users:read"
            ]),
            ("viewer", "Default reader role", [
                "posts:read", "users:read"
            ])
        ]
        
        for name, description, permission_keys in roles_to_seed:
            stmt = select(Role).where(Role.name == name)
            result = await session.execute(stmt)
            role = result.scalar_one_or_none()
            if not role:
                role = Role(name=name, description=description)
                session.add(role)
                await session.flush()
                
                # Connect permissions to the role only when creating it via direct insert
                for pk in permission_keys:
                    if pk in db_permissions:
                        perm = db_permissions[pk]
                        stmt_insert = role_permissions.insert().values(
                            role_id=role.id,
                            permission_id=perm.id
                        )
                        await session.execute(stmt_insert)
            
        await session.commit()
        logger.info("Database seeding checked and verified.")

@asynccontextmanager
async def lifespan(app: FastAPI):
    """FastAPI Lifespan context manager handling startup/shutdown."""
    try:
        await seed_database()
    except Exception as e:
        import traceback
        logger.error(f"Failed to seed database during startup: {e}\n{traceback.format_exc()}")
    yield

app = FastAPI(
    title=settings.PROJECT_NAME,
    description="Production-ready FastAPI Authentication Microservice",
    version="1.0.0",
    lifespan=lifespan
)

# Request logging middleware
app.add_middleware(RequestLoggingMiddleware)

# CORS middleware configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.get_cors_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# API routes integration
app.include_router(api_router, prefix=settings.API_V1_STR)

@app.get("/health", tags=["Health Check"])
async def health_check():
    """Health check endpoint returning service status."""
    return {"status": "healthy"}

@app.get("/", include_in_schema=False)
async def root_redirect():
    """Redirect root access to /docs."""
    return RedirectResponse(url="/docs")
