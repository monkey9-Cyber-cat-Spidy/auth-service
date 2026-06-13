from fastapi import APIRouter
from app.api.v1.routes import auth, oauth, users, sessions

api_router = APIRouter()
api_router.include_router(auth.router, prefix="/auth", tags=["Authentication"])
api_router.include_router(oauth.router, prefix="/auth", tags=["OAuth2 Social Auth"])
api_router.include_router(users.router, prefix="/users", tags=["User Management (Admin)"])
api_router.include_router(sessions.router, prefix="/sessions", tags=["Session Management"])
