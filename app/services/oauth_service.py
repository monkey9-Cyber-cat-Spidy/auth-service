import secrets
import uuid
from datetime import datetime, timedelta
from typing import Optional, Tuple
import httpx
import redis.asyncio as redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.config import settings
from app.core.exceptions import InvalidTokenException, CredentialsException, UserInactiveException
from app.models.user import User
from app.models.session import Session
from app.models.role import Role
from app.services.token_service import TokenService
from app.services.audit_service import AuditService

class OAuthService:
    @staticmethod
    async def generate_authorize_url(
        provider: str,
        redis_client: redis.Redis,
        redirect_uri: str
    ) -> str:
        """Generate OAuth authorization URL and store a state parameter with a 10min TTL in Redis."""
        state = secrets.token_hex(16)
        # Store state in Redis with 10-min (600s) TTL
        await redis_client.setex(f"oauth_state:{state}", 600, "1")
        
        if provider == "google":
            url = (
                "https://accounts.google.com/o/oauth2/v2/auth"
                f"?client_id={settings.GOOGLE_CLIENT_ID}"
                f"&redirect_uri={redirect_uri}"
                "&response_type=code"
                "&scope=openid%20email%20profile"
                f"&state={state}"
            )
            return url
        elif provider == "github":
            url = (
                "https://github.com/login/oauth/authorize"
                f"?client_id={settings.GITHUB_CLIENT_ID}"
                f"&redirect_uri={redirect_uri}"
                "&scope=user:email%20read:user"
                f"&state={state}"
            )
            return url
        else:
            raise ValueError(f"Unknown provider: {provider}")

    @staticmethod
    async def handle_callback(
        provider: str,
        code: str,
        state: str,
        redis_client: redis.Redis,
        db: AsyncSession,
        redirect_uri: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None
    ) -> Tuple[str, str, User]:
        """Validate state parameter, exchange code for user profile, and create/link user account."""
        # Validate state against Redis
        state_key = f"oauth_state:{state}"
        state_exists = await redis_client.exists(state_key)
        if not state_exists:
            raise InvalidTokenException("Invalid or expired OAuth state")
        await redis_client.delete(state_key)
        
        # Exchange code for access token with provider
        user_info = {}
        async with httpx.AsyncClient() as client:
            if provider == "google":
                token_resp = await client.post(
                    "https://oauth2.googleapis.com/token",
                    data={
                        "client_id": settings.GOOGLE_CLIENT_ID,
                        "client_secret": settings.GOOGLE_CLIENT_SECRET,
                        "code": code,
                        "grant_type": "authorization_code",
                        "redirect_uri": redirect_uri
                    }
                )
                if token_resp.status_code != 200:
                    raise CredentialsException("Failed to exchange code with Google")
                token_data = token_resp.json()
                access_token = token_data.get("access_token")
                
                # Fetch profile
                userinfo_resp = await client.get(
                    "https://www.googleapis.com/oauth2/v3/userinfo",
                    headers={"Authorization": f"Bearer {access_token}"}
                )
                if userinfo_resp.status_code != 200:
                    raise CredentialsException("Failed to fetch user profile from Google")
                profile = userinfo_resp.json()
                user_info = {
                    "provider_id": profile.get("sub"),
                    "email": profile.get("email"),
                    "full_name": profile.get("name"),
                    "avatar_url": profile.get("picture")
                }
            elif provider == "github":
                token_resp = await client.post(
                    "https://github.com/login/oauth/access_token",
                    headers={"Accept": "application/json"},
                    data={
                        "client_id": settings.GITHUB_CLIENT_ID,
                        "client_secret": settings.GITHUB_CLIENT_SECRET,
                        "code": code,
                        "redirect_uri": redirect_uri
                    }
                )
                if token_resp.status_code != 200:
                    raise CredentialsException("Failed to exchange code with GitHub")
                token_data = token_resp.json()
                access_token = token_data.get("access_token")
                
                # Fetch profile
                user_resp = await client.get(
                    "https://api.github.com/user",
                    headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"}
                )
                if user_resp.status_code != 200:
                    raise CredentialsException("Failed to fetch user profile from GitHub")
                profile = user_resp.json()
                
                # GitHub might hide user email. Retrieve it using secondary api request
                email = profile.get("email")
                if not email:
                    emails_resp = await client.get(
                        "https://api.github.com/user/emails",
                        headers={"Authorization": f"Bearer {access_token}"}
                    )
                    if emails_resp.status_code == 200:
                        emails = emails_resp.json()
                        primary_email = next((e.get("email") for e in emails if e.get("primary")), None)
                        email = primary_email or (emails[0].get("email") if emails else None)
                        
                user_info = {
                    "provider_id": str(profile.get("id")),
                    "email": email,
                    "full_name": profile.get("name") or profile.get("login"),
                    "avatar_url": profile.get("avatar_url"),
                    "username": profile.get("login")
                }
            else:
                raise ValueError(f"Unknown provider: {provider}")
                
        if not user_info.get("email"):
            raise CredentialsException(f"OAuth provider {provider} did not return an email address")
            
        # Match user by provider credentials or email
        stmt = select(User).where(
            User.oauth_provider == provider,
            User.oauth_provider_id == user_info["provider_id"]
        )
        result = await db.execute(stmt)
        user = result.scalar_one_or_none()
        
        if not user:
            # Fallback to match by email
            stmt = select(User).where(User.email == user_info["email"])
            result = await db.execute(stmt)
            user = result.scalar_one_or_none()
            if user:
                # Update existing password-registered user to allow OAuth
                user.oauth_provider = provider
                user.oauth_provider_id = user_info["provider_id"]
                if not user.avatar_url:
                    user.avatar_url = user_info["avatar_url"]
                db.add(user)
            else:
                # Create a new user (pre-verified since email is verified by Google/GitHub)
                user = User(
                    email=user_info["email"],
                    username=user_info.get("username"),
                    full_name=user_info["full_name"],
                    avatar_url=user_info["avatar_url"],
                    is_active=True,
                    is_verified=True,
                    oauth_provider=provider,
                    oauth_provider_id=user_info["provider_id"]
                )
                # Default role
                result_role = await db.execute(select(Role).where(Role.name == "viewer"))
                viewer_role = result_role.scalar_one_or_none()
                if not viewer_role:
                    viewer_role = Role(name="viewer", description="Viewer role")
                    db.add(viewer_role)
                    await db.flush()
                user.roles.append(viewer_role)
                db.add(user)
                
        if not user.is_active:
            raise UserInactiveException()
            
        user.last_login = datetime.utcnow()
        db.add(user)

        # Session ID must be str to match String(36) column
        session_id = str(uuid.uuid4())
        refresh_token = TokenService.generate_refresh_token(str(user.id), session_id)
        refresh_hash = TokenService.hash_token(refresh_token)

        expires_at = datetime.utcnow() + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
        session = Session(
            id=session_id,
            user_id=str(user.id),
            refresh_token_hash=refresh_hash,
            device_info=user_agent,
            ip_address=ip_address,
            expires_at=expires_at,
        )
        db.add(session)
        await db.commit()
        await db.refresh(user)
        
        roles = [r.name for r in user.roles]
        access_token = TokenService.generate_access_token(str(user.id), user.email, roles)
        
        await AuditService.log_event(
            db=db,
            event_type="oauth_login",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata={"provider": provider, "session_id": str(session_id)}
        )
        
        return access_token, refresh_token, user
