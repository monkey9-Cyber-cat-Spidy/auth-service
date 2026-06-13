import uuid
from datetime import datetime, timedelta
from typing import Optional, Tuple
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.models.user import User
from app.models.session import Session
from app.models.role import Role
from app.core import security
from app.core.config import settings
from app.core.exceptions import (
    UserAlreadyExistsException,
    CredentialsException,
    UserInactiveException,
    UserUnverifiedException,
    InvalidTokenException,
    NotFoundException,
)
from app.schemas.auth import RegisterRequest
from app.services.token_service import TokenService
from app.services.session_service import SessionService
from app.services.audit_service import AuditService

class AuthService:
    @staticmethod
    async def register_user(
        db: AsyncSession,
        req: RegisterRequest,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None
    ) -> User:
        """Register a new user with 'viewer' as default role and log email verification link."""
        # Check if email exists
        result = await db.execute(select(User).where(User.email == req.email))
        if result.scalar_one_or_none():
            raise UserAlreadyExistsException("Email already registered")
            
        # Check if username exists
        if req.username:
            result = await db.execute(select(User).where(User.username == req.username))
            if result.scalar_one_or_none():
                raise UserAlreadyExistsException("Username already registered")
                
        hashed_password = security.hash_password(req.password)
        user = User(
            email=req.email,
            username=req.username,
            hashed_password=hashed_password,
            full_name=req.full_name,
            is_active=True,
            is_verified=False,
        )
        
        # Assign default role 'viewer'
        result_role = await db.execute(select(Role).where(Role.name == "viewer"))
        viewer_role = result_role.scalar_one_or_none()
        if not viewer_role:
            viewer_role = Role(name="viewer", description="Viewer role")
            db.add(viewer_role)
            await db.flush()
        user.roles.append(viewer_role)
        
        db.add(user)
        await db.commit()
        await db.refresh(user)
        
        # Create verification token
        token = TokenService.generate_verification_token(str(user.id))
        
        # Log verification email placeholder to console
        print("\n" + "="*80)
        print(f"EMAIL VERIFICATION SENT TO: {user.email}")
        print(f"Token: {token}")
        print(f"Link: http://localhost:3000/verify-email?token={token}")
        print("="*80 + "\n")
        
        # Audit Log
        await AuditService.log_event(
            db=db,
            event_type="register",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent
        )
        
        return user

    @staticmethod
    async def verify_email(
        db: AsyncSession,
        token: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None
    ) -> User:
        """Verify email using JWT verification token."""
        payload = TokenService.verify_token(token)
        token_type = payload.get("type")
        if token_type != "email_verification":
            raise InvalidTokenException("Invalid token type")
            
        user_id = payload.get("sub")
        result = await db.execute(select(User).where(User.id == user_id))
        user = result.scalar_one_or_none()
        if not user:
            raise NotFoundException("User not found")
            
        if not user.is_verified:
            user.is_verified = True
            db.add(user)
            await db.commit()
            await db.refresh(user)
            
        # Audit log
        await AuditService.log_event(
            db=db,
            event_type="email_verified",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent
        )
        
        return user

    @staticmethod
    async def login_user(
        db: AsyncSession,
        email: str,
        plain_password: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None
    ) -> Tuple[str, str, User]:
        """Authenticate user, create a session, and generate tokens."""
        result = await db.execute(select(User).where(User.email == email))
        user = result.scalar_one_or_none()
        
        if not user or not user.hashed_password:
            await AuditService.log_event(
                db=db,
                event_type="login_failed",
                user_id=None,
                ip_address=ip_address,
                user_agent=user_agent,
                metadata={"email": email, "reason": "user_not_found_or_no_password"}
            )
            raise CredentialsException("Incorrect email or password")
            
        if not user.is_active:
            await AuditService.log_event(
                db=db,
                event_type="login_failed",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
                metadata={"reason": "account_inactive"}
            )
            raise UserInactiveException()
            
        if not user.is_verified:
            await AuditService.log_event(
                db=db,
                event_type="login_failed",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
                metadata={"reason": "account_unverified"}
            )
            raise UserUnverifiedException()
            
        if not security.verify_password(plain_password, user.hashed_password):
            await AuditService.log_event(
                db=db,
                event_type="login_failed",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
                metadata={"reason": "incorrect_password"}
            )
            raise CredentialsException("Incorrect email or password")
            
        user.last_login = datetime.utcnow()
        db.add(user)

        # Session ID must be a str because the column type is String(36)
        session_id = str(uuid.uuid4())

        # Access and refresh token creation
        roles = [r.name for r in user.roles]
        access_token = TokenService.generate_access_token(str(user.id), user.email, roles)
        refresh_token = TokenService.generate_refresh_token(str(user.id), session_id)

        refresh_hash = TokenService.hash_token(refresh_token)

        # Create session record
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
        
        await AuditService.log_event(
            db=db,
            event_type="login",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata={"session_id": str(session_id)}
        )
        
        return access_token, refresh_token, user

    @staticmethod
    async def refresh_token(
        db: AsyncSession,
        refresh_token: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None
    ) -> Tuple[str, str]:
        """Verify the refresh token and rotate both refresh and access tokens."""
        payload = TokenService.verify_token(refresh_token)
        token_type = payload.get("type")
        if token_type != "refresh":
            raise InvalidTokenException("Invalid token type")
            
        user_id = payload.get("sub")
        
        token_hash = TokenService.hash_token(refresh_token)
        session = await SessionService.get_session_by_hash(db, token_hash)
        
        if not session or session.is_revoked or session.expires_at < datetime.utcnow():
            raise InvalidTokenException("Session is revoked or expired")
            
        result = await db.execute(select(User).where(User.id == user_id))
        user = result.scalar_one_or_none()
        if not user or not user.is_active:
            raise InvalidTokenException("User is inactive or not found")
            
        # Rotate token — keep IDs as str to match String(36) column
        new_session_id = str(uuid.uuid4())
        new_refresh_token = TokenService.generate_refresh_token(str(user.id), new_session_id)
        new_hash = TokenService.hash_token(new_refresh_token)
        
        await SessionService.rotate_session(
            db=db,
            old_session=session,
            new_refresh_token_hash=new_hash,
            device_info=user_agent,
            ip_address=ip_address
        )
        
        roles = [r.name for r in user.roles]
        new_access_token = TokenService.generate_access_token(str(user.id), user.email, roles)
        
        await AuditService.log_event(
            db=db,
            event_type="token_refresh",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata={"old_session_id": str(session.id), "new_session_id": str(new_session_id)}
        )
        
        return new_access_token, new_refresh_token

    @staticmethod
    async def logout_user(
        db: AsyncSession,
        user_id: str,
        refresh_token: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None
    ) -> None:
        """Revoke the current session and log the logout event."""
        token_hash = TokenService.hash_token(refresh_token)
        session = await SessionService.get_session_by_hash(db, token_hash)
        if session:
            session.is_revoked = True
            db.add(session)
            await db.commit()
            
        await AuditService.log_event(
            db=db,
            event_type="logout",
            user_id=user_id,
            ip_address=ip_address,
            user_agent=user_agent
        )

    @staticmethod
    async def logout_all_sessions(
        db: AsyncSession,
        user_id: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None
    ) -> int:
        """Revoke all sessions for the user."""
        count = await SessionService.revoke_all_user_sessions(db, user_id)
        await AuditService.log_event(
            db=db,
            event_type="logout",
            user_id=user_id,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata={"all_sessions": True, "sessions_revoked": count}
        )
        return count

    @staticmethod
    async def forgot_password(
        db: AsyncSession,
        email: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None
    ) -> None:
        """Generate a password reset token and log it to the console if the user exists."""
        result = await db.execute(select(User).where(User.email == email))
        user = result.scalar_one_or_none()
        
        if user:
            token = TokenService.generate_password_reset_token(str(user.id))
            print("\n" + "="*80)
            print(f"PASSWORD RESET REQUEST FOR: {user.email}")
            print(f"Token: {token}")
            print(f"Link: http://localhost:3000/reset-password?token={token}")
            print("="*80 + "\n")
            
            await AuditService.log_event(
                db=db,
                event_type="password_reset_requested",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent
            )

    @staticmethod
    async def reset_password(
        db: AsyncSession,
        token: str,
        new_password: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None
    ) -> None:
        """Verify the password reset token, update the user's password, and revoke all sessions."""
        payload = TokenService.verify_token(token)
        token_type = payload.get("type")
        if token_type != "password_reset":
            raise InvalidTokenException("Invalid token type")
            
        user_id = payload.get("sub")
        result = await db.execute(select(User).where(User.id == user_id))
        user = result.scalar_one_or_none()
        if not user:
            raise NotFoundException("User not found")
            
        user.hashed_password = security.hash_password(new_password)
        db.add(user)
        
        # Revoke all existing sessions
        await SessionService.revoke_all_user_sessions(db, user.id)
        await db.commit()
        
        await AuditService.log_event(
            db=db,
            event_type="password_change",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent
        )
