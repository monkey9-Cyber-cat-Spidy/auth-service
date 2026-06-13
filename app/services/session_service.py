from datetime import datetime, timedelta
from typing import List, Optional
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession
from app.models.session import Session
from app.core.config import settings

class SessionService:
    @staticmethod
    async def create_session(
        db: AsyncSession,
        user_id: str,
        refresh_token_hash: str,
        device_info: Optional[str] = None,
        ip_address: Optional[str] = None,
    ) -> Session:
        """Create a new Session for a user."""
        expires_at = datetime.utcnow() + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
        session = Session(
            user_id=user_id,
            refresh_token_hash=refresh_token_hash,
            device_info=device_info,
            ip_address=ip_address,
            expires_at=expires_at,
        )
        db.add(session)
        await db.commit()
        await db.refresh(session)
        return session

    @staticmethod
    async def get_session_by_hash(db: AsyncSession, token_hash: str) -> Optional[Session]:
        """Look up a session by its refresh token hash."""
        result = await db.execute(
            select(Session).where(Session.refresh_token_hash == token_hash)
        )
        return result.scalar_one_or_none()

    @staticmethod
    async def update_last_used(db: AsyncSession, session: Session) -> Session:
        """Update last_used_at on the session."""
        session.last_used_at = datetime.utcnow()
        db.add(session)
        await db.commit()
        await db.refresh(session)
        return session

    @staticmethod
    async def revoke_session(db: AsyncSession, session_id: str) -> bool:
        """Mark a session as revoked."""
        result = await db.execute(
            select(Session).where(Session.id == session_id)
        )
        session = result.scalar_one_or_none()
        if session:
            session.is_revoked = True
            db.add(session)
            await db.commit()
            return True
        return False

    @staticmethod
    async def revoke_all_user_sessions(db: AsyncSession, user_id: str) -> int:
        """Revoke all active sessions for a given user."""
        result = await db.execute(
            select(Session).where(Session.user_id == user_id, Session.is_revoked == False)
        )
        sessions = result.scalars().all()
        count = 0
        for session in sessions:
            session.is_revoked = True
            db.add(session)
            count += 1
        if count > 0:
            await db.commit()
        return count

    @staticmethod
    async def list_active_sessions(db: AsyncSession, user_id: str) -> List[Session]:
        """List all non-revoked, non-expired sessions for a user."""
        result = await db.execute(
            select(Session).where(
                Session.user_id == user_id,
                Session.is_revoked == False,
                Session.expires_at > datetime.utcnow()
            )
        )
        return list(result.scalars().all())

    @staticmethod
    async def rotate_session(
        db: AsyncSession,
        old_session: Session,
        new_refresh_token_hash: str,
        device_info: Optional[str] = None,
        ip_address: Optional[str] = None,
    ) -> Session:
        """Revoke the old session and create a new one under token rotation."""
        old_session.is_revoked = True
        db.add(old_session)
        
        expires_at = datetime.utcnow() + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
        new_session = Session(
            user_id=old_session.user_id,
            refresh_token_hash=new_refresh_token_hash,
            device_info=device_info or old_session.device_info,
            ip_address=ip_address or old_session.ip_address,
            expires_at=expires_at,
        )
        db.add(new_session)
        await db.commit()
        await db.refresh(new_session)
        return new_session
