import uuid
from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db, get_current_user
from app.models.user import User
from app.schemas.session import SessionRead
from app.services.session_service import SessionService

router = APIRouter()

@router.get("/me", response_model=List[SessionRead])
async def get_my_sessions(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """
    List all active, non-revoked, and non-expired sessions for the logged-in user.
    """
    sessions = await SessionService.list_active_sessions(db, current_user.id)
    return sessions

@router.delete("/{session_id}")
async def revoke_session(
    session_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """
    Revoke a specific active session.
    """
    active_sessions = await SessionService.list_active_sessions(db, current_user.id)
    session_ids = [s.id for s in active_sessions]
    
    if session_id not in session_ids:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Active session not found or does not belong to the user"
        )
        
    await SessionService.revoke_session(db, str(session_id))
    return {"message": "Session revoked successfully"}
