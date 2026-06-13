from fastapi import APIRouter, Depends, Request, Response, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from app.api.deps import get_db, get_current_user
from app.schemas.auth import (
    RegisterRequest,
    LoginRequest,
    TokenResponse,
    TokenRefreshResponse,
    VerifyEmailRequest,
    ForgotPasswordRequest,
    ResetPasswordRequest,
)
from app.schemas.user import UserRead
from app.services.auth_service import AuthService
from app.core.config import settings
from app.models.user import User

router = APIRouter()

@router.post("/register", response_model=UserRead, status_code=status.HTTP_201_CREATED)
async def register(
    req: RegisterRequest,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    """
    Register a new user.
    Forces email verification and sends placeholder details to console.
    """
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    user = await AuthService.register_user(
        db=db,
        req=req,
        ip_address=ip_address,
        user_agent=user_agent
    )
    return user

@router.post("/verify-email")
async def verify_email(
    req: VerifyEmailRequest,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    """
    Verify user's email using verification token.
    """
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    await AuthService.verify_email(
        db=db,
        token=req.token,
        ip_address=ip_address,
        user_agent=user_agent
    )
    return {"message": "Email verified successfully"}

@router.post("/login", response_model=TokenResponse)
async def login(
    response: Response,
    request: Request,
    req: LoginRequest,
    db: AsyncSession = Depends(get_db)
):
    """
    Log in a user. Creates a session, issues an access token, and sets refresh token cookie.
    """
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    
    access_token, refresh_token, user = await AuthService.login_user(
        db=db,
        email=req.email,
        plain_password=req.password,
        ip_address=ip_address,
        user_agent=user_agent
    )
    
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        samesite="lax",
        secure=settings.ENVIRONMENT == "production",
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 3600,
    )
    
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        "user": user
    }

@router.post("/refresh", response_model=TokenRefreshResponse)
async def refresh(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db)
):
    """
    Rotate refresh token and issue a new access token.
    """
    refresh_token = request.cookies.get("refresh_token")
    if not refresh_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token cookie missing"
        )
        
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    
    access_token, new_refresh_token = await AuthService.refresh_token(
        db=db,
        refresh_token=refresh_token,
        ip_address=ip_address,
        user_agent=user_agent
    )
    
    response.set_cookie(
        key="refresh_token",
        value=new_refresh_token,
        httponly=True,
        samesite="lax",
        secure=settings.ENVIRONMENT == "production",
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 3600,
    )
    
    return {
        "access_token": access_token,
        "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    }

@router.post("/logout")
async def logout(
    request: Request,
    response: Response,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """
    Log out current user and revoke session.
    """
    refresh_token = request.cookies.get("refresh_token")
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    
    if refresh_token:
        await AuthService.logout_user(
            db=db,
            user_id=current_user.id,
            refresh_token=refresh_token,
            ip_address=ip_address,
            user_agent=user_agent
        )
        
    response.delete_cookie(
        key="refresh_token",
        httponly=True,
        samesite="lax",
        secure=settings.ENVIRONMENT == "production"
    )
    
    return {"message": "Logged out successfully"}

@router.post("/logout-all")
async def logout_all(
    request: Request,
    response: Response,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """
    Log out user from all active sessions (revoke all sessions).
    """
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    
    count = await AuthService.logout_all_sessions(
        db=db,
        user_id=current_user.id,
        ip_address=ip_address,
        user_agent=user_agent
    )
    
    response.delete_cookie(
        key="refresh_token",
        httponly=True,
        samesite="lax",
        secure=settings.ENVIRONMENT == "production"
    )
    
    return {
        "message": "All sessions revoked",
        "sessions_revoked": count
    }

@router.post("/forgot-password")
async def forgot_password(
    req: ForgotPasswordRequest,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    """
    Generate password reset token if email exists. Always returns 200.
    """
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    
    await AuthService.forgot_password(
        db=db,
        email=req.email,
        ip_address=ip_address,
        user_agent=user_agent
    )
    return {"message": "If that email exists, a reset link was sent"}

@router.post("/reset-password")
async def reset_password(
    req: ResetPasswordRequest,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    """
    Validate reset token and update user password.
    """
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    
    await AuthService.reset_password(
        db=db,
        token=req.token,
        new_password=req.new_password,
        ip_address=ip_address,
        user_agent=user_agent
    )
    return {"message": "Password updated successfully"}
