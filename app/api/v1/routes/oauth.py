from fastapi import APIRouter, Depends, Request, HTTPException, status
from fastapi.responses import RedirectResponse
from sqlalchemy.ext.asyncio import AsyncSession
from app.api.deps import get_db, get_redis
from app.services.oauth_service import OAuthService
from app.core.config import settings

router = APIRouter()

@router.get("/oauth/{provider}/authorize")
async def oauth_authorize(
    provider: str,
    request: Request,
    redis_client = Depends(get_redis)
):
    """
    Generate the authorization URL for Google/GitHub and redirect the user's browser.
    """
    if provider not in ["google", "github"]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid OAuth provider. Choose 'google' or 'github'."
        )
        
    # Build redirect_uri dynamically based on the current host request
    redirect_uri = str(request.url_for("oauth_callback", provider=provider))
    if "http://" in redirect_uri and settings.ENVIRONMENT == "production":
        redirect_uri = redirect_uri.replace("http://", "https://")
        
    url = await OAuthService.generate_authorize_url(
        provider=provider,
        redis_client=redis_client,
        redirect_uri=redirect_uri
    )
    return RedirectResponse(url)

@router.get("/oauth/{provider}/callback", name="oauth_callback")
async def oauth_callback(
    provider: str,
    code: str,
    state: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
    redis_client = Depends(get_redis)
):
    """
    Callback endpoint for Google/GitHub. Exchanges code for user info,
    logs user in, sets refresh cookie, and redirects user to frontend with access_token.
    """
    if provider not in ["google", "github"]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid OAuth provider. Choose 'google' or 'github'."
        )
        
    redirect_uri = str(request.url_for("oauth_callback", provider=provider))
    if "http://" in redirect_uri and settings.ENVIRONMENT == "production":
        redirect_uri = redirect_uri.replace("http://", "https://")
        
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    
    access_token, refresh_token, user = await OAuthService.handle_callback(
        provider=provider,
        code=code,
        state=state,
        redis_client=redis_client,
        db=db,
        redirect_uri=redirect_uri,
        ip_address=ip_address,
        user_agent=user_agent
    )
    
    # Redirect to the frontend callback handler with the access token as a query param
    # and set the refresh token inside a secure httpOnly cookie.
    frontend_redirect_url = f"{settings.FRONTEND_URL}/oauth-callback?access_token={access_token}"
    response = RedirectResponse(url=frontend_redirect_url)
    
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        samesite="lax",
        secure=settings.ENVIRONMENT == "production",
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 3600,
    )
    return response
