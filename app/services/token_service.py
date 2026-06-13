from typing import Dict, List
from app.core import security

class TokenService:
    @staticmethod
    def generate_access_token(user_id: str, email: str, roles: List[str]) -> str:
        """Generate a new access token JWT."""
        return security.create_access_token(str(user_id), email, roles)

    @staticmethod
    def generate_refresh_token(user_id: str, session_id: str) -> str:
        """Generate a new refresh token JWT."""
        return security.create_refresh_token(str(user_id), str(session_id))

    @staticmethod
    def generate_verification_token(user_id: str) -> str:
        """Generate a new email verification token JWT."""
        return security.create_email_verification_token(str(user_id))

    @staticmethod
    def generate_password_reset_token(user_id: str) -> str:
        """Generate a new password reset token JWT."""
        return security.create_password_reset_token(str(user_id))

    @staticmethod
    def verify_token(token: str) -> Dict:
        """Decode and verify a JWT, raising HTTPException if invalid/expired."""
        return security.decode_token(token)

    @staticmethod
    def hash_token(token: str) -> str:
        """Get the SHA-256 hash representation of a raw token string."""
        return security.hash_token(token)
