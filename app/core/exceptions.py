from fastapi import HTTPException, status

class BaseAPIException(HTTPException):
    def __init__(self, status_code: int, detail: str, headers: dict = None):
        super().__init__(status_code=status_code, detail=detail, headers=headers)

class CredentialsException(BaseAPIException):
    def __init__(self, detail: str = "Could not validate credentials"):
        super().__init__(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=detail,
            headers={"WWW-Authenticate": "Bearer"}
        )

class PermissionDeniedException(BaseAPIException):
    def __init__(self, detail: str = "Insufficient permissions", required: str = None):
        msg = detail
        if required:
            super().__init__(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"error": msg, "required": required}
            )
        else:
            super().__init__(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=msg
            )

class UserAlreadyExistsException(BaseAPIException):
    def __init__(self, detail: str = "Email or username already registered"):
        super().__init__(
            status_code=status.HTTP_409_CONFLICT,
            detail=detail
        )

class WeakPasswordException(BaseAPIException):
    def __init__(self, detail: str = "Password does not meet complexity requirements"):
        super().__init__(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=detail
        )

class UserInactiveException(BaseAPIException):
    def __init__(self, detail: str = "User account is inactive"):
        super().__init__(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=detail
        )

class UserUnverifiedException(BaseAPIException):
    def __init__(self, detail: str = "User email is not verified"):
        super().__init__(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=detail
        )

class InvalidTokenException(BaseAPIException):
    def __init__(self, detail: str = "Invalid or expired token"):
        super().__init__(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=detail,
            headers={"WWW-Authenticate": "Bearer"}
        )

class NotFoundException(BaseAPIException):
    def __init__(self, detail: str = "Resource not found"):
        super().__init__(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=detail
        )
