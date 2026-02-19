import os
import time
from typing import Any, Optional

import jwt
from passlib.context import CryptContext
from fastapi import HTTPException, status, Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

# Password hashing context.
# Using bcrypt (common + acceptable for exam tasks).
# Note: bcrypt effectively limits passwords to 72 bytes (after UTF-8 encoding).
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# HTTP Bearer auth handler for FastAPI.
# auto_error=False lets us customize the error message (instead of FastAPI raising automatically).
bearer_scheme = HTTPBearer(auto_error=False)

# JWT settings read from environment variables (with safe-ish defaults for local dev).
# In production, you MUST set JWT_SECRET to a strong random value.
JWT_SECRET = os.getenv("JWT_SECRET", "change_me")
JWT_ALG = os.getenv("JWT_ALG", "HS256")
JWT_EXPIRE_MINUTES = int(os.getenv("JWT_EXPIRE_MINUTES", "240"))  # default: 4 hours


def hash_password(password: str) -> str:
    """
    Hash a plaintext password using the configured passlib context.
    Store this hash in the database (never store plaintext passwords).
    """
    return pwd_context.hash(password)


def verify_password(plain: str, hashed: str) -> bool:
    """
    Verify a plaintext password against a stored password hash.
    Returns True if they match, False otherwise.
    """
    return pwd_context.verify(plain, hashed)


def create_access_token(subject_email: str) -> str:
    """
    Create a signed JWT access token.

    - sub: "subject" (here we store the user's email)
    - iat: issued-at timestamp
    - exp: expiration timestamp
    """
    now = int(time.time())
    exp = now + JWT_EXPIRE_MINUTES * 60
    payload = {"sub": subject_email, "exp": exp, "iat": now}

    # jwt.encode returns a string token (PyJWT).
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALG)


def decode_token(token: str) -> dict[str, Any]:
    """
    Decode and validate a JWT token.

    Raises:
      - 401 Token expired (ExpiredSignatureError)
      - 401 Invalid token (InvalidTokenError)
    """
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALG])
    except jwt.ExpiredSignatureError:
        # Token was valid but expired.
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token expired",
        )
    except jwt.InvalidTokenError:
        # Signature invalid, wrong secret, wrong alg, malformed token, etc.
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
        )


def require_user_email(
    creds: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
) -> str:
    """
    FastAPI dependency that enforces Bearer auth and returns the authenticated user's email.

    Usage example:
        @router.get("/protected")
        def protected_route(user_email: str = Depends(require_user_email)):
            return {"email": user_email}

    Steps:
      1) Ensure Authorization header exists and is "Bearer <token>"
      2) Decode token
      3) Read 'sub' claim as user email
    """
    # If there's no Authorization header, creds will be None (because auto_error=False).
    if creds is None or creds.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing bearer token",
        )

    # creds.credentials is the token part after "Bearer".
    payload = decode_token(creds.credentials)

    # We expect the email in "sub" (subject).
    email = payload.get("sub")
    if not email:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token payload",
        )

    return str(email)
