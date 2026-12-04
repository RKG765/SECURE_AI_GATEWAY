"""
Authentication module for JWT-based authentication.
Handles password hashing, token generation, and validation.
"""
from datetime import datetime, timedelta
from typing import Optional
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from jose import JWTError, jwt
from passlib.context import CryptContext
from sqlalchemy.orm import Session
from pydantic import BaseModel, EmailStr, Field
import secrets

from database import get_db, User, APIKey
from config import get_settings


# ============================================================================
# Configuration
# ============================================================================

# JWT Settings: the signing secret comes from JWT_SECRET in the environment / .env
SECRET_KEY = get_settings().jwt_secret
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_HOURS = 24

# Password hashing
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# HTTP Bearer token scheme
security = HTTPBearer()


# ============================================================================
# Pydantic Models
# ============================================================================

class UserCreate(BaseModel):
    """Request model for user registration."""
    company_name: str = Field(..., min_length=2, max_length=255)
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=100)


class UserLogin(BaseModel):
    """Request model for user login."""
    email: EmailStr
    password: str


class Token(BaseModel):
    """Response model for authentication token."""
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class UserResponse(BaseModel):
    """Response model for user data."""
    id: int
    company_name: str
    email: str
    is_active: bool
    created_at: datetime

    class Config:
        from_attributes = True


# ============================================================================
# Password Functions
# ============================================================================

def hash_password(password: str) -> str:
    """Hash a password using bcrypt."""
    return pwd_context.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a password against its hash."""
    return pwd_context.verify(plain_password, hashed_password)


# ============================================================================
# JWT Functions
# ============================================================================

def create_access_token(user_id: int) -> tuple[str, int]:
    """
    Create a JWT access token for a user.
    
    Returns:
        Tuple of (token, expires_in_seconds)
    """
    expires_delta = timedelta(hours=ACCESS_TOKEN_EXPIRE_HOURS)
    expire = datetime.utcnow() + expires_delta
    
    to_encode = {
        "sub": str(user_id),
        "exp": expire,
        "iat": datetime.utcnow(),
        "type": "access"
    }
    
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt, int(expires_delta.total_seconds())


def decode_access_token(token: str) -> Optional[int]:
    """
    Decode and validate a JWT token.
    
    Returns:
        User ID if valid, None otherwise.
    """
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id = payload.get("sub")
        if user_id is None:
            return None
        return int(user_id)
    except JWTError:
        return None


# ============================================================================
# API Key Functions
# ============================================================================

def generate_api_key() -> str:
    """Generate a secure random API key."""
    return f"sk-gw-{secrets.token_hex(24)}"


def validate_api_key(api_key: str, db: Session) -> Optional[APIKey]:
    """
    Validate an API key and return the APIKey object if valid.
    Also updates usage statistics.
    """
    key_obj = db.query(APIKey).filter(
        APIKey.key == api_key,
        APIKey.is_active == True
    ).first()
    
    if key_obj:
        key_obj.last_used_at = datetime.utcnow()
        key_obj.usage_count += 1
        db.commit()
        return key_obj
    
    return None


# ============================================================================
# FastAPI Dependencies
# ============================================================================

async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db)
) -> User:
    """
    Dependency to get the current authenticated user from JWT token.
    
    Raises:
        HTTPException 401: If token is invalid or user not found.
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    
    token = credentials.credentials
    user_id = decode_access_token(token)
    
    if user_id is None:
        raise credentials_exception
    
    user = db.query(User).filter(User.id == user_id).first()
    
    if user is None:
        raise credentials_exception
    
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated"
        )
    
    return user


async def get_user_from_api_key(
    api_key: str,
    db: Session
) -> Optional[User]:
    """
    Get user from API key for chat endpoints.
    
    Returns:
        User if API key is valid, None otherwise.
    """
    key_obj = validate_api_key(api_key, db)
    if key_obj:
        return db.query(User).filter(User.id == key_obj.owner_id).first()
    return None
