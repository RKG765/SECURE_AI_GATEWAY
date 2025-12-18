"""
Database module using SQLAlchemy for SQLite database management.
Handles all database models and session management.
"""
from sqlalchemy import create_engine, Column, Integer, String, Boolean, DateTime, Text, ForeignKey, Float
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, relationship
from datetime import datetime
import os

# Database path
DATABASE_PATH = os.path.join(os.path.dirname(__file__), "gateway.db")
DATABASE_URL = f"sqlite:///{DATABASE_PATH}"

# Create engine and session
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


# ============================================================================
# Database Models
# ============================================================================

class User(Base):
    """Company/User account model."""
    __tablename__ = "users"
    
    id = Column(Integer, primary_key=True, index=True)
    company_name = Column(String(255), nullable=False)
    email = Column(String(255), unique=True, index=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Relationships
    custom_rules = relationship("CustomRule", back_populates="owner", cascade="all, delete-orphan")
    api_keys = relationship("APIKey", back_populates="owner", cascade="all, delete-orphan")
    activity_logs = relationship("ActivityLog", back_populates="owner", cascade="all, delete-orphan")


class CustomRule(Base):
    """Custom firewall rule defined by a company."""
    __tablename__ = "custom_rules"
    
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    
    # Rule definition
    pattern = Column(Text, nullable=False)  # Regex pattern
    description = Column(String(255), nullable=False)
    threat_level = Column(String(20), default="HIGH")  # LOW, MEDIUM, HIGH, CRITICAL
    is_enabled = Column(Boolean, default=True)
    
    # Metadata
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Relationships
    owner = relationship("User", back_populates="custom_rules")


class APIKey(Base):
    """API key for authentication."""
    __tablename__ = "api_keys"
    
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    
    key = Column(String(64), unique=True, index=True, nullable=False)
    name = Column(String(100), nullable=False)  # Friendly name for the key
    is_active = Column(Boolean, default=True)
    
    # Usage tracking
    last_used_at = Column(DateTime, nullable=True)
    usage_count = Column(Integer, default=0)
    
    # Metadata
    created_at = Column(DateTime, default=datetime.utcnow)
    
    # Relationships
    owner = relationship("User", back_populates="api_keys")


class ActivityLog(Base):
    """Activity log for all requests."""
    __tablename__ = "activity_logs"
    
    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    
    # Request details
    prompt_preview = Column(String(200))  # First 200 chars of prompt
    provider = Column(String(20))  # gemini, groq
    was_blocked = Column(Boolean, default=False)
    block_reason = Column(String(255), nullable=True)
    threat_level = Column(String(20), nullable=True)
    
    # Performance
    response_time_ms = Column(Float, nullable=True)
    
    # API key used
    api_key_id = Column(Integer, ForeignKey("api_keys.id"), nullable=True)
    
    # Metadata
    ip_address = Column(String(45), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    
    # Relationships
    owner = relationship("User", back_populates="activity_logs")


# ============================================================================
# Database Functions
# ============================================================================

def init_db():
    """Initialize the database and create all tables."""
    Base.metadata.create_all(bind=engine)


def get_db():
    """
    Dependency to get database session.
    Used with FastAPI's Depends().
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# Initialize database on module import
init_db()
