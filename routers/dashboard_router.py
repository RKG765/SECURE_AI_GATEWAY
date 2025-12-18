"""
Dashboard router for managing custom rules, API keys, and viewing logs.
All endpoints require authentication.
"""
from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.orm import Session
from sqlalchemy import desc, func
from pydantic import BaseModel, Field
from typing import Optional, List
from datetime import datetime, timedelta
import re

from database import get_db, User, CustomRule, APIKey, ActivityLog
from auth import get_current_user, generate_api_key

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


# ============================================================================
# Pydantic Models
# ============================================================================

class RuleCreate(BaseModel):
    """Request model for creating a custom rule."""
    pattern: str = Field(..., min_length=1, description="Regex pattern to match")
    description: str = Field(..., min_length=1, max_length=255)
    threat_level: str = Field(default="HIGH", pattern="^(LOW|MEDIUM|HIGH|CRITICAL)$")
    is_enabled: bool = True


class RuleUpdate(BaseModel):
    """Request model for updating a custom rule."""
    pattern: Optional[str] = None
    description: Optional[str] = None
    threat_level: Optional[str] = None
    is_enabled: Optional[bool] = None


class RuleResponse(BaseModel):
    """Response model for a custom rule."""
    id: int
    pattern: str
    description: str
    threat_level: str
    is_enabled: bool
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


class APIKeyCreate(BaseModel):
    """Request model for creating an API key."""
    name: str = Field(..., min_length=1, max_length=100, description="Friendly name for the key")


class APIKeyResponse(BaseModel):
    """Response model for an API key."""
    id: int
    name: str
    key: str  # Only shown on creation, masked afterward
    is_active: bool
    last_used_at: Optional[datetime]
    usage_count: int
    created_at: datetime

    class Config:
        from_attributes = True


class ActivityLogResponse(BaseModel):
    """Response model for activity log entry."""
    id: int
    prompt_preview: Optional[str]
    provider: Optional[str]
    was_blocked: bool
    block_reason: Optional[str]
    threat_level: Optional[str]
    response_time_ms: Optional[float]
    ip_address: Optional[str]
    created_at: datetime

    class Config:
        from_attributes = True


class DashboardStats(BaseModel):
    """Response model for dashboard statistics."""
    total_requests: int
    blocked_requests: int
    block_rate: float
    total_rules: int
    active_rules: int
    total_api_keys: int
    active_api_keys: int
    requests_today: int
    blocked_today: int
    threat_breakdown: dict


class PaginatedLogs(BaseModel):
    """Paginated response for activity logs."""
    items: List[ActivityLogResponse]
    total: int
    page: int
    per_page: int
    total_pages: int


# ============================================================================
# Dashboard Statistics
# ============================================================================

@router.get("/stats", response_model=DashboardStats)
async def get_dashboard_stats(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get dashboard statistics and overview."""
    
    # Count totals
    total_requests = db.query(ActivityLog).filter(ActivityLog.owner_id == current_user.id).count()
    blocked_requests = db.query(ActivityLog).filter(
        ActivityLog.owner_id == current_user.id,
        ActivityLog.was_blocked == True
    ).count()
    
    # Today's stats
    today_start = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
    requests_today = db.query(ActivityLog).filter(
        ActivityLog.owner_id == current_user.id,
        ActivityLog.created_at >= today_start
    ).count()
    blocked_today = db.query(ActivityLog).filter(
        ActivityLog.owner_id == current_user.id,
        ActivityLog.was_blocked == True,
        ActivityLog.created_at >= today_start
    ).count()
    
    # Rules stats
    total_rules = db.query(CustomRule).filter(CustomRule.owner_id == current_user.id).count()
    active_rules = db.query(CustomRule).filter(
        CustomRule.owner_id == current_user.id,
        CustomRule.is_enabled == True
    ).count()
    
    # API keys stats
    total_api_keys = db.query(APIKey).filter(APIKey.owner_id == current_user.id).count()
    active_api_keys = db.query(APIKey).filter(
        APIKey.owner_id == current_user.id,
        APIKey.is_active == True
    ).count()
    
    # Threat level breakdown
    threat_breakdown = {}
    threat_counts = db.query(
        ActivityLog.threat_level,
        func.count(ActivityLog.id)
    ).filter(
        ActivityLog.owner_id == current_user.id,
        ActivityLog.was_blocked == True
    ).group_by(ActivityLog.threat_level).all()
    
    for level, count in threat_counts:
        if level:
            threat_breakdown[level] = count
    
    return DashboardStats(
        total_requests=total_requests,
        blocked_requests=blocked_requests,
        block_rate=round(blocked_requests / total_requests * 100, 2) if total_requests > 0 else 0,
        total_rules=total_rules,
        active_rules=active_rules,
        total_api_keys=total_api_keys,
        active_api_keys=active_api_keys,
        requests_today=requests_today,
        blocked_today=blocked_today,
        threat_breakdown=threat_breakdown
    )


# ============================================================================
# Custom Rules CRUD
# ============================================================================

@router.get("/rules", response_model=List[RuleResponse])
async def list_rules(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """List all custom firewall rules for the current company."""
    rules = db.query(CustomRule).filter(
        CustomRule.owner_id == current_user.id
    ).order_by(desc(CustomRule.created_at)).all()
    return rules


@router.post("/rules", response_model=RuleResponse, status_code=status.HTTP_201_CREATED)
async def create_rule(
    rule_data: RuleCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Create a new custom firewall rule.
    
    - **pattern**: Regex pattern to match against prompts
    - **description**: Human-readable description of what this rule catches
    - **threat_level**: LOW, MEDIUM, HIGH, or CRITICAL
    - **is_enabled**: Whether the rule is active
    """
    # Validate regex pattern
    try:
        re.compile(rule_data.pattern)
    except re.error as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid regex pattern: {str(e)}"
        )
    
    new_rule = CustomRule(
        owner_id=current_user.id,
        pattern=rule_data.pattern,
        description=rule_data.description,
        threat_level=rule_data.threat_level,
        is_enabled=rule_data.is_enabled
    )
    
    db.add(new_rule)
    db.commit()
    db.refresh(new_rule)
    
    return new_rule


@router.put("/rules/{rule_id}", response_model=RuleResponse)
async def update_rule(
    rule_id: int,
    rule_data: RuleUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Update an existing custom firewall rule."""
    rule = db.query(CustomRule).filter(
        CustomRule.id == rule_id,
        CustomRule.owner_id == current_user.id
    ).first()
    
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Rule not found"
        )
    
    # Validate regex pattern if being updated
    if rule_data.pattern:
        try:
            re.compile(rule_data.pattern)
        except re.error as e:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid regex pattern: {str(e)}"
            )
        rule.pattern = rule_data.pattern
    
    if rule_data.description is not None:
        rule.description = rule_data.description
    if rule_data.threat_level is not None:
        rule.threat_level = rule_data.threat_level
    if rule_data.is_enabled is not None:
        rule.is_enabled = rule_data.is_enabled
    
    db.commit()
    db.refresh(rule)
    
    return rule


@router.delete("/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_rule(
    rule_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Delete a custom firewall rule."""
    rule = db.query(CustomRule).filter(
        CustomRule.id == rule_id,
        CustomRule.owner_id == current_user.id
    ).first()
    
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Rule not found"
        )
    
    db.delete(rule)
    db.commit()


# ============================================================================
# Activity Logs
# ============================================================================

@router.get("/logs", response_model=PaginatedLogs)
async def get_activity_logs(
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=100),
    blocked_only: bool = Query(False),
    threat_level: Optional[str] = Query(None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Get paginated activity logs.
    
    - **page**: Page number (default: 1)
    - **per_page**: Items per page (default: 20, max: 100)
    - **blocked_only**: Only show blocked requests
    - **threat_level**: Filter by threat level
    """
    query = db.query(ActivityLog).filter(ActivityLog.owner_id == current_user.id)
    
    if blocked_only:
        query = query.filter(ActivityLog.was_blocked == True)
    
    if threat_level:
        query = query.filter(ActivityLog.threat_level == threat_level)
    
    total = query.count()
    total_pages = (total + per_page - 1) // per_page
    
    items = query.order_by(desc(ActivityLog.created_at))\
        .offset((page - 1) * per_page)\
        .limit(per_page)\
        .all()
    
    return PaginatedLogs(
        items=items,
        total=total,
        page=page,
        per_page=per_page,
        total_pages=total_pages
    )


# ============================================================================
# API Keys
# ============================================================================

@router.get("/api-keys", response_model=List[APIKeyResponse])
async def list_api_keys(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """List all API keys for the current company."""
    keys = db.query(APIKey).filter(
        APIKey.owner_id == current_user.id
    ).order_by(desc(APIKey.created_at)).all()
    
    # Mask the keys for security (only show first 12 and last 4 characters)
    masked_keys = []
    for key in keys:
        key_dict = {
            "id": key.id,
            "name": key.name,
            "key": key.key[:12] + "..." + key.key[-4:],  # Masked
            "is_active": key.is_active,
            "last_used_at": key.last_used_at,
            "usage_count": key.usage_count,
            "created_at": key.created_at
        }
        masked_keys.append(APIKeyResponse(**key_dict))
    
    return masked_keys


@router.post("/api-keys", response_model=APIKeyResponse, status_code=status.HTTP_201_CREATED)
async def create_api_key(
    key_data: APIKeyCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Generate a new API key.
    
    **Important**: The full key is only shown once on creation. Store it securely!
    """
    new_key = APIKey(
        owner_id=current_user.id,
        name=key_data.name,
        key=generate_api_key()
    )
    
    db.add(new_key)
    db.commit()
    db.refresh(new_key)
    
    # Return full key on creation (only time it's shown)
    return APIKeyResponse(
        id=new_key.id,
        name=new_key.name,
        key=new_key.key,  # Full key shown only on creation
        is_active=new_key.is_active,
        last_used_at=new_key.last_used_at,
        usage_count=new_key.usage_count,
        created_at=new_key.created_at
    )


@router.delete("/api-keys/{key_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_api_key(
    key_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Revoke (deactivate) an API key."""
    api_key = db.query(APIKey).filter(
        APIKey.id == key_id,
        APIKey.owner_id == current_user.id
    ).first()
    
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="API key not found"
        )
    
    api_key.is_active = False
    db.commit()
