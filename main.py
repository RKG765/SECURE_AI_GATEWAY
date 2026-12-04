"""
Secure AI Gateway - Main FastAPI Application
A production-ready middleware for secure LLM interactions with streaming support.
"""
from fastapi import FastAPI, HTTPException, status, Depends, Header, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sse_starlette.sse import EventSourceResponse
from sqlalchemy.orm import Session
from typing import Literal, AsyncGenerator, Optional
import json
import time
import os

from config import get_settings
from security import scan_prompt, scan_prompt_with_custom_rules, PromptInjectionDetected, get_threat_patterns_info
from llm_service import get_llm_service, LLMServiceError, ProviderType
from database import get_db, init_db, ActivityLog
from auth import validate_api_key, get_user_from_api_key
from routers import auth_router, dashboard_router


# Initialize FastAPI app
settings = get_settings()
app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="A secure middleware gateway for LLM interactions with prompt firewall protection.",
    docs_url="/docs",
    redoc_url="/redoc",
)

# CORS middleware for cross-origin requests
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include authentication and dashboard routers
app.include_router(auth_router.router)
app.include_router(dashboard_router.router)

# Mount static files for frontend
static_dir = os.path.join(os.path.dirname(__file__), "static")
if os.path.exists(static_dir):
    app.mount("/static", StaticFiles(directory=static_dir, html=True), name="static")


# ============================================================================
# Request/Response Models
# ============================================================================

class ChatRequest(BaseModel):
    """Request model for chat completions."""
    message: str = Field(
        ..., 
        min_length=1, 
        max_length=32000,
        description="The user's message to send to the LLM."
    )
    provider: ProviderType = Field(
        default="groq",
        description="LLM provider to use: 'gemini' or 'groq'."
    )
    stream: bool = Field(
        default=True,
        description="Whether to stream the response."
    )

    class Config:
        json_schema_extra = {
            "example": {
                "message": "Explain quantum computing in simple terms.",
                "provider": "groq",
                "stream": True
            }
        }


class SecurityScanResult(BaseModel):
    """Response model for security scan results."""
    is_safe: bool
    message: str
    scanned_at: float


class ErrorResponse(BaseModel):
    """Standard error response model."""
    error: str
    detail: str
    threat_level: str | None = None


# ============================================================================
# Endpoints
# ============================================================================

@app.get("/", tags=["Health"])
async def root():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "service": settings.app_name,
        "version": settings.app_version,
    }


@app.get("/v1/security/patterns", tags=["Security"])
async def list_security_patterns():
    """
    List all configured threat patterns.
    Useful for transparency and documentation.
    """
    return {
        "patterns": get_threat_patterns_info(),
        "total_patterns": len(get_threat_patterns_info())
    }


@app.post("/v1/security/scan", response_model=SecurityScanResult, tags=["Security"])
async def scan_prompt_endpoint(request: ChatRequest):
    """
    Scan a prompt for security threats without sending to LLM.
    Useful for pre-validation in client applications.
    """
    try:
        scan_prompt(request.message)
        return SecurityScanResult(
            is_safe=True,
            message="Prompt passed security scan.",
            scanned_at=time.time()
        )
    except PromptInjectionDetected as e:
        return SecurityScanResult(
            is_safe=False,
            message=e.message,
            scanned_at=time.time()
        )


@app.post("/v1/chat/completions", tags=["Chat"])
async def chat_completions(
    request: ChatRequest,
    http_request: Request,
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    db: Session = Depends(get_db)
):
    """
    Main chat completion endpoint with security scanning and streaming.
    
    **Authentication**: Include your API key in the `X-API-Key` header.
    
    Flow:
    1. Validate API key
    2. Scan prompt for malicious patterns (including custom rules)
    3. Route to appropriate LLM provider
    4. Stream response back to client
    5. Log activity
    
    Raises:
        HTTPException 401: If API key is missing or invalid
        HTTPException 400: If prompt injection is detected
        HTTPException 500: If LLM service encounters an error
    """
    start_time = time.time()
    user = None
    was_blocked = False
    block_reason = None
    threat_level = None
    
    # Step 0: Validate API Key (required, so nobody can spend the LLM keys anonymously)
    if not x_api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-API-Key header"
        )
    user = await get_user_from_api_key(x_api_key, db)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key"
        )
    
    # Step 1: Security Scan
    try:
        if user:
            # Scan with custom rules for authenticated users
            scan_prompt_with_custom_rules(request.message, db, user.id)
        else:
            # Default scan for unauthenticated users
            scan_prompt(request.message)
    except PromptInjectionDetected as e:
        was_blocked = True
        block_reason = e.message
        threat_level = e.threat_level
        
        # Log the blocked request
        if user:
            log_entry = ActivityLog(
                owner_id=user.id,
                prompt_preview=request.message[:200] if request.message else None,
                provider=request.provider,
                was_blocked=True,
                block_reason=block_reason,
                threat_level=threat_level,
                response_time_ms=(time.time() - start_time) * 1000,
                ip_address=http_request.client.host if http_request.client else None
            )
            db.add(log_entry)
            db.commit()
        
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "error": "PROMPT_INJECTION_DETECTED",
                "message": e.message,
                "threat_level": e.threat_level,
            }
        )
    
    # Step 2 & 3: Get LLM response and stream
    llm_service = get_llm_service()
    
    if request.stream:
        # Streaming response using Server-Sent Events
        async def generate_stream() -> AsyncGenerator[dict, None]:
            try:
                async for chunk in llm_service.get_llm_response(
                    message=request.message,
                    provider=request.provider
                ):
                    yield {
                        "event": "message",
                        "data": json.dumps({
                            "content": chunk,
                            "provider": request.provider,
                            "done": False
                        })
                    }
                
                # Send completion signal
                yield {
                    "event": "message",
                    "data": json.dumps({
                        "content": "",
                        "provider": request.provider,
                        "done": True
                    })
                }
                
                # Log successful request
                if user:
                    log_entry = ActivityLog(
                        owner_id=user.id,
                        prompt_preview=request.message[:200] if request.message else None,
                        provider=request.provider,
                        was_blocked=False,
                        response_time_ms=(time.time() - start_time) * 1000,
                        ip_address=http_request.client.host if http_request.client else None
                    )
                    db.add(log_entry)
                    db.commit()
                
            except LLMServiceError as e:
                yield {
                    "event": "error",
                    "data": json.dumps({
                        "error": "LLM_SERVICE_ERROR",
                        "message": e.message,
                        "provider": e.provider
                    })
                }
            except Exception as e:
                yield {
                    "event": "error",
                    "data": json.dumps({
                        "error": "INTERNAL_ERROR",
                        "message": str(e)
                    })
                }
        
        return EventSourceResponse(generate_stream())
    
    else:
        # Non-streaming response - collect all chunks
        try:
            full_response = ""
            async for chunk in llm_service.get_llm_response(
                message=request.message,
                provider=request.provider
            ):
                full_response += chunk
            
            # Log successful request
            if user:
                log_entry = ActivityLog(
                    owner_id=user.id,
                    prompt_preview=request.message[:200] if request.message else None,
                    provider=request.provider,
                    was_blocked=False,
                    response_time_ms=(time.time() - start_time) * 1000,
                    ip_address=http_request.client.host if http_request.client else None
                )
                db.add(log_entry)
                db.commit()
            
            return {
                "content": full_response,
                "provider": request.provider,
                "model": settings.gemini_model if request.provider == "gemini" else settings.groq_model,
            }
            
        except LLMServiceError as e:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail={
                    "error": "LLM_SERVICE_ERROR",
                    "message": e.message,
                    "provider": e.provider
                }
            )


# ============================================================================
# Exception Handlers
# ============================================================================

@app.exception_handler(PromptInjectionDetected)
async def prompt_injection_handler(request, exc: PromptInjectionDetected):
    """Global handler for prompt injection exceptions."""
    return JSONResponse(
        status_code=status.HTTP_400_BAD_REQUEST,
        content={
            "error": "PROMPT_INJECTION_DETECTED",
            "detail": exc.message,
            "threat_level": exc.threat_level,
        }
    )


@app.exception_handler(LLMServiceError)
async def llm_service_error_handler(request, exc: LLMServiceError):
    """Global handler for LLM service errors."""
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "error": "LLM_SERVICE_ERROR",
            "detail": exc.message,
            "provider": exc.provider,
        }
    )


# ============================================================================
# Application Entry Point
# ============================================================================

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=settings.debug,
        log_level="info"
    )
