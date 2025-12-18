"""
Configuration module using pydantic-settings for secure environment variable management.
"""
from pydantic_settings import BaseSettings, SettingsConfigDict
from functools import lru_cache


class Settings(BaseSettings):
    """
    Application settings loaded from environment variables.
    Never hardcode API keys - they are loaded from .env file.
    """
    
    # API Keys
    gemini_api_key: str
    groq_api_key: str
    
    # Application Settings
    app_name: str = "Secure AI Gateway"
    app_version: str = "1.0.0"
    debug: bool = False
    
    # Model defaults
    gemini_model: str = "gemini-1.5-flash"
    groq_model: str = "llama-3.1-70b-versatile"
    
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore"
    )


@lru_cache()
def get_settings() -> Settings:
    """
    Cached settings instance to avoid reloading .env on every request.
    """
    return Settings()
