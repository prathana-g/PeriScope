"""
Centralized configuration for PeriScope.
All configurable values must be defined here.
"""

import os
from dotenv import load_dotenv

load_dotenv()


class Settings:
    """Application settings loaded from environment variables."""

    # MongoDB
    MONGO_URI: str = os.getenv("MONGO_URI", "mongodb://localhost:27017")
    MONGO_DB_NAME: str = os.getenv("MONGO_DB_NAME", "periscope")

    # Redis
    REDIS_URL: str = os.getenv("REDIS_URL", "redis://localhost:6379/0")

    # Celery
    CELERY_BROKER_URL: str = os.getenv("CELERY_BROKER_URL", "redis://localhost:6379/0")
    CELERY_RESULT_BACKEND: str = os.getenv("CELERY_RESULT_BACKEND", "redis://localhost:6379/1")

    # API
    API_HOST: str = os.getenv("API_HOST", "0.0.0.0")
    API_PORT: int = int(os.getenv("API_PORT", "8000"))
    API_PREFIX: str = "/api/v1"
    CORS_ORIGINS: list = os.getenv("CORS_ORIGINS", "http://localhost:3000").split(",")

    # Tool paths
    SUBFINDER_PATH: str = os.getenv("SUBFINDER_PATH", "subfinder")
    AMASS_PATH: str = os.getenv("AMASS_PATH", "amass")
    NMAP_PATH: str = os.getenv("NMAP_PATH", "nmap")
    HTTPX_PATH: str = os.getenv("HTTPX_PATH", "httpx")
    NUCLEI_PATH: str = os.getenv("NUCLEI_PATH", "nuclei")
    WAPPALYZER_PATH: str = os.getenv("WAPPALYZER_PATH", "wappalyzer")

    # Timeouts (seconds)
    DEFAULT_TOOL_TIMEOUT: int = int(os.getenv("DEFAULT_TOOL_TIMEOUT", "300"))
    SCAN_GLOBAL_TIMEOUT: int = int(os.getenv("SCAN_GLOBAL_TIMEOUT", "3600"))

    # Environment
    ENV: str = os.getenv("ENV", "development")
    DEBUG: bool = os.getenv("DEBUG", "true").lower() == "true"


settings = Settings()
