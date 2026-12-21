from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


ROOT_ENV_FILE = Path(__file__).resolve().parents[3] / ".env"


class Settings(BaseSettings):
    """Centralized, strongly typed application configuration."""

    model_config = SettingsConfigDict(
        env_file=str(ROOT_ENV_FILE),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Application
    app_name: str = "SecureVault"
    app_version: str = "0.12.0-phase12"
    app_env: str = "development"
    debug: bool = False
    api_v1_prefix: str = "/api/v1"
    backend_host: str = "0.0.0.0"
    backend_port: int = 8000
    frontend_url: str = "http://localhost:5173"
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173,tauri://localhost"

    # Security & Auth
    jwt_secret_key: str = Field(default="dev-only-insecure-change-before-production")
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 14
    mfa_encryption_key: str = ""
    audit_signing_private_key_b64: str = ""
    audit_signing_key_id: str = "audit-key-v1"

    # PostgreSQL
    database_url: str = (
        "postgresql+psycopg://securevault_app:securevault_dev_change_me@localhost:5432/securevault"
    )
    db_pool_size: int = 10
    db_max_overflow: int = 20
    db_echo: bool = False

    # Redis & Celery
    redis_url: str = "redis://localhost:6379/0"
    celery_broker_url: str = "redis://localhost:6379/1"
    celery_result_backend: str = "redis://localhost:6379/2"

    # AWS Cloud Integration
    aws_region: str = "us-east-1"
    aws_access_key_id: str = ""
    aws_secret_access_key: str = ""
    aws_session_token: str = ""
    aws_s3_bucket: str = ""
    aws_s3_dr_replica_bucket: str = ""
    aws_s3_audit_checkpoint_bucket: str = ""
    aws_s3_presigned_url_expire_seconds: int = 900
    aws_kms_infra_key_arn: str = ""

    # Rate Limiting
    rate_limit_enabled: bool = True
    rate_limit_auth_per_minute: int = 10
    rate_limit_api_per_minute: int = 120

    @property
    def cors_origin_list(self) -> List[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def aws_s3_configured(self) -> bool:
        """Returns True only when an S3 bucket is explicitly configured."""
        return bool(self.aws_s3_bucket.strip())


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
