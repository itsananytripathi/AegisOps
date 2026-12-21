"""Central application configuration with strict production validation."""

from __future__ import annotations

import secrets
from functools import lru_cache
from typing import Literal
from urllib.parse import urlparse

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Least-privilege Google OAuth scopes for AegisOps MVP.
# Explicitly excludes https://mail.google.com/, gmail.modify, gmail.send, and spreadsheets write.
GOOGLE_MVP_SCOPES: tuple[str, ...] = (
    "openid",
    "email",
    "profile",
    "https://www.googleapis.com/auth/spreadsheets.readonly",
    "https://www.googleapis.com/auth/gmail.readonly",
    "https://www.googleapis.com/auth/gmail.compose",
    "https://www.googleapis.com/auth/calendar.readonly",
    "https://www.googleapis.com/auth/calendar.events",
)

# Ephemeral dev-only secret generated per process when APP_SECRET_KEY is unset.
# Production startup explicitly rejects missing/weak secrets.
_DEV_EPHEMERAL_SECRET = secrets.token_urlsafe(48)


class Settings(BaseSettings):
    """Typed, environment-driven settings for AegisOps."""

    app_env: Literal["development", "test", "staging", "production"] = "development"
    app_host: str = "127.0.0.1"
    app_port: int = Field(default=8000, ge=1, le=65535)
    log_level: str = "INFO"
    default_timezone: str = "UTC"

    # Security & secrets
    app_secret_key: str = ""
    token_encryption_key: str = ""
    session_ttl_minutes: int = Field(default=480, ge=5, le=10080)
    proposal_ttl_minutes: int = Field(default=30, ge=1, le=1440)
    oauth_state_ttl_minutes: int = Field(default=10, ge=1, le=60)
    data_retention_days: int = Field(default=30, ge=1, le=3650)
    allowed_cors_origins: str = "http://localhost:8501,http://127.0.0.1:8501"
    cookie_secure: bool = False

    # LLM configuration
    openai_api_key: str | None = None
    openai_model: str = "gpt-4o-mini"
    llm_timeout_seconds: float = Field(default=30.0, gt=0.0, le=120.0)

    # Google OAuth 2.0
    google_client_id: str | None = None
    google_client_secret: str | None = None
    google_oauth_redirect_uri: str = "http://127.0.0.1:8000/workspace/oauth/callback"
    google_token_url: str = "https://oauth2.googleapis.com/token"
    google_auth_url: str = "https://accounts.google.com/o/oauth2/v2/auth"
    google_revoke_url: str = "https://oauth2.googleapis.com/revoke"
    google_userinfo_url: str = "https://openidconnect.googleapis.com/v1/userinfo"

    # Private Workspace MCP connection
    workspace_mcp_url: str = "http://127.0.0.1:8001/mcp"
    workspace_mcp_auth_token: str | None = None
    workspace_mcp_mode: Literal["http", "mock"] = "http"
    workspace_mcp_timeout_seconds: float = Field(default=15.0, gt=0.0, le=120.0)
    workspace_mcp_max_concurrency: int = Field(default=5, ge=1, le=50)
    workspace_mcp_max_retries: int = Field(default=2, ge=0, le=5)

    # Signed ES256 gateway identity assertions (matches workspace-mcp TRUST_GATEWAY_IDENTITY)
    gateway_identity_enabled: bool = False
    gateway_identity_private_key_pem: str | None = None
    gateway_identity_issuer: str = "https://aegisops.internal"
    gateway_identity_audience: str = "workspace-mcp"
    gateway_identity_header: str = "x-aegisops-jwt-assertion"
    gateway_identity_ttl_seconds: int = Field(default=60, ge=10, le=300)

    # Database persistence
    database_url: str = "sqlite:///./aegisops-dev.db"
    db_pool_size: int = Field(default=5, ge=1, le=50)
    db_max_overflow: int = Field(default=10, ge=0, le=100)

    # Retrieval & plan bounds (efficiency + data minimization + safety)
    max_sheet_rows: int = Field(default=50, ge=1, le=500)
    max_gmail_messages: int = Field(default=10, ge=1, le=50)
    max_calendar_events: int = Field(default=25, ge=1, le=100)
    max_proposals_per_workflow: int = Field(default=6, ge=1, le=20)

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @field_validator("log_level")
    @classmethod
    def _validate_log_level(cls, value: str) -> str:
        allowed = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        upper = value.strip().upper()
        if upper not in allowed:
            raise ValueError(f"LOG_LEVEL must be one of {sorted(allowed)}")
        return upper

    @property
    def is_production(self) -> bool:
        return self.app_env in {"staging", "production"}

    @property
    def cors_origins_list(self) -> list[str]:
        return [o.strip() for o in self.allowed_cors_origins.split(",") if o.strip()]

    def effective_secret_key(self) -> str:
        """Return signing secret; enforce strong secret in staging/production."""
        if self.app_secret_key and len(self.app_secret_key) >= 32:
            return self.app_secret_key
        if self.is_production:
            raise RuntimeError(
                "APP_SECRET_KEY must be set to at least 32 characters in staging/production"
            )
        if self.app_secret_key:
            # Non-empty dev/test key allowed only outside production
            return self.app_secret_key.ljust(32, "0")
        return _DEV_EPHEMERAL_SECRET

    def effective_encryption_secret(self) -> str:
        """Return master secret for Fernet key derivation."""
        if self.token_encryption_key:
            if self.is_production and len(self.token_encryption_key) < 32:
                raise RuntimeError(
                    "TOKEN_ENCRYPTION_KEY must be at least 32 characters in staging/production"
                )
            return self.token_encryption_key
        return self.effective_secret_key()

    def validate_for_startup(self) -> None:
        """Fail fast on insecure production configurations."""
        if self.is_production:
            _ = self.effective_secret_key()
            _ = self.effective_encryption_secret()
            if self.database_url.startswith("sqlite"):
                raise RuntimeError("Production deployments must use PostgreSQL, not SQLite")
            if self.workspace_mcp_mode == "mock":
                raise RuntimeError("Mock Workspace MCP mode is forbidden in staging/production")
            if "*" in self.cors_origins_list:
                raise RuntimeError("Wildcard CORS origins are forbidden in staging/production")
            if not self.cookie_secure:
                raise RuntimeError("COOKIE_SECURE must be true in staging/production")
            if self.gateway_identity_enabled and not self.gateway_identity_private_key_pem:
                raise RuntimeError(
                    "GATEWAY_IDENTITY_PRIVATE_KEY_PEM is required when "
                    "GATEWAY_IDENTITY_ENABLED=true in staging/production"
                )
            parsed_redirect = urlparse(self.google_oauth_redirect_uri.strip())
            redirect_host = (parsed_redirect.hostname or "").lower()
            if (
                parsed_redirect.scheme != "https"
                or not redirect_host
                or redirect_host in {"localhost", "127.0.0.1", "0.0.0.0", "::1"}
            ):
                raise RuntimeError(
                    "GOOGLE_OAUTH_REDIRECT_URI must use HTTPS and a non-loopback host "
                    "in staging/production"
                )


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
