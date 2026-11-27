import os
import secrets
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables or .env file."""

    app_name: str = "Maritime ProvenanceGuard API"
    app_env: str = "development"
    debug: bool = True
    api_v1_prefix: str = "/api/v1"
    database_url: str = "sqlite:///./provenance_guard.db"
    document_storage_dir: str = "./storage/documents"
    max_document_size_bytes: int = 25 * 1024 * 1024
    cors_origins: str = (
        "http://localhost:5173,http://127.0.0.1:5173,capacitor://localhost,http://localhost"
    )

    # Ephemeral process-local fallback for dev/test when env vars are not set.
    # Production deployments must provide persistent secrets via .env / environment.
    jwt_secret_key: str = Field(default_factory=lambda: secrets.token_hex(32))
    key_encryption_secret: str = Field(default_factory=lambda: secrets.token_hex(32))
    checkpoint_hmac_secret: str = Field(default_factory=lambda: secrets.token_hex(32))
    watermark_hmac_secret: str = Field(default_factory=lambda: secrets.token_hex(32))
    ledger_checkpoint_path: str = "./storage/ledger_checkpoint.json"
    local_witness_log_path: str = "./storage/local_dev_witness.jsonl"
    external_witness_url: str | None = None
    external_witness_token: str | None = None
    redis_url: str | None = None
    access_token_expire_minutes: int = 480
    enrollment_token_expire_hours: int = 24

    # Initial Main Officer bootstrap configuration
    initial_admin_username: str = "main_officer"
    initial_admin_email: str = "officer@maritime-provenance.local"
    initial_admin_full_name: str = "Main Officer"
    initial_admin_password: str | None = None

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    def validate_production_settings(self) -> None:
        """Fail fast in production if debug is enabled or persistent secrets are missing."""
        if self.app_env.lower() != "production":
            return
        if self.debug:
            raise RuntimeError("DEBUG must be false when APP_ENV=production.")
        required_env_vars = (
            "JWT_SECRET_KEY",
            "KEY_ENCRYPTION_SECRET",
            "CHECKPOINT_HMAC_SECRET",
            "WATERMARK_HMAC_SECRET",
        )
        for var in required_env_vars:
            val = os.getenv(var, "").strip()
            if len(val) < 32 or val.startswith("replace-with-"):
                raise RuntimeError(
                    f"Production security error: {var} must be set to a >=32-char secret."
                )


settings = Settings()
