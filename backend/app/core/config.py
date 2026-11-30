import json
import os
from pathlib import Path
import secrets
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

_DEV_SECRETS_FILE = Path("./storage/.dev_secrets.json")
_DEV_SECRETS_CACHE: dict[str, str] | None = None


def _get_persistent_dev_secret(env_name: str) -> str:
    """Return a persistent local dev secret across restarts when env var is unset."""
    global _DEV_SECRETS_CACHE
    env_val = os.getenv(env_name, "").strip()
    if env_val:
        return env_val
    if os.getenv("APP_ENV", "development").strip().lower() == "production":
        return secrets.token_hex(32)

    if _DEV_SECRETS_CACHE is None:
        loaded: dict[str, str] = {}
        try:
            if _DEV_SECRETS_FILE.is_file():
                data = json.loads(_DEV_SECRETS_FILE.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    loaded = {str(k): str(v) for k, v in data.items() if isinstance(v, str)}
        except Exception:
            loaded = {}
        _DEV_SECRETS_CACHE = loaded

    if env_name not in _DEV_SECRETS_CACHE or len(_DEV_SECRETS_CACHE[env_name]) < 32:
        _DEV_SECRETS_CACHE[env_name] = secrets.token_hex(32)
        try:
            _DEV_SECRETS_FILE.parent.mkdir(parents=True, exist_ok=True)
            _DEV_SECRETS_FILE.write_text(
                json.dumps(_DEV_SECRETS_CACHE, indent=2), encoding="utf-8"
            )
        except Exception:
            pass
    return _DEV_SECRETS_CACHE[env_name]


class Settings(BaseSettings):
    """Application settings loaded from environment variables or .env file."""

    app_name: str = "ProvenanceGuard API"
    app_env: str = "development"
    debug: bool = True
    api_v1_prefix: str = "/api/v1"
    database_url: str = "sqlite:///./provenance_guard.db"
    document_storage_dir: str = "./storage/documents"
    max_document_size_bytes: int = 25 * 1024 * 1024
    cors_origins: str = (
        "http://localhost:5173,http://127.0.0.1:5173,capacitor://localhost,http://localhost,https://localhost"
    )

    # Persistent dev-local fallback when env vars are not set.
    # Production deployments must provide persistent secrets via .env / environment.
    jwt_secret_key: str = Field(
        default_factory=lambda: _get_persistent_dev_secret("JWT_SECRET_KEY")
    )
    key_encryption_secret: str = Field(
        default_factory=lambda: _get_persistent_dev_secret("KEY_ENCRYPTION_SECRET")
    )
    checkpoint_hmac_secret: str = Field(
        default_factory=lambda: _get_persistent_dev_secret("CHECKPOINT_HMAC_SECRET")
    )
    watermark_hmac_secret: str = Field(
        default_factory=lambda: _get_persistent_dev_secret("WATERMARK_HMAC_SECRET")
    )
    ledger_checkpoint_path: str = "./storage/ledger_checkpoint.json"
    local_witness_log_path: str = "./storage/local_dev_witness.jsonl"
    external_witness_url: str | None = None
    external_witness_token: str | None = None
    redis_url: str | None = None
    access_token_expire_minutes: int = 480
    enrollment_token_expire_hours: int = 24

    # Initial Admin bootstrap configuration
    initial_admin_username: str = "admin"
    initial_admin_email: str = "admin@provenanceguard.local"
    initial_admin_full_name: str = "System Administrator"
    initial_admin_password: str | None = None

    # Permanent Super Admin configuration (credentials must come from env vars in production)
    super_admin_username: str = "super_admin"
    super_admin_password: str | None = None
    super_admin_full_name: str = "Platform Super Admin"
    super_admin_email: str = "superadmin@provenanceguard.local"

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
