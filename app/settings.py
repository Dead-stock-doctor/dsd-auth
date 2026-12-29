"""Settings for auth, read from the environment (see .env.example)."""
from functools import cached_property
from pathlib import Path
from typing import Literal

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from dsd_common.secrets import load_key_vault

load_key_vault()  # D52: secrets from Azure Key Vault when AZURE_KEYVAULT_URL is set, else .env

StaffRole = Literal["manager", "viewer"]
Role = Literal["manager", "viewer", "customer", "business"]
STAFF = ("manager", "viewer")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", hide_input_in_errors=True)

    env: str = "dev"
    log_level: str = "INFO"
    database_url: str = "postgresql+asyncpg://dsd:dsd@db:5432/dsd"
    google_client_id: str = ""
    google_client_secret: str = ""
    google_redirect_uri: str = "http://localhost:5173/api/auth/callback"
    allowed_emails: str = ""  # "boss@x.com, clerk@x.com:viewer"; no suffix means manager
    jwt_private_key_path: str = ""
    token_hours: float = Field(default=8, gt=0)

    @model_validator(mode="after")
    def _all_or_nothing(self) -> "Settings":
        """Sign-in is off when nothing is set. A half-finished setup must not look like "off".

        The key alone turns on email and password accounts. Google needs its three settings as well.
        """
        google = ("google_client_id", "google_client_secret", "allowed_emails")
        if any(getattr(self, name) for name in google):
            missing = [n.upper() for n in (*google, "jwt_private_key_path") if not getattr(self, n)]
            if missing:
                raise ValueError(f"Google sign-in is partly configured; also set {', '.join(missing)}")
            assert self.allowed  # fail at start-up, not at the first sign-in
        if self.enabled:
            assert self.private_key
        return self

    @property
    def enabled(self) -> bool:
        return bool(self.jwt_private_key_path)

    @cached_property
    def allowed(self) -> dict[str, Role]:
        roles: dict[str, Role] = {}
        for entry in filter(None, (e.strip() for e in self.allowed_emails.split(","))):
            email, _, role = entry.partition(":")
            if role not in ("", "manager", "viewer"):
                raise ValueError(f"ALLOWED_EMAILS: {entry!r} may only end in :manager or :viewer")
            roles[email.strip().lower()] = role or "manager"
        return roles

    @cached_property
    def private_key(self) -> RSAPrivateKey:
        try:
            key = load_pem_private_key(Path(self.jwt_private_key_path).read_bytes(), password=None)
        except (OSError, TypeError) as exc:
            raise ValueError(f"JWT_PRIVATE_KEY_PATH cannot be read: {exc}") from exc
        if not isinstance(key, RSAPrivateKey):
            raise ValueError("JWT_PRIVATE_KEY_PATH must hold an RSA key")
        return key


settings = Settings()
