"""Settings for auth, read from the environment (see .env.example)."""
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    env: str = "dev"
    log_level: str = "INFO"
    google_client_id: str = ""
    google_client_secret: str = ""
    allowed_emails: str = ""
    jwt_private_key_path: str = ""


settings = Settings()
