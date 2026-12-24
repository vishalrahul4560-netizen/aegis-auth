from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    DATABASE_URL: str
    REDIS_URL: str
    ISSUER_URL: str = "http://localhost:8000"
    FRONTEND_ORIGIN: str = "http://localhost:5173"
    ALLOWED_ORIGINS: str = "http://localhost:5173"
    RP_ID: str = "localhost"
    RSA_PRIVATE_KEY_PEM: str | None = None
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 14

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()