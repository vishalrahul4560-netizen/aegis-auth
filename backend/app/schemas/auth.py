from pydantic import BaseModel, EmailStr, Field


class RegisterReq(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=8, max_length=128)
    org_name: str | None = None


class LoginReq(BaseModel):
    email: EmailStr
    password: str
    mfa_code: str | None = None


class RefreshReq(BaseModel):
    refresh_token: str | None = None


class TokenRes(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "Bearer"
    expires_in: int
    anomaly_detected: bool = False


class UserRes(BaseModel):
    id: str
    email: str
    full_name: str
    org_id: str | None = None
    role: str | None = None
    mfa_enabled: bool = False