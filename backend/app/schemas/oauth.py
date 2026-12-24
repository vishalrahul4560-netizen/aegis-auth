from pydantic import BaseModel, Field


class ClientCreateReq(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    redirect_uris: list[str] = Field(min_length=1)
    allowed_scopes: list[str] = ["openid", "profile", "email"]
    is_public: bool = False


class ClientRes(BaseModel):
    id: str
    client_id: str
    client_secret: str | None = None
    name: str
    redirect_uris: list[str]
    allowed_scopes: list[str]
    is_public: bool


class AuthorizeApproveReq(BaseModel):
    client_id: str
    redirect_uri: str
    scope: str = "openid profile email"
    code_challenge: str = Field(min_length=43, max_length=128)
    code_challenge_method: str = "S256"
    state: str | None = None
    nonce: str | None = None


class AuthorizeApproveRes(BaseModel):
    code: str
    redirect_url: str
    state: str | None = None


class TokenExchangeReq(BaseModel):
    grant_type: str = "authorization_code"
    code: str
    redirect_uri: str
    client_id: str
    code_verifier: str
    client_secret: str | None = None


class OAuthTokenRes(BaseModel):
    access_token: str
    id_token: str
    refresh_token: str
    token_type: str = "Bearer"
    expires_in: int
    scope: str


class IntrospectReq(BaseModel):
    token: str


class RevokeReq(BaseModel):
    token: str