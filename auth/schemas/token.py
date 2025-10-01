from pydantic import BaseModel, ConfigDict

class Token(BaseModel):
    token: str
    # exp: float

    model_config = ConfigDict(from_attributes=True, extra="allow")

class AuthToken(BaseModel):
    access_token: Token
    refresh_token: Token

    model_config = ConfigDict(from_attributes=True)