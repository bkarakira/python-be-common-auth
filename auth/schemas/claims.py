import time
import uuid

from pydantic import BaseModel, ConfigDict, Field

class JwtClaims(BaseModel):
    jti: str = Field(default_factory=lambda: str(uuid.uuid4()))
    iat: float = Field(default_factory=lambda: int(time.time()))
    exp: float
    payload: dict

    model_config = ConfigDict(from_attributes=True)
