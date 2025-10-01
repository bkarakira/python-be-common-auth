from jose import jwt, JWTError

class JWTService:
    """Handles JWT signing and verification (JWS) using python-jose."""

    def sign(self, payload: dict, key: str, algorithm: str = "RS256") -> str:
        try:
            token = jwt.encode(claims=payload, key=key, algorithm=algorithm)
            return token
        except JWTError as e:
            raise ValueError(f"JWS signing failed: {str(e)}")

    def verify(self, token: str, key: str, algorithms: list[str] = ["RS256"]) -> dict:
        try:
            payload = jwt.decode(token, key=key, algorithms=algorithms)
            return payload
        except JWTError as e:
            raise ValueError(f"JWS verification failed: {str(e)}")
