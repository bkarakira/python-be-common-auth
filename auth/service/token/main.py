from datetime import datetime, timedelta, timezone
from typing import Optional
from uuid import uuid4

from fastapi import HTTPException

from ...schemas import JwtClaims
from ..jwt import JWTService
from ..jwe import JWEService

class TokenService:
    """High-level JWT token creation and verification with optional JWE encryption."""

    jwe: JWEService
    jwt: JWTService

    def __init__(self, jwe: JWEService = None, jwt: JWTService = None):
        self.jwe = jwe if jwe else JWEService()
        self.jwt = jwt if jwt else JWTService()

    def create_token(self, payload: dict, key: str, minutes: int, encrypt: bool = False, aes_key: Optional[str] = None) -> str:
        if "sub" not in payload:
            print("sub field is required. sub field is used for the subject of the token. It can be a user id, username, email, or any other identifier of the subject of the token.")
            raise HTTPException(status_code=500, detail="Internal server error")

        exp: float = ( datetime.now(tz=timezone.utc) + timedelta(minutes=minutes) ).timestamp()
        iat: float = int(datetime.now(tz=timezone.utc).timestamp())
        jti: str   = str(uuid4())

        claims: JwtClaims = JwtClaims(
            exp=exp,
            iat=iat,
            jti=jti,
            payload=payload
        )
        claims_dict = claims.model_dump()

        # Sign (JWS)
        signed_jwt = self.jwt.sign(payload=claims_dict, key=key)

        if encrypt and not aes_key:
            print("AES key required for JWE encryption")
            raise HTTPException(status_code=500, detail="Internal server error")
        
        # Encrypt (JWE) if required
        token_str = self.jwe.encrypt(plaintext=signed_jwt, aes_key=aes_key) if encrypt else signed_jwt
        return token_str

    def verify_token(self, token: str, key: str, decrypt: bool = False, aes_key: Optional[str] = None) -> dict:
        try:
            if decrypt and not aes_key:
                print("AES key required for JWE decryption")
                raise HTTPException(status_code=500, detail="Internal server error")
            
            # Decrypt (JWE) if required
            signed_jwt = self.jwe.decrypt(ciphertext=token, aes_key=aes_key) if decrypt else token

            claims = self.jwt.verify(token=signed_jwt, key=key)
            
            return claims
        except Exception as e:
            print(e)
            raise HTTPException(status_code=401, detail="Invalid token")
    
    def validate_token(self, claims: dict, purpose: str) -> bool:
        try:
            # Check token validitiy
            jti: str = claims["jti"]
            payload: dict = claims["payload"]

            if not jti:
                return False
            
            if payload["purpose"] != purpose:
                # raise error
                pass
            
            sub: str = payload["sub"]
            print(sub)
            # check redis for blacklist tokens
            # if does exist, raise error 401
            # else return True
            
            return True
        except Exception as e:
            print(e)
            raise HTTPException(status_code=401, detail="Invalid token")