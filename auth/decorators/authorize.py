from functools import wraps
from typing import Optional

from fastapi import HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials

from ..schemas.bearer import HTTPBearer401

bearer_scheme = HTTPBearer401()

def authorize(roles: Optional[list[str]] = []):
    def decorator(fn):
        @wraps(fn)
        async def wrapper(*args, **kwargs):
            # Extract the Request object from args or kwargs
            request: Request = kwargs.get("request") or next(
                (arg for arg in args if isinstance(arg, Request)), None
            )
            if request is None:
                raise HTTPException(status_code=500, detail="")

            # Get the token from HTTPBearer
            authorization: HTTPAuthorizationCredentials = await bearer_scheme(request)

            # Verify the token + Validate the token
            token: str = authorization.credentials
            print(token)

            # verify role permissions

            # Pass auth context info to the route if needed
            request.state.auth_context = {}
            return await fn(*args, **kwargs)

        return wrapper

    return decorator

"""
@router.get("/test")
@authorize([])
async def test(request: Request):
    auth_context = request.state.auth_context
    return {"auth_context": auth_context, "message": "ok"}
"""
