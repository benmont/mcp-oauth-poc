import hashlib
import os
import time

import jwt


def _signing_key() -> bytes:
    secret = os.environ.get("OAUTH_CLIENT_SECRET")
    if not secret:
        raise RuntimeError("OAUTH_CLIENT_SECRET environment variable is not set")
    return hashlib.sha256(secret.encode("utf-8")).digest()


def issue_token(client_id: str) -> str:
    payload = {
        "sub": client_id,
        "exp": int(time.time()) + 86400,  # 24 hours
    }
    return jwt.encode(payload, _signing_key(), algorithm="HS256")


def verify_token(token: str) -> bool:
    try:
        jwt.decode(token, _signing_key(), algorithms=["HS256"])
        return True
    except jwt.PyJWTError:
        return False
