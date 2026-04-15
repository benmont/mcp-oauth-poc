import base64
import hashlib
import hmac
import os
import secrets
import time

import jwt


_auth_codes: dict = {}
_AUTH_CODE_TTL = 300  # 5 minutes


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


def issue_auth_code(code_challenge: str, redirect_uri: str, client_id: str) -> str:
    code = secrets.token_urlsafe(32)
    _auth_codes[code] = {
        "code_challenge": code_challenge,
        "redirect_uri": redirect_uri,
        "client_id": client_id,
        "expires_at": time.time() + _AUTH_CODE_TTL,
    }
    return code


def consume_auth_code(code: str) -> dict | None:
    """Return and remove the auth code entry, or None if missing or expired."""
    entry = _auth_codes.pop(code, None)
    if entry is None:
        return None
    if time.time() > entry["expires_at"]:
        return None
    return entry


def verify_pkce(code_verifier: str, code_challenge: str) -> bool:
    """Verify S256 PKCE: base64url(sha256(code_verifier)) == code_challenge."""
    try:
        digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    except UnicodeEncodeError:
        return False
    computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return hmac.compare_digest(computed, code_challenge)
