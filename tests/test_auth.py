import hashlib
import time

import jwt
import pytest


TEST_SECRET = "test-client-secret"


def _key(secret: str = TEST_SECRET) -> bytes:
    return hashlib.sha256(secret.encode("utf-8")).digest()


class TestIssueToken:
    def test_returns_parseable_jwt(self, monkeypatch):
        monkeypatch.setenv("OAUTH_CLIENT_SECRET", TEST_SECRET)
        from app.auth import issue_token
        token = issue_token("test-client")
        payload = jwt.decode(token, _key(), algorithms=["HS256"])
        assert payload["sub"] == "test-client"
        assert payload["exp"] > int(time.time())


class TestVerifyToken:
    def test_accepts_fresh_token(self, monkeypatch):
        monkeypatch.setenv("OAUTH_CLIENT_SECRET", TEST_SECRET)
        from app.auth import issue_token, verify_token
        token = issue_token("test-client")
        assert verify_token(token) is True

    def test_rejects_expired_token(self, monkeypatch):
        monkeypatch.setenv("OAUTH_CLIENT_SECRET", TEST_SECRET)
        from app.auth import verify_token
        # Manufacture expired token directly — don't go through issue_token
        expired = jwt.encode(
            {"sub": "test-client", "exp": int(time.time()) - 1},
            _key(),
            algorithm="HS256",
        )
        assert verify_token(expired) is False

    def test_rejects_wrong_secret(self, monkeypatch):
        monkeypatch.setenv("OAUTH_CLIENT_SECRET", TEST_SECRET)
        from app.auth import verify_token
        bad_token = jwt.encode(
            {"sub": "test-client", "exp": int(time.time()) + 3600},
            _key("different-secret"),
            algorithm="HS256",
        )
        assert verify_token(bad_token) is False
