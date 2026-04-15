import base64
import hashlib
import secrets as _secrets
import time

import jwt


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


class TestIssueAuthCode:
    def test_returns_string(self, monkeypatch):
        monkeypatch.setenv("OAUTH_CLIENT_SECRET", TEST_SECRET)
        from app.auth import issue_auth_code
        code = issue_auth_code("challenge123", "https://example.com/cb", "client1")
        assert isinstance(code, str)
        assert len(code) > 0

    def test_code_is_stored(self, monkeypatch):
        monkeypatch.setenv("OAUTH_CLIENT_SECRET", TEST_SECRET)
        from app.auth import issue_auth_code, consume_auth_code
        code = issue_auth_code("challenge123", "https://example.com/cb", "client1")
        entry = consume_auth_code(code)
        assert entry is not None
        assert entry["code_challenge"] == "challenge123"
        assert entry["client_id"] == "client1"


class TestConsumeAuthCode:
    def test_single_use(self, monkeypatch):
        monkeypatch.setenv("OAUTH_CLIENT_SECRET", TEST_SECRET)
        from app.auth import issue_auth_code, consume_auth_code
        code = issue_auth_code("challenge123", "https://example.com/cb", "client1")
        assert consume_auth_code(code) is not None
        assert consume_auth_code(code) is None  # second use returns None

    def test_returns_none_for_unknown_code(self, monkeypatch):
        monkeypatch.setenv("OAUTH_CLIENT_SECRET", TEST_SECRET)
        from app.auth import consume_auth_code
        assert consume_auth_code("nonexistent") is None

    def test_returns_none_for_expired_code(self, monkeypatch):
        monkeypatch.setenv("OAUTH_CLIENT_SECRET", TEST_SECRET)
        from app import auth as auth_module
        from app.auth import issue_auth_code, consume_auth_code
        code = issue_auth_code("challenge123", "https://example.com/cb", "client1")
        # Manually expire it
        auth_module._auth_codes[code]["expires_at"] = time.time() - 1
        assert consume_auth_code(code) is None


class TestVerifyPkce:
    def test_valid_verifier(self):
        from app.auth import verify_pkce
        verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
        challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        assert verify_pkce(verifier, challenge) is True

    def test_wrong_verifier(self):
        from app.auth import verify_pkce
        assert verify_pkce("wrong-verifier", "some-challenge") is False
