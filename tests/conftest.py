import base64
import hashlib
import os
import secrets
import urllib.parse

import pytest
from starlette.testclient import TestClient

os.environ.setdefault("OAUTH_CLIENT_ID", "test-client-id")
os.environ.setdefault("OAUTH_CLIENT_SECRET", "test-client-secret")

MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
}


def _pkce_pair() -> tuple[str, str]:
    """Return (code_verifier, code_challenge) for S256 PKCE."""
    verifier = secrets.token_urlsafe(32)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


@pytest.fixture(scope="module")
def _configure_mcp():
    from app import mcp
    original_dns = mcp.settings.transport_security.enable_dns_rebinding_protection
    original_stateless = mcp.settings.stateless_http
    mcp.settings.transport_security.enable_dns_rebinding_protection = False
    mcp.settings.stateless_http = True
    yield mcp
    mcp.settings.transport_security.enable_dns_rebinding_protection = original_dns
    mcp.settings.stateless_http = original_stateless


@pytest.fixture()
def client(_configure_mcp):
    _configure_mcp._session_manager = None
    from app import create_app
    app = create_app()
    with TestClient(app, base_url="http://localhost", raise_server_exceptions=True, follow_redirects=False) as c:
        verifier, challenge = _pkce_pair()
        auth_resp = c.get("/authorize", params={
            "response_type": "code",
            "client_id": os.environ["OAUTH_CLIENT_ID"],
            "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "test-state",
        })
        assert auth_resp.status_code == 302, f"Authorize failed: {auth_resp.status_code} {auth_resp.text}"
        location = auth_resp.headers["location"]
        parsed = urllib.parse.urlparse(location)
        params = urllib.parse.parse_qs(parsed.query)
        code = params["code"][0]

        token_resp = c.post("/oauth/token", data={
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": verifier,
            "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
            "client_id": os.environ["OAUTH_CLIENT_ID"],
        })
        assert token_resp.status_code == 200, f"Token exchange failed: {token_resp.status_code} {token_resp.text}"
        token = token_resp.json()["access_token"]
        auth_headers = {**MCP_HEADERS, "Authorization": f"Bearer {token}"}
        yield c, auth_headers
