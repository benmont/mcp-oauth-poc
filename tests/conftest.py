import os

import pytest
from starlette.testclient import TestClient

# Set test credentials before any app import
os.environ.setdefault("OAUTH_CLIENT_ID", "test-client-id")
os.environ.setdefault("OAUTH_CLIENT_SECRET", "test-client-secret")

MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
}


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
    # Reset session manager so each test gets a fresh app instance
    _configure_mcp._session_manager = None
    from app import create_app
    app = create_app()
    with TestClient(app, base_url="http://localhost", raise_server_exceptions=True) as c:
        resp = c.post(
            "/oauth/token",
            data={
                "grant_type": "client_credentials",
                "client_id": os.environ["OAUTH_CLIENT_ID"],
                "client_secret": os.environ["OAUTH_CLIENT_SECRET"],
            },
        )
        assert resp.status_code == 200, f"Token endpoint failed: {resp.status_code} {resp.text}"
        token = resp.json()["access_token"]
        auth_headers = {**MCP_HEADERS, "Authorization": f"Bearer {token}"}
        yield c, auth_headers
