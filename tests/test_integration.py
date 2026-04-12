import json
import os

MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
}


def parse_sse(text: str) -> dict:
    for line in text.splitlines():
        if line.startswith("data: "):
            return json.loads(line[6:])
    raise ValueError(f"No SSE data line found:\n{text}")


def mcp_call(client, tool_name: str, arguments: dict, headers: dict):
    """Call an MCP tool. Pass auth_headers from the client fixture for authed calls."""
    return client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        },
        headers={**MCP_HEADERS, **headers},
    )


class TestTokenEndpoint:
    def test_correct_credentials(self, client):
        c, _ = client
        resp = c.post(
            "/oauth/token",
            data={
                "grant_type": "client_credentials",
                "client_id": os.environ["OAUTH_CLIENT_ID"],
                "client_secret": os.environ["OAUTH_CLIENT_SECRET"],
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert "access_token" in body
        assert body["token_type"] == "Bearer"
        assert body["expires_in"] == 86400

    def test_wrong_secret(self, client):
        c, _ = client
        resp = c.post(
            "/oauth/token",
            data={
                "grant_type": "client_credentials",
                "client_id": os.environ["OAUTH_CLIENT_ID"],
                "client_secret": "wrong",
            },
        )
        assert resp.status_code == 401
        assert resp.json()["error"] == "invalid_client"

    def test_wrong_grant_type(self, client):
        c, _ = client
        resp = c.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "client_id": os.environ["OAUTH_CLIENT_ID"],
                "client_secret": os.environ["OAUTH_CLIENT_SECRET"],
            },
        )
        assert resp.status_code == 400
        assert resp.json()["error"] == "unsupported_grant_type"

    def test_missing_grant_type(self, client):
        c, _ = client
        resp = c.post(
            "/oauth/token",
            data={
                "client_id": os.environ["OAUTH_CLIENT_ID"],
                "client_secret": os.environ["OAUTH_CLIENT_SECRET"],
            },
        )
        assert resp.status_code == 400
        assert resp.json()["error"] == "invalid_request"

    def test_missing_client_id(self, client):
        c, _ = client
        resp = c.post(
            "/oauth/token",
            data={
                "grant_type": "client_credentials",
                "client_secret": os.environ["OAUTH_CLIENT_SECRET"],
            },
        )
        assert resp.status_code == 400
        assert resp.json()["error"] == "invalid_request"

    def test_get_method_not_allowed(self, client):
        c, _ = client
        resp = c.get("/oauth/token")
        assert resp.status_code == 405


class TestDiscoveryEndpoints:
    def test_protected_resource_reachable_without_auth(self, client):
        c, _ = client
        resp = c.get("/.well-known/oauth-protected-resource")
        assert resp.status_code == 200
        body = resp.json()
        assert len(body["authorization_servers"]) == 1

    def test_authorization_server_reachable_without_auth(self, client):
        c, _ = client
        resp = c.get("/.well-known/oauth-authorization-server")
        assert resp.status_code == 200
        body = resp.json()
        assert "token_endpoint" in body
        assert body["grant_types_supported"] == ["client_credentials"]


class TestBearerValidation:
    def test_no_auth_header_returns_401(self, client):
        c, _ = client
        resp = mcp_call(c, "ping", {}, {})
        assert resp.status_code == 401

    def test_malformed_auth_header_returns_401(self, client):
        c, _ = client
        resp = mcp_call(c, "ping", {}, {"Authorization": "Token bad"})
        assert resp.status_code == 401

    def test_invalid_token_returns_401(self, client):
        c, _ = client
        resp = mcp_call(c, "ping", {}, {"Authorization": "Bearer not-a-jwt"})
        assert resp.status_code == 401


class TestPingTool:
    def test_ping_returns_pong(self, client):
        c, auth_headers = client
        resp = mcp_call(c, "ping", {}, auth_headers)
        assert resp.status_code == 200
        envelope = parse_sse(resp.text)
        assert envelope["result"]["isError"] is False
        result = json.loads(envelope["result"]["content"][0]["text"])
        assert result["status"] == "ok"
