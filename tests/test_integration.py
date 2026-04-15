import base64
import hashlib
import json
import os
import secrets
import urllib.parse

from tests.conftest import MCP_HEADERS, _pkce_pair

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
    def test_wrong_grant_type_returns_400(self, client):
        c, _ = client
        resp = c.post("/oauth/token", data={
            "grant_type": "client_credentials",
            "client_id": os.environ["OAUTH_CLIENT_ID"],
            "client_secret": os.environ["OAUTH_CLIENT_SECRET"],
        })
        assert resp.status_code == 400
        assert resp.json()["error"] == "unsupported_grant_type"

    def test_missing_grant_type_returns_400(self, client):
        c, _ = client
        resp = c.post("/oauth/token", data={
            "client_id": os.environ["OAUTH_CLIENT_ID"],
        })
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

    def test_authorization_server_metadata(self, client):
        c, _ = client
        resp = c.get("/.well-known/oauth-authorization-server")
        assert resp.status_code == 200
        body = resp.json()
        assert "authorization_endpoint" in body
        assert "token_endpoint" in body
        assert body["grant_types_supported"] == ["authorization_code"]
        assert body["code_challenge_methods_supported"] == ["S256"]


class TestAuthorizeEndpoint:
    def test_valid_request_redirects_with_code(self, client):
        c, _ = client
        verifier, challenge = _pkce_pair()
        resp = c.get("/authorize", params={
            "response_type": "code",
            "client_id": os.environ["OAUTH_CLIENT_ID"],
            "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "mystate",
        })
        assert resp.status_code == 302
        location = resp.headers["location"]
        params = urllib.parse.parse_qs(urllib.parse.urlparse(location).query)
        assert "code" in params
        assert params["state"][0] == "mystate"

    def test_wrong_client_id_returns_401(self, client):
        c, _ = client
        verifier, challenge = _pkce_pair()
        resp = c.get("/authorize", params={
            "response_type": "code",
            "client_id": "wrong-client",
            "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "s",
        })
        assert resp.status_code == 401

    def test_missing_code_challenge_returns_400(self, client):
        c, _ = client
        resp = c.get("/authorize", params={
            "response_type": "code",
            "client_id": os.environ["OAUTH_CLIENT_ID"],
            "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
            "code_challenge_method": "S256",
            "state": "s",
        })
        assert resp.status_code == 400

    def test_non_s256_challenge_method_returns_400(self, client):
        c, _ = client
        resp = c.get("/authorize", params={
            "response_type": "code",
            "client_id": os.environ["OAUTH_CLIENT_ID"],
            "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
            "code_challenge": "abc",
            "code_challenge_method": "plain",
            "state": "s",
        })
        assert resp.status_code == 400


class TestTokenEndpointAuthCode:
    def _get_code(self, c, verifier, challenge):
        auth_resp = c.get("/authorize", params={
            "response_type": "code",
            "client_id": os.environ["OAUTH_CLIENT_ID"],
            "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "s",
        })
        return urllib.parse.parse_qs(urllib.parse.urlparse(auth_resp.headers["location"]).query)["code"][0]

    def test_valid_code_and_verifier(self, client):
        c, _ = client
        verifier, challenge = _pkce_pair()
        code = self._get_code(c, verifier, challenge)
        resp = c.post("/oauth/token", data={
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": verifier,
            "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
            "client_id": os.environ["OAUTH_CLIENT_ID"],
        })
        assert resp.status_code == 200
        body = resp.json()
        assert "access_token" in body
        assert body["token_type"] == "Bearer"
        assert body["expires_in"] == 86400

    def test_wrong_verifier_returns_invalid_grant(self, client):
        c, _ = client
        verifier, challenge = _pkce_pair()
        code = self._get_code(c, verifier, challenge)
        resp = c.post("/oauth/token", data={
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": "wrong-verifier",
            "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
            "client_id": os.environ["OAUTH_CLIENT_ID"],
        })
        assert resp.status_code == 400
        assert resp.json()["error"] == "invalid_grant"

    def test_reused_code_returns_invalid_grant(self, client):
        c, _ = client
        verifier, challenge = _pkce_pair()
        code = self._get_code(c, verifier, challenge)
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": verifier,
            "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
            "client_id": os.environ["OAUTH_CLIENT_ID"],
        }
        c.post("/oauth/token", data=data)  # first use
        resp = c.post("/oauth/token", data=data)  # second use
        assert resp.status_code == 400
        assert resp.json()["error"] == "invalid_grant"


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
