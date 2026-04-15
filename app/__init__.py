import hmac
import os
import urllib.parse

from mcp.server.fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response

from app.auth import (
    consume_auth_code,
    issue_auth_code,
    issue_token,
    verify_pkce,
    verify_token,
)

mcp = FastMCP("mcp-oauth-poc")


@mcp.tool()
def ping() -> dict:
    """Return a simple pong response to verify the connection works."""
    return {"status": "ok", "message": "pong"}


class _MCPWrapper:
    def __init__(self, mcp_app):
        self.mcp_app = mcp_app

    async def __call__(self, scope, receive, send):
        # 1. Forward lifespan events so FastMCP's session manager initialises
        if scope["type"] != "http":
            await self.mcp_app(scope, receive, send)
            return

        path = scope.get("path", "")
        request = Request(scope, receive)
        scheme = request.headers.get("x-forwarded-proto", request.url.scheme)
        base = f"{scheme}://{request.url.netloc}"

        # 2. OAuth protected-resource discovery (unauthenticated)
        if path == "/.well-known/oauth-protected-resource":
            response = JSONResponse({
                "resource": base,
                "authorization_servers": [base],
                "bearer_methods_supported": ["header"],
            })
            await response(scope, receive, send)
            return

        # 3. Authorization server metadata (unauthenticated)
        if path == "/.well-known/oauth-authorization-server":
            response = JSONResponse({
                "issuer": base,
                "authorization_endpoint": f"{base}/authorize",
                "token_endpoint": f"{base}/oauth/token",
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["client_secret_post"],
            })
            await response(scope, receive, send)
            return

        # 4. Authorization endpoint (unauthenticated) — auto-approves for single user
        if path == "/authorize":
            params = request.query_params
            response_type = params.get("response_type")
            client_id = params.get("client_id")
            redirect_uri = params.get("redirect_uri")
            code_challenge = params.get("code_challenge")
            code_challenge_method = params.get("code_challenge_method")
            state = params.get("state", "")

            if response_type != "code" or not code_challenge or not redirect_uri:
                response = JSONResponse({"error": "invalid_request"}, status_code=400)
                await response(scope, receive, send)
                return

            if code_challenge_method != "S256":
                response = JSONResponse({"error": "invalid_request"}, status_code=400)
                await response(scope, receive, send)
                return

            expected_id = os.environ["OAUTH_CLIENT_ID"]
            try:
                id_ok = client_id and hmac.compare_digest(client_id, expected_id)
            except TypeError:
                id_ok = False
            if not id_ok:
                response = JSONResponse({"error": "invalid_client"}, status_code=401)
                await response(scope, receive, send)
                return

            code = issue_auth_code(code_challenge, redirect_uri, client_id)
            location = redirect_uri + "?" + urllib.parse.urlencode({"code": code, "state": state})
            response = RedirectResponse(url=location, status_code=302)
            await response(scope, receive, send)
            return

        # 5. Token endpoint (unauthenticated)
        if path == "/oauth/token":
            if scope.get("method") != "POST":
                response = Response(status_code=405)
                await response(scope, receive, send)
                return

            form = await request.form()
            grant_type = form.get("grant_type")

            if not grant_type:
                response = JSONResponse({"error": "invalid_request"}, status_code=400)
                await response(scope, receive, send)
                return

            if grant_type != "authorization_code":
                response = JSONResponse({"error": "unsupported_grant_type"}, status_code=400)
                await response(scope, receive, send)
                return

            code = form.get("code")
            code_verifier = form.get("code_verifier")
            client_id = form.get("client_id")
            client_secret = form.get("client_secret")

            if not code or not code_verifier:
                response = JSONResponse({"error": "invalid_request"}, status_code=400)
                await response(scope, receive, send)
                return

            entry = consume_auth_code(code)
            if entry is None:
                response = JSONResponse({"error": "invalid_grant"}, status_code=400)
                await response(scope, receive, send)
                return

            if not verify_pkce(code_verifier, entry["code_challenge"]):
                response = JSONResponse({"error": "invalid_grant"}, status_code=400)
                await response(scope, receive, send)
                return

            # Validate client_id if provided
            try:
                client_id_ok = not client_id or hmac.compare_digest(client_id, os.environ["OAUTH_CLIENT_ID"])
            except TypeError:
                client_id_ok = False
            if not client_id_ok:
                response = JSONResponse({"error": "invalid_client"}, status_code=401)
                await response(scope, receive, send)
                return

            # Validate client_secret if provided
            try:
                secret_ok = not client_secret or hmac.compare_digest(client_secret, os.environ["OAUTH_CLIENT_SECRET"])
            except TypeError:
                secret_ok = False
            if not secret_ok:
                response = JSONResponse({"error": "invalid_client"}, status_code=401)
                await response(scope, receive, send)
                return

            token = issue_token(entry["client_id"])
            response = JSONResponse({
                "access_token": token,
                "token_type": "Bearer",
                "expires_in": 86400,
            })
            await response(scope, receive, send)
            return

        # 6. Bearer validation for all other paths
        auth_header = request.headers.get("authorization", "")
        parts = auth_header.split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            response = JSONResponse({"error": "unauthorized"}, status_code=401)
            await response(scope, receive, send)
            return
        token = parts[1]
        if not token or not verify_token(token):
            response = JSONResponse({"error": "unauthorized"}, status_code=401)
            await response(scope, receive, send)
            return

        # 7. Rewrite POST / → POST /mcp (Claude.ai hits root instead of /mcp)
        if path in ("/", ""):
            scope = dict(scope)
            scope["path"] = "/mcp"
            scope["raw_path"] = b"/mcp"

        # 8. Forward to FastMCP
        await self.mcp_app(scope, receive, send)


def create_app():
    for var in ("OAUTH_CLIENT_ID", "OAUTH_CLIENT_SECRET"):
        if not os.environ.get(var):
            raise RuntimeError(
                f"Required environment variable {var!r} is not set. "
                "Copy .env.example to .env and fill in the values."
            )
    mcp.settings.transport_security.enable_dns_rebinding_protection = False
    return _MCPWrapper(mcp.streamable_http_app())
