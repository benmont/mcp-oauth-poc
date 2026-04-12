import hmac
import os

from mcp.server.fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from app.auth import issue_token, verify_token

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
        base = f"{request.url.scheme}://{request.url.netloc}"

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
                "token_endpoint": f"{base}/oauth/token",
                "grant_types_supported": ["client_credentials"],
                "token_endpoint_auth_methods_supported": ["client_secret_post"],
            })
            await response(scope, receive, send)
            return

        # 4. Token endpoint (unauthenticated)
        if path == "/oauth/token":
            if scope.get("method") != "POST":
                response = Response(status_code=405)
                await response(scope, receive, send)
                return
            form = await request.form()
            grant_type = form.get("grant_type")
            client_id = form.get("client_id")
            client_secret = form.get("client_secret")

            if not grant_type or not client_id or not client_secret:
                response = JSONResponse({"error": "invalid_request"}, status_code=400)
                await response(scope, receive, send)
                return

            if grant_type != "client_credentials":
                response = JSONResponse({"error": "unsupported_grant_type"}, status_code=400)
                await response(scope, receive, send)
                return

            expected_id = os.environ["OAUTH_CLIENT_ID"]
            expected_secret = os.environ["OAUTH_CLIENT_SECRET"]
            if not (
                hmac.compare_digest(client_id, expected_id)
                and hmac.compare_digest(client_secret, expected_secret)
            ):
                response = JSONResponse({"error": "invalid_client"}, status_code=401)
                await response(scope, receive, send)
                return

            token = issue_token(client_id)
            response = JSONResponse({
                "access_token": token,
                "token_type": "Bearer",
                "expires_in": 86400,
            })
            await response(scope, receive, send)
            return

        # 5. Bearer validation for all other paths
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

        # 6. Rewrite POST / → POST /mcp (Claude.ai hits root instead of /mcp)
        if path in ("/", ""):
            scope = dict(scope)
            scope["path"] = "/mcp"
            scope["raw_path"] = b"/mcp"

        # 7. Forward to FastMCP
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
