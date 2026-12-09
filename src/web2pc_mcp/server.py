"""Starlette ASGI server combining MCP Streamable HTTP + Token Auth + Local-Only HUD REST/WS API."""

from __future__ import annotations

import asyncio
import json
import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Mount, Route, WebSocketRoute
from starlette.types import ASGIApp, Receive, Scope, Send
from starlette.websockets import WebSocket, WebSocketDisconnect

from web2pc_mcp import __version__
from web2pc_mcp.approval import ApprovalEngine
from web2pc_mcp.config import AppConfig
from web2pc_mcp.proxy import StdioProxyManager
from web2pc_mcp.tools import register_tools

HUD_INDEX_PATH = Path(__file__).resolve().parent / "hud" / "index.html"

PROXY_HEADERS = {
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "cf-connecting-ip",
    "forwarded",
    "x-real-ip",
    "true-client-ip",
}


def _extract_headers(scope: Scope) -> dict[str, str]:
    return {
        k.decode("latin-1").lower(): v.decode("latin-1")
        for k, v in scope.get("headers", [])
    }


def is_strictly_local_request(scope: Scope) -> bool:
    """Return True ONLY for direct localhost connections (never via public reverse tunnels)."""
    client = scope.get("client")
    if not client or client[0] not in ("127.0.0.1", "::1", "testclient"):
        return False

    headers = _extract_headers(scope)
    if any(h in headers for h in PROXY_HEADERS):
        return False

    host = headers.get("host", "").lower().strip()
    if not host:
        return False
    hostname = host.split(":")[0] if not host.startswith("[") else host.split("]")[0] + "]"
    return hostname in ("127.0.0.1", "localhost", "[::1]", "testserver")


def is_same_origin_browser_request(scope: Scope) -> bool:
    """Reject browser requests coming from a different web origin.

    Non-browser clients send no Origin header and pass. Browsers always send Origin on
    WebSocket handshakes and on POST/fetch, so the HUD page itself (served from
    http://<Host>) passes while pages from any other origin are refused.
    """
    headers = _extract_headers(scope)
    if headers.get("sec-fetch-site", "").lower() == "cross-site":
        return False
    origin = headers.get("origin")
    if origin is None:
        return True
    host = headers.get("host", "").lower().strip()
    return origin.lower().rstrip("/") in (f"http://{host}", f"https://{host}")


class SecurityAndRoutingMiddleware:
    """Enforces:
    1) Public tunnel can ONLY reach /health, /mcp (with Bearer/X-API-Key), and /s/<TOKEN>/mcp.
    2) HUD routes (/, /api/*, /ws/events) are strictly localhost-only (403 via any tunnel).
    """

    def __init__(self, app: ASGIApp, token: str) -> None:
        self.app = app
        self.token = token

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        scope_type = scope.get("type")
        if scope_type not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")

        # WebSocket HUD stream — strictly localhost-only
        if scope_type == "websocket":
            if path == "/ws/events" and is_strictly_local_request(scope) and is_same_origin_browser_request(scope):
                await self.app(scope, receive, send)
                return
            await send({"type": "websocket.close", "code": 4403})
            return

        method = scope.get("method", "GET")

        # Allow CORS preflight and /health
        if method == "OPTIONS" or path == "/health":
            await self.app(scope, receive, send)
            return

        # HUD & Control API — strictly localhost-only
        if path == "/" or path.startswith("/api/"):
            if not is_strictly_local_request(scope) or not is_same_origin_browser_request(scope):
                resp = JSONResponse(
                    {"error": "Forbidden: HUD & control API are localhost-only."},
                    status_code=403,
                )
                await resp(scope, receive, send)
                return
            await self.app(scope, receive, send)
            return

        # MCP Secret URL path: /s/<TOKEN>/mcp
        if path.startswith("/s/"):
            parts = path.split("/", 3)
            candidate = parts[2] if len(parts) >= 3 else ""
            rest = "/" + parts[3] if len(parts) == 4 else "/mcp"
            if secrets.compare_digest(candidate, self.token) and rest.rstrip("/") == "/mcp":
                new_scope = dict(scope)
                new_scope["path"] = "/mcp"
                new_scope["raw_path"] = b"/mcp"
                await self.app(new_scope, receive, send)
                return
            resp = JSONResponse({"error": "Unauthorized"}, status_code=401)
            await resp(scope, receive, send)
            return

        # MCP Standard Endpoint: /mcp with Authorization: Bearer or X-API-Key
        if path.rstrip("/") == "/mcp":
            headers = _extract_headers(scope)
            provided = ""
            auth_header = headers.get("authorization", "")
            if auth_header.lower().startswith("bearer "):
                provided = auth_header[7:].strip()
            elif headers.get("x-api-key"):
                provided = headers["x-api-key"].strip()

            if provided and secrets.compare_digest(provided, self.token):
                await self.app(scope, receive, send)
                return

            resp = JSONResponse(
                {"error": "Unauthorized. Supply X-API-Key, Authorization: Bearer, or /s/<TOKEN>/mcp."},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
            await resp(scope, receive, send)
            return

        resp = JSONResponse({"error": "Not found"}, status_code=404)
        await resp(scope, receive, send)


class Web2PCRuntime:
    """Holds server instances (config, approval engine, MCP server, proxy manager, ASGI app)."""

    def __init__(self, config: AppConfig) -> None:
        self.config = config
        self.approval = ApprovalEngine(
            approval_mode=config.approval_mode,
            timeout_seconds=config.approval_timeout,
        )
        self.mcp = MCPServer(
            name="web2pc-mcp",
            version=__version__,
            instructions=(
                "You are connected to the user's PC via web2pc-mcp. Read-only tools run "
                "automatically; write, edit, delete, and shell tools pause for live user approval "
                "in their desktop HUD. Prefer targeted edits, inspect files before modifying, and "
                "use board_read/board_post when collaborating with another agent."
            ),
        )
        register_tools(self.mcp, self.config, self.approval)
        self.proxy = StdioProxyManager(self.mcp, self.approval)
        self.approval.set_status_provider(self.get_status_dict)
        self.app = self._build_app()

    def set_public_url(self, url: str) -> None:
        self.config.public_url = url.rstrip("/")
        self.approval.broadcast_status()

    def get_status_dict(self) -> dict[str, Any]:
        base = self.config.public_url or f"http://{self.config.host}:{self.config.port}"
        return {
            "version": __version__,
            "killed": self.approval.killed,
            "approval_mode": self.approval.approval_mode,
            "workspace_roots": [str(r) for r in self.config.workspace_roots],
            "allow_all_paths": self.config.allow_all_paths,
            "public_url": self.config.public_url,
            "mcp_url": f"{base}/mcp",
            "secret_mcp_url": f"{base}/s/{self.config.auth_token}/mcp",
            "auth_token": self.config.auth_token,
            "port": self.config.port,
            "pending_count": len(self.approval.get_pending()),
            "stats": dict(self.approval.stats),
            "session_rules": sorted(self.approval.session_rules),
            "proxied_servers": list(self.proxy.connected_servers),
        }

    def _build_app(self) -> ASGIApp:
        mcp_asgi = self.mcp.streamable_http_app(
            streamable_http_path="/mcp",
            stateless_http=False,
            json_response=False,
            transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
        )

        async def health(_request: Request) -> JSONResponse:
            return JSONResponse({"status": "ok", "service": "web2pc-mcp", "version": __version__})

        async def hud_index(_request: Request) -> Response:
            if HUD_INDEX_PATH.exists():
                return HTMLResponse(HUD_INDEX_PATH.read_text(encoding="utf-8"))
            return HTMLResponse("<h1>web2pc-mcp HUD</h1><p>hud/index.html missing.</p>")

        async def api_status(_request: Request) -> JSONResponse:
            return JSONResponse(self.get_status_dict())

        async def api_pending(_request: Request) -> JSONResponse:
            return JSONResponse({"pending": self.approval.get_pending()})

        async def api_decide(request: Request) -> JSONResponse:
            try:
                body = await request.json()
            except Exception:
                return JSONResponse({"error": "Invalid JSON"}, status_code=400)

            req_id = str(body.get("id", ""))
            decision = str(body.get("decision", ""))
            reason = str(body.get("reason", ""))
            if decision not in ("allow_once", "allow_session", "deny"):
                return JSONResponse({"error": "Invalid decision"}, status_code=400)

            ok = self.approval.resolve(req_id, decision, reason)  # type: ignore[arg-type]
            if not ok:
                return JSONResponse({"error": "Approval request not found or already resolved"}, status_code=404)
            return JSONResponse({"ok": True, "id": req_id, "decision": decision})

        async def api_kill(_request: Request) -> JSONResponse:
            cancelled = self.approval.activate_kill_switch()
            return JSONResponse({"ok": True, "killed": True, "cancelled_pending": cancelled})

        async def api_resume(_request: Request) -> JSONResponse:
            self.approval.resume()
            return JSONResponse({"ok": True, "killed": False})

        async def api_mode(request: Request) -> JSONResponse:
            try:
                body = await request.json()
            except Exception:
                return JSONResponse({"error": "Invalid JSON"}, status_code=400)
            mode = body.get("approval_mode")
            if mode not in ("write", "all", "off"):
                return JSONResponse({"error": "approval_mode must be 'write', 'all', or 'off'"}, status_code=400)
            self.approval.set_mode(mode)
            return JSONResponse({"ok": True, "approval_mode": mode})

        async def api_clear_rules(_request: Request) -> JSONResponse:
            self.approval.clear_session_rules()
            return JSONResponse({"ok": True, "session_rules": []})

        async def api_audit(request: Request) -> JSONResponse:
            limit_raw = request.query_params.get("limit", "100")
            try:
                limit = int(limit_raw)
            except ValueError:
                limit = 100
            return JSONResponse({"events": self.approval.get_audit(limit=limit)})

        async def ws_events(websocket: WebSocket) -> None:
            await websocket.accept()
            q = self.approval.subscribe()
            try:
                await websocket.send_text(
                    json.dumps(
                        {
                            "type": "snapshot",
                            "status": self.get_status_dict(),
                            "pending": self.approval.get_pending(),
                            "audit": self.approval.get_audit(limit=100),
                        }
                    )
                )

                async def reader() -> None:
                    while True:
                        await websocket.receive_text()

                read_task = asyncio.create_task(reader())
                try:
                    while not read_task.done():
                        try:
                            event = await asyncio.wait_for(q.get(), timeout=15.0)
                            await websocket.send_text(json.dumps(event))
                        except asyncio.TimeoutError:
                            await websocket.send_text(json.dumps({"type": "ping"}))
                finally:
                    read_task.cancel()
            except WebSocketDisconnect:
                pass
            finally:
                self.approval.unsubscribe(q)

        @asynccontextmanager
        async def lifespan(_app: Starlette) -> AsyncIterator[None]:
            if self.config.proxy_config_path and self.config.proxy_config_path.exists():
                await self.proxy.load_from_config(self.config.proxy_config_path)
            try:
                async with self.mcp.session_manager.run():
                    yield
            finally:
                await self.proxy.close()

        starlette_app = Starlette(
            routes=[
                Route("/health", health, methods=["GET"]),
                Route("/", hud_index, methods=["GET"]),
                Route("/api/status", api_status, methods=["GET"]),
                Route("/api/pending", api_pending, methods=["GET"]),
                Route("/api/decide", api_decide, methods=["POST"]),
                Route("/api/kill", api_kill, methods=["POST"]),
                Route("/api/resume", api_resume, methods=["POST"]),
                Route("/api/mode", api_mode, methods=["POST"]),
                Route("/api/rules/clear", api_clear_rules, methods=["POST"]),
                Route("/api/audit", api_audit, methods=["GET"]),
                WebSocketRoute("/ws/events", ws_events),
                Mount("/", app=mcp_asgi),
            ],
            lifespan=lifespan,
        )

        return CORSMiddleware(
            SecurityAndRoutingMiddleware(starlette_app, self.config.auth_token),
            allow_origins=["*"],
            allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
            allow_headers=["*"],
            expose_headers=["Mcp-Session-Id"],
        )
