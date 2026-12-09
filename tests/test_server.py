"""End-to-end tests for web2pc-mcp Starlette server: auth, localhost-only HUD, MCP annotations, WS."""

from __future__ import annotations

import json
from pathlib import Path

from starlette.testclient import TestClient

from web2pc_mcp.config import AppConfig
from web2pc_mcp.server import Web2PCRuntime


def _make_runtime(tmp_path: Path) -> Web2PCRuntime:
    cfg = AppConfig(
        auth_token="super-secret-test-token-123456",
        approval_mode="write",
        workspace_roots=[tmp_path],
        allow_all_paths=False,
    )
    return Web2PCRuntime(cfg)


def test_hud_is_localhost_only_and_blocked_via_proxy_headers(tmp_path: Path) -> None:
    rt = _make_runtime(tmp_path)
    with TestClient(rt.app) as client:
        # Direct localhost access succeeds
        r_ok = client.get("/api/status", headers={"Host": "127.0.0.1:8765"})
        assert r_ok.status_code == 200
        assert r_ok.json()["approval_mode"] == "write"

        # Any forwarded request from a tunnel gets 403 Forbidden
        r_fwd = client.get(
            "/api/status",
            headers={"Host": "127.0.0.1:8765", "X-Forwarded-For": "203.0.113.10"},
        )
        assert r_fwd.status_code == 403

        r_host = client.get("/", headers={"Host": "demo.ngrok-free.app"})
        assert r_host.status_code == 403

        r_kill_ext = client.post("/api/kill", headers={"Host": "demo.app.lhr.life"})
        assert r_kill_ext.status_code == 403


def test_mcp_auth_and_read_write_tool_annotations(tmp_path: Path) -> None:
    rt = _make_runtime(tmp_path)
    token = rt.config.auth_token
    with TestClient(rt.app) as client:
        # /health is open
        assert client.get("/health").status_code == 200

        # /mcp without credentials -> 401
        r_unauth = client.post(
            "/mcp",
            headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        )
        assert r_unauth.status_code == 401

        # Initialize via X-API-Key
        base_headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "X-API-Key": token,
        }
        r_init = client.post(
            "/mcp",
            headers=base_headers,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "1.0"},
                },
            },
        )
        assert r_init.status_code == 200
        sid = r_init.headers.get("mcp-session-id")
        assert sid

        sess_headers = dict(base_headers, **{"Mcp-Session-Id": sid, "MCP-Protocol-Version": "2025-03-26"})
        r_notif = client.post(
            "/mcp",
            headers=sess_headers,
            json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        )
        assert r_notif.status_code in (200, 202)

        # Fetch tools/list and verify readOnlyHint annotations exist
        r_tools = client.post(
            "/mcp",
            headers=sess_headers,
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        )
        assert r_tools.status_code == 200
        # Parse SSE `data: {...}` payload
        data_lines = [line[5:].strip() for line in r_tools.text.splitlines() if line.startswith("data:")]
        payload = json.loads(data_lines[-1])
        tools = {t["name"]: t for t in payload["result"]["tools"]}
        assert "system_info" in tools
        assert "run_command" in tools
        assert "board_read" in tools
        assert tools["read_file"]["annotations"]["readOnlyHint"] is True
        assert tools["delete_path"]["annotations"]["destructiveHint"] is True


def test_hud_websocket_snapshot_and_kill_switch_api(tmp_path: Path) -> None:
    rt = _make_runtime(tmp_path)
    with TestClient(rt.app) as client:
        with client.websocket_connect("/ws/events", headers={"Host": "127.0.0.1:8765"}) as ws:
            snap = json.loads(ws.receive_text())
            assert snap["type"] == "snapshot"
            assert snap["status"]["killed"] is False

        r_kill = client.post("/api/kill", headers={"Host": "127.0.0.1:8765"})
        assert r_kill.status_code == 200
        assert r_kill.json()["killed"] is True

        r_resume = client.post("/api/resume", headers={"Host": "127.0.0.1:8765"})
        assert r_resume.status_code == 200
        assert r_resume.json()["killed"] is False
