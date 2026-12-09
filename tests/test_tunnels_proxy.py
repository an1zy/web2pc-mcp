"""Tests for TunnelManager, StdioProxyManager, HUD contract, and same-origin guard.

No network access is needed: tunnel binaries are replaced by a tiny fake script that prints
realistic provider output, and proxied MCP servers are real stdio MCP servers spawned from
a temp file.
"""

from __future__ import annotations

import asyncio
import json
import re
import sys
import textwrap
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from web2pc_mcp import tunnels
from web2pc_mcp.approval import ApprovalEngine
from web2pc_mcp.config import AppConfig
from web2pc_mcp.proxy import StdioProxyManager, build_preview, classify_risk, sanitize_server_name
from web2pc_mcp.server import Web2PCRuntime
from web2pc_mcp.tunnels import TunnelError, TunnelManager
from mcp.server import MCPServer
from mcp.types import ToolAnnotations

HUD_PATH = Path(__file__).resolve().parents[1] / "src" / "web2pc_mcp" / "hud" / "index.html"
LOCAL = {"Host": "127.0.0.1:8765"}

# ---------------------------------------------------------------------------------------
# Fake tunnel binary
# ---------------------------------------------------------------------------------------

FAKE_TUNNEL = textwrap.dedent(
    r'''
    import json, os, sys, time
    from pathlib import Path

    mode = os.environ.get("FAKE_TUNNEL_MODE", "lhr")
    state = Path(os.environ.get("FAKE_TUNNEL_STATE", "fake_state.txt"))
    Path(os.environ.get("FAKE_TUNNEL_ARGV", "fake_argv.json")).write_text(json.dumps(sys.argv[1:]))

    def out(line):
        print(line, flush=True)

    if mode == "lhr":
        out("===============================================================")
        out(json.dumps({"event": "tunnel", "address": "first-abc.lhr.life", "status": "success"}))
        time.sleep(0.8)
        out(json.dumps({"event": "tunnel", "address": "second-xyz.lhr.life", "status": "success"}))
        time.sleep(60)
    elif mode == "cloudflare":
        sys.stderr.write("2026-12-09T10:00:00Z INF Requesting new quick Tunnel on trycloudflare.com...\n")
        sys.stderr.write("2026-12-09T10:00:01Z INF |  https://quiet-river-demo.trycloudflare.com  |\n")
        sys.stderr.flush()
        time.sleep(60)
    elif mode == "ngrok":
        out(json.dumps({"lvl": "info", "msg": "starting web service", "obj": "web", "addr": "127.0.0.1:49999"}))
        out(json.dumps({"lvl": "info", "msg": "started tunnel", "obj": "tunnels", "url": "https://demo-static.ngrok-free.app"}))
        time.sleep(60)
    elif mode == "die":
        out("ERROR: authentication failed (fake)")
        sys.exit(3)
    elif mode == "crash_once":
        n = int(state.read_text()) if state.exists() else 0
        state.write_text(str(n + 1))
        if n == 0:
            out("|  https://one-run.trycloudflare.com  |")
            time.sleep(0.5)
            sys.exit(1)
        out("|  https://two-run.trycloudflare.com  |")
        time.sleep(60)
    '''
)


@pytest.fixture()
def fake_bin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    script = tmp_path / "fake_tunnel.py"
    script.write_text(FAKE_TUNNEL, encoding="utf-8")
    monkeypatch.setenv("FAKE_TUNNEL_STATE", str(tmp_path / "state.txt"))
    monkeypatch.setenv("FAKE_TUNNEL_ARGV", str(tmp_path / "argv.json"))

    def install(*names: str) -> None:
        allowed = set(names)
        monkeypatch.setattr(
            tunnels, "_which", lambda name: [sys.executable, str(script)] if name in allowed else None
        )

    install.argv = lambda: json.loads((tmp_path / "argv.json").read_text())  # type: ignore[attr-defined]
    return install


# ---------------------------------------------------------------------------------------
# Tunnel parsers & provider selection
# ---------------------------------------------------------------------------------------


def test_tunnel_output_parsers() -> None:
    assert tunnels.parse_localhost_run_line('{"event":"tunnel","address":"abc123.lhr.life"}') == "https://abc123.lhr.life"
    assert (
        tunnels.parse_localhost_run_line("abc123.lhr.life tunneled with tls termination, https://abc123.lhr.life")
        == "https://abc123.lhr.life"
    )
    assert tunnels.parse_localhost_run_line("Welcome to localhost.run! see https://admin.localhost.run/") is None
    assert tunnels.parse_cloudflared_line("INF |  https://foo-bar.trycloudflare.com  |") == "https://foo-bar.trycloudflare.com"
    assert tunnels.parse_cloudflared_line("https://api.trycloudflare.com/tunnel") is None
    assert tunnels.parse_ngrok_line('{"msg":"started tunnel","url":"https://x.ngrok-free.app"}') == "https://x.ngrok-free.app"
    assert tunnels.parse_ngrok_line('t=1 lvl=info msg="started tunnel" url=https://y.ngrok.app') == "https://y.ngrok.app"
    assert tunnels.parse_ngrok_web_addr('{"obj":"web","addr":"127.0.0.1:4041"}') == "127.0.0.1:4041"
    payload = {
        "tunnels": [
            {"public_url": "https://other.ngrok-free.app", "config": {"addr": "http://localhost:3000"}},
            {"public_url": "https://mine.ngrok-free.app", "config": {"addr": "http://localhost:8765"}},
        ]
    }
    assert tunnels.parse_ngrok_api_payload(payload, 8765) == "https://mine.ngrok-free.app"
    assert tunnels.parse_tailscale_line("https://pc.tail1234.ts.net/") == "https://pc.tail1234.ts.net"


def test_provider_normalization() -> None:
    assert tunnels.normalize_provider("cloudflared") == "cloudflare"
    assert tunnels.normalize_provider("LHR") == "localhost.run"
    assert tunnels.normalize_provider(None) == "auto"
    with pytest.raises(TunnelError):
        tunnels.normalize_provider("carrier-pigeon")


def test_auto_order_prefers_configured_ngrok(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tunnels, "_which", lambda name: ["/bin/" + name])
    monkeypatch.setattr(tunnels, "ngrok_is_configured", lambda: True)
    assert TunnelManager(8765)._auto_candidates() == ["ngrok", "cloudflare", "localhost.run"]
    monkeypatch.setattr(tunnels, "ngrok_is_configured", lambda: False)
    assert TunnelManager(8765)._auto_candidates() == ["cloudflare", "localhost.run"]


def test_ngrok_is_configured_via_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("NGROK_AUTHTOKEN", "2abc")
    assert tunnels.ngrok_is_configured() is True


async def test_none_and_auto_without_binaries(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tunnels, "_which", lambda name: None)
    info = await TunnelManager(8765, provider="none").start()
    assert info.provider == "none" and info.public_url == ""
    info = await TunnelManager(8765, provider="auto").start()
    assert info.provider == "none"
    with pytest.raises(TunnelError, match="not found"):
        await TunnelManager(8765, provider="ngrok").start()


# ---------------------------------------------------------------------------------------
# Tunnel lifecycle with fake binaries
# ---------------------------------------------------------------------------------------


async def test_localhost_run_rotation_watcher_and_clean_stop(fake_bin, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_bin("ssh")
    monkeypatch.setenv("FAKE_TUNNEL_MODE", "lhr")
    rotated: list[str] = []
    changed = asyncio.Event()

    def on_change(url: str) -> None:
        rotated.append(url)
        changed.set()

    mgr = TunnelManager(8765, provider="localhost.run", on_url_change=on_change, start_timeout=30)
    info = await mgr.start()
    try:
        assert info.provider == "localhost.run"
        assert info.public_url == "https://first-abc.lhr.life"
        assert info.pid
        argv = fake_bin.argv()
        assert "-T" in argv and "--output" in argv and "json" in argv
        assert "80:127.0.0.1:8765" in argv and "nokey@localhost.run" in argv

        await asyncio.wait_for(changed.wait(), timeout=15)
        assert rotated == ["https://second-xyz.lhr.life"]
        assert mgr.public_url == "https://second-xyz.lhr.life"
        proc = mgr._running.proc  # type: ignore[union-attr]
    finally:
        await mgr.stop()
    assert proc.returncode is not None, "tunnel process must be terminated on stop()"
    assert mgr.info.provider == "none"


async def test_cloudflare_quick_tunnel_uses_http2(fake_bin, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_bin("cloudflared")
    monkeypatch.setenv("FAKE_TUNNEL_MODE", "cloudflare")
    mgr = TunnelManager(9123, provider="cloudflare", start_timeout=30)
    try:
        info = await mgr.start()
        assert info.public_url == "https://quiet-river-demo.trycloudflare.com"
        argv = fake_bin.argv()
        assert argv[:1] == ["tunnel"]
        assert argv[argv.index("--protocol") + 1] == "http2"
        assert argv[argv.index("--url") + 1] == "http://127.0.0.1:9123"
    finally:
        await mgr.stop()


async def test_ngrok_static_domain(fake_bin, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_bin("ngrok")
    monkeypatch.setenv("FAKE_TUNNEL_MODE", "ngrok")
    mgr = TunnelManager(8765, provider="ngrok", domain="demo-static.ngrok-free.app", start_timeout=30)
    try:
        info = await mgr.start()
        assert info.provider == "ngrok"
        assert info.public_url == "https://demo-static.ngrok-free.app"
        argv = fake_bin.argv()
        assert argv[:2] == ["http", "8765"]
        assert argv[argv.index("--url") + 1] == "demo-static.ngrok-free.app"
        assert mgr._running.web_addr == "127.0.0.1:49999"  # type: ignore[union-attr]
    finally:
        await mgr.stop()


async def test_explicit_failure_raises_but_auto_degrades(fake_bin, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_bin("cloudflared", "ssh")
    monkeypatch.setenv("FAKE_TUNNEL_MODE", "die")
    with pytest.raises(TunnelError, match="exited with code 3"):
        await TunnelManager(8765, provider="cloudflare", start_timeout=30).start()
    mgr = TunnelManager(8765, provider="auto", start_timeout=30)
    info = await mgr.start()
    assert info.provider == "none"
    await mgr.stop()


async def test_supervisor_restarts_dead_tunnel_and_reports_new_url(fake_bin, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_bin("cloudflared")
    monkeypatch.setenv("FAKE_TUNNEL_MODE", "crash_once")
    changed = asyncio.Event()
    urls: list[str] = []
    mgr = TunnelManager(
        8765, provider="cloudflare", start_timeout=30, on_url_change=lambda u: (urls.append(u), changed.set())
    )
    try:
        info = await mgr.start()
        assert info.public_url == "https://one-run.trycloudflare.com"
        await asyncio.wait_for(changed.wait(), timeout=30)
        assert urls == ["https://two-run.trycloudflare.com"]
        assert mgr.public_url == "https://two-run.trycloudflare.com"
    finally:
        await mgr.stop()


# ---------------------------------------------------------------------------------------
# Stdio proxy
# ---------------------------------------------------------------------------------------

FAKE_STDIO_SERVER = textwrap.dedent(
    '''
    from mcp.server import MCPServer
    from mcp.types import ToolAnnotations

    srv = MCPServer(name="fake-stdio")

    @srv.tool(annotations=ToolAnnotations(read_only_hint=True))
    def echo(text: str) -> str:
        """Echo text back."""
        return f"echo:{text}"

    @srv.tool(annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False))
    def write_note(note: str) -> str:
        """Pretend to save a note."""
        return f"saved:{note}"

    @srv.tool()
    def mystery(n: int = 1) -> str:
        """Tool without annotations."""
        return f"mystery:{n}"

    if __name__ == "__main__":
        srv.run()
    '''
)


def _write_proxy_config(tmp_path: Path) -> Path:
    script = tmp_path / "fake_stdio_server.py"
    script.write_text(FAKE_STDIO_SERVER, encoding="utf-8")
    cfg = {
        "mcpServers": {
            "fake": {"command": sys.executable, "args": [str(script)], "disabledTools": []},
            "sleepy": {"command": sys.executable, "args": [str(script)], "disabled": True},
            "remote-only": {"url": "https://example.com/mcp"},
            "broken": {"command": "definitely-not-a-real-binary-web2pc"},
        }
    }
    path = tmp_path / "mcp_config.json"
    path.write_text(json.dumps(cfg), encoding="utf-8")
    return path


def _text(result) -> str:
    return "".join(getattr(c, "text", "") for c in result.content)


async def _wait_pending(engine: ApprovalEngine, timeout: float = 10.0) -> list[dict]:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while loop.time() < deadline:
        pending = engine.get_pending()
        if pending:
            return pending
        await asyncio.sleep(0.02)
    raise AssertionError("no pending approval appeared")


def test_proxy_helpers() -> None:
    assert sanitize_server_name("my server/v2") == "my_server_v2"
    assert classify_risk(ToolAnnotations(read_only_hint=True)) == "read"
    assert classify_risk(ToolAnnotations(destructive_hint=True)) == "destructive"
    assert classify_risk(ToolAnnotations(read_only_hint=False, destructive_hint=False)) == "write"
    assert classify_risk(None) == "exec"
    assert classify_risk(None, "search", {"search"}) == "read"
    preview = build_preview({"command": "git status", "api_key": "sk-123"})
    assert preview.startswith("$ git status")
    assert "sk-123" not in preview and "redacted" in preview


async def test_stdio_proxy_end_to_end(tmp_path: Path) -> None:
    host = MCPServer(name="host")
    engine = ApprovalEngine(approval_mode="write", timeout_seconds=20)
    mgr = StdioProxyManager(host, engine, connect_timeout=90, log_dir=tmp_path / "logs")
    try:
        connected = await mgr.load_from_config(_write_proxy_config(tmp_path))
        assert connected == ["fake"]
        assert mgr.connected_servers == ["fake"]
        assert "broken" in mgr.errors

        listed = {t.name: t for t in await host.list_tools()}
        assert {"fake__echo", "fake__write_note", "fake__mystery"} <= set(listed)
        assert listed["fake__echo"].annotations.read_only_hint is True
        assert listed["fake__echo"].input_schema["properties"]["text"]["type"] == "string"

        # Read-only -> auto-allowed in "write" mode.
        res = await host.call_tool("fake__echo", {"text": "hi"})
        assert _text(res) == "echo:hi"
        assert engine.stats["auto_allowed"] == 1

        # Write -> waits for HUD approval, then forwards.
        task = asyncio.create_task(host.call_tool("fake__write_note", {"note": "ship it"}))
        pending = await _wait_pending(engine)
        assert pending[0]["tool"] == "fake__write_note" and pending[0]["risk"] == "write"
        assert "ship it" in pending[0]["preview"]
        assert engine.resolve(pending[0]["id"], "allow_once")
        assert _text(await task) == "saved:ship it"

        # Un-annotated -> exec risk; deny propagates as an MCP error result.
        task = asyncio.create_task(host.call_tool("fake__mystery", {"n": 2}))
        pending = await _wait_pending(engine)
        assert pending[0]["risk"] == "exec"
        engine.resolve(pending[0]["id"], "deny", "nope")
        res = await task
        assert res.is_error and "nope" in _text(res)

        # Kill-Switch blocks proxied tools too.
        engine.activate_kill_switch()
        res = await host.call_tool("fake__echo", {"text": "x"})
        assert res.is_error and "Kill-Switch" in _text(res)
        engine.resume()
    finally:
        await mgr.close()

    assert mgr.connected_servers == []
    assert "fake__echo" not in {t.name for t in await host.list_tools()}


def test_runtime_lifespan_loads_proxy_and_reports_status(tmp_path: Path) -> None:
    cfg = AppConfig(
        auth_token="super-secret-test-token-123456",
        workspace_roots=[tmp_path],
        proxy_config_path=_write_proxy_config(tmp_path),
    )
    rt = Web2PCRuntime(cfg)
    rt.proxy.log_dir = tmp_path / "logs"
    rt.proxy.connect_timeout = 90
    with TestClient(rt.app) as client:
        status = client.get("/api/status", headers=LOCAL).json()
        assert status["proxied_servers"] == ["fake"]
        assert rt.mcp._tool_manager.get_tool("fake__echo") is not None
    assert rt.proxy.connected_servers == []


# ---------------------------------------------------------------------------------------
# Review patch: same-origin guard for HUD routes (server.py)
# ---------------------------------------------------------------------------------------


def test_hud_rejects_cross_origin_browser_requests(tmp_path: Path) -> None:
    rt = Web2PCRuntime(AppConfig(auth_token="super-secret-test-token-123456", workspace_roots=[tmp_path]))
    with TestClient(rt.app) as client:
        assert client.get("/api/status", headers=LOCAL).status_code == 200
        same = client.get("/api/status", headers={**LOCAL, "Origin": "http://127.0.0.1:8765"})
        assert same.status_code == 200
        other = client.get("/api/status", headers={**LOCAL, "Origin": "https://other-site.example"})
        assert other.status_code == 403
        assert "auth_token" not in other.text
        fetch_meta = client.get("/api/status", headers={**LOCAL, "Sec-Fetch-Site": "cross-site"})
        assert fetch_meta.status_code == 403
        kill = client.post("/api/kill", headers={**LOCAL, "Origin": "http://localhost:3000"})
        assert kill.status_code == 403
        assert rt.approval.killed is False
        with pytest.raises(Exception):
            with client.websocket_connect("/ws/events", headers={**LOCAL, "Origin": "https://other-site.example"}) as ws:
                ws.receive_text()
        with client.websocket_connect("/ws/events", headers={**LOCAL, "Origin": "http://127.0.0.1:8765"}) as ws:
            assert json.loads(ws.receive_text())["type"] == "snapshot"


# ---------------------------------------------------------------------------------------
# HUD contract
# ---------------------------------------------------------------------------------------


def test_hud_uses_contract_endpoints_and_is_self_contained() -> None:
    html = HUD_PATH.read_text(encoding="utf-8")
    for needle in ("/ws/events", "/api/decide", "/api/kill", "/api/resume", "/api/mode", "/api/rules/clear",
                   "allow_once", "allow_session", "deny", "approval_requested", "approval_resolved",
                   "status_changed", "snapshot"):
        assert needle in html, needle
    # Offline / CSP-friendly: no external scripts, styles, or fonts.
    assert not re.search(r"<(script|link)[^>]+(src|href)=[\"']https?://", html, re.I)
    # Never render untrusted tool data as HTML.
    assert "innerHTML = item" not in html and "insertAdjacentHTML" not in html
