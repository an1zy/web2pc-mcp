<div align="center">

# ● web2pc-mcp
### *Remote MCP Bridge, Local Approval HUD &amp; Kill-Switch for Web AI Chats*

[![Python](https://img.shields.io/badge/python-3.11%2B-18181b?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![MCP](https://img.shields.io/badge/MCP-streamable_http-18181b?style=for-the-badge)](https://modelcontextprotocol.io/)
[![Platforms](https://img.shields.io/badge/win%20%7C%20mac%20%7C%20linux-18181b?style=for-the-badge)](README.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-18181b?style=for-the-badge)](LICENSE)

**English** · [Русский](README.ru.md)

<br/>

<img src="assets/hud-preview.png" alt="web2pc-mcp HUD" width="880" />

</div>

---

Local Streamable HTTP MCP server and desktop approval console in a single Python package (zero frontend build step, no external CDN assets). Exposes your files, shell, clipboard, and existing local `stdio` MCP servers to web AI chats (`Claude.ai`, `ChatGPT`, `Logicc`, `Claude Code`, `Cursor`) behind a localhost-only approval HUD, workspace jail, and Kill-Switch.

## What It Does

- **Approval Engine (`approval.py`)**: Read-only tools run automatically in default `write` mode. Every write, edit, shell command, or delete pauses on an async future until you press `Y` (allow once), `S` (allow for session on writes), or `N` (deny with optional reason). Shell (`exec`) and `destructive` tools always ask per call.
- **Localhost Approval HUD (`hud/index.html`)**: Self-contained monochrome console served on `http://127.0.0.1:8765/`. Streams live approval cards over `/ws/events` with unified diff and command previews, countdown auto-deny, sound/desktop alerts, session stats, and a one-click **Kill-Switch** (`Shift+K`). Open `src/web2pc_mcp/hud/index.html?demo=1` to inspect it without starting the server.
- **Built-in PC Tools (`tools.py`)**: 14 cross-platform tools with MCP `ToolAnnotations` (`readOnlyHint`, `destructiveHint`): `system_info`, `list_directory`, `read_file`, `find_files`, `search_text`, `get_clipboard`, `write_file`, `edit_file` (unified diff preview), `delete_path`, `run_command`, `set_clipboard`, `open_target`, plus shared workspace notes (`board_read`, `board_post`).
- **Multi-Provider Tunnel Manager (`tunnels.py`)**: Built-in HTTPS forwarding for `localhost.run` (OpenSSH, live URL-rotation tracking), `ngrok` (static domains), `cloudflared` (`--protocol http2`), and `tailscale funnel`. Supervises crashed tunnels with backoff and cleans up child process trees on exit (Windows Job Object kill-on-close).
- **Stdio to Remote MCP Proxy (`proxy.py`)**: Reads standard `mcp_config.json` (`mcpServers` or VS Code `servers`), spawns local `stdio` MCP servers, re-publishes their tools as `<server>__<tool>` with original schemas, and routes non-read calls through the same approval HUD.

## Usage

Requires **Python 3.11+** (Windows, macOS, or Linux).

```bash
# Install with pipx or uv
pipx install git+https://github.com/an1zy/web2pc-mcp

# Start MCP server, HUD, and HTTPS tunnel jailed to a project directory
web2pc-mcp start --root ~/code/my-app
```

Or run from source:

```bash
git clone https://github.com/an1zy/web2pc-mcp.git
cd web2pc-mcp
python -m venv .venv
# Windows: .venv\Scripts\activate  |  macOS/Linux: source .venv/bin/activate
pip install -e ".[dev]"
web2pc-mcp start --root .
```

The API key (`secrets.token_urlsafe(32)`) is generated on first start and stored in `~/.web2pc-mcp/.env` (override via `WEB2PC_AUTH_TOKEN`).

### Connect a Client

- **Logicc**: **Organization -> Integrations -> Add custom integration** -> paste `https://<tunnel>/mcp` -> **Authentication: API Key** (`X-API-Key`, empty prefix) -> **Connect** with your key.
- **Claude.ai**: **Settings -> Connectors -> Add custom connector** -> paste the Secret URL (`https://<tunnel>/s/<key>/mcp`), leave OAuth empty.
- **ChatGPT**: Enable **Developer mode** (**Settings -> Connectors -> Advanced**) -> **Create** connector with the Secret URL and no authentication.
- **Claude Code**:
  ```bash
  claude mcp add --transport http web2pc https://<tunnel>/mcp --header "X-API-Key: <key>"
  ```
- **Cursor / VS Code**:
  ```json
  {
    "mcpServers": {
      "web2pc": { "url": "https://<tunnel>/mcp", "headers": { "X-API-Key": "<key>" } }
    }
  }
  ```

### CLI Options

```bash
web2pc-mcp start --root ~/code/app              # jail file tools & shell cwd to directory
web2pc-mcp start --approval all                 # ask before read-only calls too
web2pc-mcp start --tunnel ngrok --domain x.app  # static ngrok domain
web2pc-mcp start --tunnel cloudflare            # TryCloudflare (http2)
web2pc-mcp start --tunnel tailscale             # Tailscale Funnel
web2pc-mcp start --tunnel none                  # localhost only
web2pc-mcp start --proxy-config mcp_config.json # expose local stdio MCP servers
```

### Proxying Local Stdio MCP Servers

```json
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "${GITHUB_TOKEN}" },
      "readOnlyTools": ["search_repositories", "get_file_contents"]
    }
  }
}
```

## Security Model

- **Auth on `/mcp`**: Constant-time check on `X-API-Key`, `Authorization: Bearer`, or `/s/<key>/mcp`. Only `/health` is unauthenticated.
- **Localhost-only HUD**: `/`, `/api/*`, and `/ws/events` reject any request carrying proxy headers (`X-Forwarded-For`, `CF-Connecting-IP`, `Forwarded`) or a non-loopback `Host` with `403`.
- **Same-origin browser guard**: HUD routes validate `Origin` and reject `Sec-Fetch-Site: cross-site` so other browser tabs cannot drive the control API or hijack the WebSocket.
- **Deny by default**: Unanswered approval requests time out and fail closed (`--timeout`, default 120s). Pass `--root` for real work; without `--root`, file tools are unrestricted (still approval-gated).

## Development

```bash
python -m pytest -v
```

All 22 tests run offline (mock tunnel binaries, real local `stdio` MCP subprocesses, Starlette `TestClient` security checks).

## License

MIT © 2026 [an1zy](https://github.com/an1zy)
