"""Rich CLI entrypoint for web2pc-mcp."""

from __future__ import annotations

import argparse
import asyncio
import sys
import webbrowser
from pathlib import Path

import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from web2pc_mcp import __version__
from web2pc_mcp.config import AppConfig
from web2pc_mcp.server import Web2PCRuntime
from web2pc_mcp.tunnels import TunnelError, TunnelManager

console = Console()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="web2pc-mcp",
        description="Turn any Web AI chat into a local PC coding agent with a live Approval HUD & Kill-Switch.",
    )
    parser.add_argument("--version", action="version", version=f"web2pc-mcp {__version__}")

    sub = parser.add_subparsers(dest="command")
    start = sub.add_parser("start", help="Start the local MCP server, Approval HUD, and HTTPS tunnel.")
    start.add_argument("--port", type=int, default=8765, help="Local port (default: 8765)")
    start.add_argument(
        "--root",
        action="append",
        default=[],
        help="Allowed workspace directory (repeatable). If omitted, defaults to unrestricted unless set.",
    )
    start.add_argument(
        "--allow-all-paths",
        action="store_true",
        help="Disable workspace jail and allow access to all paths.",
    )
    start.add_argument(
        "--approval",
        choices=["write", "all", "off"],
        default="write",
        help="Approval policy: write (default), all, or off.",
    )
    start.add_argument(
        "--timeout",
        type=int,
        default=120,
        help="Seconds to wait for user HUD approval before auto-denying (default: 120).",
    )
    start.add_argument(
        "--tunnel",
        choices=["auto", "localhost.run", "ngrok", "cloudflare", "tailscale", "none"],
        default="auto",
        help="Public HTTPS tunnel provider (default: auto).",
    )
    start.add_argument("--domain", default=None, help="Static tunnel domain (for ngrok/cloudflare).")
    start.add_argument(
        "--proxy-config",
        type=Path,
        default=None,
        help="Path to mcp_config.json to proxy local stdio MCP servers over the same remote URL.",
    )
    start.add_argument("--no-hud", action="store_true", help="Do not auto-open the Approval HUD in browser.")
    return parser


def _print_banner(runtime: Web2PCRuntime, provider: str) -> None:
    st = runtime.get_status_dict()
    table = Table(show_header=False, box=None, padding=(0, 1))
    table.add_column("Key", style="bold cyan", no_wrap=True)
    table.add_column("Value", style="white")
    table.add_row("Approval HUD", f"[bold green]http://127.0.0.1:{st['port']}/[/bold green]  (localhost-only)")
    table.add_row("Tunnel", provider)
    table.add_row("MCP URL (API Key / Bearer)", st["mcp_url"])
    table.add_row("API Key (X-API-Key)", st["auth_token"])
    table.add_row("Secret URL (No-Auth mode)", st["secret_mcp_url"])
    table.add_row("Approval Mode", st["approval_mode"])
    roots = ", ".join(st["workspace_roots"]) if st["workspace_roots"] else "(unrestricted)"
    table.add_row("Workspace Jail", roots)
    console.print(Panel(table, title=f"[bold magenta]web2pc-mcp v{__version__}[/bold magenta]", border_style="bright_blue"))


async def _run_start(args: argparse.Namespace) -> None:
    config = AppConfig(
        port=args.port,
        approval_mode=args.approval,
        approval_timeout=args.timeout,
        workspace_roots=[Path(r) for r in args.root],
        allow_all_paths=args.allow_all_paths or not bool(args.root),
        tunnel_provider=args.tunnel,
        tunnel_domain=args.domain,
        proxy_config_path=args.proxy_config,
        open_hud=not args.no_hud,
    )
    runtime = Web2PCRuntime(config)

    tunnel = TunnelManager(
        port=config.port,
        provider=config.tunnel_provider,
        domain=config.tunnel_domain,
        on_url_change=lambda new_url: (
            runtime.set_public_url(new_url),
            console.print(f"[yellow][Tunnel updated][/yellow] {new_url}/mcp"),
        ),
    )

    uv_config = uvicorn.Config(
        runtime.app,
        host=config.host,
        port=config.port,
        log_level="warning",
    )
    server = uvicorn.Server(uv_config)
    server_task = asyncio.create_task(server.serve())

    try:
        # Wait briefly for uvicorn startup
        for _ in range(40):
            if server.started:
                break
            await asyncio.sleep(0.1)

        try:
            info = await tunnel.start()
        except TunnelError as exc:
            console.print(Panel(f"[bold red]{exc}[/bold red]", title="Tunnel Error", border_style="red"))
            return
        if info.public_url:
            runtime.set_public_url(info.public_url)

        _print_banner(runtime, info.provider)
        if config.open_hud:
            webbrowser.open(f"http://127.0.0.1:{config.port}/")

        await server_task
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        console.print("\n[yellow]Shutting down web2pc-mcp & tunnel...[/yellow]")
        await tunnel.stop()
        server.should_exit = True
        if not server_task.done():
            server_task.cancel()


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    raw_argv = argv if argv is not None else sys.argv[1:]
    if not raw_argv or raw_argv[0].startswith("-"):
        # Allow `web2pc-mcp --port 8765` as shorthand for `web2pc-mcp start --port 8765`
        if "--help" not in raw_argv and "-h" not in raw_argv and "--version" not in raw_argv:
            raw_argv = ["start", *raw_argv]
    args = parser.parse_args(raw_argv)
    if args.command == "start":
        try:
            asyncio.run(_run_start(args))
        except KeyboardInterrupt:
            pass
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
