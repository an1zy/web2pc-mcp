"""Stdio -> Remote MCP proxy for web2pc-mcp.

Reads a standard ``mcp_config.json``::

    {
      "mcpServers": {
        "github": {
          "command": "npx",
          "args": ["-y", "@modelcontextprotocol/server-github"],
          "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"},
          "cwd": "~/code",                       # optional
          "disabled": false,                     # optional
          "readOnlyTools": ["search_repos"],     # optional: treat as read (auto-allowed)
          "disabledTools": ["delete_repo"],      # optional: never expose
          "timeout": 120                         # optional: per-call timeout (seconds)
        }
      }
    }

Every stdio server is spawned via ``mcp.client.stdio.stdio_client`` + ``ClientSession``; its
tools are re-published on the web2pc ``MCPServer`` as ``<server>__<tool>`` with the original
JSON schema and annotations. Every call is routed through ``ApprovalEngine.request_approval``
(read-only tools auto-allow in ``write`` mode; everything else waits for the HUD), so local
servers that were never designed for remote use inherit the Kill-Switch, audit log, and
live approvals for free.

Each server lives in its own *owner task* that enters and exits the anyio contexts of the
stdio transport. A crashing child server therefore only takes down its own tools - never the
Starlette lifespan or the other proxied servers.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import re
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcp import types
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.server import MCPServer
from mcp.server.mcpserver.tools.base import Tool
from mcp.server.mcpserver.utilities.func_metadata import ArgModelBase, FuncMetadata

from web2pc_mcp import __version__
from web2pc_mcp.approval import ApprovalDeniedError, ApprovalEngine, RiskLevel
from web2pc_mcp.config import DEFAULT_CONFIG_DIR

logger = logging.getLogger("web2pc_mcp.proxy")

TOOL_SEPARATOR = "__"
_NAME_SANITIZE_RE = re.compile(r"[^A-Za-z0-9_-]+")
_SECRET_KEY_RE = re.compile(r"(pass(word)?|secret|token|api[_-]?key|auth|credential|private[_-]?key)", re.I)
_COMMAND_KEYS = ("command", "cmd", "script", "shell", "code", "query", "sql")
_CONTENT_KEYS = ("diff", "patch", "content", "text", "body", "new_text", "replacement")
MAX_PREVIEW_CHARS = 8_000
MAX_ARG_VALUE_CHARS = 2_000


# --- Passthrough tool plumbing for mcp>=2 MCPServer -----------------------------------


class _PassthroughArgs(ArgModelBase):
    """Empty argument model: proxied tools publish the remote JSON schema verbatim."""


class _PassthroughMetadata(FuncMetadata):
    """Hands the raw (already schema-validated) argument dict to the forwarding function."""

    def pre_parse_json(self, data: dict[str, Any]) -> dict[str, Any]:
        return data

    def validate_arguments(self, arguments_to_validate: dict[str, Any]) -> dict[str, Any]:
        return {"arguments": dict(arguments_to_validate or {})}


def _text_result(text: str, *, is_error: bool) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=is_error)


# --- Helpers ----------------------------------------------------------------------------


def sanitize_server_name(name: str) -> str:
    cleaned = _NAME_SANITIZE_RE.sub("_", name.strip()).strip("_")
    return cleaned or "server"


def classify_risk(
    annotations: types.ToolAnnotations | None,
    tool_name: str = "",
    read_only_overrides: set[str] | None = None,
) -> RiskLevel:
    """Map MCP ToolAnnotations to a web2pc risk level.

    readOnlyHint=True -> read; destructiveHint=True -> destructive; destructiveHint=False ->
    write; no annotations at all -> exec (unknown third-party behaviour, never auto-allowed).
    """
    if read_only_overrides and tool_name in read_only_overrides:
        return "read"
    if annotations is None:
        return "exec"
    if getattr(annotations, "read_only_hint", None) is True:
        return "read"
    destructive = getattr(annotations, "destructive_hint", None)
    if destructive is True:
        return "destructive"
    if destructive is False:
        return "write"
    return "exec"


def _expand(value: str) -> str:
    """Expand ``${VAR}``, ``$VAR``, ``%VAR%`` and ``~`` in config strings."""
    return os.path.expanduser(os.path.expandvars(value))


def _redact(arguments: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in arguments.items():
        if _SECRET_KEY_RE.search(str(key)):
            out[key] = "***redacted***"
        elif isinstance(value, str) and len(value) > MAX_ARG_VALUE_CHARS:
            out[key] = value[:MAX_ARG_VALUE_CHARS] + f"... [+{len(value) - MAX_ARG_VALUE_CHARS} chars]"
        else:
            out[key] = value
    return out


def build_preview(arguments: dict[str, Any]) -> str:
    """Human-friendly HUD preview: shell-style for commands, raw for diffs, JSON otherwise."""
    parts: list[str] = []
    for key in _COMMAND_KEYS:
        value = arguments.get(key)
        if isinstance(value, str) and value.strip():
            parts.append("\n".join(f"$ {line}" for line in value.splitlines()))
            break
    for key in _CONTENT_KEYS:
        value = arguments.get(key)
        if isinstance(value, str) and value.strip():
            parts.append(value)
            break
    try:
        parts.append(json.dumps(_redact(arguments), indent=2, ensure_ascii=False, default=str))
    except (TypeError, ValueError):
        parts.append(repr(arguments))
    preview = "\n\n".join(parts)
    if len(preview) > MAX_PREVIEW_CHARS:
        preview = preview[:MAX_PREVIEW_CHARS] + f"\n... [truncated {len(preview) - MAX_PREVIEW_CHARS} chars]"
    return preview


def _short_args(arguments: dict[str, Any], limit: int = 90) -> str:
    bits = []
    for key, value in arguments.items():
        if _SECRET_KEY_RE.search(str(key)):
            value = "***"
        text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
        bits.append(f"{key}={text}")
    joined = ", ".join(bits)
    return joined if len(joined) <= limit else joined[: limit - 1] + "\u2026"


@dataclass
class _ServerHandle:
    name: str
    safe_name: str
    params: StdioServerParameters
    read_only_tools: set[str] = field(default_factory=set)
    disabled_tools: set[str] = field(default_factory=set)
    call_timeout: float = 300.0
    session: ClientSession | None = None
    tool_names: list[str] = field(default_factory=list)
    remote_tools: list[types.Tool] = field(default_factory=list)
    connected: bool = False
    ready: asyncio.Future[None] | None = None
    stop_event: asyncio.Event = field(default_factory=asyncio.Event)
    task: asyncio.Task[None] | None = None
    error: str = ""


class StdioProxyManager:
    """Bridges local stdio MCP servers onto the remote web2pc MCP endpoint with approval gating."""

    def __init__(
        self,
        mcp_server: MCPServer,
        approval_engine: ApprovalEngine,
        *,
        connect_timeout: float = 45.0,
        call_timeout: float = 300.0,
        log_dir: Path | None = None,
    ) -> None:
        self.mcp_server = mcp_server
        self.approval_engine = approval_engine
        self.connect_timeout = connect_timeout
        self.call_timeout = call_timeout
        self.log_dir = log_dir or (DEFAULT_CONFIG_DIR / "logs")
        self._servers: dict[str, _ServerHandle] = {}

    # ------------------------------------------------------------------ public API

    @property
    def connected_servers(self) -> list[str]:
        return [h.name for h in self._servers.values() if h.connected]

    @property
    def errors(self) -> dict[str, str]:
        return {h.name: h.error for h in self._servers.values() if h.error}

    def tools_for(self, server_name: str) -> list[str]:
        handle = self._servers.get(server_name)
        return list(handle.tool_names) if handle else []

    async def load_from_config(self, config_path: Path) -> list[str]:
        """Spawn every enabled stdio server from ``mcp_config.json``; returns connected names."""
        config_path = Path(_expand(str(config_path)))
        try:
            raw = json.loads(config_path.read_text(encoding="utf-8-sig"))
        except FileNotFoundError:
            logger.warning("Proxy config not found: %s", config_path)
            return []
        except (OSError, ValueError) as exc:
            logger.error("Cannot read proxy config %s: %s", config_path, exc)
            return []

        servers = (raw.get("mcpServers") or raw.get("servers") or {}) if isinstance(raw, dict) else None
        if not isinstance(servers, dict):
            logger.error("Proxy config %s has no 'mcpServers' object", config_path)
            return []

        handles: list[_ServerHandle] = []
        for name, cfg in servers.items():
            handle = self._make_handle(str(name), cfg, base_dir=config_path.parent)
            if handle is not None:
                handles.append(handle)

        # Connect all servers concurrently (each in its own owner task).
        await asyncio.gather(*(self._connect(h) for h in handles))
        connected = [h.name for h in handles if h.connected]
        self.approval_engine.broadcast_status()
        return connected

    async def close(self) -> None:
        handles = list(self._servers.values())
        for h in handles:
            h.stop_event.set()
        tasks = [h.task for h in handles if h.task is not None]
        if tasks:
            _done, pending = await asyncio.wait(tasks, timeout=15)
            for t in pending:
                t.cancel()
            for t in pending:
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await t
        for h in handles:
            self._unregister(h)
            h.connected = False
        self._servers.clear()

    # ------------------------------------------------------------------ config

    def _make_handle(self, name: str, cfg: Any, *, base_dir: Path) -> _ServerHandle | None:
        if not isinstance(cfg, dict):
            logger.warning("Skipping proxied server %r: config must be an object", name)
            return None
        if cfg.get("disabled") is True or cfg.get("enabled") is False:
            logger.info("Skipping disabled proxied server %r", name)
            return None
        transport = str(cfg.get("type") or cfg.get("transport") or ("stdio" if "command" in cfg else "http")).lower()
        if transport != "stdio" or not cfg.get("command"):
            logger.warning("Skipping %r: only stdio servers can be proxied (got %s)", name, transport)
            return None
        if name in self._servers:
            logger.warning("Proxied server %r is already loaded", name)
            return None

        safe = sanitize_server_name(name)
        if any(h.safe_name == safe for h in self._servers.values()):
            safe = f"{safe}_{len(self._servers) + 1}"

        env_cfg = cfg.get("env") or {}
        env = {str(k): _expand(str(v)) for k, v in env_cfg.items()} if isinstance(env_cfg, dict) else None
        cwd_raw = cfg.get("cwd")
        cwd: Path | None = None
        if cwd_raw:
            cwd = Path(_expand(str(cwd_raw)))
            if not cwd.is_absolute():
                cwd = (base_dir / cwd).resolve()

        params = StdioServerParameters(
            command=_expand(str(cfg["command"])),
            args=[_expand(str(a)) for a in (cfg.get("args") or [])],
            env=env or None,
            cwd=cwd,
        )
        try:
            timeout = float(cfg.get("timeout", self.call_timeout))
        except (TypeError, ValueError):
            timeout = self.call_timeout
        handle = _ServerHandle(
            name=name,
            safe_name=safe,
            params=params,
            read_only_tools={str(t) for t in cfg.get("readOnlyTools") or []},
            disabled_tools={str(t) for t in cfg.get("disabledTools") or []},
            call_timeout=max(1.0, timeout),
        )
        self._servers[name] = handle
        return handle

    # ------------------------------------------------------------------ lifecycle

    async def _connect(self, handle: _ServerHandle) -> None:
        loop = asyncio.get_running_loop()
        handle.ready = loop.create_future()
        handle.task = asyncio.create_task(self._owner(handle), name=f"web2pc-proxy-{handle.safe_name}")
        try:
            await asyncio.wait_for(asyncio.shield(handle.ready), timeout=self.connect_timeout)
        except asyncio.TimeoutError:
            handle.error = f"Timed out after {self.connect_timeout:.0f}s while starting"
            logger.error("Proxied server %r: %s", handle.name, handle.error)
            handle.stop_event.set()
            handle.task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await handle.task
            return
        except Exception as exc:  # startup failure reported by owner task
            handle.error = f"{type(exc).__name__}: {exc}"
            logger.error("Proxied server %r failed to start: %s", handle.name, handle.error)
            return

        self._register(handle)
        handle.connected = True
        logger.info("Proxied server %r connected with %d tool(s)", handle.name, len(handle.tool_names))

    async def _owner(self, handle: _ServerHandle) -> None:
        """Owns the stdio transport + session contexts for one server (enter & exit in one task)."""
        assert handle.ready is not None
        try:
            async with AsyncExitStack() as stack:
                self.log_dir.mkdir(parents=True, exist_ok=True)
                errlog = stack.enter_context(
                    open(self.log_dir / f"proxy-{handle.safe_name}.log", "a", encoding="utf-8", errors="replace")
                )
                read, write = await stack.enter_async_context(stdio_client(handle.params, errlog=errlog))
                session = await stack.enter_async_context(
                    ClientSession(
                        read,
                        write,
                        client_info=types.Implementation(name="web2pc-mcp-proxy", version=__version__),
                    )
                )
                await session.initialize()
                handle.remote_tools = await self._list_all_tools(session)
                handle.session = session
                if not handle.ready.done():
                    handle.ready.set_result(None)
                await handle.stop_event.wait()
        except BaseException as exc:  # noqa: BLE001 - must report every failure mode
            if handle.ready is not None and not handle.ready.done():
                if isinstance(exc, asyncio.CancelledError):
                    handle.ready.cancel()
                else:
                    handle.ready.set_exception(exc if isinstance(exc, Exception) else RuntimeError(str(exc)))
            elif not handle.stop_event.is_set():
                handle.error = f"Disconnected: {type(exc).__name__}: {exc}"
                logger.warning("Proxied server %r crashed: %s", handle.name, handle.error)
            if isinstance(exc, asyncio.CancelledError):
                raise
        finally:
            handle.session = None
            if handle.connected:
                handle.connected = False
                self._unregister(handle)
                self.approval_engine.broadcast_status()

    @staticmethod
    async def _list_all_tools(session: ClientSession) -> list[types.Tool]:
        tools: list[types.Tool] = []
        cursor: str | None = None
        paginated = getattr(types, "PaginatedRequestParams", None)
        for _ in range(100):
            if cursor and paginated is not None:
                result = await session.list_tools(params=paginated(cursor=cursor))
            else:
                result = await session.list_tools()
            tools.extend(result.tools)
            cursor = getattr(result, "next_cursor", None) or getattr(result, "nextCursor", None)
            if not cursor or paginated is None:
                break
        return tools

    # ------------------------------------------------------------------ tool registration

    def _tool_manager(self) -> Any:
        manager = getattr(self.mcp_server, "_tool_manager", None)
        if manager is None:  # pragma: no cover - mcp API drift guard
            raise RuntimeError("MCPServer has no _tool_manager; unsupported mcp version")
        return manager

    def _register(self, handle: _ServerHandle) -> None:
        manager = self._tool_manager()
        for remote in handle.remote_tools:
            if remote.name in handle.disabled_tools:
                continue
            full_name = f"{handle.safe_name}{TOOL_SEPARATOR}{remote.name}"[:128]
            if manager.get_tool(full_name) is not None:
                logger.warning("Tool %s already registered; skipping duplicate from %r", full_name, handle.name)
                continue
            risk = classify_risk(remote.annotations, remote.name, handle.read_only_tools)
            annotations = remote.annotations
            if remote.name in handle.read_only_tools:
                annotations = types.ToolAnnotations(read_only_hint=True, destructive_hint=False)
            schema = remote.input_schema if isinstance(remote.input_schema, dict) else {"type": "object"}
            description = f"[via {handle.name}] {remote.description or remote.name}"

            tool = Tool(
                fn=self._make_forwarder(handle, remote.name, full_name, risk),
                name=full_name,
                title=remote.title or None,
                description=description,
                parameters=schema,
                fn_metadata=_PassthroughMetadata(arg_model=_PassthroughArgs),
                is_async=True,
                annotations=annotations,
            )
            manager._tools[full_name] = tool
            handle.tool_names.append(full_name)

    def _unregister(self, handle: _ServerHandle) -> None:
        try:
            manager = self._tool_manager()
        except RuntimeError:  # pragma: no cover
            return
        for name in handle.tool_names:
            manager._tools.pop(name, None)
        handle.tool_names.clear()

    def _make_forwarder(self, handle: _ServerHandle, remote_name: str, full_name: str, risk: RiskLevel):
        async def forward(arguments: dict[str, Any]) -> types.CallToolResult:
            return await self._forward(handle, remote_name, full_name, risk, arguments)

        forward.__name__ = full_name
        return forward

    async def _forward(
        self,
        handle: _ServerHandle,
        remote_name: str,
        full_name: str,
        risk: RiskLevel,
        arguments: dict[str, Any],
    ) -> types.CallToolResult:
        if handle.session is None or not handle.connected:
            return _text_result(f"Proxied server '{handle.name}' is not connected. {handle.error}".strip(), is_error=True)

        try:
            await self.approval_engine.request_approval(
                tool=full_name,
                risk=risk,
                summary=f"[{handle.name}] {remote_name}({_short_args(arguments)})",
                arguments=_redact(arguments),
                preview=build_preview(arguments) if risk != "read" else "",
            )
        except ApprovalDeniedError as exc:
            return _text_result(str(exc), is_error=True)

        try:
            result = await handle.session.call_tool(
                remote_name, arguments, read_timeout_seconds=handle.call_timeout
            )
        except Exception as exc:
            self.approval_engine.stats["errors"] += 1
            self.approval_engine._record_audit(full_name, risk, f"[{handle.name}] {remote_name}", "error", str(exc))
            return _text_result(f"Proxied tool '{full_name}' failed: {type(exc).__name__}: {exc}", is_error=True)

        if isinstance(result, types.CallToolResult):
            return result
        try:  # InputRequiredResult / generic Result from newer servers
            return types.CallToolResult.model_validate(result.model_dump(by_alias=True))
        except Exception:
            return _text_result(json.dumps(result.model_dump(mode="json"), ensure_ascii=False), is_error=False)


__all__ = ["StdioProxyManager", "build_preview", "classify_risk", "sanitize_server_name"]
