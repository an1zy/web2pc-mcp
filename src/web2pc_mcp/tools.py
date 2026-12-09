"""PC Agent & Multi-Agent Team Board MCP tools with Read/Write ToolAnnotations & Approval Gating."""

from __future__ import annotations

import asyncio
import difflib
import fnmatch
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from mcp.server import MCPServer
from mcp.types import ToolAnnotations

from web2pc_mcp.approval import ApprovalDeniedError, ApprovalEngine
from web2pc_mcp.config import AppConfig

DEFAULT_SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    "dist",
    "build",
    "$Recycle.Bin",
    "System Volume Information",
}

MAX_OUTPUT_CHARS = 40_000

READ_ANNOTATIONS = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)

WRITE_ANNOTATIONS = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=False,
    open_world_hint=False,
)

DESTRUCTIVE_ANNOTATIONS = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=True,
    idempotent_hint=False,
    open_world_hint=True,
)


def _truncate(text: str, limit: int = MAX_OUTPUT_CHARS) -> str:
    if len(text) <= limit:
        return text
    return f"{text[:limit]}\n\n... [truncated {len(text) - limit} chars]"


def _make_diff_preview(path: Path, old_text: str, new_text: str) -> str:
    diff_lines = list(
        difflib.unified_diff(
            old_text.splitlines(keepends=True),
            new_text.splitlines(keepends=True),
            fromfile=f"a/{path.name}",
            tofile=f"b/{path.name}",
            n=3,
        )
    )
    return _truncate("".join(diff_lines) or "(no textual changes)", 10_000)


def register_tools(mcp: MCPServer, config: AppConfig, approval: ApprovalEngine) -> None:
    """Register all built-in PC Agent & Team Board tools on the given MCPServer."""

    # ------------------------------------------------------------------
    # READ-ONLY TOOLS (auto-allowed in default 'write' approval mode)
    # ------------------------------------------------------------------

    @mcp.tool(annotations=READ_ANNOTATIONS)
    async def system_info() -> dict[str, Any]:
        """Get information about the user's PC (OS, user, workspace roots, drives, installed dev tools)."""
        try:
            await approval.request_approval(
                tool="system_info",
                risk="read",
                summary="Inspect OS, drives, and installed dev tools",
                arguments={},
            )
        except ApprovalDeniedError as exc:
            return {"error": str(exc)}
        home = Path.home()
        drives = []
        if os.name == "nt":
            for letter in "CDEFGHIJKLMNOPQRSTUVWXYZ":
                root = Path(f"{letter}:\\")
                if root.exists():
                    try:
                        usage = shutil.disk_usage(root)
                        drives.append(
                            {
                                "drive": f"{letter}:\\",
                                "total_gb": round(usage.total / (1024**3), 1),
                                "free_gb": round(usage.free / (1024**3), 1),
                            }
                        )
                    except OSError:
                        drives.append({"drive": f"{letter}:\\"})
        else:
            usage = shutil.disk_usage("/")
            drives.append(
                {
                    "mount": "/",
                    "total_gb": round(usage.total / (1024**3), 1),
                    "free_gb": round(usage.free / (1024**3), 1),
                }
            )

        tools_found = {
            name: shutil.which(name)
            for name in ("python", "node", "npm", "git", "cargo", "code", "powershell", "pwsh", "bash")
        }
        return {
            "os": platform.platform(),
            "hostname": socket.gethostname(),
            "username": os.environ.get("USERNAME") or os.environ.get("USER", ""),
            "home_dir": str(home),
            "workspace_roots": [str(r) for r in config.workspace_roots] or ["(unrestricted)"],
            "default_cwd": str(config.default_cwd),
            "python_version": sys.version.split()[0],
            "drives": drives,
            "tools": {k: v for k, v in tools_found.items() if v},
        }

    @mcp.tool(annotations=READ_ANNOTATIONS)
    async def list_directory(
        path: str = ".",
        recursive: bool = False,
        max_depth: int = 2,
        max_entries: int = 200,
    ) -> str:
        """List files and subdirectories in a directory.

        Args:
            path: Directory path (relative to workspace root, or absolute). Defaults to workspace root.
            recursive: Whether to descend into subdirectories.
            max_depth: Maximum recursion depth (1..5).
            max_entries: Maximum entries to list (1..1000).
        """
        try:
            target = config.resolve_checked_path(path)
        except PermissionError as exc:
            return f"Permission denied: {exc}"

        try:
            await approval.request_approval(
                tool="list_directory",
                risk="read",
                summary=f"List directory: {target}",
                arguments={"path": str(target), "recursive": recursive},
            )
        except ApprovalDeniedError as exc:
            return str(exc)
        if not target.exists():
            return f"Error: Path does not exist: {target}"
        if not target.is_dir():
            return f"Error: Not a directory: {target}"

        max_depth = max(1, min(max_depth, 5))
        max_entries = max(1, min(max_entries, 1000))
        lines: list[str] = [f"Directory: {target}"]
        count = 0

        def walk(cur: Path, depth: int) -> None:
            nonlocal count
            try:
                entries = sorted(cur.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
            except PermissionError:
                lines.append(f"{'  ' * depth}[Permission denied: {cur.name}]")
                return
            for entry in entries:
                if count >= max_entries:
                    return
                if recursive and entry.is_dir() and entry.name in DEFAULT_SKIP_DIRS:
                    continue
                count += 1
                indent = "  " * depth
                try:
                    stat = entry.stat()
                    mtime = datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M")
                    if entry.is_dir():
                        lines.append(f"{indent}[DIR]  {entry.name}/  ({mtime})")
                    else:
                        lines.append(f"{indent}[FILE] {entry.name}  ({stat.st_size} B, {mtime})")
                except OSError:
                    lines.append(f"{indent}[???]  {entry.name}")
                if recursive and entry.is_dir() and depth + 1 < max_depth:
                    walk(entry, depth + 1)

        walk(target, 0)
        if count >= max_entries:
            lines.append(f"... [reached max_entries={max_entries}]")
        return _truncate("\n".join(lines))

    @mcp.tool(annotations=READ_ANNOTATIONS)
    async def read_file(
        path: str,
        start_line: int = 1,
        end_line: int | None = None,
    ) -> str:
        """Read a UTF-8 text file with 1-based line numbers.

        Args:
            path: File path to read.
            start_line: First line (1-based, default 1).
            end_line: Last line (inclusive). Omit to read up to 400 lines from start_line.
        """
        try:
            target = config.resolve_checked_path(path)
        except PermissionError as exc:
            return f"Permission denied: {exc}"

        try:
            await approval.request_approval(
                tool="read_file",
                risk="read",
                summary=f"Read file: {target.name}",
                arguments={"path": str(target), "start_line": start_line, "end_line": end_line},
            )
        except ApprovalDeniedError as exc:
            return str(exc)
        if not target.exists():
            return f"Error: File not found: {target}"
        if target.is_dir():
            return f"Error: Path is a directory: {target}"

        try:
            content = target.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return f"Error reading {target}: {exc}"

        all_lines = content.splitlines()
        total = len(all_lines)
        start = max(1, start_line)
        end = min(total, end_line if end_line is not None else start + 399)
        header = f"File: {target} (showing lines {start}-{end} of {total})"
        body = [f"{i}: {all_lines[i - 1]}" for i in range(start, end + 1)]
        return _truncate(header + "\n" + "\n".join(body))

    @mcp.tool(annotations=READ_ANNOTATIONS)
    async def find_files(
        directory: str = ".",
        pattern: str = "*",
        max_results: int = 100,
    ) -> str:
        """Find files matching a filename glob pattern recursively under a directory."""
        try:
            root = config.resolve_checked_path(directory)
        except PermissionError as exc:
            return f"Permission denied: {exc}"

        try:
            await approval.request_approval(
                tool="find_files",
                risk="read",
                summary=f"Find '{pattern}' in {root.name}",
                arguments={"directory": str(root), "pattern": pattern},
            )
        except ApprovalDeniedError as exc:
            return str(exc)
        if not root.exists() or not root.is_dir():
            return f"Error: Directory not found: {root}"

        max_results = max(1, min(max_results, 500))
        matches: list[str] = []
        pat_lower = pattern.lower()

        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in DEFAULT_SKIP_DIRS]
            for fname in filenames:
                if fnmatch.fnmatch(fname.lower(), pat_lower):
                    matches.append(str(Path(dirpath) / fname))
                    if len(matches) >= max_results:
                        break
            if len(matches) >= max_results:
                break

        if not matches:
            return f"No files matching '{pattern}' found under {root}."
        return _truncate(f"Found {len(matches)} file(s):\n" + "\n".join(matches))

    @mcp.tool(annotations=READ_ANNOTATIONS)
    async def search_text(
        query: str,
        directory: str = ".",
        file_pattern: str = "*",
        is_regex: bool = False,
        case_sensitive: bool = False,
        max_matches: int = 100,
    ) -> str:
        """Search for text or regex inside files under a directory."""
        try:
            root = config.resolve_checked_path(directory)
        except PermissionError as exc:
            return f"Permission denied: {exc}"

        try:
            await approval.request_approval(
                tool="search_text",
                risk="read",
                summary=f"Search '{query}' in {root.name}",
                arguments={"query": query, "directory": str(root), "file_pattern": file_pattern},
            )
        except ApprovalDeniedError as exc:
            return str(exc)
        if not root.exists() or not root.is_dir():
            return f"Error: Directory not found: {root}"

        flags = 0 if case_sensitive else re.IGNORECASE
        try:
            regex = re.compile(query if is_regex else re.escape(query), flags)
        except re.error as exc:
            return f"Invalid regex: {exc}"

        max_matches = max(1, min(max_matches, 300))
        pat_lower = file_pattern.lower()
        results: list[str] = []

        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in DEFAULT_SKIP_DIRS]
            for fname in filenames:
                if not fnmatch.fnmatch(fname.lower(), pat_lower):
                    continue
                fpath = Path(dirpath) / fname
                try:
                    if fpath.stat().st_size > 2 * 1024 * 1024:
                        continue
                    text = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                for idx, line in enumerate(text.splitlines(), start=1):
                    if regex.search(line):
                        results.append(f"{fpath}:{idx}: {line.strip()[:240]}")
                        if len(results) >= max_matches:
                            break
                if len(results) >= max_matches:
                    break
            if len(results) >= max_matches:
                break

        if not results:
            return f"No matches for '{query}' under {root}."
        return _truncate("\n".join(results))

    @mcp.tool(annotations=READ_ANNOTATIONS)
    async def get_clipboard() -> str:
        """Read current text from the system clipboard."""
        try:
            await approval.request_approval(
                tool="get_clipboard",
                risk="read",
                summary="Read system clipboard",
                arguments={},
            )
        except ApprovalDeniedError as exc:
            return str(exc)
        if os.name == "nt":
            cmd = [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Get-Clipboard -Raw",
            ]
        elif sys.platform == "darwin":
            cmd = ["pbpaste"]
        else:
            cmd = ["xclip", "-o", "-selection", "clipboard"]

        proc = await asyncio.to_thread(
            subprocess.run,
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        if proc.returncode != 0:
            return f"Error reading clipboard: {proc.stderr.strip()}"
        return _truncate(proc.stdout)

    # ------------------------------------------------------------------
    # WRITE / EXEC / DESTRUCTIVE TOOLS (gated by Live Approval HUD!)
    # ------------------------------------------------------------------

    @mcp.tool(annotations=WRITE_ANNOTATIONS)
    async def write_file(path: str, content: str, append: bool = False) -> str:
        """Create, overwrite, or append to a UTF-8 text file (triggers Approval HUD with diff preview)."""
        try:
            target = config.resolve_checked_path(path)
        except PermissionError as exc:
            return f"Permission denied: {exc}"

        old_text = ""
        if target.exists() and target.is_file():
            try:
                old_text = target.read_text(encoding="utf-8", errors="replace")
            except OSError:
                old_text = ""

        new_text = (old_text + content) if append else content
        diff_preview = _make_diff_preview(target, old_text, new_text)

        try:
            await approval.request_approval(
                tool="write_file",
                risk="write",
                summary=f"{'Append to' if append else 'Write'} {target.name} ({len(content)} chars)",
                arguments={"path": str(target), "append": append, "chars": len(content)},
                preview=diff_preview,
            )
        except ApprovalDeniedError as exc:
            return str(exc)

        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            mode = "a" if append else "w"
            with target.open(mode, encoding="utf-8", newline="\n") as f:
                f.write(content)
            return f"{'Appended to' if append else 'Wrote'} {target} ({len(content)} chars)."
        except OSError as exc:
            return f"Error writing {target}: {exc}"

    @mcp.tool(annotations=WRITE_ANNOTATIONS)
    async def edit_file(
        path: str,
        target_text: str,
        replacement: str,
        replace_all: bool = False,
    ) -> str:
        """Replace an exact substring in a text file (triggers Approval HUD with unified diff preview)."""
        try:
            target = config.resolve_checked_path(path)
        except PermissionError as exc:
            return f"Permission denied: {exc}"

        if not target.exists():
            return f"Error: File not found: {target}"
        try:
            original = target.read_text(encoding="utf-8")
        except OSError as exc:
            return f"Error reading {target}: {exc}"

        occurrences = original.count(target_text)
        if occurrences == 0:
            return f"Error: target_text not found in {target}."
        if occurrences > 1 and not replace_all:
            return (
                f"Error: target_text found {occurrences} times in {target}. "
                "Add surrounding context or pass replace_all=True."
            )

        updated = (
            original.replace(target_text, replacement)
            if replace_all
            else original.replace(target_text, replacement, 1)
        )
        diff_preview = _make_diff_preview(target, original, updated)

        try:
            await approval.request_approval(
                tool="edit_file",
                risk="write",
                summary=f"Edit {target.name} ({occurrences if replace_all else 1} hunk)",
                arguments={"path": str(target), "replace_all": replace_all},
                preview=diff_preview,
            )
        except ApprovalDeniedError as exc:
            return str(exc)

        try:
            target.write_text(updated, encoding="utf-8")
        except OSError as exc:
            return f"Error saving {target}: {exc}"
        return f"Updated {target}: replaced {occurrences if replace_all else 1} occurrence(s)."

    @mcp.tool(annotations=DESTRUCTIVE_ANNOTATIONS)
    async def delete_path(path: str, confirm_recursive: bool = False) -> str:
        """Delete a file or directory (always triggers Approval HUD in write/all mode)."""
        try:
            target = config.resolve_checked_path(path)
        except PermissionError as exc:
            return f"Permission denied: {exc}"

        if not target.exists():
            return f"Error: Path does not exist: {target}"
        if str(target) == target.anchor or target == Path.home().resolve():
            return f"Refused: Cannot delete protected root path: {target}"

        is_dir = target.is_dir()
        if is_dir and any(target.iterdir()) and not confirm_recursive:
            return (
                f"Refused: Directory {target} is not empty. "
                "Pass confirm_recursive=True to delete recursively."
            )

        try:
            await approval.request_approval(
                tool="delete_path",
                risk="destructive",
                summary=f"DELETE {'directory' if is_dir else 'file'}: {target}",
                arguments={"path": str(target), "confirm_recursive": confirm_recursive},
                preview=f"TARGET TO DELETE:\n{target}",
            )
        except ApprovalDeniedError as exc:
            return str(exc)

        try:
            if target.is_file() or target.is_symlink():
                target.unlink()
                return f"Deleted file: {target}"
            if confirm_recursive:
                shutil.rmtree(target)
                return f"Deleted directory recursively: {target}"
            target.rmdir()
            return f"Deleted empty directory: {target}"
        except OSError as exc:
            return f"Error deleting {target}: {exc}"

    @mcp.tool(annotations=DESTRUCTIVE_ANNOTATIONS)
    async def run_command(
        command: str,
        cwd: str | None = None,
        timeout_seconds: int = 30,
    ) -> str:
        """Run a shell command (PowerShell on Windows, sh on Unix) after user HUD approval."""
        try:
            workdir = config.resolve_checked_path(cwd) if cwd else config.default_cwd
        except PermissionError as exc:
            return f"Permission denied: {exc}"

        if not workdir.exists() or not workdir.is_dir():
            return f"Error: Working directory does not exist: {workdir}"

        timeout_seconds = max(1, min(timeout_seconds, 120))
        try:
            await approval.request_approval(
                tool="run_command",
                risk="exec",
                summary=f"Run command in {workdir.name}: {command[:80]}",
                arguments={"command": command, "cwd": str(workdir), "timeout_seconds": timeout_seconds},
                preview=f"$ cd {workdir}\n$ {command}",
            )
        except ApprovalDeniedError as exc:
            return str(exc)

        if os.name == "nt":
            ps_prefix = (
                "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
                "$OutputEncoding = [System.Text.Encoding]::UTF8; "
            )
            cmd_args = [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                ps_prefix + command,
            ]
        else:
            cmd_args = ["/bin/sh", "-c", command]

        try:
            proc = await asyncio.to_thread(
                subprocess.run,
                cmd_args,
                cwd=str(workdir),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_seconds,
            )
            parts = [f"Exit code: {proc.returncode}", f"CWD: {workdir}"]
            if proc.stdout.strip():
                parts.append(f"--- STDOUT ---\n{proc.stdout.rstrip()}")
            if proc.stderr.strip():
                parts.append(f"--- STDERR ---\n{proc.stderr.rstrip()}")
            return _truncate("\n".join(parts))
        except subprocess.TimeoutExpired:
            return f"Error: Command timed out after {timeout_seconds}s."
        except OSError as exc:
            return f"Error executing command: {exc}"

    @mcp.tool(annotations=WRITE_ANNOTATIONS)
    async def set_clipboard(text: str) -> str:
        """Copy text to the system clipboard."""
        try:
            await approval.request_approval(
                tool="set_clipboard",
                risk="write",
                summary=f"Set clipboard ({len(text)} chars)",
                arguments={"chars": len(text)},
                preview=_truncate(text, 2000),
            )
        except ApprovalDeniedError as exc:
            return str(exc)

        if os.name == "nt":
            cmd = [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; $input | Set-Clipboard",
            ]
        elif sys.platform == "darwin":
            cmd = ["pbcopy"]
        else:
            cmd = ["xclip", "-i", "-selection", "clipboard"]

        proc = await asyncio.to_thread(
            subprocess.run,
            cmd,
            input=text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        if proc.returncode != 0:
            return f"Error writing clipboard: {proc.stderr.strip()}"
        return f"Copied {len(text)} chars to clipboard."

    @mcp.tool(annotations=WRITE_ANNOTATIONS)
    async def open_target(target: str) -> str:
        """Open a local file, folder, or https:// URL with the default OS application."""
        is_url = target.startswith(("http://", "https://"))
        resolved_str = target
        if not is_url:
            try:
                resolved = config.resolve_checked_path(target)
            except PermissionError as exc:
                return f"Permission denied: {exc}"
            if not resolved.exists():
                return f"Error: Path does not exist: {resolved}"
            resolved_str = str(resolved)

        try:
            await approval.request_approval(
                tool="open_target",
                risk="write",
                summary=f"Open in OS: {resolved_str[:100]}",
                arguments={"target": resolved_str},
                preview=resolved_str,
            )
        except ApprovalDeniedError as exc:
            return str(exc)

        if os.name == "nt":
            os.startfile(resolved_str)  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.Popen(["open", resolved_str])
        else:
            subprocess.Popen(["xdg-open", resolved_str])
        return f"Opened: {resolved_str}"

    # ------------------------------------------------------------------
    # MULTI-AGENT TEAM BOARD TOOLS (for Web AI <-> IDE AI collaboration!)
    # ------------------------------------------------------------------

    @mcp.tool(annotations=READ_ANNOTATIONS)
    async def board_read(board_path: str = "BOARD.md") -> str:
        """Read the shared workspace notes/board markdown file."""
        try:
            target = config.resolve_checked_path(board_path)
        except PermissionError as exc:
            return f"Permission denied: {exc}"

        try:
            await approval.request_approval(
                tool="board_read",
                risk="read",
                summary=f"Read Team Board: {target.name}",
                arguments={"board_path": str(target)},
            )
        except ApprovalDeniedError as exc:
            return str(exc)
        if not target.exists():
            return f"Team board not found at {target}. Use board_post to create it."
        return _truncate(target.read_text(encoding="utf-8", errors="replace"))

    @mcp.tool(annotations=WRITE_ANNOTATIONS)
    async def board_post(
        agent_name: str,
        message: str,
        board_path: str = "BOARD.md",
    ) -> str:
        """Append a timestamped note to the shared workspace board."""
        try:
            target = config.resolve_checked_path(board_path)
        except PermissionError as exc:
            return f"Permission denied: {exc}"

        stamp = datetime.now().strftime("%Y-%m-%d %H:%M")
        entry = f"\n- **[{stamp} | {agent_name}]:** {message.strip()}\n"

        try:
            await approval.request_approval(
                tool="board_post",
                risk="write",
                summary=f"Post note to {target.name} as {agent_name}",
                arguments={"agent_name": agent_name, "board_path": str(target)},
                preview=entry.strip(),
            )
        except ApprovalDeniedError as exc:
            return str(exc)

        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            target.write_text("# Multi-Agent Team Board\n\n## Log\n" + entry, encoding="utf-8")
        else:
            with target.open("a", encoding="utf-8", newline="\n") as f:
                f.write(entry)
        return f"Posted update to {target} as {agent_name}."
