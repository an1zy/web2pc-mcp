"""Tests for ApprovalEngine, Kill-Switch, session rules, and workspace jail."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from web2pc_mcp.approval import ApprovalDeniedError, ApprovalEngine
from web2pc_mcp.config import AppConfig


def test_workspace_jail_blocks_escape(tmp_path: Path) -> None:
    allowed = tmp_path / "workspace"
    allowed.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("top-secret", encoding="utf-8")

    cfg = AppConfig(auth_token="test-token", workspace_roots=[allowed], allow_all_paths=False)
    assert cfg.resolve_checked_path("hello.txt") == (allowed / "hello.txt").resolve()

    with pytest.raises(PermissionError):
        cfg.resolve_checked_path(str(outside))

    with pytest.raises(PermissionError):
        cfg.resolve_checked_path("../secret.txt")


async def test_read_auto_allowed_and_write_waits_for_approval() -> None:
    engine = ApprovalEngine(approval_mode="write", timeout_seconds=5)

    # Read auto-allows immediately
    await engine.request_approval(
        tool="read_file",
        risk="read",
        summary="Read README.md",
        arguments={"path": "README.md"},
    )
    assert engine.stats["auto_allowed"] == 1

    # Write pauses until resolved via HUD
    task = asyncio.create_task(
        engine.request_approval(
            tool="write_file",
            risk="write",
            summary="Write foo.py",
            arguments={"path": "foo.py"},
            preview="+print('hi')",
        )
    )
    await asyncio.sleep(0.05)
    pending = engine.get_pending()
    assert len(pending) == 1
    assert pending[0]["tool"] == "write_file"

    assert engine.resolve(pending[0]["id"], "allow_once") is True
    await task
    assert engine.stats["allowed"] == 1
    assert engine.get_pending() == []


async def test_allow_session_skips_repeat_write_but_not_destructive() -> None:
    engine = ApprovalEngine(approval_mode="write", timeout_seconds=5)

    task = asyncio.create_task(
        engine.request_approval(tool="edit_file", risk="write", summary="Edit a.py", arguments={})
    )
    await asyncio.sleep(0.05)
    req_id = engine.get_pending()[0]["id"]
    engine.resolve(req_id, "allow_session")
    await task

    assert "edit_file" in engine.session_rules
    # Second edit_file should auto-allow immediately
    await engine.request_approval(tool="edit_file", risk="write", summary="Edit b.py", arguments={})
    assert engine.stats["auto_allowed"] == 1

    # Destructive and exec tools must still require per-call approval even if session-granted
    exec_task = asyncio.create_task(
        engine.request_approval(tool="run_command", risk="exec", summary="Run whoami", arguments={})
    )
    await asyncio.sleep(0.05)
    engine.resolve(engine.get_pending()[0]["id"], "allow_session")
    await exec_task
    assert "run_command" not in engine.session_rules

    engine.session_rules.add("delete_path")
    del_task = asyncio.create_task(
        engine.request_approval(tool="delete_path", risk="destructive", summary="Delete x", arguments={})
    )
    await asyncio.sleep(0.05)
    assert len(engine.get_pending()) == 1
    engine.resolve(engine.get_pending()[0]["id"], "deny", "No!")
    with pytest.raises(ApprovalDeniedError, match="No!"):
        await del_task

    entry = engine.record_error("read_file", "read", "Read failed", "boom")
    assert entry.outcome == "error"
    assert engine.stats["errors"] == 1


async def test_kill_switch_cancels_pending_and_blocks_new() -> None:
    engine = ApprovalEngine(approval_mode="write", timeout_seconds=10)
    task = asyncio.create_task(
        engine.request_approval(tool="run_command", risk="exec", summary="Run ls", arguments={})
    )
    await asyncio.sleep(0.05)
    assert len(engine.get_pending()) == 1

    cancelled = engine.activate_kill_switch()
    assert cancelled == 1
    with pytest.raises(ApprovalDeniedError):
        await task

    # New read call is also blocked while Kill-Switch is armed
    with pytest.raises(ApprovalDeniedError, match="Kill-Switch"):
        await engine.request_approval(tool="read_file", risk="read", summary="Read x", arguments={})

    engine.resume()
    await engine.request_approval(tool="read_file", risk="read", summary="Read x", arguments={})
