"""Async Approval Gate, Policy Engine, Kill-Switch, Audit Log, and WebSocket EventBus."""

from __future__ import annotations

import asyncio
import secrets
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

from web2pc_mcp.config import ApprovalMode

RiskLevel = Literal["read", "write", "exec", "destructive"]
DecisionType = Literal["allow_once", "allow_session", "deny"]


class ApprovalDeniedError(Exception):
    """Raised when a tool call is rejected by the user, times out, or Kill-Switch is active."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class PendingApproval:
    id: str
    tool: str
    risk: RiskLevel
    summary: str
    arguments: dict[str, Any]
    preview: str = ""
    created_at: str = field(default_factory=_utc_now)
    timeout_seconds: int = 120

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AuditEntry:
    id: str
    timestamp: str
    tool: str
    risk: RiskLevel
    summary: str
    outcome: str  # "auto_allowed" | "allow_once" | "allow_session" | "denied" | "timeout" | "killed" | "error"
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ApprovalEngine:
    """Manages interactive tool approvals, session grants, Kill-Switch, and real-time HUD events."""

    def __init__(
        self,
        approval_mode: ApprovalMode = "write",
        timeout_seconds: int = 120,
        max_audit_entries: int = 300,
    ) -> None:
        self.approval_mode: ApprovalMode = approval_mode
        self.timeout_seconds: int = max(5, timeout_seconds)
        self.killed: bool = False
        self.session_rules: set[str] = set()
        self._pending: dict[str, PendingApproval] = {}
        self._futures: dict[str, asyncio.Future[tuple[DecisionType, str]]] = {}
        self._audit: deque[AuditEntry] = deque(maxlen=max_audit_entries)
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        self.stats: dict[str, int] = {
            "allowed": 0,
            "denied": 0,
            "auto_allowed": 0,
            "errors": 0,
        }
        self._status_provider: Any = None

    def set_status_provider(self, fn: Any) -> None:
        """Attach callback returning the full /api/status dict for status_changed broadcasts."""
        self._status_provider = fn

    # --- Pub/Sub for HUD WebSockets ---

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=200)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[dict[str, Any]]) -> None:
        self._subscribers.discard(q)

    def _broadcast(self, event: dict[str, Any]) -> None:
        dead: list[asyncio.Queue[dict[str, Any]]] = []
        for q in self._subscribers:
            try:
                q.put_nowait(event)
            except asyncio.QueueFull:
                dead.append(q)
        for q in dead:
            self._subscribers.discard(q)

    def broadcast_status(self) -> None:
        if self._status_provider is not None:
            self._broadcast({"type": "status_changed", "status": self._status_provider()})

    # --- Audit & Introspection ---

    def _record_audit(
        self,
        tool: str,
        risk: RiskLevel,
        summary: str,
        outcome: str,
        reason: str = "",
    ) -> AuditEntry:
        entry = AuditEntry(
            id=f"aud_{secrets.token_hex(4)}",
            timestamp=_utc_now(),
            tool=tool,
            risk=risk,
            summary=summary[:240],
            outcome=outcome,
            reason=reason[:240],
        )
        self._audit.appendleft(entry)
        self._broadcast({"type": "audit", "entry": entry.to_dict()})
        return entry

    def record_error(
        self,
        tool: str,
        risk: RiskLevel,
        summary: str,
        reason: str = "",
    ) -> AuditEntry:
        """Public helper for tools and proxied servers to record execution errors in audit & stats."""
        self.stats["errors"] += 1
        entry = self._record_audit(tool, risk, summary, "error", reason)
        self.broadcast_status()
        return entry

    def get_pending(self) -> list[dict[str, Any]]:
        return [item.to_dict() for item in self._pending.values()]

    def get_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        limit = max(1, min(limit, 300))
        return [entry.to_dict() for entry in list(self._audit)[:limit]]

    # --- Policy Controls ---

    def set_mode(self, mode: ApprovalMode) -> None:
        self.approval_mode = mode
        self.broadcast_status()

    def clear_session_rules(self) -> None:
        self.session_rules.clear()
        self.broadcast_status()

    def activate_kill_switch(self, reason: str = "Kill-Switch activated by user") -> int:
        """Immediately engage Kill-Switch and reject all pending approvals."""
        self.killed = True
        cancelled = 0
        for req_id, fut in list(self._futures.items()):
            if not fut.done():
                fut.set_result(("deny", reason))
                cancelled += 1
        self._record_audit("kill_switch", "destructive", "Emergency Kill-Switch activated", "killed", reason)
        self.broadcast_status()
        return cancelled

    def resume(self) -> None:
        """Disarm Kill-Switch so tool calls can proceed again."""
        self.killed = False
        self._record_audit("kill_switch", "read", "Kill-Switch disarmed (resumed)", "auto_allowed")
        self.broadcast_status()

    # --- Core Approval Gate ---

    def _should_auto_allow(self, tool: str, risk: RiskLevel) -> bool:
        if self.approval_mode == "off":
            return True
        if self.approval_mode == "write" and risk == "read":
            return True
        if tool in self.session_rules and risk not in ("destructive", "exec"):
            return True
        return False

    async def request_approval(
        self,
        *,
        tool: str,
        risk: RiskLevel,
        summary: str,
        arguments: dict[str, Any],
        preview: str = "",
    ) -> None:
        """Gate a tool execution. Raises ApprovalDeniedError if blocked/denied/timed out."""
        if self.killed:
            self.stats["denied"] += 1
            self._record_audit(tool, risk, summary, "killed", "Kill-Switch is active")
            raise ApprovalDeniedError("Execution blocked: Kill-Switch is active on the user's PC.")

        if self._should_auto_allow(tool, risk):
            self.stats["auto_allowed"] += 1
            self._record_audit(tool, risk, summary, "auto_allowed")
            self.broadcast_status()
            return

        req_id = f"apr_{secrets.token_hex(6)}"
        item = PendingApproval(
            id=req_id,
            tool=tool,
            risk=risk,
            summary=summary[:240],
            arguments=arguments,
            preview=preview[:12_000],
            timeout_seconds=self.timeout_seconds,
        )
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[tuple[DecisionType, str]] = loop.create_future()

        self._pending[req_id] = item
        self._futures[req_id] = fut
        self._broadcast({"type": "approval_requested", "item": item.to_dict()})
        self.broadcast_status()

        try:
            decision, reason = await asyncio.wait_for(fut, timeout=self.timeout_seconds)
        except asyncio.TimeoutError:
            self.stats["denied"] += 1
            self._record_audit(
                tool,
                risk,
                summary,
                "timeout",
                f"No response in {self.timeout_seconds}s",
            )
            self._broadcast({"type": "approval_resolved", "id": req_id, "decision": "timeout"})
            raise ApprovalDeniedError(
                f"Tool '{tool}' timed out waiting for user approval ({self.timeout_seconds}s)."
            ) from None
        finally:
            self._pending.pop(req_id, None)
            self._futures.pop(req_id, None)
            self.broadcast_status()

        if decision == "allow_session":
            if risk not in ("destructive", "exec"):
                self.session_rules.add(tool)
            self.stats["allowed"] += 1
            self._record_audit(tool, risk, summary, "allow_session", reason)
            self.broadcast_status()
            return

        if decision == "allow_once":
            self.stats["allowed"] += 1
            self._record_audit(tool, risk, summary, "allow_once", reason)
            self.broadcast_status()
            return

        self.stats["denied"] += 1
        self._record_audit(tool, risk, summary, "denied", reason or "Denied by user")
        raise ApprovalDeniedError(
            f"User denied tool '{tool}'{f': {reason}' if reason else ''}."
        )

    def resolve(self, req_id: str, decision: DecisionType, reason: str = "") -> bool:
        """Resolve a pending approval request from the HUD API."""
        fut = self._futures.get(req_id)
        if fut is None or fut.done():
            return False
        fut.set_result((decision, reason))
        self._broadcast({"type": "approval_resolved", "id": req_id, "decision": decision})
        return True
