"""Multi-provider public HTTPS tunnel manager for web2pc-mcp.

Providers
---------
- ``localhost.run`` - zero-install, zero-signup tunnel over OpenSSH
  (``ssh -T -R 80:127.0.0.1:<port> nokey@localhost.run -- --output json``). Free domains
  rotate periodically: the watcher keeps reading the JSON event stream and fires
  ``on_url_change`` whenever a new address is announced.
- ``ngrok`` - ``ngrok http <port> [--url <domain>]``; the public URL is discovered from the
  JSON log stream *and* the local agent API (``http://127.0.0.1:4040/api/tunnels``).
  Static domains are supported via ``domain``.
- ``cloudflare`` - ``cloudflared tunnel --protocol http2 --url http://127.0.0.1:<port>``
  (TryCloudflare quick tunnel). With ``domain`` + ``CLOUDFLARE_TUNNEL_TOKEN`` a named tunnel
  is run instead (``cloudflared tunnel run --token ...``).
- ``tailscale`` - ``tailscale funnel <port>`` (foreground; public ``https://<host>.<tailnet>.ts.net``).
- ``none`` - local only.
- ``auto`` - ngrok if it is installed *and* configured with an authtoken, otherwise
  cloudflared, then localhost.run (OpenSSH); falls back to local-only if nothing works.

Every tunnel process is supervised: if it dies unexpectedly it is restarted with exponential
backoff and the new URL is reported via ``on_url_change``. ``stop()`` terminates the whole
process tree; on Windows every child is also bound to a kill-on-close Job Object so no
``ssh.exe`` / ``ngrok.exe`` / ``cloudflared.exe`` survives even a hard crash of web2pc-mcp.
"""

from __future__ import annotations

import asyncio
import atexit
import contextlib
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import sys
import urllib.request
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import BaseModel

logger = logging.getLogger("web2pc_mcp.tunnels")

PROVIDERS: tuple[str, ...] = ("auto", "localhost.run", "ngrok", "cloudflare", "tailscale", "none")

_ALIASES: dict[str, str] = {
    "": "auto",
    "lhr": "localhost.run",
    "localhostrun": "localhost.run",
    "localhost_run": "localhost.run",
    "ssh": "localhost.run",
    "cloudflared": "cloudflare",
    "trycloudflare": "cloudflare",
    "cf": "cloudflare",
    "funnel": "tailscale",
    "off": "none",
    "local": "none",
    "disabled": "none",
}

DEFAULT_START_TIMEOUT = float(os.environ.get("WEB2PC_TUNNEL_TIMEOUT", "35"))
STOP_GRACE_SECONDS = 5.0
MAX_BACKOFF_SECONDS = 60.0

# --- URL extraction patterns -------------------------------------------------------------

_LHR_URL_RE = re.compile(r"https://[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.(?:lhr\.life|localhost\.run)\b", re.I)
_CLOUDFLARE_URL_RE = re.compile(r"https://[a-z0-9][a-z0-9-]*\.trycloudflare\.com\b", re.I)
_NGROK_URL_RE = re.compile(
    r"https://[a-z0-9][a-z0-9.-]*\.(?:ngrok-free\.app|ngrok-free\.dev|ngrok\.app|ngrok\.dev|ngrok\.io|ngrok\.pizza)\b",
    re.I,
)
_TAILSCALE_URL_RE = re.compile(r"https://[a-z0-9][a-z0-9.-]*\.ts\.net\b", re.I)
_CF_READY_RE = re.compile(r"Registered tunnel connection|Connection [0-9a-f-]+ registered", re.I)


class TunnelError(RuntimeError):
    """Raised when a tunnel provider cannot be started."""


class TunnelInfo(BaseModel):
    provider: str = "none"  # "localhost.run" | "ngrok" | "cloudflare" | "tailscale" | "none"
    public_url: str = ""  # e.g. "https://abc.ngrok-free.app" (no trailing slash)
    pid: int | None = None


# --- Pure parsing helpers (unit-tested) --------------------------------------------------


def normalize_provider(provider: str | None) -> str:
    key = (provider or "").strip().lower()
    key = _ALIASES.get(key, key)
    if key not in PROVIDERS:
        raise TunnelError(f"Unknown tunnel provider '{provider}'. Choose one of: {', '.join(PROVIDERS)}.")
    return key


def _clean_url(url: str) -> str:
    url = url.strip().strip("\"'").rstrip("/.,;)")
    if url and not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def parse_localhost_run_line(line: str) -> str | None:
    """Extract the public URL from one line of ``ssh ... localhost.run -- --output json``."""
    line = line.strip()
    if not line:
        return None
    if line.startswith("{"):
        try:
            data = json.loads(line)
        except ValueError:
            data = None
        if isinstance(data, dict):
            for key in ("address", "url", "public_url", "listen_host"):
                value = data.get(key)
                if isinstance(value, str) and ("lhr.life" in value or "localhost.run" in value):
                    if key == "listen_host" and value in ("localhost", "127.0.0.1"):
                        continue
                    return _clean_url(value)
            message = data.get("message")
            if isinstance(message, str):
                m = _LHR_URL_RE.search(message)
                if m:
                    return _clean_url(m.group(0))
            return None
    m = _LHR_URL_RE.search(line)
    if m and "admin.localhost.run" not in m.group(0) and "localhost.run/docs" not in line:
        return _clean_url(m.group(0))
    return None


def parse_cloudflared_line(line: str) -> str | None:
    m = _CLOUDFLARE_URL_RE.search(line)
    if m and "api.trycloudflare.com" not in m.group(0):
        return _clean_url(m.group(0))
    return None


def parse_ngrok_line(line: str) -> str | None:
    """Parse ngrok ``--log stdout --log-format json`` lines (``msg="started tunnel" url=...``)."""
    line = line.strip()
    if line.startswith("{"):
        try:
            data = json.loads(line)
        except ValueError:
            data = None
        if isinstance(data, dict):
            url = data.get("url")
            if isinstance(url, str) and url.startswith("https://"):
                return _clean_url(url)
            return None
    m = re.search(r"\burl=(https://\S+)", line)
    if m:
        return _clean_url(m.group(1))
    m = _NGROK_URL_RE.search(line)
    return _clean_url(m.group(0)) if m else None


def parse_ngrok_web_addr(line: str) -> str | None:
    """Detect the local agent API address (``obj=web addr=127.0.0.1:4040``)."""
    line = line.strip()
    if line.startswith("{"):
        try:
            data = json.loads(line)
        except ValueError:
            return None
        if isinstance(data, dict) and data.get("obj") == "web" and isinstance(data.get("addr"), str):
            return str(data["addr"]).replace("http://", "").rstrip("/")
        return None
    m = re.search(r"obj=web\b.*?\baddr=(\S+)", line)
    return m.group(1).replace("http://", "").rstrip("/") if m else None


def parse_ngrok_api_payload(payload: dict, port: int) -> str | None:
    """Pick the https public URL forwarding to our port from ``/api/tunnels``."""
    tunnels = payload.get("tunnels") if isinstance(payload, dict) else None
    if not isinstance(tunnels, list):
        return None
    fallback: str | None = None
    for t in tunnels:
        if not isinstance(t, dict):
            continue
        url = t.get("public_url")
        if not isinstance(url, str) or not url.startswith("https://"):
            continue
        addr = str((t.get("config") or {}).get("addr", ""))
        if addr.rstrip("/").endswith(f":{port}"):
            return _clean_url(url)
        fallback = fallback or _clean_url(url)
    return fallback


def parse_tailscale_line(line: str) -> str | None:
    m = _TAILSCALE_URL_RE.search(line)
    return _clean_url(m.group(0)) if m else None


# --- Binary discovery -------------------------------------------------------------------

_WINDOWS_FALLBACKS: dict[str, list[str]] = {
    "ssh": [r"%SystemRoot%\System32\OpenSSH\ssh.exe", r"%ProgramFiles%\Git\usr\bin\ssh.exe"],
    "cloudflared": [
        r"%ProgramFiles(x86)%\cloudflared\cloudflared.exe",
        r"%ProgramFiles%\cloudflared\cloudflared.exe",
        r"%LOCALAPPDATA%\Microsoft\WinGet\Links\cloudflared.exe",
    ],
    "ngrok": [r"%LOCALAPPDATA%\Microsoft\WinGet\Links\ngrok.exe", r"%ProgramData%\chocolatey\bin\ngrok.exe"],
    "tailscale": [r"%ProgramFiles%\Tailscale\tailscale.exe"],
}

_ENV_BIN_OVERRIDES = {
    "ssh": "WEB2PC_SSH_BIN",
    "ngrok": "WEB2PC_NGROK_BIN",
    "cloudflared": "WEB2PC_CLOUDFLARED_BIN",
    "tailscale": "WEB2PC_TAILSCALE_BIN",
}


def _which(name: str) -> list[str] | None:
    """Return the argv prefix used to launch ``name`` (patched in tests), or None if missing."""
    override = os.environ.get(_ENV_BIN_OVERRIDES.get(name, ""), "")
    if override and Path(override).exists():
        return [override]
    found = shutil.which(name)
    if found:
        return [found]
    if os.name == "nt":
        for candidate in _WINDOWS_FALLBACKS.get(name, []):
            path = Path(os.path.expandvars(candidate))
            if path.exists():
                return [str(path)]
    return None


def ngrok_is_configured() -> bool:
    """True if ngrok has an authtoken via env var or its config file (required since ngrok v3)."""
    if os.environ.get("NGROK_AUTHTOKEN", "").strip():
        return True
    home = Path.home()
    candidates = [
        home / ".config" / "ngrok" / "ngrok.yml",
        home / "Library" / "Application Support" / "ngrok" / "ngrok.yml",
        home / ".ngrok2" / "ngrok.yml",
    ]
    if os.environ.get("LOCALAPPDATA"):
        candidates.insert(0, Path(os.environ["LOCALAPPDATA"]) / "ngrok" / "ngrok.yml")
    if os.environ.get("XDG_CONFIG_HOME"):
        candidates.insert(0, Path(os.environ["XDG_CONFIG_HOME"]) / "ngrok" / "ngrok.yml")
    for cfg in candidates:
        try:
            if cfg.is_file() and "authtoken" in cfg.read_text(encoding="utf-8", errors="ignore"):
                return True
        except OSError:
            continue
    return False


# --- Windows Job Object: kill every tunnel child if web2pc-mcp dies ----------------------


class _WindowsJob:
    """Kill-on-close Job Object (best effort; silently disabled if the API is unavailable)."""

    def __init__(self) -> None:
        self._handle = None
        if os.name != "nt":
            return
        try:
            import ctypes
            from ctypes import wintypes

            class IO_COUNTERS(ctypes.Structure):
                _fields_ = [(n, ctypes.c_ulonglong) for n in (
                    "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                    "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
                )]

            class BASIC_LIMIT(ctypes.Structure):
                _fields_ = [
                    ("PerProcessUserTimeLimit", ctypes.c_longlong),
                    ("PerJobUserTimeLimit", ctypes.c_longlong),
                    ("LimitFlags", wintypes.DWORD),
                    ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t),
                    ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t),
                    ("PriorityClass", wintypes.DWORD),
                    ("SchedulingClass", wintypes.DWORD),
                ]

            class EXTENDED_LIMIT(ctypes.Structure):
                _fields_ = [
                    ("BasicLimitInformation", BASIC_LIMIT),
                    ("IoInfo", IO_COUNTERS),
                    ("ProcessMemoryLimit", ctypes.c_size_t),
                    ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t),
                    ("PeakJobMemoryUsed", ctypes.c_size_t),
                ]

            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateJobObjectW.restype = wintypes.HANDLE
            k32.OpenProcess.restype = wintypes.HANDLE
            handle = k32.CreateJobObjectW(None, None)
            if not handle:
                return
            info = EXTENDED_LIMIT()
            info.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            ok = k32.SetInformationJobObject(
                wintypes.HANDLE(handle), 9, ctypes.byref(info), ctypes.sizeof(info)
            )  # 9 = JobObjectExtendedLimitInformation
            if not ok:
                k32.CloseHandle(wintypes.HANDLE(handle))
                return
            self._k32 = k32
            self._wintypes = wintypes
            self._handle = handle
        except Exception:  # pragma: no cover - defensive
            self._handle = None

    def assign(self, pid: int) -> None:
        if not self._handle:
            return
        try:
            wt = self._wintypes
            proc = self._k32.OpenProcess(0x0100 | 0x0001, False, pid)  # SET_QUOTA | TERMINATE
            if proc:
                self._k32.AssignProcessToJobObject(wt.HANDLE(self._handle), wt.HANDLE(proc))
                self._k32.CloseHandle(wt.HANDLE(proc))
        except Exception:  # pragma: no cover - defensive
            pass


_JOB: _WindowsJob | None = None
_LIVE_PIDS: set[int] = set()


def _job() -> _WindowsJob:
    global _JOB
    if _JOB is None:
        _JOB = _WindowsJob()
    return _JOB


@atexit.register
def _kill_leftovers() -> None:  # pragma: no cover - only runs at interpreter exit
    for pid in list(_LIVE_PIDS):
        _hard_kill_tree(pid)


def _hard_kill_tree(pid: int) -> None:
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        else:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(os.getpgid(pid), signal.SIGKILL)
    except Exception:
        pass
    _LIVE_PIDS.discard(pid)


# --- Launch plans ------------------------------------------------------------------------


@dataclass
class _LaunchPlan:
    provider: str
    argv: list[str]
    parse_line: Callable[[str], str | None]
    fixed_url: str | None = None  # known up-front (static domains); wait for ready_re instead
    ready_re: re.Pattern[str] | None = None
    rotates: bool = False  # URL may change while running (localhost.run free tier)
    ngrok_api: bool = False
    cleanup_argv: list[str] | None = None  # best-effort command after stop (tailscale)
    alt_argv: list[str] | None = None  # retried once if the first argv is rejected (old ngrok)
    alt_trigger: re.Pattern[str] | None = None


@dataclass
class _Running:
    plan: _LaunchPlan
    proc: asyncio.subprocess.Process
    url_future: asyncio.Future[str]
    tail: deque[str] = field(default_factory=lambda: deque(maxlen=40))
    tasks: list[asyncio.Task[None]] = field(default_factory=list)
    web_addr: str | None = None  # ngrok local agent API (host:port)


class TunnelManager:
    """Starts, supervises, and cleanly stops one public HTTPS tunnel to ``127.0.0.1:<port>``."""

    def __init__(
        self,
        port: int,
        provider: str = "auto",
        domain: str | None = None,
        on_url_change: Callable[[str], None] | None = None,
        *,
        start_timeout: float = DEFAULT_START_TIMEOUT,
        auto_restart: bool = True,
    ) -> None:
        self.port = int(port)
        self.provider = provider
        self.domain = (domain or "").strip() or None
        self.on_url_change = on_url_change
        self.start_timeout = start_timeout
        self.auto_restart = auto_restart
        self._info = TunnelInfo(provider="none", public_url="")
        self._running: _Running | None = None
        self._supervisor: asyncio.Task[None] | None = None
        self._stopping = False
        self._lock = asyncio.Lock()

    # ------------------------------------------------------------------ public API

    @property
    def info(self) -> TunnelInfo:
        return self._info.model_copy()

    @property
    def public_url(self) -> str:
        return self._info.public_url

    async def start(self) -> TunnelInfo:
        async with self._lock:
            if self._running is not None:
                return self.info
            self._stopping = False
            provider = normalize_provider(self.provider)
            if provider == "none":
                self._info = TunnelInfo(provider="none", public_url="")
                return self.info

            candidates = self._auto_candidates() if provider == "auto" else [provider]
            if not candidates:
                logger.warning(
                    "No tunnel binary found (ngrok / cloudflared / ssh). Running local-only on 127.0.0.1:%s.",
                    self.port,
                )
                return self.info

            errors: list[str] = []
            for cand in candidates:
                try:
                    plan = self._build_plan(cand)
                    await self._launch(plan)
                except TunnelError as exc:
                    errors.append(f"{cand}: {exc}")
                    logger.warning("Tunnel provider %s failed: %s", cand, exc)
                    await self._terminate_running()
                    continue
                self._supervisor = asyncio.create_task(self._supervise(), name="web2pc-tunnel-supervisor")
                return self.info

            if provider == "auto":
                logger.warning("All tunnel providers failed (%s). Running local-only.", "; ".join(errors))
                self._info = TunnelInfo(provider="none", public_url="")
                return self.info
            raise TunnelError(errors[0] if errors else f"Could not start {provider} tunnel.")

    async def stop(self) -> None:
        self._stopping = True
        sup, self._supervisor = self._supervisor, None
        if sup is not None and not sup.done():
            sup.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await sup
        await self._terminate_running()
        self._info = TunnelInfo(provider="none", public_url="")

    # ------------------------------------------------------------------ planning

    def _auto_candidates(self) -> list[str]:
        order: list[str] = []
        if _which("ngrok") and ngrok_is_configured():
            order.append("ngrok")
        if _which("cloudflared"):
            order.append("cloudflare")
        if _which("ssh"):
            order.append("localhost.run")
        return order

    def _require(self, name: str, hint: str) -> list[str]:
        argv = _which(name)
        if not argv:
            raise TunnelError(f"'{name}' was not found on PATH. {hint}")
        return argv

    def _build_plan(self, provider: str) -> _LaunchPlan:
        target = f"127.0.0.1:{self.port}"
        if provider == "localhost.run":
            ssh = self._require("ssh", "Install OpenSSH (Windows: Settings > Optional features > OpenSSH Client).")
            common = [
                "-T",
                "-o", "StrictHostKeyChecking=accept-new",
                "-o", "ServerAliveInterval=30",
                "-o", "ServerAliveCountMax=3",
                "-o", "ExitOnForwardFailure=yes",
                "-o", "BatchMode=yes",
            ]
            if self.domain:
                # Custom domains need an SSH key registered at admin.localhost.run.
                argv = [*ssh, *common, "-R", f"{self.domain}:80:{target}", "localhost.run", "--", "--output", "json"]
                return _LaunchPlan(provider, argv, parse_localhost_run_line, fixed_url=_clean_url(self.domain),
                                   ready_re=re.compile(re.escape(self.domain), re.I))
            argv = [*ssh, *common, "-R", f"80:{target}", "nokey@localhost.run", "--", "--output", "json"]
            return _LaunchPlan(provider, argv, parse_localhost_run_line, rotates=True)

        if provider == "ngrok":
            ngrok = self._require("ngrok", "Install from https://ngrok.com/download and run 'ngrok config add-authtoken <TOKEN>'.")
            base = [*ngrok, "http", str(self.port), "--log", "stdout", "--log-format", "json"]
            if self.domain:
                domain = self.domain.removeprefix("https://").removeprefix("http://").rstrip("/")
                return _LaunchPlan(
                    provider,
                    [*base, "--url", domain],
                    parse_ngrok_line,
                    ngrok_api=True,
                    alt_argv=[*base, "--domain", domain],
                    alt_trigger=re.compile(r"unknown flag: --url|flag provided but not defined: -url", re.I),
                )
            return _LaunchPlan(provider, base, parse_ngrok_line, ngrok_api=True)

        if provider == "cloudflare":
            cf = self._require("cloudflared", "Install: winget install Cloudflare.cloudflared (or brew install cloudflared).")
            token = os.environ.get("CLOUDFLARE_TUNNEL_TOKEN") or os.environ.get("TUNNEL_TOKEN")
            if self.domain:
                if not token:
                    raise TunnelError(
                        "A static Cloudflare domain needs a named tunnel: set CLOUDFLARE_TUNNEL_TOKEN and route "
                        f"the public hostname to http://{target} in the Zero Trust dashboard."
                    )
                argv = [*cf, "tunnel", "--no-autoupdate", "--protocol", "http2", "run", "--token", token]
                return _LaunchPlan(provider, argv, lambda _l: None, fixed_url=_clean_url(self.domain), ready_re=_CF_READY_RE)
            argv = [*cf, "tunnel", "--no-autoupdate", "--protocol", "http2", "--url", f"http://{target}"]
            return _LaunchPlan(provider, argv, parse_cloudflared_line)

        if provider == "tailscale":
            ts = self._require("tailscale", "Install Tailscale and enable Funnel for this node in the admin console.")
            return _LaunchPlan(
                provider,
                [*ts, "funnel", str(self.port)],
                parse_tailscale_line,
                cleanup_argv=[*ts, "funnel", "--https=443", "off"],
            )

        raise TunnelError(f"Provider '{provider}' cannot be launched.")

    # ------------------------------------------------------------------ process lifecycle

    async def _spawn(self, argv: list[str]) -> asyncio.subprocess.Process:
        kwargs: dict[str, object] = {}
        if os.name == "nt":
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | getattr(subprocess, "CREATE_NO_WINDOW", 0)
        else:
            kwargs["start_new_session"] = True
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                **kwargs,  # type: ignore[arg-type]
            )
        except OSError as exc:
            raise TunnelError(f"Failed to launch {argv[0]}: {exc}") from exc
        _LIVE_PIDS.add(proc.pid)
        _job().assign(proc.pid)
        return proc

    async def _launch(self, plan: _LaunchPlan) -> None:
        try:
            await self._launch_once(plan, plan.argv)
        except TunnelError as exc:
            if plan.alt_argv and plan.alt_trigger and plan.alt_trigger.search(str(exc)):
                await self._terminate_running()
                await self._launch_once(plan, plan.alt_argv)
                plan.argv = plan.alt_argv
            else:
                raise

    async def _launch_once(self, plan: _LaunchPlan, argv: list[str]) -> None:
        proc = await self._spawn(argv)
        loop = asyncio.get_running_loop()
        running = _Running(plan=plan, proc=proc, url_future=loop.create_future())
        self._running = running
        running.tasks.append(asyncio.create_task(self._read_output(running), name=f"web2pc-tunnel-{plan.provider}-reader"))
        if plan.ngrok_api:
            running.tasks.append(asyncio.create_task(self._poll_ngrok_api(running), name="web2pc-ngrok-api"))

        exit_wait = asyncio.create_task(proc.wait())
        try:
            done, _ = await asyncio.wait(
                {running.url_future, exit_wait}, timeout=self.start_timeout, return_when=asyncio.FIRST_COMPLETED
            )
        finally:
            if not exit_wait.done():
                exit_wait.cancel()
        if running.url_future in done and not running.url_future.cancelled():
            url = running.url_future.result()
            self._info = TunnelInfo(provider=plan.provider, public_url=url, pid=proc.pid)
            logger.info("Tunnel %s ready: %s", plan.provider, url)
            return

        await asyncio.sleep(0.2)  # let the reader drain the last lines for a useful error
        tail = " | ".join(list(running.tail)[-6:]) or "(no output)"
        if proc.returncode is not None:
            raise TunnelError(f"{plan.provider} exited with code {proc.returncode}: {tail}")
        raise TunnelError(f"{plan.provider} did not report a public URL within {self.start_timeout:.0f}s: {tail}")

    async def _read_output(self, running: _Running) -> None:
        assert running.proc.stdout is not None
        plan = running.plan
        while True:
            try:
                raw = await running.proc.stdout.readline()
            except (asyncio.CancelledError, GeneratorExit):
                raise
            except Exception:
                break
            if not raw:
                break
            line = raw.decode("utf-8", errors="replace").rstrip()
            if not line:
                continue
            running.tail.append(line[:300])
            logger.debug("[%s] %s", plan.provider, line)
            if plan.ngrok_api and not getattr(running, "web_addr", None):
                addr = parse_ngrok_web_addr(line)
                if addr:
                    running.web_addr = addr  # type: ignore[attr-defined]
            if plan.fixed_url:
                if plan.ready_re is not None and plan.ready_re.search(line):
                    self._on_url(running, plan.fixed_url)
                continue
            url = plan.parse_line(line)
            if url:
                self._on_url(running, url)

    async def _poll_ngrok_api(self, running: _Running) -> None:
        def fetch(addr: str) -> dict | None:
            try:
                with urllib.request.urlopen(f"http://{addr}/api/tunnels", timeout=2) as resp:  # noqa: S310 - local agent API
                    return json.loads(resp.read().decode("utf-8"))
            except Exception:
                return None

        while running.proc.returncode is None and not running.url_future.done():
            addr = getattr(running, "web_addr", None) or "127.0.0.1:4040"
            payload = await asyncio.to_thread(fetch, addr)
            if payload:
                url = parse_ngrok_api_payload(payload, self.port)
                if url:
                    self._on_url(running, url)
                    return
            await asyncio.sleep(0.5)

    def _on_url(self, running: _Running, url: str) -> None:
        url = _clean_url(url)
        if not running.url_future.done():
            running.url_future.set_result(url)
            return
        if running is not self._running or url == self._info.public_url:
            return
        logger.warning("Tunnel URL rotated: %s -> %s", self._info.public_url, url)
        self._info = TunnelInfo(provider=running.plan.provider, public_url=url, pid=running.proc.pid)
        self._notify(url)

    def _notify(self, url: str) -> None:
        if self.on_url_change is None:
            return
        try:
            self.on_url_change(url)
        except Exception:  # pragma: no cover - user callback
            logger.exception("on_url_change callback failed")

    async def _supervise(self) -> None:
        """Restart the tunnel if it dies; report the (possibly new) URL via on_url_change."""
        backoff = 2.0
        while not self._stopping:
            running = self._running
            if running is None:
                return
            await running.proc.wait()
            if self._stopping:
                return
            tail = " | ".join(list(running.tail)[-3:])
            logger.warning("Tunnel %s exited (code %s): %s", running.plan.provider, running.proc.returncode, tail)
            await self._terminate_running()
            if not self.auto_restart:
                self._info = TunnelInfo(provider="none", public_url="")
                return
            while not self._stopping:
                await asyncio.sleep(backoff)
                if self._stopping:
                    return
                previous_url = self._info.public_url
                try:
                    await self._launch(running.plan)
                except TunnelError as exc:
                    logger.warning("Tunnel restart failed (retry in %.0fs): %s", backoff, exc)
                    await self._terminate_running()
                    backoff = min(backoff * 2, MAX_BACKOFF_SECONDS)
                    continue
                backoff = 2.0
                if self._info.public_url and self._info.public_url != previous_url:
                    self._notify(self._info.public_url)
                break

    async def _terminate_running(self) -> None:
        running, self._running = self._running, None
        if running is None:
            return
        for task in running.tasks:
            task.cancel()
        if not running.url_future.done():
            running.url_future.cancel()
        proc = running.proc
        if proc.returncode is None:
            try:
                if os.name == "nt":
                    proc.terminate()
                else:
                    with contextlib.suppress(ProcessLookupError, PermissionError):
                        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                await asyncio.wait_for(proc.wait(), timeout=STOP_GRACE_SECONDS)
            except (asyncio.TimeoutError, ProcessLookupError):
                pass
            except Exception:  # pragma: no cover - defensive
                logger.debug("terminate failed", exc_info=True)
            if proc.returncode is None:
                await asyncio.to_thread(_hard_kill_tree, proc.pid)
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(proc.wait(), timeout=STOP_GRACE_SECONDS)
        # (Grandchildren on Windows are reaped by the kill-on-close Job Object; we never
        # taskkill an already-exited PID because Windows may have recycled it.)
        _LIVE_PIDS.discard(proc.pid)
        for task in running.tasks:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        if running.plan.cleanup_argv:
            with contextlib.suppress(Exception):
                await asyncio.to_thread(
                    subprocess.run,
                    running.plan.cleanup_argv,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=10,
                )


__all__ = [
    "PROVIDERS",
    "TunnelError",
    "TunnelInfo",
    "TunnelManager",
    "ngrok_is_configured",
    "normalize_provider",
    "parse_cloudflared_line",
    "parse_localhost_run_line",
    "parse_ngrok_api_payload",
    "parse_ngrok_line",
    "parse_ngrok_web_addr",
    "parse_tailscale_line",
]
