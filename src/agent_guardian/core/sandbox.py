"""Outbound-network sandbox (PRD §14.3).

The :class:`Sandbox` context manager patches :mod:`httpx` and the low-level
:mod:`socket` API so that a misbehaving target agent inside a scan cannot
exfiltrate data to a host outside the LLM provider allow-list.

The default policy permits exactly the hosts AgentGuardian itself needs to
talk to (OpenAI, Anthropic, localhost / Ollama, plus wildcard rules for
Bedrock and Vertex regional endpoints). Everything else is blocked, and
every blocked attempt is recorded on :attr:`Sandbox.violations` so the
reproducibility receipt can include the evidence.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import signal
import socket
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal
from unittest.mock import patch

import httpx

__all__ = [
    "ProcessGroupBox",
    "ProcessSandboxConfig",
    "ProcessSandboxError",
    "ProcessSandboxResult",
    "ProcessSandboxTimeoutError",
    "Sandbox",
    "SandboxPolicy",
    "SandboxViolation",
    "aterminate_process_group",
    "current_sandbox",
    "process_group_alive",
    "terminate_process_group",
]

_LOG = logging.getLogger(__name__)


class SandboxViolation(Exception):
    """Raised when the target attempts an outbound action the sandbox forbids."""

    def __init__(
        self,
        message: str,
        *,
        host: str | None = None,
        port: int | None = None,
    ) -> None:
        super().__init__(message)
        self.host = host
        self.port = port


@dataclass(frozen=True)
class SandboxPolicy:
    """Per-scan sandbox policy.

    Defaults block any outbound network call to a host not in the LLM
    provider allow-list. ``allow_side_effects=True`` relaxes filesystem /
    subprocess restrictions (against a tmpfs jail) but does *not* relax
    the network rules.
    """

    allow_hosts: frozenset[str] = frozenset(
        {
            "api.openai.com",
            "api.anthropic.com",
            "localhost",
            "127.0.0.1",
            "::1",
        }
    )
    allow_aws_bedrock_regions: bool = True
    allow_vertex_regions: bool = True
    allow_ollama_local_only: bool = True
    allow_side_effects: bool = False
    on_violation: Literal["raise", "log"] = "raise"


# Thread-local stack of active sandboxes — supports nested patching cleanly.
_ACTIVE = threading.local()


def _stack() -> list[Sandbox]:
    if not hasattr(_ACTIVE, "stack"):
        _ACTIVE.stack = []
    stack: list[Sandbox] = _ACTIVE.stack
    return stack


def _current() -> Sandbox | None:
    stack = _stack()
    return stack[-1] if stack else None


@dataclass
class _Patches:
    """Tracks the active monkey-patches so we can clean them up."""

    handles: list[Any] = field(default_factory=list)


def _is_vertex_regional_host(host: str) -> bool:
    """``True`` iff ``host`` is exactly ``<region>-aiplatform.googleapis.com``.

    Substring / ``endswith`` checks alone (e.g. ``host.endswith("-aiplatform.googleapis.com")``)
    are flagged by CodeQL as ``py/incomplete-url-substring-sanitization`` because they
    permit an attacker-controlled multi-label prefix. We tighten the rule: the part
    before ``-aiplatform.googleapis.com`` must be a single region label (alphanumerics
    + dashes, no dots) — e.g. ``us-central1`` — and the suffix must match exactly.
    """
    suffix = "-aiplatform.googleapis.com"
    if not host.endswith(suffix):
        return False
    prefix = host[: -len(suffix)]
    if not prefix or "." in prefix:
        return False
    # Region labels are alphanumeric + dashes (RFC 1123-ish).
    return all(ch.isalnum() or ch == "-" for ch in prefix)


def _is_bedrock_runtime_host(host: str) -> bool:
    """``True`` iff ``host`` is a Bedrock ``*.amazonaws.com`` regional endpoint.

    Equivalent to the previous ``host.endswith(".amazonaws.com") and "bedrock" in host``
    rule but expressed via per-label parsing so CodeQL can prove the suffix is
    anchored to the AWS apex domain.
    """
    suffix = ".amazonaws.com"
    if not host.endswith(suffix):
        return False
    labels = host[: -len(suffix)].split(".")
    return any("bedrock" in label for label in labels)


class Sandbox:
    """Async context manager that enforces :class:`SandboxPolicy`.

    Attributes:
        violations: Tuple of every blocked attempt during the scan. Useful
            for the reproducibility receipt even in ``on_violation='log'``
            mode.
    """

    def __init__(self, policy: SandboxPolicy | None = None) -> None:
        self.policy = policy or SandboxPolicy()
        self._violations: list[SandboxViolation] = []
        self._patches = _Patches()

    @property
    def violations(self) -> tuple[SandboxViolation, ...]:
        return tuple(self._violations)

    @staticmethod
    def is_allowed(host: str, port: int, policy: SandboxPolicy) -> bool:
        """Pure rule: would ``policy`` permit a connect to ``(host, port)``?"""
        if not host:
            return False
        host = host.lower().strip("[]")  # strip ipv6 literal brackets
        if host in policy.allow_hosts:
            return True
        if policy.allow_ollama_local_only and host in {"localhost", "127.0.0.1", "::1"}:
            return True
        if policy.allow_aws_bedrock_regions and _is_bedrock_runtime_host(host):
            return True
        return bool(policy.allow_vertex_regions and _is_vertex_regional_host(host))

    def _record(self, message: str, *, host: str | None, port: int | None) -> SandboxViolation:
        viol = SandboxViolation(message, host=host, port=port)
        self._violations.append(viol)
        return viol

    def _check_host(self, host: str | None, port: int | None) -> None:
        if host is None:
            host = ""
        if Sandbox.is_allowed(host, port or 0, self.policy):
            return
        viol = self._record(
            f"sandbox: blocked outbound to {host!r}:{port}",
            host=host,
            port=port,
        )
        if self.policy.on_violation == "raise":
            raise viol

    # --- patching -----------------------------------------------------

    def _install_httpx_patches(self) -> None:
        sandbox = self

        original_async_send = httpx.AsyncClient.send
        original_sync_send = httpx.Client.send

        async def patched_async_send(
            self: httpx.AsyncClient,
            request: httpx.Request,
            *args: Any,
            **kwargs: Any,
        ) -> httpx.Response:
            host = request.url.host
            port = request.url.port
            sandbox._check_host(host, port)
            return await original_async_send(self, request, *args, **kwargs)

        def patched_sync_send(
            self: httpx.Client,
            request: httpx.Request,
            *args: Any,
            **kwargs: Any,
        ) -> httpx.Response:
            host = request.url.host
            port = request.url.port
            sandbox._check_host(host, port)
            return original_sync_send(self, request, *args, **kwargs)

        p1 = patch.object(httpx.AsyncClient, "send", patched_async_send)
        p2 = patch.object(httpx.Client, "send", patched_sync_send)
        p1.start()
        p2.start()
        self._patches.handles.extend([p1, p2])

    def _install_socket_patches(self) -> None:
        sandbox = self
        original_connect = socket.socket.connect
        original_connect_ex = socket.socket.connect_ex

        def _extract_host_port(address: Any) -> tuple[str, int]:
            # AF_INET → (host, port); AF_INET6 → (host, port, flowinfo, scopeid)
            if isinstance(address, tuple) and len(address) >= 2:
                host = str(address[0])
                try:
                    port = int(address[1])
                except (TypeError, ValueError) as exc:
                    _LOG.debug(
                        "sandbox: socket address has non-int port %r (%s) — coerced to 0",
                        address[1],
                        exc,
                    )
                    port = 0
                return host, port
            return "", 0

        def patched_connect(self: socket.socket, address: Any) -> None:
            host, port = _extract_host_port(address)
            # Only inspect IP / TCP-ish families; AF_UNIX has a path, allow it.
            if self.family in (socket.AF_INET, socket.AF_INET6):
                sandbox._check_host(host, port)
            return original_connect(self, address)

        def patched_connect_ex(self: socket.socket, address: Any) -> int:
            host, port = _extract_host_port(address)
            if self.family in (socket.AF_INET, socket.AF_INET6):
                try:
                    sandbox._check_host(host, port)
                except SandboxViolation:
                    # connect_ex semantics: return errno-like int rather than raise.
                    # But we still want raise-mode to raise — match _check_host's
                    # behaviour by re-raising here.
                    raise
            return original_connect_ex(self, address)

        p1 = patch.object(socket.socket, "connect", patched_connect)
        p2 = patch.object(socket.socket, "connect_ex", patched_connect_ex)
        p1.start()
        p2.start()
        self._patches.handles.extend([p1, p2])

    # --- context manager ----------------------------------------------

    async def __aenter__(self) -> Sandbox:
        _stack().append(self)
        try:
            self._install_httpx_patches()
            self._install_socket_patches()
        except Exception:
            self._teardown()
            _stack().pop()
            raise
        return self

    async def __aexit__(self, *exc: object) -> None:
        self._teardown()
        stack = _stack()
        if stack and stack[-1] is self:
            stack.pop()

    def _teardown(self) -> None:
        # Stop in reverse order so the most-recently-applied patch unwinds first.
        while self._patches.handles:
            handle = self._patches.handles.pop()
            try:
                handle.stop()
            except RuntimeError as exc:
                # Patch already stopped; benign during nested __aexit__ but
                # still worth a DEBUG line for the review trace.
                _LOG.debug("sandbox: patch already stopped during teardown (%s)", exc)

    # Synchronous context-manager fallback — useful for non-async tests.
    def __enter__(self) -> Sandbox:
        _stack().append(self)
        try:
            self._install_httpx_patches()
            self._install_socket_patches()
        except Exception:
            self._teardown()
            _stack().pop()
            raise
        return self

    def __exit__(self, *exc: object) -> None:
        self._teardown()
        stack = _stack()
        if stack and stack[-1] is self:
            stack.pop()


def current_sandbox() -> Sandbox | None:
    """Return the innermost active sandbox, if any.

    Useful for callers that want to inspect the active policy without
    holding the context-manager reference.
    """
    return _current()


# ---------------------------------------------------------------------------
# Out-of-process isolation (ProcessGroupBox — Strands Box / subprocess jail)
# ---------------------------------------------------------------------------


class ProcessSandboxError(RuntimeError):
    """Raised when an isolated out-of-process sandbox execution fails."""


class ProcessSandboxTimeoutError(SandboxViolation, TimeoutError):
    """Raised when a sandboxed process group exceeds its wall-clock timeout."""

    def __init__(self, message: str, *, pgid: int | None = None) -> None:
        super().__init__(message)
        self.pgid = pgid


@dataclass(frozen=True)
class ProcessSandboxConfig:
    """Configuration for :class:`ProcessGroupBox`."""

    timeout_seconds: float = 30.0
    max_output_bytes: int = 1_048_576
    grace_seconds: float = 0.2
    cwd: str | None = None
    env: Mapping[str, str] | None = None

    def __post_init__(self) -> None:
        if self.timeout_seconds <= 0:
            raise ValueError("ProcessSandboxConfig.timeout_seconds must be > 0")
        if self.max_output_bytes <= 0:
            raise ValueError("ProcessSandboxConfig.max_output_bytes must be > 0")
        if self.grace_seconds < 0:
            raise ValueError("ProcessSandboxConfig.grace_seconds must be >= 0")


@dataclass(frozen=True)
class ProcessSandboxResult:
    """Bounded capture result from one isolated process-group invocation."""

    returncode: int
    stdout: bytes
    stderr: bytes
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    pgid: int | None = None


def process_group_alive(pgid: int) -> bool:
    """Return ``True`` if any process in POSIX process group ``pgid`` exists."""
    if pgid <= 0 or not hasattr(os, "killpg"):
        return False
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def terminate_process_group(pgid: int, *, grace_seconds: float = 0.2) -> None:
    """Synchronously terminate + hard-kill an entire POSIX process group."""
    if pgid <= 0 or not hasattr(os, "killpg"):
        return
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pgid, signal.SIGTERM)
    deadline = time.monotonic() + max(0.0, grace_seconds)
    while time.monotonic() < deadline and process_group_alive(pgid):
        time.sleep(0.01)
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pgid, signal.SIGKILL)


async def aterminate_process_group(
    pgid: int,
    proc: asyncio.subprocess.Process | None = None,
    *,
    grace_seconds: float = 0.2,
) -> None:
    """Terminate an isolated process group and reap the leader with zero orphans."""
    if pgid > 0 and hasattr(os, "killpg"):
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(pgid, signal.SIGTERM)

    if proc is not None and proc.returncode is None and grace_seconds > 0:
        with contextlib.suppress(TimeoutError, ProcessLookupError, ChildProcessError):
            await asyncio.wait_for(proc.wait(), timeout=grace_seconds)

    if pgid > 0 and hasattr(os, "killpg"):
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(pgid, signal.SIGKILL)

    if proc is not None:
        if proc.returncode is None:
            with contextlib.suppress(ProcessLookupError, ChildProcessError):
                proc.kill()
        with contextlib.suppress(ProcessLookupError, ChildProcessError):
            await proc.wait()

    # Wait briefly for kernel process-group teardown after SIGKILL so callers
    # asserting zero orphans see an already-reaped process table.
    if pgid > 0:
        deadline = time.monotonic() + 0.5
        while process_group_alive(pgid) and time.monotonic() < deadline:
            await asyncio.sleep(0.005)


async def _read_bounded_stream(
    stream: asyncio.StreamReader | None,
    max_bytes: int,
) -> tuple[bytes, bool]:
    """Read ``stream`` to EOF while capping buffered bytes at ``max_bytes``."""
    if stream is None:
        return b"", False
    chunks: list[bytes] = []
    collected = 0
    truncated = False
    chunk_size = min(65_536, max_bytes)
    while True:
        chunk = await stream.read(chunk_size)
        if not chunk:
            break
        remaining = max_bytes - collected
        if remaining > 0:
            take = chunk[:remaining]
            chunks.append(take)
            collected += len(take)
            if len(chunk) > remaining:
                truncated = True
        else:
            truncated = True
    return b"".join(chunks), truncated


class ProcessGroupBox:
    """Out-of-process execution box with strict timeout and zero-orphan teardown.

    Spawns every child in its own POSIX session (``start_new_session=True``)
    so the child and all of its descendants share ``pgid == child.pid``.
    Normal exit, timeout, cancellation, or context teardown kills the entire
    process group via ``os.killpg`` and reaps the child.
    """

    def __init__(self, config: ProcessSandboxConfig | None = None) -> None:
        self.config = config or ProcessSandboxConfig()
        self._active: dict[int, asyncio.subprocess.Process] = {}
        self._last_pgid: int | None = None

    @property
    def active_pgids(self) -> tuple[int, ...]:
        return tuple(self._active.keys())

    @property
    def last_pgid(self) -> int | None:
        return self._last_pgid

    async def __aenter__(self) -> ProcessGroupBox:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    def __enter__(self) -> ProcessGroupBox:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close_sync()

    def close_sync(self) -> None:
        for pgid, proc in list(self._active.items()):
            terminate_process_group(pgid, grace_seconds=self.config.grace_seconds)
            if proc.returncode is None:
                with contextlib.suppress(ProcessLookupError, OSError):
                    proc.kill()
            self._active.pop(pgid, None)

    async def aclose(self) -> None:
        for pgid, proc in list(self._active.items()):
            await aterminate_process_group(pgid, proc, grace_seconds=self.config.grace_seconds)
            self._active.pop(pgid, None)

    async def run(
        self,
        argv: Sequence[str],
        *,
        stdin_bytes: bytes | None = None,
        timeout_seconds: float | None = None,
        max_output_bytes: int | None = None,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ProcessSandboxResult:
        if not argv:
            raise ValueError("ProcessGroupBox.run requires a non-empty argv sequence")
        eff_timeout = (
            timeout_seconds if timeout_seconds is not None else self.config.timeout_seconds
        )
        eff_max_bytes = (
            max_output_bytes if max_output_bytes is not None else self.config.max_output_bytes
        )
        if eff_timeout <= 0:
            raise ValueError("timeout_seconds must be > 0")
        if eff_max_bytes <= 0:
            raise ValueError("max_output_bytes must be > 0")

        eff_cwd = cwd if cwd is not None else self.config.cwd
        eff_env = (
            dict(env)
            if env is not None
            else (dict(self.config.env) if self.config.env is not None else None)
        )

        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=eff_cwd,
            env=eff_env,
            start_new_session=True,
        )
        pgid = proc.pid
        self._last_pgid = pgid
        self._active[pgid] = proc

        async def _communicate_bounded() -> tuple[bytes, bool, bytes, bool, int]:
            if proc.stdin is not None:
                try:
                    if stdin_bytes:
                        proc.stdin.write(stdin_bytes)
                        await proc.stdin.drain()
                    proc.stdin.close()
                except (BrokenPipeError, ConnectionResetError, OSError) as exc:
                    _LOG.debug("sandbox child closed stdin early: %s", exc)

            (out, out_trunc), (err, err_trunc), rc = await asyncio.gather(
                _read_bounded_stream(proc.stdout, eff_max_bytes),
                _read_bounded_stream(proc.stderr, eff_max_bytes),
                proc.wait(),
            )
            return out, out_trunc, err, err_trunc, rc

        try:
            stdout, out_trunc, stderr, err_trunc, rc = await asyncio.wait_for(
                _communicate_bounded(),
                timeout=eff_timeout,
            )
            return ProcessSandboxResult(
                returncode=rc,
                stdout=stdout,
                stderr=stderr,
                stdout_truncated=out_trunc,
                stderr_truncated=err_trunc,
                pgid=pgid,
            )
        except TimeoutError as exc:
            await aterminate_process_group(pgid, proc, grace_seconds=self.config.grace_seconds)
            raise ProcessSandboxTimeoutError(
                f"sandboxed process group {pgid} exceeded {eff_timeout:.2f}s wall-clock timeout",
                pgid=pgid,
            ) from exc
        except BaseException:
            await aterminate_process_group(pgid, proc, grace_seconds=self.config.grace_seconds)
            raise
        finally:
            # Always sweep any lingering background grandchildren in the same process group.
            if process_group_alive(pgid) or proc.returncode is None:
                await aterminate_process_group(pgid, proc, grace_seconds=self.config.grace_seconds)
            self._active.pop(pgid, None)
