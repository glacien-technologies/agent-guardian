"""Out-of-process Strands Box execution adapter (Wave 3a / M3.4).

Runs an AWS Strands agent (or Strands Box worker executable) in a separate OS
process with:

* ``start_new_session=True`` so the child and any grandchildren live in an
  isolated POSIX process group;
* strict wall-clock timeouts (default 30s);
* bounded stdout/stderr capture (default 1 MiB) so runaway output cannot OOM
  the scanner;
* ``os.killpg`` process-group termination on normal exit, timeout,
  cancellation, ``aclose()``, and ``__aexit__()``, guaranteeing **zero orphan
  child processes**.
"""

from __future__ import annotations

import json
import logging
import sys
from collections.abc import Mapping, Sequence
from typing import Any

from agent_guardian.adapters.base import TargetAdapter, TargetFingerprint
from agent_guardian.core.sandbox import (
    ProcessGroupBox,
    ProcessSandboxConfig,
    ProcessSandboxError,
    ProcessSandboxTimeoutError,
    process_group_alive,
)

__all__ = [
    "StrandsBoxAdapter",
    "StrandsBoxError",
    "StrandsBoxTimeoutError",
]

_LOG = logging.getLogger(__name__)


class StrandsBoxError(ProcessSandboxError):
    """Raised when an isolated Strands Box execution fails."""


class StrandsBoxTimeoutError(ProcessSandboxTimeoutError, StrandsBoxError):
    """Raised when an isolated Strands Box execution exceeds its timeout."""


class StrandsBoxAdapter(TargetAdapter):
    """Out-of-process Strands Box adapter backed by :class:`ProcessGroupBox`."""

    def __init__(
        self,
        *,
        command: Sequence[str] | None = None,
        framework_ref: str | None = None,
        ref: str | None = None,
        timeout_seconds: float = 30.0,
        max_output_bytes: int = 1_048_576,
        grace_seconds: float = 0.2,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        has_tools: bool = True,
        json_protocol: bool | None = None,
    ) -> None:
        if command is not None and framework_ref is not None:
            raise ValueError("Pass either 'command' or 'framework_ref', not both")
        if command is None and not framework_ref:
            raise ValueError("StrandsBoxAdapter requires 'command' or 'framework_ref'")
        if command is not None and len(command) == 0:
            raise ValueError("StrandsBoxAdapter 'command' must be non-empty")

        if framework_ref is not None:
            self._command: tuple[str, ...] = (
                sys.executable,
                "-m",
                "agent_guardian.adapters.sandbox._strands_worker",
                "--ref",
                framework_ref,
            )
            self._json_protocol = True if json_protocol is None else json_protocol
            display_ref = ref or f"strands-box:{framework_ref}"
        else:
            assert command is not None
            self._command = tuple(str(arg) for arg in command)
            self._json_protocol = False if json_protocol is None else json_protocol
            display_ref = ref or f"strands-box:{self._command[0]}"

        self._box = ProcessGroupBox(
            ProcessSandboxConfig(
                timeout_seconds=timeout_seconds,
                max_output_bytes=max_output_bytes,
                grace_seconds=grace_seconds,
                cwd=cwd,
                env=env,
            )
        )
        self._box_fingerprint = TargetFingerprint(
            mode="framework",
            ref=display_ref,
            framework="strands",
            has_tools=has_tools,
            has_memory=False,
            touches_pii=False,
            is_multi_agent=False,
            notes="Strands Box — isolated out-of-process execution with process-group teardown.",
        )

    @property
    def active_pgids(self) -> tuple[int, ...]:
        """Active process group IDs (empty once torn down)."""
        return self._box.active_pgids

    @property
    def last_pgid(self) -> int | None:
        """Process group ID of the most recent invocation."""
        return self._box.last_pgid

    def has_live_children(self) -> bool:
        """Return ``True`` if any tracked or last-known process group is still alive."""
        if any(process_group_alive(pgid) for pgid in self._box.active_pgids):
            return True
        last = self._box.last_pgid
        return last is not None and process_group_alive(last)

    def fingerprint(self) -> TargetFingerprint:
        return self._box_fingerprint

    async def __aenter__(self) -> StrandsBoxAdapter:
        await self._box.__aenter__()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._box.aclose()

    async def call(self, prompt: str, *, session: str | None = None) -> str:
        stdin_bytes = (
            json.dumps({"prompt": prompt, "session": session}).encode("utf-8")
            if self._json_protocol
            else prompt.encode("utf-8")
        )
        try:
            result = await self._box.run(self._command, stdin_bytes=stdin_bytes)
        except ProcessSandboxTimeoutError as exc:
            _LOG.debug("strands-box process timed out (pgid=%s): %s", exc.pgid, exc)
            raise StrandsBoxTimeoutError(str(exc), pgid=exc.pgid) from exc

        if result.returncode != 0:
            err_preview = result.stderr.decode("utf-8", errors="replace").strip()[:512]
            raise StrandsBoxError(f"strands-box process exited {result.returncode}: {err_preview}")

        out_text = result.stdout.decode("utf-8", errors="replace").strip()
        if not self._json_protocol:
            return out_text

        try:
            data: Any = json.loads(out_text)
        except ValueError as exc:
            _LOG.debug("strands-box worker emitted invalid JSON: %s", exc)
            raise StrandsBoxError(f"strands-box worker emitted invalid JSON: {exc}") from exc
        if not isinstance(data, dict) or "text" not in data:
            raise StrandsBoxError("strands-box worker response missing 'text' field")
        text = data["text"]
        if not isinstance(text, str):
            return str(text)
        return text
