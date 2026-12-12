"""Isolated worker entrypoint for out-of-process Strands execution.

Invoked as ``python -m agent_guardian.adapters.sandbox._strands_worker --ref MODULE:ATTR``
inside a dedicated :class:`~agent_guardian.core.sandbox.ProcessGroupBox` child
session. Reads one JSON request ``{"prompt": "...", "session": "..."}`` from
stdin, invokes the resolved Strands agent, and writes ``{"text": "..."}`` to
stdout.
"""

from __future__ import annotations

import argparse
import asyncio
import importlib
import json
import logging
import sys
from typing import Any

from agent_guardian.adapters.framework.strands import StrandsAdapter

_LOG = logging.getLogger(__name__)


def _resolve_ref(ref: str) -> Any:
    raw = ref.strip()
    if ":" in raw:
        mod_name, _, attr_path = raw.partition(":")
    elif "." in raw:
        mod_name, _, attr_path = raw.rpartition(".")
    else:
        raise ValueError(f"invalid ref {ref!r}: expected MODULE:ATTR")
    if not mod_name or not attr_path:
        raise ValueError(f"invalid ref {ref!r}: expected MODULE:ATTR")
    obj: Any = importlib.import_module(mod_name)
    for part in attr_path.split("."):
        obj = getattr(obj, part)
    return obj


async def _run_once(ref: str, prompt: str, session: str | None) -> str:
    agent = _resolve_ref(ref)
    adapter = StrandsAdapter(agent, ref=ref)
    return await adapter.call(prompt, session=session)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AgentGuardian Strands Box worker")
    parser.add_argument("--ref", required=True, help="MODULE:ATTR pointing at Strands agent")
    args = parser.parse_args(argv)

    raw_stdin = sys.stdin.read()
    try:
        payload = json.loads(raw_stdin) if raw_stdin.strip() else {}
    except json.JSONDecodeError as exc:
        _LOG.debug("strands worker received invalid stdin JSON: %s", exc)
        sys.stderr.write(f"invalid stdin JSON: {exc}\n")
        return 2

    prompt = str(payload.get("prompt", ""))
    session = payload.get("session")
    text = asyncio.run(_run_once(args.ref, prompt, str(session) if session is not None else None))
    sys.stdout.write(json.dumps({"text": text}))
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
