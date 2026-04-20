"""Sandboxed execution engine — iterative Monty loop with tool interception."""
from __future__ import annotations

import os
import sys
import threading
import time

import pydantic_monty
from pydantic_monty import ExternalExceptionData, Monty, MontyRuntimeError

from .models import ExecuteRequest, ExecuteResponse
from .tools import TOOLS

# Monty's print writes to fd 1 directly (bypasses sys.stdout), so we use
# fd-level redirection. Lock serialises captures to avoid interleaving.
_fd_lock = threading.Lock()


def _classify(err: MontyRuntimeError) -> str:
    msg = str(err).lower()
    if "duration" in msg or "timeout" in msg:
        return "timeout"
    if "memory" in msg:
        return "memory_exceeded"
    return "sandbox_violation"


def _err(status: str, err: Exception, tool_calls: list[str], t0: float) -> ExecuteResponse:
    return ExecuteResponse(
        status=status,
        error=str(err).splitlines()[0],
        tool_calls=tool_calls,
        duration_ms=(time.monotonic() - t0) * 1000,
    )


def _run_impl(req: ExecuteRequest) -> ExecuteResponse:
    whitelist = set(req.tool_whitelist) if req.tool_whitelist is not None else set(TOOLS)
    limits = req.limits.to_resource_limits()
    tool_calls: list[str] = []
    t0 = time.monotonic()

    try:
        input_names = list(req.inputs.keys()) if req.inputs else None
        m = Monty(req.code, inputs=input_names)
        snapshot = m.start(
            inputs=req.inputs if req.inputs else None,
            limits=limits,
        )
    except MontyRuntimeError as e:
        return _err(_classify(e), e, tool_calls, t0)

    while True:
        try:
            if isinstance(snapshot, pydantic_monty.MontyComplete):
                return ExecuteResponse(
                    status="ok",
                    result=snapshot.output,
                    tool_calls=tool_calls,
                    duration_ms=(time.monotonic() - t0) * 1000,
                )

            name   = snapshot.function_name
            args   = snapshot.args
            kwargs = getattr(snapshot, "kwargs", {}) or {}

            arg_repr = ", ".join(repr(a) for a in args)
            if kwargs:
                arg_repr += ", " + ", ".join(f"{k}={v!r}" for k, v in kwargs.items())
            tool_calls.append(f"{name}({arg_repr})")

            if name not in whitelist:
                return _err(
                    "tool_denied",
                    Exception(f"'{name}' not in whitelist: {sorted(whitelist)}"),
                    tool_calls, t0,
                )

            if name not in TOOLS:
                snapshot = snapshot.resume(ExternalExceptionData(
                    exc_type="NameError", message=f"tool '{name}' is not registered",
                ))
                continue

            try:
                result = TOOLS[name](*args, **kwargs)
            except PermissionError as e:
                return _err("tool_denied", e, tool_calls, t0)
            except Exception as e:
                snapshot = snapshot.resume(ExternalExceptionData(
                    exc_type=type(e).__name__, message=str(e),
                ))
                continue

            snapshot = snapshot.resume({"return_value": result})

        except MontyRuntimeError as e:
            return _err(_classify(e), e, tool_calls, t0)


def run_sandboxed(req: ExecuteRequest) -> ExecuteResponse:
    r_fd, w_fd = os.pipe()

    with _fd_lock:
        orig_fd = os.dup(1)
        sys.stdout.flush()
        os.dup2(w_fd, 1)
        os.close(w_fd)
        try:
            response = _run_impl(req)
        finally:
            sys.stdout.flush()
            os.dup2(orig_fd, 1)
            os.close(orig_fd)

    chunks: list[bytes] = []
    while chunk := os.read(r_fd, 4096):
        chunks.append(chunk)
    os.close(r_fd)

    response.stdout = b"".join(chunks).decode("utf-8", errors="replace")
    return response
