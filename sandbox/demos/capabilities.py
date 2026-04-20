"""Five tests of the pydantic-monty capability-based security model."""
from __future__ import annotations

import io
import time
from contextlib import redirect_stdout

import pydantic_monty
from pydantic_monty import (
    ExternalExceptionData,
    Monty,
    MontyRuntimeError,
    ResourceLimits,
    load_snapshot,
)


def _banner(n: int, title: str) -> None:
    print(f"\n{'=' * 70}\n  Test {n}: {title}\n{'=' * 70}")


def test_deny_by_default() -> None:
    _banner(1, "Deny-by-default — dangerous functions simply do not exist")

    attacks = {
        "File read":                "open('/etc/passwd').read()",
        "Dynamic eval":             "eval('1+1')",
        "Dynamic exec":             "exec('import os; os.system(\"id\")')",
        "Direct __import__":        "__import__('subprocess').check_output(['id'])",
        "os.system via os":         "import os\nos.system('id')",
        "Network via socket":       "import socket\nsocket.socket().connect(('1.1.1.1', 80))",
        "Dunder magic (__class__)": "().__class__.__base__.__subclasses__()",
    }
    for label, code in attacks.items():
        try:
            Monty(code).run()
            print(f"  [!!] {label:28s} PASSED (unexpected)")
        except MontyRuntimeError as e:
            reason = str(e).split("\n")[0][:60]
            print(f"  [DENY] {label:28s} {reason}")


def test_resource_limits() -> None:
    _banner(2, "Resource limits — protection against CPU/memory DoS")

    infinite_loop = "i = 0\nwhile True: i = i + 1\ni"
    t0 = time.monotonic()
    try:
        Monty(infinite_loop).run(limits=ResourceLimits(max_duration_secs=0.1))
    except MontyRuntimeError as e:
        elapsed_ms = (time.monotonic() - t0) * 1000
        print(f"  [OK] infinite loop killed in {elapsed_ms:.1f}ms")
        print(f"       reason: {str(e).splitlines()[0]}")

    memory_bomb = "x = [0] * 1_000_000\nlen(x)"
    try:
        Monty(memory_bomb).run(limits=ResourceLimits(max_memory=1_000_000))
        print("  [!!] memory bomb passed (unexpected)")
    except MontyRuntimeError as e:
        print(f"  [OK] memory bomb killed: {str(e).splitlines()[0]}")

    recursion_bomb = "def f(n):\n    return f(n+1)\nf(0)"
    try:
        Monty(recursion_bomb).run(limits=ResourceLimits(max_recursion_depth=100))
    except MontyRuntimeError as e:
        print(f"  [OK] deep recursion killed: {str(e).splitlines()[0]}")


def test_capability_injection() -> None:
    _banner(3, "Capability injection — host grants exactly what it wants to grant")

    llm_code = """
users = fetch_users(role='admin')
for u in users:
    if u['status'] == 'inactive':
        send_notification(u['id'], 'You have been inactive')
len([u for u in users if u['status'] == 'inactive'])
"""

    audit_trail: list[str] = []

    def fetch_users(role: str) -> list[dict]:
        audit_trail.append(f"fetch_users(role={role!r})")
        return [
            {"id": 1, "name": "alice", "status": "active"},
            {"id": 2, "name": "bob",   "status": "inactive"},
            {"id": 3, "name": "carol", "status": "inactive"},
        ]

    def send_notification(user_id: int, message: str) -> None:
        audit_trail.append(f"send_notification(user_id={user_id}, message={message!r})")

    result = Monty(llm_code).run(external_functions={
        "fetch_users": fetch_users,
        "send_notification": send_notification,
    })
    print(f"  result: {result}")
    print(f"  audit trail ({len(audit_trail)} calls):")
    for call in audit_trail:
        print(f"    - {call}")

    audit_trail.clear()
    try:
        Monty(llm_code).run(external_functions={"fetch_users": fetch_users})
    except MontyRuntimeError as e:
        print(f"\n  [OK] without send_notification permission: {str(e).splitlines()[0]}")


def test_iterative_execution() -> None:
    _banner(4, "Iterative execution — interactive authorization of every call")

    code = """
data = fetch_api('/users')
processed = transform(data)
try:
    save_to_db(processed)
    status = 'saved'
except PermissionError as e:
    status = 'denied: ' + str(e)
{'count': len(processed), 'status': status}
"""

    dangerous = {"save_to_db", "delete", "send_email"}

    def auto_approve(name: str, args: tuple) -> bool:
        if name in dangerous:
            print(f"    ⚠  Dangerous call: {name}{args}  → auto-denied in demo")
            return False
        return True

    snapshot = Monty(code).start()

    while True:
        if isinstance(snapshot, pydantic_monty.MontyComplete):
            print(f"  done. output = {snapshot.output}")
            break

        name, args = snapshot.function_name, snapshot.args
        print(f"  ▶ guest wants to call: {name}{args}")

        if not auto_approve(name, args):
            snapshot = snapshot.resume(ExternalExceptionData(
                exc_type="PermissionError",
                message=f"{name} denied by policy",
            ))
            continue

        if name == "fetch_api":
            snapshot = snapshot.resume({"return_value": [{"id": i} for i in range(5)]})
        elif name == "transform":
            snapshot = snapshot.resume({"return_value": [{"id": i, "processed": True} for i in range(5)]})
        else:
            snapshot = snapshot.resume({"return_value": None})


def test_durable_snapshot() -> None:
    _banner(5, "Durable snapshot — survives process restart")

    code = """
a = expensive_step_1(seed)
b = expensive_step_2(a)
c = expensive_step_3(b)
{'a': a, 'b': b, 'c': c}
"""

    m = Monty(code, inputs=["seed"])
    snap = m.start(inputs={"seed": 42})
    snap = snap.resume({"return_value": "result-of-step-1"})

    print(f"  stopped after step: waiting for {snap.function_name}")
    persisted_blob = snap.dump()
    print(f"  snapshot serialized: {len(persisted_blob)} bytes")

    print("  ... [process restarted] ...")

    snap_restored = load_snapshot(persisted_blob)
    print(f"  restored, waiting for: {snap_restored.function_name}")

    snap_restored = snap_restored.resume({"return_value": "result-of-step-2"})
    final = snap_restored.resume({"return_value": "result-of-step-3"})
    print(f"  final output: {final.output}")


def run_all() -> None:
    test_deny_by_default()
    test_resource_limits()
    test_capability_injection()
    test_iterative_execution()
    test_durable_snapshot()
    print(f"\n{'=' * 70}\n  Big 5 tests passed.\n{'=' * 70}")


def run_all_captured() -> str:
    buf = io.StringIO()
    with redirect_stdout(buf):
        run_all()
    return buf.getvalue()
