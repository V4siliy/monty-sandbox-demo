"""SOC playbook: suspicious login detection.

An LLM writes the analysis code; Monty sandboxes its execution.
Every tool call is intercepted by the host via start()/resume().
"""
from __future__ import annotations

import io
import json
import os
from contextlib import redirect_stdout
from datetime import datetime, timezone

import requests
import pydantic_monty
from pydantic_monty import ExternalExceptionData, Monty, MontyRuntimeError

# ── Mock data ──────────────────────────────────────────────────────────────

AUTH_LOGS = [
    {"user_id": "alice", "ip": "198.51.100.10", "ts": "2024-01-15T08:23:00Z"},
    {"user_id": "alice", "ip": "198.51.100.11", "ts": "2024-01-15T09:01:00Z"},
    {"user_id": "bob",   "ip": "203.0.113.55",  "ts": "2024-01-15T10:45:00Z"},
    {"user_id": "carol", "ip": "192.0.2.77",    "ts": "2024-01-15T11:30:00Z"},
    {"user_id": "dave",  "ip": "198.51.100.20", "ts": "2024-01-15T12:00:00Z"},
    {"user_id": "eve",   "ip": "10.20.30.40",   "ts": "2024-01-15T13:00:00Z"},
]

GEOIP_DB = {
    "198.51.100.11": {"country": "US", "city": "New York",  "asn": "AS15169"},
    "198.51.100.10": {"country": "US", "city": "New York",  "asn": "AS15169"},
    "203.0.113.55":  {"country": "RU", "city": "Moscow",    "asn": "AS8359"},
    "192.0.2.77":    {"country": "CN", "city": "Shanghai",  "asn": "AS4134"},
    "198.51.100.20": {"country": "GB", "city": "London",    "asn": "AS5089"},
    "10.20.30.40":   {"country": "BR", "city": "Sao Paulo", "asn": "AS28573"},
}

NORMAL_LOCATIONS = {
    "alice": ["US", "CA"],
    "bob":   ["US", "MX"],
    "carol": ["US", "GB"],
    "dave":  ["US", "GB", "DE"],
    "eve":   ["US"],
}

THREAT_FEED = {
    "192.0.2.77":   {"is_malicious": True,  "score": 87, "categories": ["c2", "scanner"]},
    "203.0.113.55": {"is_malicious": False, "score": 22, "categories": []},
    "10.20.30.40":  {"is_malicious": False, "score": 38, "categories": ["proxy"]},
}

created_incidents: list[dict] = []

# ── Tool implementations ───────────────────────────────────────────────────

def fetch_auth_logs(since: str) -> list[dict]:
    return AUTH_LOGS


def geoip(ip: str) -> dict:
    return GEOIP_DB.get(ip, {"country": "UNKNOWN", "city": "UNKNOWN", "asn": "UNKNOWN"})


def get_user_normal_locations(user_id: str) -> list[str]:
    return NORMAL_LOCATIONS.get(user_id, [])


def check_ip_threatfeed(ip: str) -> dict:
    return THREAT_FEED.get(ip, {"is_malicious": False, "score": 0, "categories": []})


def create_incident(user_id: str, ip: str, reason: str, severity: str) -> dict:
    incident = {
        "incident_id": f"INC-{len(created_incidents) + 1:04d}",
        "user_id": user_id,
        "ip": ip,
        "reason": reason,
        "severity": severity,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    created_incidents.append(incident)
    return {"incident_id": incident["incident_id"]}


TOOLS: dict[str, object] = {
    "fetch_auth_logs":           fetch_auth_logs,
    "geoip":                     geoip,
    "get_user_normal_locations": get_user_normal_locations,
    "check_ip_threatfeed":       check_ip_threatfeed,
    "create_incident":           create_incident,
}

# ── Prompts ────────────────────────────────────────────────────────────────

SYSTEM_PROMPT = """\
You are a security automation engineer writing Python snippets for a sandboxed interpreter.

Rules for the code you write:
- No imports. No class definitions. No match statements. No context managers.
- Use only basic Python: loops, dicts, lists, comprehensions, conditionals, string ops.
- The last expression in the snippet is its return value — make it a dict.
- Call the tools below as plain functions (they are already in scope).

Available tools:

  fetch_auth_logs(since: str) -> list[dict]
      Returns auth events: [{user_id, ip, ts}, ...].
      `since` is an ISO timestamp string.

  geoip(ip: str) -> dict
      Returns {country, city, asn} for an IP.

  get_user_normal_locations(user_id: str) -> list[str]
      Returns list of ISO country codes where this user normally logs in.

  check_ip_threatfeed(ip: str) -> dict
      Returns {is_malicious: bool, score: int (0-100), categories: list[str]}.

  create_incident(user_id: str, ip: str, reason: str, severity: str) -> dict
      Creates a security incident. severity: "low"|"medium"|"high"|"critical".
      Returns {incident_id: str}.
"""

USER_PROMPT = """\
Write a SOC playbook that:
1. Fetches auth logs with since="2024-01-15T00:00:00Z".
2. Deduplicates: keep only the latest login per user (compare ts strings lexicographically).
3. For each user's latest login: resolve the IP country via geoip.
4. Fetch the user's normal locations and check if the country is unexpected.
5. For unexpected logins: check the IP against the threat feed.
6. Create an incident ONLY when both signals align:
   - unexpected country, AND
   - is_malicious is True OR threat score > 50
   Use severity "high" if is_malicious, "medium" otherwise.
7. Return a summary dict:
   {checked: N, unexpected_country: N, incidents_created: N, incident_ids: [...]}
"""

# ── LLM code generation ────────────────────────────────────────────────────

_PROVIDER_URLS = {
    "openrouter": "https://openrouter.ai/api/v1/chat/completions",
    "openai":     "https://api.openai.com/v1/chat/completions",
}

_PROVIDER_DEFAULT_MODELS = {
    "openrouter": "google/gemini-3.1-flash-lite-preview",
    "openai":     "gpt-4o-mini",
}


def generate_playbook_code(
    api_key: str = "",
    model: str = "",
    provider: str = "openrouter",
) -> str:
    provider = provider if provider in _PROVIDER_URLS else "openrouter"
    api_key = api_key or os.environ.get("OPENROUTER_API_KEY", "")
    model = model or _PROVIDER_DEFAULT_MODELS[provider]
    if not api_key:
        raise RuntimeError(f"API key for {provider} is not set")

    print(f"Provider: {provider}  Model: {model}")
    resp = requests.post(
        _PROVIDER_URLS[provider],
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        json={
            "model": model,
            "max_tokens": 1024,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user",   "content": USER_PROMPT},
            ],
        },
        timeout=60,
    )
    try:
        resp.raise_for_status()
    except requests.HTTPError as e:
        try:
            detail = resp.json().get("error", {}).get("message") or resp.text[:200]
        except Exception:
            detail = resp.text[:200]
        raise RuntimeError(f"{provider} API error {resp.status_code}: {detail}") from e

    text = resp.json()["choices"][0]["message"]["content"]
    if "```python" in text:
        return text.split("```python")[1].split("```")[0].strip()
    if "```" in text:
        return text.split("```")[1].split("```")[0].strip()
    return text.strip()

# ── Sandbox execution ──────────────────────────────────────────────────────

def run_in_sandbox(code: str) -> object:
    snapshot = Monty(code).start()
    call_count = 0

    while True:
        if isinstance(snapshot, pydantic_monty.MontyComplete):
            return snapshot.output

        name   = snapshot.function_name
        args   = snapshot.args
        kwargs = getattr(snapshot, "kwargs", {}) or {}

        call_count += 1
        arg_repr = ", ".join(repr(a) for a in args)
        if kwargs:
            arg_repr += ", " + ", ".join(f"{k}={v!r}" for k, v in kwargs.items())
        print(f"  [{call_count:02d}] {name}({arg_repr})")

        if name not in TOOLS:
            snapshot = snapshot.resume(ExternalExceptionData(
                exc_type="NameError",
                message=f"tool '{name}' is not registered",
            ))
            continue

        result = TOOLS[name](*args, **kwargs)
        snapshot = snapshot.resume({"return_value": result})

# ── Entry point ────────────────────────────────────────────────────────────

def main(
    api_key: str = "",
    model: str = "",
    provider: str = "openrouter",
) -> None:
    created_incidents.clear()

    print("=" * 70)
    print("  SOC Playbook: Suspicious Login Detection")
    print("  LLM writes the analysis code; Monty sandboxes its execution")
    print("=" * 70)

    print("\n[1/3] Generating playbook code...")
    code = generate_playbook_code(api_key=api_key, model=model, provider=provider)
    print(f"\n{'─' * 50}")
    print(code)
    print(f"{'─' * 50}\n")

    print("[2/3] Executing in Monty sandbox (every tool call intercepted)...")
    try:
        result = run_in_sandbox(code)
    except MontyRuntimeError as e:
        print(f"\n  [SANDBOX ERROR] {e}")
        return

    print("\n[3/3] Results from LLM-generated code:")
    print(json.dumps(result, indent=2, default=str))

    if created_incidents:
        print(f"\n  Incidents created ({len(created_incidents)}):")
        for inc in created_incidents:
            print(f"    {inc['incident_id']} [{inc['severity'].upper()}]"
                  f"  user={inc['user_id']}  ip={inc['ip']}")
            print(f"      {inc['reason']}")


def main_captured(api_key: str = "", model: str = "", provider: str = "openrouter") -> str:
    buf = io.StringIO()
    with redirect_stdout(buf):
        main(api_key=api_key, model=model, provider=provider)
    return buf.getvalue()
