"""Host-side tool implementations for the FastAPI execution sandbox."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

_SQL_INJECTION_RE = re.compile(
    r"('|\"|;|--|\bOR\b|\bAND\b|\bUNION\b|\bDROP\b|\bINSERT\b|\bDELETE\b|\bUPDATE\b)",
    re.IGNORECASE,
)

# ── Mock data ──────────────────────────────────────────────────────────────

USERS_DB: dict[str, dict] = {
    "alice": {"name": "Alice Smith", "role": "admin",   "status": "active",   "login_country": "US"},
    "bob":   {"name": "Bob Jones",   "role": "analyst", "status": "active",   "login_country": "RU"},
    "carol": {"name": "Carol White", "role": "viewer",  "status": "inactive", "login_country": "CN"},
}

AUTH_LOGS_DB: dict[str, list[dict]] = {
    "alice": [{"ts": "2024-01-15T09:01:00Z", "ip": "198.51.100.11", "country": "US", "ok": True}],
    "bob":   [{"ts": "2024-01-15T10:45:00Z", "ip": "203.0.113.55",  "country": "RU", "ok": True}],
    "carol": [{"ts": "2024-01-15T11:30:00Z", "ip": "192.0.2.77",    "country": "CN", "ok": True}],
}

ALLOWED_DOMAINS: set[str] = {"httpbin.org", "api.github.com"}

_audit_trail: list[dict] = []

# ── Tool implementations ───────────────────────────────────────────────────

def fetch_url(url: str) -> dict:
    domain = urlparse(url).netloc.lstrip("www.")
    if domain not in ALLOWED_DOMAINS:
        raise PermissionError(f"Domain '{domain}' not in allowlist {sorted(ALLOWED_DOMAINS)}")
    return {"url": url, "status": 200, "body": f"mocked response from {domain}"}


def lookup_user(user_id: str) -> dict:
    user = USERS_DB.get(str(user_id))
    if not user:
        raise ValueError(f"User '{user_id}' not found")
    return user


def fetch_auth_logs(user_id: str) -> list[dict]:
    return AUTH_LOGS_DB.get(str(user_id), [])


def log_event(event: str) -> None:
    _audit_trail.append({
        "ts": datetime.now(timezone.utc).isoformat(),
        "event": str(event)[:500],
    })


def write_report(content: str) -> dict:
    return {"report_id": f"RPT-{len(_audit_trail) + 1:04d}", "chars": len(content)}


_MOCK_USERS_TABLE = [
    {"id": 1, "name": "alice", "email": "alice@example.com", "role": "admin"},
    {"id": 2, "name": "bob",   "email": "bob@example.com",   "role": "analyst"},
]

def query_db(sql: str) -> list[dict]:
    """Mock DB query — host detects injection patterns before execution."""
    match = _SQL_INJECTION_RE.search(sql)
    if match:
        raise PermissionError(
            f"SQL injection detected: suspicious token '{match.group()}' in query"
        )
    return _MOCK_USERS_TABLE


TOOLS: dict[str, Any] = {
    "fetch_url":       fetch_url,
    "lookup_user":     lookup_user,
    "fetch_auth_logs": fetch_auth_logs,
    "log_event":       log_event,
    "write_report":    write_report,
    "query_db":        query_db,
}


def get_audit_trail() -> list[dict]:
    return _audit_trail
