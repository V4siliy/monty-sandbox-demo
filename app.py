"""AI Code Execution Sandbox — FastAPI entry point.

    uv run uvicorn app:app --reload
    open http://localhost:8000
"""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from sandbox.demos.capabilities import run_all_captured
from sandbox.demos.soc import USER_PROMPT, main_captured
from sandbox.engine import run_sandboxed
from sandbox.models import ExecuteRequest, ExecuteResponse
from sandbox.tools import get_audit_trail

_TEMPLATE = Path(__file__).parent / "templates" / "index.html"

app = FastAPI(title="Code Execution Sandbox")


class SocRequest(BaseModel):
    provider: str = "openrouter"
    api_key: str = ""
    model: str = ""


@app.post("/execute", response_model=ExecuteResponse)
async def execute(req: ExecuteRequest) -> ExecuteResponse:
    return run_sandboxed(req)


@app.get("/demos/capabilities")
async def demo_capabilities() -> dict:
    output = run_all_captured()
    return {"output": output}


@app.get("/demos/soc/prompt")
async def demo_soc_prompt() -> dict:
    return {"prompt": USER_PROMPT}


@app.post("/demos/soc")
async def demo_soc(req: SocRequest) -> dict:
    try:
        output = main_captured(api_key=req.api_key, model=req.model, provider=req.provider)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"output": output}


@app.get("/audit")
async def audit() -> list[dict]:
    return get_audit_trail()


@app.get("/", response_class=HTMLResponse)
async def index() -> str:
    return _TEMPLATE.read_text()
