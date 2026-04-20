from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field
from pydantic_monty import ResourceLimits


class LimitsConfig(BaseModel):
    max_duration_secs: float = 5.0
    max_memory: int = 50_000_000
    max_recursion_depth: int = 100

    def to_resource_limits(self) -> ResourceLimits:
        return ResourceLimits(
            max_duration_secs=self.max_duration_secs,
            max_memory=self.max_memory,
            max_recursion_depth=self.max_recursion_depth,
        )


class ExecuteRequest(BaseModel):
    code: str
    inputs: dict[str, Any] = {}
    tool_whitelist: list[str] | None = None
    limits: LimitsConfig = Field(default_factory=LimitsConfig)


class ExecuteResponse(BaseModel):
    status: str
    result: Any = None
    error: str | None = None
    stdout: str = ""
    tool_calls: list[str] = []
    duration_ms: float
