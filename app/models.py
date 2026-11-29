from typing import Any, Literal

from pydantic import BaseModel, Field


class ToolCallRequest(BaseModel):
    session_id: str
    agent_id: str
    role: str
    corridor: str = "GLOBAL"
    destination_region: str = "us-east"
    tool_name: str
    action_type: Literal["read", "update", "delete", "export"]
    arguments: dict[str, Any] = Field(default_factory=dict)


class PolicyVerdict(BaseModel):
    decision: Literal["ALLOW", "BLOCK", "REQUIRE_APPROVAL"]
    rule_triggered: str
    risk_score: int
    reason: str
    latency_ms: float
    approval_id: str | None = None


class ApprovalDecisionRequest(BaseModel):
    decision: Literal["APPROVE", "REJECT"]
    reviewer: str = "ops_lead"
