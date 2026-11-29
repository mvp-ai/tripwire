import os
import secrets
from typing import Annotated, Any

from fastapi import APIRouter, BackgroundTasks, Depends, FastAPI, Header, HTTPException, Query, Response
from fastapi.responses import JSONResponse

from .models import ApprovalDecisionRequest, PolicyVerdict, ToolCallRequest
from .notifier import send_alert
from .policy_engine import PolicyEngine
from .storage import Storage

app = FastAPI(title="Tripwire")
engine = PolicyEngine()
storage = Storage()


def check_api_key(x_api_key: Annotated[str | None, Header()] = None) -> None:
    expected = os.getenv("TRIPWIRE_API_KEY")
    if expected and (
        x_api_key is None
        or not secrets.compare_digest(x_api_key.encode(), expected.encode())
    ):
        raise HTTPException(status_code=401, detail="Invalid or missing API key")


router = APIRouter(prefix="/v1", dependencies=[Depends(check_api_key)])


@router.post(
    "/intercept",
    response_model=PolicyVerdict,
    responses={202: {"model": PolicyVerdict}, 403: {"model": PolicyVerdict}},
)
def intercept(
    req: ToolCallRequest, response: Response, background_tasks: BackgroundTasks,
) -> PolicyVerdict:
    verdict = engine.evaluate(req)
    with storage.transaction() as conn:
        if verdict.decision == "REQUIRE_APPROVAL":
            verdict.approval_id = storage.create_approval(req, verdict.reason, connection=conn)
        storage.log_audit(req, verdict, connection=conn)
    response.status_code = {"ALLOW": 200, "REQUIRE_APPROVAL": 202, "BLOCK": 403}[verdict.decision]
    background_tasks.add_task(send_alert, verdict, req)
    return verdict


@router.get("/approvals")
def list_pending_approvals() -> list[dict[str, Any]]:
    return storage.list_pending_approvals()


@router.post("/approvals/{approval_id}/decide")
def decide_approval(approval_id: str, req: ApprovalDecisionRequest) -> dict[str, Any]:
    result = storage.decide_approval(approval_id, req.decision, req.reviewer)
    if result is None:
        raise HTTPException(status_code=404, detail="Approval not found")
    return result


@router.get("/events")
def list_events(limit: Annotated[int, Query(ge=1)] = 50) -> list[dict[str, Any]]:
    return storage.list_events(limit)


@router.get("/metrics")
def get_metrics() -> dict[str, Any]:
    return storage.get_metrics()


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/readyz")
def readyz() -> JSONResponse:
    ready = storage.check_health() and engine.policy_path.is_file()
    return JSONResponse(
        status_code=200 if ready else 503,
        content={"status": "ok" if ready else "not_ready"},
    )


app.include_router(router)
