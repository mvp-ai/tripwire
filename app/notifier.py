import logging
import os

import httpx

from .models import PolicyVerdict, ToolCallRequest

logger = logging.getLogger(__name__)


async def send_alert(verdict: PolicyVerdict, req: ToolCallRequest) -> None:
    webhook = os.getenv("SLACK_WEBHOOK_URL")
    if not webhook or verdict.decision not in {"BLOCK", "REQUIRE_APPROVAL"}:
        return

    message = (
        f"Tripwire {verdict.decision} | session={req.session_id} | tool={req.tool_name} "
        f"| rule={verdict.rule_triggered} | risk={verdict.risk_score}"
    )
    if verdict.approval_id:
        message += f" | approval={verdict.approval_id}"

    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            response = await client.post(webhook, json={"text": message})
            response.raise_for_status()
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        logger.warning("Slack alert failed (%s)", type(exc).__name__)
