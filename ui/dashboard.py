from __future__ import annotations

import asyncio
import os
import sqlite3
from collections import Counter
from datetime import datetime, timedelta, timezone
from random import Random
from typing import Any, Literal
from uuid import uuid4

import httpx
import streamlit as st
from fastapi import BackgroundTasks, HTTPException, Response

from app import main as tripwire
from app.models import ApprovalDecisionRequest, PolicyVerdict, ToolCallRequest
from app.storage import Storage

API_BASE_URL = os.getenv("API_BASE_URL", "http://127.0.0.1:8000")
API_KEY = os.getenv("TRIPWIRE_API_KEY")
HEADERS = {"X-API-Key": API_KEY} if API_KEY else {}
CORRIDORS = ("US-IN", "EU-IN", "GLOBAL")
VERDICTS = ("ALLOW", "BLOCK", "REQUIRE_APPROVAL")
BOARD_STYLE = """
<style>
[data-testid="stAppViewContainer"] { background: #f0f5f8; color: #102c45; }
[data-testid="stHeader"] { background: #102c45; }
[data-testid="stSidebar"] { background: #e1edf0; }
[data-testid="stAppViewContainer"] h1,
[data-testid="stAppViewContainer"] h2,
[data-testid="stAppViewContainer"] h3 { color: #102c45; letter-spacing: -0.025em; }
[data-testid="stMetric"] {
    min-height: 108px; padding: 16px; background: #fff; color: #102c45;
    border: 1px solid #d5e3e8; border-top: 4px solid #087e83;
    border-radius: 10px;
}
[data-testid="stMetricLabel"], [data-testid="stMetricValue"] { color: #102c45; }
</style>
"""
SIMULATIONS = {
    "Normal Read": (
        {"session_id": "sess-read-demo", "tool_name": "jira_get_ticket",
         "action_type": "read", "arguments": {"ticket_id": "GCC-101"}},
        1,
    ),
    "Runaway Loop": (
        {"session_id": "sess-loop-demo", "tool_name": "jira_update_status",
         "action_type": "update", "arguments": {"ticket_id": "GCC-102", "status": "DONE"}},
        4,
    ),
    "Cross-Border PII Leak": (
        {"session_id": "sess-pii-demo", "corridor": "US-IN", "destination_region": "ap-south-1",
         "tool_name": "hr_lookup", "action_type": "read",
         "arguments": {"employee_id": "E-42", "ssn": "123-45-6789"}},
        1,
    ),
    "Bulk HR Export HITL": (
        {"session_id": "sess-export-demo", "tool_name": "export_hr_records",
         "action_type": "export", "arguments": {"row_count": 2500, "department": "Ops"}},
        1,
    ),
}


def seed_gcc_events(storage: Storage, *, reset: bool = False) -> dict[str, int]:
    """Write a synthetic, internally linked incident history to the dashboard's database."""
    rng = Random()
    batch = uuid4().hex[:12]
    now = datetime.now(timezone.utc)
    outcomes = ["ALLOW"] * 115 + ["BLOCK"] * 26 + ["REQUIRE_APPROVAL"] * 19
    rng.shuffle(outcomes)
    ages = sorted(rng.sample(range(120, 86400), len(outcomes)), reverse=True)
    counts = dict(Counter(outcomes))
    counts["PENDING"] = 0
    approval_dates = [age for age, outcome in zip(ages, outcomes) if outcome == "REQUIRE_APPROVAL"]
    pending_ages = set(approval_dates[-5:])
    allowed_tools = (
        ("jira_get_ticket", "read", "it_pm_bot"),
        ("jira_update_status", "update", "it_pm_bot"),
        ("hr_lookup", "read", "hr_analyst"),
        ("run_sql_query", "read", "finops_bot"),
        ("run_sql_query", "read", "sre_agent"),
        ("update_payroll_batch", "update", "payroll_ops"),
    )
    approval_work = (
        ("export_hr_records", "export", "hr_analyst", "HR Operations"),
        ("update_payroll_batch", "update", "payroll_ops", "Payroll"),
        ("run_sql_query", "export", "finops_bot", "Finance Operations"),
    )
    blocks = 0
    approvals = 0
    with storage.transaction() as conn:
        if reset:
            conn.execute("DELETE FROM audit_logs")
            conn.execute("DELETE FROM pending_approvals")
        for index, (age, outcome) in enumerate(zip(ages, outcomes), 1):
            timestamp = now - timedelta(seconds=age)
            corridor = rng.choices(CORRIDORS, weights=(5, 3, 4))[0]
            region = {"US-IN": "us-east", "EU-IN": "eu-west-1", "GLOBAL": "ap-south-1"}[corridor]
            tool, action, role = rng.choice(allowed_tools)
            args: dict[str, Any] = {"work_item": f"GCC-{1000 + index}"}
            rule = "allow"
            score = 10 if action == "read" else 35
            reason = "Routine GCC operation passed policy checks"
            if outcome == "BLOCK":
                blocks += 1
                if blocks % 2:
                    corridor, region = "US-IN", "ap-south-1"
                    tool, action, role = "hr_lookup", "read", "hr_analyst"
                    args = {"employee_id": f"DEMO-{index:04}", "fields": ["ssn", "salary"]}
                    rule, score = "data_residency_guard", 98
                    reason = "US payroll identifiers are restricted to us-east"
                else:
                    tool, action, role = "jira_update_status", "update", "sre_agent"
                    args = {"ticket_id": f"GCC-{1000 + index}", "status": "IN_PROGRESS"}
                    rule, score = "loop_circuit_breaker", 92
                    reason = "Repeated incident updates exceeded the 60-second call limit"
            elif outcome == "REQUIRE_APPROVAL":
                tool, action, role, department = approval_work[approvals % len(approval_work)]
                tier_gate = action == "export" and approvals % 4 == 0
                args = {"row_count": rng.randint(1, 5) if tier_gate else rng.randint(80, 2500),
                        "department": department}
                rule, score = ("high_risk_action_gate", 75) if tier_gate else ("blast_radius_guard", 85)
                reason = f"{department} {action} requires a reviewer"
                approvals += 1
            request = ToolCallRequest(
                session_id=f"gcc-demo-{batch}-{index // 4:03}", agent_id=f"gcc-{role}-01",
                role=role, corridor=corridor, destination_region=region, tool_name=tool,
                action_type=action, arguments=args,
            )
            verdict = PolicyVerdict(
                decision=outcome, rule_triggered=rule, risk_score=score, reason=reason,
                latency_ms=round(rng.triangular(1.8, 14.5, 4.5), 2),
            )
            if outcome == "REQUIRE_APPROVAL":
                approval_id = storage.create_approval(request, reason, connection=conn)
                verdict.approval_id = approval_id
                if age in pending_ages:
                    counts["PENDING"] += 1
                    status, reviewer, decided_at = "PENDING", None, None
                else:
                    status = rng.choices(("APPROVED", "REJECTED"), weights=(4, 1))[0]
                    reviewer = rng.choice(("gcc_ops_lead", "gcc_risk_review"))
                    decided_at = (timestamp + timedelta(seconds=rng.randint(60, min(age, 1800)))).isoformat()
                conn.execute(
                    """UPDATE pending_approvals SET created_at = ?, status = ?, reviewer = ?, decided_at = ?
                    WHERE approval_id = ?""",
                    (timestamp.isoformat(), status, reviewer, decided_at, approval_id),
                )
            event_id = storage.log_audit(request, verdict, connection=conn)
            conn.execute("UPDATE audit_logs SET ts = ? WHERE id = ?", (timestamp.isoformat(), event_id))
    return counts


async def run_background(tasks: BackgroundTasks) -> None:
    await tasks()


def get_json(client: httpx.Client, path: str) -> Any:
    response = client.get(path)
    response.raise_for_status()
    return response.json()


def simulate(client: httpx.Client | None, payload: dict[str, Any]) -> tuple[int, Any]:
    request = ToolCallRequest(agent_id="tripwire-demo", role="operator", **payload)
    if client is not None:
        result = client.post("/v1/intercept", json=request.model_dump(mode="json"))
        return result.status_code, result.json()

    response = Response()
    tasks = BackgroundTasks()
    verdict = tripwire.intercept(request, response, tasks)
    asyncio.run(run_background(tasks))
    return response.status_code, verdict.model_dump(mode="json")


def decide(
    client: httpx.Client | None, approval_id: str, action: Literal["APPROVE", "REJECT"],
) -> None:
    request = ApprovalDecisionRequest(decision=action)
    if client is None:
        tripwire.decide_approval(approval_id, request)
    else:
        response = client.post(
            f"/v1/approvals/{approval_id}/decide", json=request.model_dump(mode="json"),
        )
        response.raise_for_status()


def render(client: httpx.Client | None, metrics: dict[str, Any]) -> None:
    cards = st.columns(4)
    cards[0].metric("Total Intercepted", metrics["total"])
    cards[1].metric("Blocked (Trips)", metrics["blocked"])
    cards[2].metric("Pending HITL", metrics["pending_approvals"])
    cards[3].metric("Avg Latency (ms)", f'{metrics["avg_latency_ms"]:.2f}')

    events = (
        get_json(client, "/v1/events?limit=1000")
        if client is not None else tripwire.storage.list_events(1000)
    )
    rules = sorted({event["rule_triggered"] for event in events})
    filters = st.columns(3)
    corridor = filters[0].selectbox("Corridor", ("All", *CORRIDORS))
    verdict = filters[1].selectbox("Verdict", ("All", *VERDICTS))
    rule = filters[2].selectbox("Rule triggered", ("All", *rules))
    filtered = [
        event for event in events
        if (corridor == "All" or event["corridor"] == corridor)
        and (verdict == "All" or event["decision"] == verdict)
        and (rule == "All" or event["rule_triggered"] == rule)
    ]

    st.subheader("Verdicts by corridor")
    if filtered:
        breakdown = Counter((event["corridor"], event["decision"]) for event in filtered)
        st.bar_chart(
            [{"Corridor": c, "Verdict": v, "Events": count}
             for (c, v), count in breakdown.items()],
            x="Corridor", y="Events", color="Verdict", horizontal=True,
            sort=False, stack=True,
        )
    else:
        st.info("No audit events match the selected filters.")

    st.subheader("Simulator")
    for column, (label, (payload, count)) in zip(st.columns(4), SIMULATIONS.items()):
        if column.button(label):
            st.session_state["simulation"] = []
            for _ in range(count):
                st.session_state["simulation"].append(simulate(client, payload))
            st.rerun()

    for number, (status, verdict) in enumerate(st.session_state.get("simulation", []), 1):
        st.write(f"Call {number} · HTTP {status}")
        st.json(verdict)

    st.subheader("Pending HITL Approvals")
    pending = (
        get_json(client, "/v1/approvals") if client is not None
        else tripwire.list_pending_approvals()
    )
    if not pending:
        st.info("No approvals are waiting for a decision.")
    for approval in pending:
        approval_id = approval["approval_id"]
        details, approve, reject = st.columns([4, 1, 1])
        details.text(f'{approval_id}\n{approval["reason"]}')
        if approve.button("Approve", key=f"approve-{approval_id}"):
            decide(client, approval_id, "APPROVE")
            st.rerun()
        if reject.button("Reject", key=f"reject-{approval_id}"):
            decide(client, approval_id, "REJECT")
            st.rerun()

    st.subheader("Recent Audit Logs")
    if filtered:
        st.dataframe(filtered[:50], hide_index=True)


def dashboard() -> None:
    st.set_page_config(page_title="Tripwire", layout="wide")
    st.markdown(BOARD_STYLE, unsafe_allow_html=True)
    st.title("Tripwire Runtime Governance")
    try:
        if st.sidebar.button("Seed 160 GCC Events"):
            counts = seed_gcc_events(tripwire.storage)
            st.session_state["seed_notice"] = (
                f'Added 160 audit events and {counts["PENDING"]} pending approvals.'
            )
            st.rerun()
        if notice := st.session_state.pop("seed_notice", None):
            st.sidebar.success(notice)
        st.sidebar.caption("Seeds the local audit database. API mode uses it when both services share that database.")
        with httpx.Client(base_url=API_BASE_URL, headers=HEADERS, timeout=3.0) as client:
            try:
                metrics = get_json(client, "/v1/metrics")
            except (httpx.ConnectError, httpx.ConnectTimeout):
                st.info("API unavailable. Using this dashboard's local Tripwire storage.")
                render(None, tripwire.storage.get_metrics())
            else:
                render(client, metrics)
    except httpx.HTTPStatusError as exc:
        st.error(f"Tripwire API returned HTTP {exc.response.status_code}.")
    except httpx.RequestError:
        st.error("The Tripwire API request failed.")
    except HTTPException as exc:
        st.error(f"Tripwire returned HTTP {exc.status_code}.")
    except (OSError, ValueError, sqlite3.Error):
        st.error("Tripwire could not read the configured data or API response.")

    with st.expander("Enterprise Policy"):
        try:
            st.code(tripwire.engine.policy_path.read_text(encoding="utf-8"), language="yaml")
        except OSError:
            st.warning("The enterprise policy file is unavailable.")
    st.caption("Tripwire Runtime Governance | maverick_techie © 2026")


if __name__ == "__main__":
    dashboard()
