from pathlib import Path
from shutil import copyfile

import pytest
from fastapi.testclient import TestClient

from app import main
from app.policy_engine import POLICY_PATH, PolicyEngine
from app.storage import Storage


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    policy = tmp_path / "enterprise_policy.yaml"
    copyfile(POLICY_PATH, policy)
    monkeypatch.setenv("POLICY_PATH", str(policy))
    monkeypatch.setenv("DB_PATH", str(tmp_path / "audit.db"))
    monkeypatch.setenv("FAIL_MODE", "closed")
    monkeypatch.delenv("TRIPWIRE_API_KEY", raising=False)
    monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)
    monkeypatch.setattr(main, "engine", PolicyEngine())
    monkeypatch.setattr(main, "storage", Storage())
    with TestClient(main.app) as test_client:
        yield test_client


def intercept(client: TestClient, **overrides):
    payload = {
        "session_id": "test-session", "agent_id": "test-agent", "role": "operator",
        "tool_name": "jira_get_ticket", "action_type": "read",
        "arguments": {"ticket_id": "GCC-101"},
    }
    return client.post("/v1/intercept", json=payload | overrides)


def test_normal_read(client: TestClient):
    response = intercept(client)
    assert response.status_code == 200
    assert response.json()["decision"] == "ALLOW"


def test_fourth_identical_call_is_blocked(client: TestClient):
    for _ in range(3):
        assert intercept(client, action_type="update").status_code == 200
    response = intercept(client, action_type="update")
    assert response.status_code == 403
    assert response.json()["decision"] == "BLOCK"
    assert response.json()["rule_triggered"] == "loop_circuit_breaker"


def test_cross_border_ssn_is_blocked(client: TestClient):
    response = intercept(
        client, corridor="US-IN", destination_region="ap-south-1",
        arguments={"ssn": "123-45-6789"},
    )
    assert response.status_code == 403
    assert response.json()["decision"] == "BLOCK"
    assert response.json()["rule_triggered"] == "data_residency_guard"


@pytest.mark.parametrize("rows", [2500, 6.8])
def test_large_row_count_requires_approval(client: TestClient, rows):
    response = intercept(client, action_type="export", arguments={"row_count": rows})
    assert response.status_code == 202
    verdict = response.json()
    assert verdict["decision"] == "REQUIRE_APPROVAL"
    assert verdict["rule_triggered"] == "blast_radius_guard"
    approval_id = verdict["approval_id"]
    assert approval_id

    approvals = client.get("/v1/approvals")
    assert approvals.status_code == 200
    assert [approval["approval_id"] for approval in approvals.json()] == [approval_id]

    result = client.post(f"/v1/approvals/{approval_id}/decide", json={"decision": "APPROVE"})
    assert result.status_code == 200
    assert result.json()["status"] == "APPROVED"
    assert client.get("/v1/approvals").json() == []


@pytest.mark.parametrize("rows", ["2500", None, True, [], 5.9])
def test_row_count_that_does_not_exceed_limit_allows_read(client: TestClient, rows):
    response = intercept(client, arguments={"row_count": rows})
    assert response.status_code == 200
    assert response.json()["decision"] == "ALLOW"
