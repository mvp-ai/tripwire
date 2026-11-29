import os
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager, nullcontext
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from .models import PolicyVerdict, ToolCallRequest

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY, ts TEXT, session_id TEXT, agent_id TEXT, role TEXT,
    corridor TEXT, destination_region TEXT, tool_name TEXT, action_type TEXT,
    decision TEXT, rule_triggered TEXT, risk_score INTEGER, reason TEXT,
    latency_ms REAL, approval_id TEXT
);
CREATE TABLE IF NOT EXISTS pending_approvals (
    approval_id TEXT PRIMARY KEY, created_at TEXT, status TEXT, reviewer TEXT,
    decided_at TEXT, payload_json TEXT, reason TEXT
);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Storage:
    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = Path(
            db_path if db_path is not None else os.getenv("DB_PATH", "data/tripwire_audit.db")
        )

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.db_path, timeout=30)) as conn:
            conn.row_factory = sqlite3.Row
            mode = conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            if mode.lower() != "wal":
                raise sqlite3.OperationalError("Could not enable SQLite WAL")
            conn.executescript(_SCHEMA)
            with conn:
                yield conn

    def log_audit(
        self, req: ToolCallRequest, verdict: PolicyVerdict, *,
        connection: sqlite3.Connection | None = None,
    ) -> str:
        event_id = str(uuid4())
        with self.transaction() if connection is None else nullcontext(connection) as conn:
            conn.execute(
                """INSERT INTO audit_logs (
                    id, ts, session_id, agent_id, role, corridor, destination_region,
                    tool_name, action_type, decision, rule_triggered, risk_score,
                    reason, latency_ms, approval_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    event_id, _now(), req.session_id, req.agent_id, req.role, req.corridor,
                    req.destination_region, req.tool_name, req.action_type, verdict.decision,
                    verdict.rule_triggered, verdict.risk_score, verdict.reason,
                    verdict.latency_ms, verdict.approval_id,
                ),
            )
        return event_id

    def create_approval(
        self, req: ToolCallRequest, reason: str, *, connection: sqlite3.Connection | None = None,
    ) -> str:
        approval_id = str(uuid4())
        with self.transaction() if connection is None else nullcontext(connection) as conn:
            conn.execute(
                """INSERT INTO pending_approvals (
                    approval_id, created_at, status, payload_json, reason
                ) VALUES (?, ?, 'PENDING', ?, ?)""",
                (approval_id, _now(), req.model_dump_json(), reason),
            )
        return approval_id

    def decide_approval(
        self, approval_id: str, decision: Literal["APPROVE", "REJECT"], reviewer: str,
    ) -> dict[str, Any] | None:
        status = {"APPROVE": "APPROVED", "REJECT": "REJECTED"}[decision]
        with self.transaction() as conn:
            conn.execute(
                """UPDATE pending_approvals SET status = ?, reviewer = ?, decided_at = ?
                WHERE approval_id = ? AND status = 'PENDING'""",
                (status, reviewer, _now(), approval_id),
            )
            row = conn.execute(
                """SELECT approval_id, created_at, status, reviewer, decided_at, reason
                FROM pending_approvals WHERE approval_id = ?""",
                (approval_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_events(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY ts DESC, rowid DESC LIMIT ?", (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_pending_approvals(self) -> list[dict[str, Any]]:
        with self.transaction() as conn:
            rows = conn.execute(
                """SELECT * FROM pending_approvals WHERE status = 'PENDING'
                ORDER BY created_at DESC, rowid DESC""",
            ).fetchall()
        return [dict(row) for row in rows]

    def get_metrics(self) -> dict[str, Any]:
        with self.transaction() as conn:
            row = conn.execute(
                """SELECT COUNT(*) AS total,
                    COUNT(CASE WHEN decision = 'ALLOW' THEN 1 END) AS allowed,
                    COUNT(CASE WHEN decision = 'BLOCK' THEN 1 END) AS blocked,
                    COUNT(CASE WHEN decision = 'REQUIRE_APPROVAL' THEN 1 END) AS require_approval,
                    COALESCE(AVG(latency_ms), 0.0) AS avg_latency_ms,
                    (SELECT COUNT(*) FROM pending_approvals WHERE status = 'PENDING')
                        AS pending_approvals
                FROM audit_logs"""
            ).fetchone()
        return dict(row)

    def check_health(self) -> bool:
        try:
            with self.transaction() as conn:
                conn.execute("SELECT 1 FROM audit_logs LIMIT 1")
                conn.execute("SELECT 1 FROM pending_approvals LIMIT 1")
            return True
        except (OSError, sqlite3.Error):
            return False
