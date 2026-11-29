import hashlib
import json
import logging
import os
import re
from collections import OrderedDict, deque
from collections.abc import Iterator
from pathlib import Path
from threading import Lock
from time import monotonic, perf_counter
from typing import Any

import yaml

from .models import PolicyVerdict, ToolCallRequest

POLICY_PATH = Path(__file__).resolve().parents[1] / "policies" / "enterprise_policy.yaml"
logger = logging.getLogger(__name__)


def argument_strings(value: Any, *, include_keys: bool = False) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            if include_keys:
                yield key
            yield from argument_strings(item, include_keys=include_keys)
    elif isinstance(value, list):
        for item in value:
            yield from argument_strings(item, include_keys=include_keys)


class PolicyEngine:
    def __init__(self, policy_path: Path | str | None = None) -> None:
        self.policy_path = Path(
            policy_path if policy_path is not None else os.getenv("POLICY_PATH", str(POLICY_PATH))
        )
        self._calls: OrderedDict[tuple[str, str, str], deque[float]] = OrderedDict()
        self._lock = Lock()

    def _record_call(self, req: ToolCallRequest, max_calls: int, window: float) -> bool:
        if max_calls < 1 or window <= 0:
            raise ValueError("Loop protection requires positive limits")
        canonical = json.dumps(
            req.arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
            allow_nan=False,
        )
        key = (req.session_id, req.tool_name, hashlib.sha256(canonical.encode()).hexdigest())
        with self._lock:
            now = monotonic()
            cutoff = now - window
            while self._calls and next(iter(self._calls.values()))[-1] <= cutoff:
                self._calls.popitem(last=False)
            timestamps = self._calls.pop(key, deque())
            while timestamps and timestamps[0] <= cutoff:
                timestamps.popleft()
            blocked = len(timestamps) >= max_calls
            timestamps.append(now)
            while len(timestamps) > max_calls:
                timestamps.popleft()
            self._calls[key] = timestamps
            return blocked

    def evaluate(self, req: ToolCallRequest) -> PolicyVerdict:
        started = perf_counter()
        try:
            policy = yaml.safe_load(self.policy_path.read_text(encoding="utf-8"))
            verdict = self._evaluate(req, policy)
        except Exception:
            logger.exception("Policy evaluation failed")
            fail_open = os.getenv("FAIL_MODE", "closed") == "open"
            verdict = PolicyVerdict(
                decision="ALLOW" if fail_open else "BLOCK",
                rule_triggered="fail_open_error" if fail_open else "fail_closed_error",
                risk_score=100,
                reason="Policy evaluation failed",
                latency_ms=0,
            )
        verdict.latency_ms = (perf_counter() - started) * 1000
        return verdict

    def _evaluate(self, req: ToolCallRequest, policy: dict[str, Any]) -> PolicyVerdict:
        residency = policy["data_residency"]
        loop = policy["loop_protection"]
        over_call_limit = self._record_call(req, loop["max_calls"], loop["window_seconds"])
        if (
            req.corridor == residency["corridor"]
            and req.destination_region != residency["allowed_region"]
            and any(
                term.casefold() in value.casefold()
                for value in argument_strings(req.arguments, include_keys=True)
                for term in residency["sensitive_terms"]
            )
        ):
            return self._verdict(residency, "Sensitive data is restricted to the allowed region")
        if over_call_limit:
            return self._verdict(loop, "Repeated tool call exceeded the window limit")

        blast = policy["blast_radius"]
        raw_rows = req.arguments.get("row_count", 0)
        row_count = (
            int(raw_rows) if isinstance(raw_rows, (int, float)) and not isinstance(raw_rows, bool)
            else 0
        )
        destructive = re.compile(blast["pattern"], re.IGNORECASE)
        if (
            any(destructive.search(value) for value in argument_strings(req.arguments))
            or row_count > blast["max_rows"]
        ):
            return self._verdict(blast, "Tool arguments indicate a large or destructive operation")

        tiers = policy["tool_tiers"]
        if req.action_type in tiers["high_risk_actions"]:
            return self._verdict(tiers, "High-risk action requires approval")
        scores = tiers["allow_scores"]
        return PolicyVerdict(
            decision="ALLOW",
            rule_triggered="allow",
            risk_score=scores.get(req.action_type, scores["default"]),
            reason="No policy rule blocked the call or required approval",
            latency_ms=0,
        )

    @staticmethod
    def _verdict(rule: dict[str, Any], reason: str) -> PolicyVerdict:
        return PolicyVerdict(
            decision=rule["decision"],
            rule_triggered=rule["rule"],
            risk_score=rule["risk_score"],
            reason=reason,
            latency_ms=0,
        )
