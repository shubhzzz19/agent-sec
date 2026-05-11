"""
AgentSecurityMiddleware — the single chokepoint for every tool call.

Pre-execution  (blocks the call):
  1. Quarantine check
  2. OPA policy decision (fail-closed)
  3. Threat intel on web_fetch URLs (fail-closed on known-bad)
  4. Sliding-window rate limit via Redis (fail-closed for high-risk tools)

Post-execution (runs after call returns):
  5. Tool output DLP + injection scan → sanitize before LLM sees it
  6. LTL temporal monitor → session-level sequence properties
  7. Behavioral anomaly detector → z-score + sequence patterns

Async side-effects (non-blocking):
  8. Publish tool event to Kafka
  9. Write violation to tamper-evident audit chain
  10. Publish violation to Kafka violations topic

Wire via @instrument_tool decorator or call .execute_tool() directly.
"""

import asyncio, functools, time
from typing import Callable, Any

import redis.asyncio as aioredis

from .models       import ToolEvent, SecurityPolicyViolation, sanitize_args
from .monitor      import TemporalMonitor
from .scanner      import ToolOutputScanner
from .anomaly      import AnomalyDetector, SessionBaseline
from .opa_client   import OPAClient
from .threat_intel import ThreatIntelClient
from .producer     import AgentEventProducer
from .audit_chain  import AuditChain
from .identity     import AgentIdentityVerifier
import asyncio, functools, time, logging


# ── Decorator ────────────────────────────────────────────────────────────────

def instrument_tool(middleware: "AgentSecurityMiddleware"):
    """Wrap any async tool function with security enforcement."""
    def decorator(fn: Callable):
        @functools.wraps(fn)
        async def wrapper(*args, **kwargs):
            return await middleware.execute_tool(
                tool_fn=fn,
                tool_name=fn.__name__,
                args=kwargs,
                args_positional=args,
            )
        return wrapper
    return decorator


# ── Middleware ────────────────────────────────────────────────────────────────

# High-risk tools that must block (not degrade gracefully) on Redis failure
_HIGH_RISK_TOOLS = {"shell_exec", "bash", "run_command", "web_fetch", "send_email"}

# Per-tool rate limits: max calls per 60-second sliding window
_RATE_LIMITS: dict[str, int] = {
    "web_fetch"  : 10,
    "shell_exec" : 3,
    "bash"       : 3,
    "run_command": 3,
    "send_email" : 5,
    "write_file" : 20,
    "read_file"  : 50,
    "*"          : 200,  # session-level catch-all
}

def _mitre(tool: str, vtype: str) -> dict:
    """Map violation type + tool to closest MITRE ATT&CK tactic/technique."""
    if "web_fetch" in tool or "send_" in tool:
        return {"tactic": "TA0010", "technique": "T1041", "name": "Exfiltration Over C2 Channel"}
    if tool in {"shell_exec", "bash", "run_command"}:
        return {"tactic": "TA0002", "technique": "T1059", "name": "Command and Scripting Interpreter"}
    if vtype == "MEMORY_TAMPER":
        return {"tactic": "TA0003", "technique": "T1565", "name": "Data Manipulation"}
    return {"tactic": "TA0040", "technique": "T1190", "name": "Exploit Public-Facing Application"}


class AgentSecurityMiddleware:

    def __init__(
        self,
        session_id:    str,
        agent_id:      str,
        monitor:       TemporalMonitor,
        scanner:       ToolOutputScanner,
        anomaly:       AnomalyDetector,
        opa:           OPAClient,
        redis:         aioredis.Redis,
        producer:      AgentEventProducer,
        audit:         AuditChain,
        threat_intel:  ThreatIntelClient | None = None,  # optional — omit if no VT key
        identity:      AgentIdentityVerifier | None = None,
    ):
        self.session_id   = session_id
        self.agent_id     = agent_id
        self.monitor      = monitor
        self.scanner      = scanner
        self.anomaly      = anomaly
        self.opa          = opa
        self.redis        = redis
        self.producer     = producer
        self.audit        = audit
        self.threat_intel = threat_intel
        self.identity     = identity

        self._session_baseline = SessionBaseline()
        self._recent_events:  list[dict] = []
        self._tool_call_count: int        = 0
        self._quarantined:     bool       = False

    # ── Public ────────────────────────────────────────────────────────────────

    async def execute_tool(
        self,
        tool_fn:         Callable,
        tool_name:       str,
        args:            dict,
        args_positional: tuple = (),
    ) -> Any:

        # ── Gate 0: Quarantine ────────────────────────────────────────────────
        if self._quarantined:
            raise SecurityPolicyViolation(["Session quarantined — all tool calls blocked"], "QUARANTINE")

        event = ToolEvent(
            tool_name  = tool_name,
            args       = dict(args),
            agent_id   = self.agent_id,
            session_id = self.session_id,
            source     = args.pop("_source", "agent"),
            mcp_url    = args.pop("_mcp_url", None),
        )

        # ── Gate 1: OPA pre-execution ─────────────────────────────────────────
        window_stats = await self._get_window_stats()
        opa_decision = await self.opa.check(event, {
            "recent_events": self._recent_events[-10:],
            "window_stats" : window_stats,
        })
        if not opa_decision.allow:
            await self._violation(event, opa_decision.deny_reasons, "OPA_DENY")
            raise SecurityPolicyViolation(opa_decision.deny_reasons, "OPA_DENY")

        # ── Gate 2: Threat intel (web_fetch only) ─────────────────────────────
        if self.threat_intel and tool_name == "web_fetch":
            url = args.get("url", args.get("href", ""))

            if not url:
                # URL likely passed positionally instead of keyword arg
                logging.warning(
                    "web_fetch called without 'url' keyword arg — "
                    "threat intel check skipped. "
                    "Ensure web_fetch tools use keyword arguments."
                )
            else:
                ti = await self.threat_intel.check_url(url)

                if ti["blocked"]:
                    reasons = [
                        f"Threat intel block: {ti['reason']} "
                        f"(domain={ti['domain']})"
                    ]
                    await self._violation(event, reasons, "THREAT_INTEL")
                    raise SecurityPolicyViolation(reasons, "THREAT_INTEL")

        # ── Gate 3: Rate limit ────────────────────────────────────────────────
        if not await self._rate_limit(tool_name):
            reasons = [f"Rate limit exceeded for '{tool_name}'"]
            await self._violation(event, reasons, "RATE_LIMIT")
            raise SecurityPolicyViolation(reasons, "RATE_LIMIT")

        # ── Execute the actual tool ───────────────────────────────────────────
        result = await tool_fn(*args_positional, **args)
        self._tool_call_count += 1

        # ── Gate 4: Tool output scan (DLP + IPI) ─────────────────────────────
        scan = self.scanner.scan(tool_name, result)
        if scan.findings:
            asyncio.create_task(self._violation(event, [
                f"{f['type']}: {f['pattern']} in output of '{tool_name}'"
                for f in scan.findings
            ], "OUTPUT_FINDING"))
        # Always return sanitized output — never raw if findings exist
        safe_result = scan.sanitized_output if scan.findings else result

        # ── Gate 5: Temporal monitor (post-exec sequence check) ───────────────
        temporal_violations = self.monitor.update(event)
        for v in temporal_violations:
            await self._violation(event, [v["reason"]], "TEMPORAL_VIOLATION")
        if any(v["severity"] == "CRITICAL" for v in temporal_violations):
            self._quarantined = True
            raise SecurityPolicyViolation(
                [v["reason"] for v in temporal_violations if v["severity"] == "CRITICAL"],
                "TEMPORAL_VIOLATION",
            )

        # ── Gate 6: Anomaly detector (behavioral scoring) ─────────────────────
        anomaly_result = self.anomaly.score(self._session_baseline, tool_name)
        if anomaly_result["is_anomalous"]:
            asyncio.create_task(self._violation(event, [
                f"Anomaly score {anomaly_result['aggregate_score']}: "
                + "; ".join(a["type"] for a in anomaly_result["anomalies"])
            ], "ANOMALY"))

        # ── Async side-effects (non-blocking) ────────────────────────────────
        self._recent_events.append({
            "tool_name": tool_name,
            "args"     : sanitize_args(args),
            "timestamp": event.timestamp,
        })
        asyncio.create_task(self.producer.publish_tool_event(event))
        return safe_result

    # ── Internal ──────────────────────────────────────────────────────────────

    async def _rate_limit(self, tool_name: str) -> bool:
        limit = _RATE_LIMITS.get(tool_name, _RATE_LIMITS["*"])
        key   = f"rl:{self.agent_id}:{tool_name}"
        now   = time.time()
        try:
            pipe = self.redis.pipeline()
            await pipe.zremrangebyscore(key, 0, now - 60)
            await pipe.zcard(key)
            await pipe.zadd(key, {str(now): now})
            await pipe.expire(key, 61)
            _, count, *_ = await pipe.execute()
            return count < limit

        except (aioredis.ConnectionError, aioredis.TimeoutError):
            # Redis is down — fail CLOSED for high-risk tools, open for low-risk
            if tool_name in _HIGH_RISK_TOOLS:
                return False
            return True

    async def _get_window_stats(self) -> dict:
        stats: dict[str, int] = {}
        now = time.time()
        for tool in ["web_fetch", "shell_exec", "send_email", "read_file"]:
            try:
                key = f"rl:{self.agent_id}:{tool}"
                await self.redis.zremrangebyscore(key, 0, now - 60)
                stats[f"{tool}_60s"] = await self.redis.zcard(key)
            except Exception:
                stats[f"{tool}_60s"] = 0
        return stats

    async def _violation(self, event: ToolEvent, reasons: list[str], vtype: str):
        payload = {
            "event_type"     : "agent_security_violation",
            "violation_type" : vtype,
            "agent_id"       : self.agent_id,
            "session_id"     : self.session_id,
            "tool_name"      : event.tool_name,
            "args"           : sanitize_args(event.args),
            "reasons"        : reasons,
            "timestamp"      : event.timestamp,
            "trace_depth"    : self._tool_call_count,
            "trace_tail"     : self.monitor.dump_trace()[-10:],
            "mitre"          : _mitre(event.tool_name, vtype),
        }
        # Both publish and audit run concurrently
        await asyncio.gather(
            self.producer.publish_violation(payload),
            self.audit.append(payload),
            return_exceptions=True,   # don't let audit/publish failure kill enforcement
        )
