"""
LLM Agent Runtime Security Monitoring
Production-grade package.

Quick start:
    from agent_security import create_secured_agent

    read_file, web_fetch, shell_exec = await create_secured_agent(
        session_id="sess-abc123",
        agent_id="agent-prod-1",
        raw_tools=[raw_read_file, raw_web_fetch, raw_shell_exec],
        config=SecurityConfig(...),
    )
"""

from .models      import ToolEvent, ScanResult, SecurityPolicyViolation, sanitize_args
from .properties  import (
    NeverAfter, RequiresBefore, MaxOccurrences,
    NeverCombined, MaxSessionTools, NeverSequence,
    PRODUCTION_PROPERTIES,
)
from .monitor     import TemporalMonitor
from .scanner     import ToolOutputScanner
from .anomaly     import AnomalyDetector, SessionBaseline
from .opa_client  import OPAClient
from .threat_intel import ThreatIntelClient
from .memory_guard import AgentMemoryGuard
from .identity    import AgentIdentityVerifier
from .audit_chain import AuditChain
from .producer    import AgentEventProducer
from .middleware  import AgentSecurityMiddleware, instrument_tool

import asyncio
import redis.asyncio as aioredis
from dataclasses import dataclass
from typing import Callable


@dataclass
class SecurityConfig:
    redis_url:          str
    kafka_brokers:      list[str]
    kafka_ssl_config:   dict
    opa_url:            str            = "http://localhost:8181"
    vt_api_key:         str            = ""
    blocklist_path:     str            = "/etc/agent-security/blocklist.txt"
    ca_cert_path:       str            = "/etc/agent-security/ca.crt"
    agent_cert_dir:     str            = "/etc/agent-security/certs"
    signing_key:        bytes          = b""    # 32-byte secret for memory guard HMAC
    s3_audit_bucket:    str            = ""
    s3_audit_prefix:    str            = "agents/audit"
    properties:         list           = None   # defaults to PRODUCTION_PROPERTIES


async def create_secured_agent(
    session_id: str,
    agent_id:   str,
    raw_tools:  list[Callable],
    config:     SecurityConfig,
    s3_client=None,
) -> tuple[list[Callable], AgentMemoryGuard]:
    """
    Factory. Returns (secured_tool_list, memory_guard).
    Secured tools are drop-in replacements — same signature as raw tools.
    """
    redis    = await aioredis.from_url(config.redis_url)
    identity = AgentIdentityVerifier(config.ca_cert_path, config.agent_cert_dir)
    producer = AgentEventProducer(config.kafka_brokers, config.kafka_ssl_config, identity)
    scanner  = ToolOutputScanner()
    anomaly  = AnomalyDetector()
    monitor  = TemporalMonitor(config.properties or PRODUCTION_PROPERTIES, session_id)
    opa      = OPAClient(config.opa_url)

    threat_intel = (
        ThreatIntelClient(config.vt_api_key, config.blocklist_path)
        if config.vt_api_key else None
    )

    audit = AuditChain(s3_client, config.s3_audit_bucket, config.s3_audit_prefix) \
            if s3_client and config.s3_audit_bucket else _NoOpAudit()

    middleware = AgentSecurityMiddleware(
        session_id   = session_id,
        agent_id     = agent_id,
        monitor      = monitor,
        scanner      = scanner,
        anomaly      = anomaly,
        opa          = opa,
        redis        = redis,
        producer     = producer,
        audit        = audit,
        threat_intel = threat_intel,
        identity     = identity,
    )

    memory_guard = AgentMemoryGuard(redis, scanner, config.signing_key) \
                   if config.signing_key else None

    secured_tools = [instrument_tool(middleware)(fn) for fn in raw_tools]
    return secured_tools, memory_guard


class _NoOpAudit:
    """Stub audit chain when S3 is not configured (dev/test only)."""
    async def append(self, event: dict):
        pass
