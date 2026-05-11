"""
Kafka producer for tool events and security violations.
- Tool events → agent.tool.events     (partitioned by session_id for ordering)
- Violations  → agent.security.violations
Events are signed with the agent's private key before publishing.
"""

import asyncio, json
from kafka import KafkaProducer
from .models    import ToolEvent, sanitize_args
from .identity  import AgentIdentityVerifier


class AgentEventProducer:

    EVENTS_TOPIC     = "agent.tool.events"
    VIOLATIONS_TOPIC = "agent.security.violations"

    def __init__(
        self,
        bootstrap_servers: list[str],
        ssl_config:        dict,
        identity:          AgentIdentityVerifier,
    ):
        self.identity  = identity
        self._producer = KafkaProducer(
            bootstrap_servers=bootstrap_servers,
            value_serializer=lambda v: json.dumps(v).encode(),
            key_serializer=lambda k: k.encode(),
            security_protocol="SASL_SSL",
            sasl_mechanism="SCRAM-SHA-512",
            **ssl_config,
            acks="all",                              # wait for all replicas
            enable_idempotence=True,
            max_in_flight_requests_per_connection=1,
            retries=5,
        )

    # ── Public ────────────────────────────────────────────────────────────────

    async def publish_tool_event(self, event: ToolEvent) -> None:
        payload = {
            "event_id"   : event.request_id,
            "agent_id"   : event.agent_id,
            "session_id" : event.session_id,
            "tool_name"  : event.tool_name,
            "args"       : sanitize_args(event.args),
            "source"     : event.source,
            "timestamp"  : event.timestamp,
        }
        payload["sig"] = self.identity.sign_event(payload, event.agent_id)

        await asyncio.to_thread(
            self._producer.send,
            self.EVENTS_TOPIC,
            key=event.session_id,   # partition by session → preserves event ordering
            value=payload,
        )

    async def publish_violation(self, payload: dict) -> None:
        # Sign violation events too — prevents fabrication
        sig_payload = {k: v for k, v in payload.items() if k != "sig"}
        payload["sig"] = self.identity.sign_event(sig_payload, payload.get("agent_id", "unknown"))

        await asyncio.to_thread(
            self._producer.send,
            self.VIOLATIONS_TOPIC,
            key=payload.get("session_id", "unknown"),
            value=payload,
        )
        # Flush violations immediately — do not buffer security events
        await asyncio.to_thread(self._producer.flush)

    async def close(self) -> None:
        await asyncio.to_thread(self._producer.close)
