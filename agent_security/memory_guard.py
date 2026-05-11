"""
Wraps agent persistent memory (Redis or vector DB).
Responsibilities:
  - Sign every write  → detect tampering on read (HMAC-SHA256).
  - Scan before write → don't persist injection payloads.
  - Scan on read      → memory written legitimately can be poisoned after.
Guards against cross-session memory poisoning (VeriGrey attack surface).
"""

import hashlib, hmac, json, time
from .models  import SecurityPolicyViolation
from .scanner import ToolOutputScanner


class AgentMemoryGuard:

    def __init__(
        self,
        redis,
        scanner:     ToolOutputScanner,
        signing_key: bytes,               # 32-byte secret, rotate via K8s secret
    ):
        self.redis       = redis
        self.scanner     = scanner
        self.signing_key = signing_key

    # ── Public ────────────────────────────────────────────────────────────────

    async def write(
        self,
        agent_id:   str,
        key:        str,
        value:      str,
        session_id: str,
    ) -> None:
        # Scan content before persisting
        scan = self.scanner.scan("memory_write", value)
        if scan.findings:
            raise SecurityPolicyViolation(
                [f"Memory write blocked — injection detected in value for key='{key}'"],
                "MEMORY_POISON",
            )

        record = {
            "value"              : value,
            "sig"                : self._sign(value),
            "written_by_session" : session_id,
            "written_at"         : time.time(),
        }
        redis_key = f"mem:{agent_id}:{key}"
        await self.redis.set(redis_key, json.dumps(record))

    async def read(self, agent_id: str, key: str) -> str | None:
        raw = await self.redis.get(f"mem:{agent_id}:{key}")
        if not raw:
            return None

        record   = json.loads(raw)
        expected = self._sign(record["value"])

        # Tamper detection — signature mismatch means the stored value was modified
        if not hmac.compare_digest(record["sig"], expected):
            raise SecurityPolicyViolation(
                [f"Memory integrity violation on key='{key}' for agent='{agent_id}'"],
                "MEMORY_TAMPER",
            )

        # Re-scan on read — content may have been poisoned after an initial safe write
        scan = self.scanner.scan("memory_read", record["value"])
        if scan.findings:
            raise SecurityPolicyViolation(
                [f"Poisoned memory detected on read: key='{key}'"],
                "MEMORY_POISON",
            )

        # Return the sanitized version (DLP redacted but not injection-blocked here
        # because we already raised on injection above)
        return scan.sanitized_output

    async def delete(self, agent_id: str, key: str) -> None:
        await self.redis.delete(f"mem:{agent_id}:{key}")

    # ── Internal ──────────────────────────────────────────────────────────────

    def _sign(self, content: str) -> str:
        return hmac.new(
            self.signing_key,
            content.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
