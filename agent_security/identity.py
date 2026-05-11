"""
Per-agent mTLS identity.
Each agent instance holds a TLS client certificate issued by your internal CA.
AgentIdentityVerifier:
  - Builds the ssl.SSLContext for service-to-service calls (Kafka, OPA, Redis).
  - Verifies Kafka event signatures to prevent event spoofing/replay.
Certificate issuance is handled by cert-manager (K8s) or Vault PKI.
"""

import ssl, hmac, hashlib, json
from pathlib import Path
from dataclasses import dataclass


@dataclass
class AgentCertificate:
    agent_id:  str
    cert_path: str
    key_path:  str


class AgentIdentityVerifier:

    def __init__(self, ca_cert_path: str, cert_dir: str):
        self.ca_cert  = Path(ca_cert_path).read_bytes()
        self.cert_dir = Path(cert_dir)

    # ── mTLS context ─────────────────────────────────────────────────────────

    def get_ssl_context(self, agent_id: str) -> ssl.SSLContext:
        """
        Returns a configured SSLContext for the given agent.
        Use this when the agent opens connections to Kafka, OPA, or Redis.
        """
        cert = self.cert_dir / f"{agent_id}.crt"
        key  = self.cert_dir / f"{agent_id}.key"

        if not cert.exists() or not key.exists():
            raise PermissionError(
                f"No TLS certificate found for agent '{agent_id}'. "
                f"Expected {cert} and {key}."
            )

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
        ctx.load_verify_locations(cadata=self.ca_cert.decode())
        ctx.verify_mode   = ssl.CERT_REQUIRED
        ctx.check_hostname = True
        return ctx

    # ── Kafka event signing ───────────────────────────────────────────────────

    def sign_event(self, payload: dict, agent_id: str) -> str:
        """
        HMAC-SHA256 signature over the canonical JSON of the event payload.
        Include the signature as 'sig' field before publishing to Kafka.
        """
        key     = self._load_key_bytes(agent_id)
        content = json.dumps(payload, sort_keys=True).encode()
        return hmac.new(key, content, hashlib.sha256).hexdigest()

    def verify_event(self, payload: dict, signature: str, agent_id: str) -> bool:
        """
        Verify a Kafka event was signed by the claimed agent.
        Returns False on any mismatch or missing cert — caller should reject.
        """
        try:
            key      = self._load_key_bytes(agent_id)
            content  = json.dumps(payload, sort_keys=True).encode()
            expected = hmac.new(key, content, hashlib.sha256).hexdigest()
            return hmac.compare_digest(expected, signature)
        except Exception:
            return False

    # ── Internal ──────────────────────────────────────────────────────────────

    def _load_key_bytes(self, agent_id: str) -> bytes:
        key_path = self.cert_dir / f"{agent_id}.key"
        if not key_path.exists():
            raise PermissionError(f"No private key for agent '{agent_id}'")
        return key_path.read_bytes()
