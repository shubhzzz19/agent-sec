"""
Thin async client for the OPA (Open Policy Agent) sidecar.
500ms timeout. Fail-CLOSED — if OPA is unreachable the call is blocked.
"""

import httpx
from .models import ToolEvent, OPADecision, sanitize_args


class OPAClient:

    POLICY_PATH = "/v1/data/agent/security"

    def __init__(self, url: str = "http://localhost:8181"):
        self.url     = url.rstrip("/")
        self._client = httpx.AsyncClient(timeout=0.5)

    async def check(
        self,
        event:           ToolEvent,
        session_context: dict,
    ) -> OPADecision:
        """
        Pre-execution policy check.
        session_context keys: recent_events (list), window_stats (dict).
        """
        payload = {
            "input": {
                "event": {
                    "tool_name"    : event.tool_name,
                    "args"         : sanitize_args(event.args),
                    "source"       : event.source,
                    "mcp_server_url": event.mcp_url,
                },
                "session_id"   : event.session_id,
                "agent_id"     : event.agent_id,
                "recent_events": session_context.get("recent_events", [])[-10:],
                "window_stats" : session_context.get("window_stats", {}),
            }
        }
        try:
            resp   = await self._client.post(f"{self.url}{self.POLICY_PATH}", json=payload)
            result = resp.json().get("result", {})
            deny   = result.get("deny", [])
            return OPADecision(allow=len(deny) == 0, deny_reasons=deny)

        except httpx.TimeoutException:
            return OPADecision(allow=False, deny_reasons=["OPA sidecar timeout — fail-closed"])

        except Exception as exc:
            return OPADecision(allow=False, deny_reasons=[f"OPA error: {exc} — fail-closed"])

    async def close(self):
        await self._client.aclose()
