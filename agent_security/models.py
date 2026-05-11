import time, uuid
from dataclasses import dataclass, field
from typing import Any, Optional

SENSITIVE_KEYS = {
    "password", "token", "secret", "key", "credential",
    "api_key", "auth", "bearer", "private", "passwd",
}

def sanitize_args(args: dict) -> dict:
    return {
        k: "[REDACTED]" if any(s in k.lower() for s in SENSITIVE_KEYS) else v
        for k, v in args.items()
    }

@dataclass
class ToolEvent:
    tool_name:   str
    args:        dict
    agent_id:    str
    session_id:  str
    request_id:  str   = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp:   float = field(default_factory=time.time)
    source:      str   = "agent"       # "agent" | "mcp_tool" | "skill"
    mcp_url:     Optional[str] = None  # populated for MCP-sourced tool calls

    def matches(self, pattern: str) -> bool:
        return pattern == "*" or self.tool_name == pattern

    def arg_contains(self, key_frag: str, val_frag: str) -> bool:
        for k, v in self.args.items():
            if key_frag.lower() in k.lower() and val_frag.lower() in str(v).lower():
                return True
        return False

@dataclass
class ScanResult:
    clean:            bool
    findings:         list[dict]
    sanitized_output: str

@dataclass
class OPADecision:
    allow:        bool
    deny_reasons: list[str]

class SecurityPolicyViolation(Exception):
    def __init__(self, reasons: list[str], violation_type: str):
        self.reasons        = reasons
        self.violation_type = violation_type
        super().__init__(f"[{violation_type}] {reasons[0]}")

