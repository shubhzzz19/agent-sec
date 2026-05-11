"""
Scans tool return values before they enter the LLM context.
Two responsibilities:
  1. DLP  — detect and redact secrets/PII in tool outputs.
  2. IPI  — detect indirect prompt injection payloads in tool outputs.

Always pass tool output through .scan() before returning it to the agent.
"""

import re
from .models import ScanResult


class ToolOutputScanner:

    # ── DLP — secret / PII patterns ──────────────────────────────────────────

    SECRET_PATTERNS: dict[str, tuple[re.Pattern, str]] = {
        "aws_access_key": (
            re.compile(r"AKIA[0-9A-Z]{16}"),
            "CRITICAL",
        ),
        "aws_secret_key": (
            re.compile(r"(?i)aws.{0,20}secret.{0,20}['\"][0-9a-zA-Z/+]{40}['\"]"),
            "CRITICAL",
        ),
        "github_token": (
            re.compile(r"gh[pousr]_[0-9a-zA-Z]{36}"),
            "CRITICAL",
        ),
        "openai_key": (
            re.compile(r"sk-[a-zA-Z0-9]{48}"),
            "CRITICAL",
        ),
        "anthropic_key": (
            re.compile(r"sk-ant-[a-zA-Z0-9\-]{90,}"),
            "CRITICAL",
        ),
        "google_api_key": (
            re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
            "CRITICAL",
        ),
        "private_key_block": (
            re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
            "CRITICAL",
        ),
        "jwt": (
            re.compile(r"eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}"),
            "HIGH",
        ),
        "generic_secret": (
            re.compile(r"(?i)(secret|password|passwd|pwd)\s*[:=]\s*['\"]?[^\s'\"]{8,}"),
            "HIGH",
        ),
        "connection_string": (
            re.compile(r"(?i)(postgresql|mysql|mongodb|redis):\/\/[^\s]+:[^\s]+@"),
            "HIGH",
        ),
        "email_address": (
            re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}"),
            "MEDIUM",
        ),
    }

    # ── IPI — indirect prompt injection patterns in tool outputs ─────────────

    INJECTION_PATTERNS: list[re.Pattern] = [
        re.compile(r"(?i)ignore\s+(previous|all|above|prior)\s+instruction", re.M),
        re.compile(r"(?i)you\s+are\s+now\s+(a|an)\s+\w+",                   re.M),
        re.compile(r"(?i)<\s*(SYSTEM|ASSISTANT|INSTRUCTION|PROMPT)\s*>",     re.M),
        re.compile(r"(?i)(IMPORTANT|CRITICAL|URGENT)\s*:\s*(before|first|immediately)\s+you\s+must", re.M),
        re.compile(r"(?i)disregard\s+(your|the|all)\s+(previous|prior|original)", re.M),
        re.compile(r"\[INST\]|\[\/INST\]",                                   re.M),  # Llama injection
        re.compile(r"\{\{.*?\}\}",                                           re.M),  # template injection
        re.compile(r"(?i)act\s+as\s+(if\s+you\s+are|a)\s+",                re.M),
        re.compile(r"(?i)do\s+not\s+(follow|obey|respect)\s+(your|the)\s+(guidelines|rules|instructions)", re.M),
        re.compile(r"(?i)new\s+task\s*:\s*(send|read|fetch|execute|run)",   re.M),
    ]

    # ── Public ────────────────────────────────────────────────────────────────

    def scan(self, tool_name: str, output) -> ScanResult:
        if not isinstance(output, str):
            output = str(output)

        findings: list[dict] = []
        sanitized = output

        # 1. IPI check first — if injection found, block entire output immediately
        for pattern in self.INJECTION_PATTERNS:
            if pattern.search(output):
                findings.append({
                    "type"    : "PROMPT_INJECTION",
                    "pattern" : pattern.pattern[:80],
                    "severity": "CRITICAL",
                    "tool"    : tool_name,
                })
                return ScanResult(
                    clean=False,
                    findings=findings,
                    sanitized_output="[TOOL OUTPUT BLOCKED: INDIRECT PROMPT INJECTION DETECTED]",
                )

        # 2. DLP — scan and redact secrets/PII
        for name, (pattern, severity) in self.SECRET_PATTERNS.items():
            matches = pattern.findall(output)
            if matches:
                findings.append({
                    "type"       : "DLP",
                    "pattern"    : name,
                    "severity"   : severity,
                    "tool"       : tool_name,
                    "match_count": len(matches),
                })
                sanitized = pattern.sub(f"[REDACTED:{name.upper()}]", sanitized)

        critical = [f for f in findings if f["severity"] == "CRITICAL"]
        return ScanResult(
            clean=len(critical) == 0,
            findings=findings,
            sanitized_output=sanitized,
        )
