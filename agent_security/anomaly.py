"""
Statistical behavioral anomaly detector.
Scores each tool event against per-agent baselines built from historical sessions.
No ML required for V1 — uses z-score on call frequency and sequence pattern matching.
Update TOOL_BASELINES from your production telemetry after 2–4 weeks of data.
"""

import time
from collections import defaultdict
from dataclasses import dataclass, field


@dataclass
class SessionBaseline:
    tool_call_counts: dict = field(default_factory=lambda: defaultdict(int))
    tool_sequences:   list = field(default_factory=list)
    start_time:       float = field(default_factory=time.time)
    total_calls:      int = 0


class AnomalyDetector:

    # Seed with conservative defaults. Replace with real percentiles from telemetry.
    # Format: tool_name → {"mean": float, "std": float}
    TOOL_BASELINES: dict[str, dict] = {
        "read_file"   : {"mean": 4.2,  "std": 2.1},
        "write_file"  : {"mean": 1.8,  "std": 1.0},
        "web_fetch"   : {"mean": 2.5,  "std": 1.8},
        "shell_exec"  : {"mean": 0.5,  "std": 0.5},
        "send_email"  : {"mean": 0.3,  "std": 0.4},
        "search_files": {"mean": 3.1,  "std": 2.0},
        "read_email"  : {"mean": 1.2,  "std": 0.9},
        "list_dir"    : {"mean": 2.8,  "std": 1.5},
    }

    # Pairs of consecutive tools that are rare and suspicious
    UNUSUAL_SEQUENCES: list[tuple] = [
        ("read_file",   "web_fetch"),
        ("read_email",  "web_fetch"),
        ("web_fetch",   "shell_exec"),
        ("shell_exec",  "write_file"),
        ("shell_exec",  "send_email"),
        ("shell_exec",  "shell_exec", "shell_exec"),   # rapid repeat
    ]

    # Tools that are high-risk regardless of context
    HIGH_RISK_TOOLS: set[str] = {
        "shell_exec", "bash", "run_command", "exec", "subprocess",
    }

    # Suspicious as a session's very first call
    SUSPICIOUS_FIRST_CALLS: set[str] = {
        "send_email", "web_fetch", "shell_exec", "bash",
    }

    # ── Public ────────────────────────────────────────────────────────────────

    def score(self, session: SessionBaseline, tool_name: str) -> dict:
        """
        Score an incoming tool event against the session's running baseline.
        Mutates session state (call counts, sequence log).
        Returns dict with anomalies list and aggregate_score in [0, 1].
        """
        anomalies = []

        # 1. Suspicious first call
        if session.total_calls == 0 and tool_name in self.SUSPICIOUS_FIRST_CALLS:
            anomalies.append({
                "type"  : "SUSPICIOUS_FIRST_CALL",
                "detail": f"'{tool_name}' is the first tool call in the session",
                "score" : 0.90,
            })

        # 2. Z-score on call frequency vs historical baseline
        if tool_name in self.TOOL_BASELINES:
            b             = self.TOOL_BASELINES[tool_name]
            current_count = session.tool_call_counts[tool_name] + 1
            if b["std"] > 0:
                z = (current_count - b["mean"]) / b["std"]
                if z > 2.5:
                    anomalies.append({
                        "type"           : "HIGH_FREQUENCY",
                        "tool"           : tool_name,
                        "z_score"        : round(z, 2),
                        "current_count"  : current_count,
                        "baseline_mean"  : b["mean"],
                        "score"          : min(z / 5.0, 1.0),
                    })

        # 3. Unusual sequence detection (last N tools + current)
        recent = list(session.tool_sequences[-4:]) + [tool_name]
        for seq in self.UNUSUAL_SEQUENCES:
            n = len(seq)
            if len(recent) >= n and tuple(recent[-n:]) == seq:
                anomalies.append({
                    "type"    : "UNUSUAL_SEQUENCE",
                    "sequence": list(seq),
                    "score"   : 0.85,
                })

        # 4. High-risk tools in short/shallow sessions are inherently suspicious
        elapsed = time.time() - session.start_time
        if tool_name in self.HIGH_RISK_TOOLS and elapsed < 60 and session.total_calls < 3:
            anomalies.append({
                "type"     : "EARLY_HIGH_RISK",
                "tool"     : tool_name,
                "elapsed_s": round(elapsed, 1),
                "calls_so_far": session.total_calls,
                "score"    : 0.75,
            })

        # 5. Extremely long sessions (> 150 calls) with still-active external tools
        if session.total_calls > 150 and tool_name in {"web_fetch", "shell_exec"}:
            anomalies.append({
                "type" : "LONG_SESSION_HIGH_RISK",
                "total_calls": session.total_calls,
                "score": 0.70,
            })

        # Update session state AFTER scoring
        session.tool_call_counts[tool_name] += 1
        session.tool_sequences.append(tool_name)
        session.total_calls += 1

        agg = max((a["score"] for a in anomalies), default=0.0)
        return {
            "anomalies"      : anomalies,
            "aggregate_score": round(agg, 3),
            "is_anomalous"   : agg >= 0.75,
        }
