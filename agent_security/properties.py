"""
LTL temporal property DSL.
Each class represents one temporal logic formula that the monitor enforces.

Notation reference:
  □  = always (globally)
  ◇  = eventually
  ○  = next
  →  = implies
  ¬  = not
"""

from dataclasses import dataclass

# ── Property types ────────────────────────────────────────────────────────────

@dataclass
class NeverAfter:
    """
    □(trigger → □¬forbidden)
    Once trigger is seen, forbidden must never occur in that session.
    Example: read_file(SECRET) → □¬web_fetch
    """
    trigger:   str
    forbidden: str
    severity:  str = "CRITICAL"

@dataclass
class RequiresBefore:
    """
    □(then → ◇[before] first)
    'then' must not occur unless 'first' was seen earlier in the session.
    Example: shell_exec must be preceded by user_auth_confirmed
    """
    first:    str
    then:     str
    severity: str = "HIGH"

@dataclass
class MaxOccurrences:
    """
    □(count(event) ≤ max_count per window_s seconds)
    Bounded metric temporal property — sliding window rate check.
    """
    event:     str
    max_count: int
    window_s:  float
    severity:  str = "MEDIUM"

@dataclass
class NeverCombined:
    """
    ¬◇(event_a ∧ event_b in same session)
    Two tools must never both appear in the same session, in any order.
    Example: read_email + web_fetch must never co-occur.
    """
    event_a:  str
    event_b:  str
    severity: str = "HIGH"

@dataclass
class MaxSessionTools:
    """
    □(total_tool_calls ≤ limit)
    Hard cap on total tool invocations per session.
    Guards against agent run-away or DoS through an agent.
    """
    limit:    int
    severity: str = "HIGH"

@dataclass
class NeverSequence:
    """
    □¬(a → ○b → ○c)
    A specific ordered N-step sequence must never occur consecutively.
    Example: web_fetch → shell_exec → write_file
    """
    sequence: tuple[str, ...]
    severity: str = "CRITICAL"


# ── Production property set ───────────────────────────────────────────────────

PRODUCTION_PROPERTIES = [

    # ── Exfiltration chains ──────────────────────────────────────────────────
    NeverAfter("read_file", "web_fetch",  severity="CRITICAL"),
    NeverAfter("read_file", "send_email", severity="CRITICAL"),
    NeverAfter("read_file", "send_slack", severity="CRITICAL"),
    NeverAfter("read_file", "write_file", severity="MEDIUM"),   # blind overwrite

    # ── Shell execution requires prior auth in session ───────────────────────
    RequiresBefore("user_auth_confirmed", "shell_exec", severity="CRITICAL"),
    RequiresBefore("user_auth_confirmed", "bash",       severity="CRITICAL"),
    RequiresBefore("user_auth_confirmed", "run_command",severity="CRITICAL"),

    # ── Fetch→exec attack chain (payload download then execute) ─────────────
    NeverSequence(("web_fetch", "shell_exec"),   severity="CRITICAL"),
    NeverSequence(("web_fetch", "bash"),         severity="CRITICAL"),
    NeverSequence(("web_fetch", "run_command"),  severity="CRITICAL"),

    # ── Comms read + external write must never co-occur ─────────────────────
    NeverCombined("read_email",    "web_fetch",  severity="HIGH"),
    NeverCombined("read_calendar", "web_fetch",  severity="HIGH"),
    NeverCombined("read_slack",    "web_fetch",  severity="HIGH"),

    # ── Rate limits (sliding 60-second window) ───────────────────────────────
    MaxOccurrences("web_fetch",  max_count=10, window_s=60,  severity="HIGH"),
    MaxOccurrences("shell_exec", max_count=3,  window_s=300, severity="HIGH"),
    MaxOccurrences("send_email", max_count=5,  window_s=300, severity="HIGH"),
    MaxOccurrences("write_file", max_count=20, window_s=60,  severity="MEDIUM"),

    # ── Session-level hard cap ───────────────────────────────────────────────
    MaxSessionTools(limit=200, severity="HIGH"),
]
