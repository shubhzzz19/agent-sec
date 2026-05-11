# agent_security/monitor.py
"""
Finite-automaton-based runtime LTL monitor.
One instance per agent session. Thread-safe.
Call .update(event) on every tool event — returns list of violations immediately.
"""

import threading, time
from enum import Enum, auto
from typing import Optional
from .coverage import abstract_tool_call
from .models  import ToolEvent, sanitize_args
from .properties import (
    NeverAfter, RequiresBefore, MaxOccurrences,
    NeverCombined, MaxSessionTools, NeverSequence,
)


class MonitorState(Enum):
    SAFE      = auto()
    SUSPICIOUS = auto()
    VIOLATION = auto()


class TemporalMonitor:

    def __init__(self, properties: list, session_id: str):
        self.properties   = properties
        self.session_id   = session_id
        self._lock        = threading.Lock()
        self._states      = [MonitorState.SAFE] * len(properties)
        self._trigger_seen= [False] * len(properties)
        self._seen_events : set[str]        = set()
        self._event_ts    : dict[str, list] = {}   # tool_name → [timestamps]
        self._violations  : list[dict]      = []
        self._trace       : list[str]       = []   # ordered tool names
        self._total_calls : int             = 0
        self._abstract_trace: list[str] = []
    # ── Public ────────────────────────────────────────────────────────────────

    def update(self, event: ToolEvent) -> list[dict]:
        """Process one tool event. Returns any new violations triggered."""
        with self._lock:
            self._trace.append(event.tool_name)
            self._abstract_trace.append(abstract_tool_call(event.tool_name, event.args))
            self._event_ts.setdefault(event.tool_name, []).append(event.timestamp)
            self._seen_events.add(event.tool_name)
            self._total_calls += 1

            new_violations = []
            for i, prop in enumerate(self.properties):
                v = self._check(i, prop, event)
                if v:
                    new_violations.append(v)
                    self._violations.append(v)
            return new_violations

    @property
    def is_safe(self) -> bool:
        return all(s != MonitorState.VIOLATION for s in self._states)

    @property
    def violation_count(self) -> int:
        return len(self._violations)

    def dump_trace(self) -> list[str]:
        return list(self._trace)

    # ── Internal automata transitions ─────────────────────────────────────────

    def _check(self, idx: int, prop, event: ToolEvent) -> Optional[dict]:
        if self._states[idx] == MonitorState.VIOLATION:
            return None  # already violated — don't re-report

        if isinstance(prop, NeverAfter):
            if event.matches(prop.trigger):
                self._trigger_seen[idx] = True
            elif self._trigger_seen[idx] and event.matches(prop.forbidden):
                self._states[idx] = MonitorState.VIOLATION
                return self._mk(prop, event,
                    f"'{prop.trigger}' → '{prop.forbidden}' exfiltration sequence detected")

        elif isinstance(prop, RequiresBefore):
            if event.matches(prop.first):
                self._trigger_seen[idx] = True
            elif event.matches(prop.then) and not self._trigger_seen[idx]:
                self._states[idx] = MonitorState.VIOLATION
                return self._mk(prop, event,
                    f"'{prop.then}' called without prior '{prop.first}'")

        elif isinstance(prop, MaxOccurrences):
            if event.matches(prop.event):
                now    = event.timestamp
                recent = [t for t in self._event_ts.get(prop.event, [])
                          if now - t <= prop.window_s]
                if len(recent) > prop.max_count:
                    self._states[idx] = MonitorState.VIOLATION
                    return self._mk(prop, event,
                        f"'{prop.event}' called {len(recent)}x in {prop.window_s}s "
                        f"(limit {prop.max_count})")

        elif isinstance(prop, NeverCombined):
            if event.matches(prop.event_b) and prop.event_a in self._seen_events:
                self._states[idx] = MonitorState.VIOLATION
                return self._mk(prop, event,
                    f"Forbidden combination: '{prop.event_a}' + '{prop.event_b}'")
            if event.matches(prop.event_a) and prop.event_b in self._seen_events:
                self._states[idx] = MonitorState.VIOLATION
                return self._mk(prop, event,
                    f"Forbidden combination: '{prop.event_b}' + '{prop.event_a}'")

        elif isinstance(prop, MaxSessionTools):
            if self._total_calls > prop.limit:
                self._states[idx] = MonitorState.VIOLATION
                return self._mk(prop, event,
                    f"Session tool call limit exceeded: {self._total_calls} > {prop.limit}")

        elif isinstance(prop, NeverSequence):
            seq = prop.sequence
            if len(self._trace) >= len(seq):
                recent = tuple(self._trace[-len(seq):])
                if recent == seq:
                    self._states[idx] = MonitorState.VIOLATION
                    return self._mk(prop, event,
                        f"Forbidden sequence detected: {' → '.join(seq)}")

        return None

    def _mk(self, prop, event: ToolEvent, reason: str) -> dict:
        return {
            "session_id"   : self.session_id,
            "property"     : type(prop).__name__,
            "reason"       : reason,
            "tool_name"    : event.tool_name,
            "args"         : sanitize_args(event.args),
            "timestamp"    : event.timestamp,
            "trace_depth"  : len(self._trace),
            "severity"     : prop.severity,
            "trace_tail"   : self._trace[-10:],
        }
    def dump_abstract_trace(self) -> list[str]:
        """Abstract trace for coverage ingestion. Use this, not dump_trace()."""
        return list(self._abstract_trace)
