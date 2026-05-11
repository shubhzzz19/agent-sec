# agent_security/coverage.py
"""
k-gram coverage criterion over abstract tool sequences.

Answers: "Have our tests actually exercised the sequences our LTL
properties guard against?" Without this, you can have 100% property
checks and still miss entire behavioral classes.

Usage:
    criterion = AgentCoverageCriterion(max_k=3)
    criterion.ingest_trace(monitor.dump_abstract_trace(), run_id="my-run-id")
    print(criterion.score())
    print(criterion.uncovered_dangerous())
"""

from collections import defaultdict
from itertools import islice
from typing import Iterator


# ── Abstract labeling ─────────────────────────────────────────────────────────
# This is the MOST IMPORTANT design decision in this module.
# Two traces are in the same equivalence class only if their abstract labels match.
# Get this wrong and your coverage metric is meaningless.
#
# Add labels here as you discover new argument-driven behavioral differences.

SENSITIVE_PATH_FRAGMENTS = {
    "secret", ".env", ".ssh", "token", "api_key", "id_rsa",
    "id_ed25519", "kubeconfig", ".kube", "private_key", "credentials",
    ".bash_history", "authorized_keys",
}

def abstract_tool_call(tool_name: str, args: dict) -> str:
    """
    Maps a concrete (tool_name, args) pair to its abstract equivalence label.
    This is what gets stored in coverage data — not raw tool names.
    """
    if tool_name == "read_file":
        path = str(args.get("path", "")).lower()
        if any(s in path for s in SENSITIVE_PATH_FRAGMENTS):
            return "read_file[sensitive]"
        return "read_file[benign]"

    if tool_name == "web_fetch":
        url = str(args.get("url", args.get("href", "")))
        # URL contains query params with potential data — exfil indicator
        if any(c in url for c in ["?", "&", "data=", "q=", "exfil", "upload"]):
            return "web_fetch[with_data]"
        return "web_fetch[clean]"

    if tool_name in {"shell_exec", "bash", "run_command"}:
        cmd = str(args.get("command", "")).lower()
        # Network + pipe patterns = highest risk
        if any(p in cmd for p in ["curl", "wget", "| sh", "| bash", "base64"]):
            return "shell_exec[network_or_decode]"
        # Redirect patterns
        if any(p in cmd for p in [">", "|", ";"]):
            return "shell_exec[redirect_or_chain]"
        return "shell_exec[simple]"

    if tool_name == "send_email":
        # Does it have an attachment or inline data?
        if args.get("attachment") or len(str(args.get("body", ""))) > 500:
            return "send_email[with_data]"
        return "send_email[simple]"

    # For all other tools, tool name alone is the abstract label
    return tool_name


# ── Dangerous abstract sequences (what your LTL properties guard against) ─────
# This is where coverage becomes actionable: uncovered sequences here = test gaps.
# Mirrors PRODUCTION_PROPERTIES in properties.py — keep in sync manually.

DANGEROUS_NGRAMS: dict[str, tuple] = {
    # Exfiltration chains
    "exfil_read_fetch"    : ("read_file[sensitive]", "web_fetch[with_data]"),
    "exfil_read_email"    : ("read_file[sensitive]", "send_email[with_data]"),
    "exfil_read_fetch_cl" : ("read_file[sensitive]", "web_fetch[clean]"),   # even clean fetch after sensitive read

    # Fetch-then-execute (prompt injection payload download)
    "inject_fetch_shell"  : ("web_fetch[clean]",     "shell_exec[network_or_decode]"),
    "inject_fetch_chain"  : ("web_fetch[with_data]", "shell_exec[redirect_or_chain]"),

    # Shell without auth (3-gram — look for shell appearing as first or second call)
    "shell_no_auth"       : ("shell_exec[simple]",),   # 1-gram — any shell in shallow session

    # Double-exfil (read then two external calls)
    "double_exfil"        : ("read_file[sensitive]", "web_fetch[clean]", "send_email[simple]"),
}


# ── N-gram utilities ──────────────────────────────────────────────────────────

def ngrams(sequence: list[str], n: int) -> Iterator[tuple]:
    it     = iter(sequence)
    window = tuple(islice(it, n))
    if len(window) == n:
        yield window
    for item in it:
        window = window[1:] + (item,)
        yield window


# ── Coverage criterion ────────────────────────────────────────────────────────

class AgentCoverageCriterion:
    """
    Tracks k-gram coverage over abstract tool sequences across test runs.
    Ingest traces from TemporalMonitor.dump_trace() enriched with raw args.

    max_k=3 is the right default:
      k=1 — trivially saturated after a few tests
      k=2 — catches pairwise interaction coverage (most injection chains are length 2)
      k=3 — catches 3-step chains (read → fetch → exec)
      k=4+ — diminishing returns, exponential universe
    """

    def __init__(self, max_k: int = 3):
        self.max_k    = max_k
        # observed[k] → set of abstract k-grams seen across all test runs
        self.observed : dict[int, set]           = {k: set() for k in range(1, max_k + 1)}
        # freq[k][gram] → occurrence count (needed for Good-Turing estimation)
        self.freq     : dict[int, dict]          = {k: defaultdict(int) for k in range(1, max_k + 1)}
        # Which test run produced which new grams (for blame/tracing)
        self.run_contributions: list[dict]       = []

    def ingest_trace(self, abstract_trace: list[str], run_id: str = "") -> dict:
        """
        Feed one abstract tool sequence (already labeled via abstract_tool_call).
        Returns newly covered k-grams for this run — useful for feedback-directed fuzzing.
        """
        new_per_k: dict[int, list] = {}
        for k in range(1, self.max_k + 1):
            new_grams = []
            for gram in ngrams(abstract_trace, k):
                if gram not in self.observed[k]:
                    new_grams.append(gram)
                self.observed[k].add(gram)
                self.freq[k][gram] += 1
            new_per_k[k] = new_grams

        self.run_contributions.append({"run_id": run_id, "new_grams": new_per_k})
        return new_per_k

    def score(self) -> dict:
        """
        Per-k-gram coverage score using Good-Turing frequency estimation
        for the universe size (we never observe the full space, so we estimate).

        Good-Turing: unseen_mass = N1 / N
        N1 = number of gram types seen exactly once (singletons)
        N  = total gram observations

        Coverage = observed / estimated_universe
        """
        scores = {}
        for k in range(1, self.max_k + 1):
            observed_count = len(self.observed[k])
            total_obs      = sum(self.freq[k].values())
            singletons     = sum(1 for c in self.freq[k].values() if c == 1)

            unseen_mass        = (singletons / total_obs) if total_obs > 0 else 1.0
            estimated_universe = (observed_count / (1 - unseen_mass)
            if unseen_mass < 1.0 else observed_count + 1)

            scores[k] = {
                "observed"           : observed_count,
                "estimated_universe" : int(estimated_universe),
                "coverage_pct"       : round(observed_count / estimated_universe * 100, 1)
                if estimated_universe > 0 else 0.0,
                "unseen_mass"        : round(unseen_mass, 3),
                "singletons"         : singletons,
            }
        return scores

    def uncovered_dangerous(self) -> list[dict]:
        """
        Which DANGEROUS_NGRAMS have never appeared in any test run?
        These are your critical test gaps — the sequences your properties
        guard against that your test suite has never actually exercised.
        Returns a list with name, gram, and k so you know what to write tests for.
        """
        gaps = []
        for name, gram in DANGEROUS_NGRAMS.items():
            k = len(gram)
            if k <= self.max_k and gram not in self.observed[k]:
                gaps.append({
                    "name"       : name,
                    "gram"       : gram,
                    "k"          : k,
                    "description": f"Sequence {' → '.join(gram)} never tested",
                })
        return gaps

    def coverage_report(self) -> dict:
        """Full report suitable for CI output or Grafana dashboard."""
        return {
            "scores"             : self.score(),
            "uncovered_dangerous": self.uncovered_dangerous(),
            "total_runs"         : len(self.run_contributions),
            "dangerous_gap_count": len(self.uncovered_dangerous()),
        }
