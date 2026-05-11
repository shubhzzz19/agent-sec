"""
Threat intelligence check on every web_fetch URL.
Checks VirusTotal + local blocklist before the request leaves the agent.
Results are cached per domain to avoid hammering the VT API.
"""

import time
from urllib.parse import urlparse
from pathlib import Path
import httpx


class ThreatIntelClient:

    def __init__(
        self,
        vt_api_key:        str,
        blocklist_path:    str = "/etc/agent-security/blocklist.txt",
        cache_ttl_s:       float = 3600,      # 1 hour domain cache
        vt_malicious_threshold: int = 3,       # flag if ≥ N engines say malicious
    ):
        self.vt_api_key   = vt_api_key
        self.ttl          = cache_ttl_s
        self.vt_threshold = vt_malicious_threshold
        self._client      = httpx.AsyncClient(timeout=2.0)
        self._cache:  dict[str, tuple[dict, float]] = {}       # domain → (result, ts)
        self._blocklist: set[str] = self._load_blocklist(blocklist_path)

    # ── Public ────────────────────────────────────────────────────────────────

    async def check_url(self, url: str) -> dict:
        """
        Returns dict: {blocked: bool, reason: str, score: int, domain: str}
        Raises nothing — caller decides how to handle.
        """
        try:
            domain = urlparse(url).netloc.lower().lstrip("www.")
        except Exception:
            return {"blocked": True, "reason": "Unparseable URL", "score": 100, "domain": ""}

        # 1. Local blocklist — zero latency
        if domain in self._blocklist:
            return {"blocked": True, "reason": "Internal blocklist match", "score": 100, "domain": domain}

        # 2. Cache hit
        if domain in self._cache:
            result, ts = self._cache[domain]
            if time.time() - ts < self.ttl:
                return result

        # 3. VirusTotal API
        result = await self._vt_lookup(domain)
        self._cache[domain] = (result, time.time())
        return result

    async def close(self):
        await self._client.aclose()

    # ── Internal ──────────────────────────────────────────────────────────────

    async def _vt_lookup(self, domain: str) -> dict:
        try:
            resp = await self._client.get(
                f"https://www.virustotal.com/api/v3/domains/{domain}",
                headers={"x-apikey": self.vt_api_key},
            )
            if resp.status_code == 200:
                attrs     = resp.json().get("data", {}).get("attributes", {})
                stats     = attrs.get("last_analysis_stats", {})
                malicious = stats.get("malicious", 0)
                suspicious= stats.get("suspicious", 0)
                score     = malicious * 2 + suspicious
                blocked   = malicious >= self.vt_threshold
                return {
                    "blocked" : blocked,
                    "reason"  : f"VirusTotal: {malicious} malicious, {suspicious} suspicious",
                    "score"   : score,
                    "domain"  : domain,
                }
            elif resp.status_code == 404:
                # Unknown domain — not in VT database, proceed but log
                return {"blocked": False, "reason": "Unknown domain (not in VT)", "score": 0, "domain": domain}

        except httpx.TimeoutException:
            # VT timeout — log but don't block (availability > security here)
            pass
        except Exception as exc:
            pass

        return {"blocked": False, "reason": "Threat intel unavailable", "score": 0, "domain": domain}

    @staticmethod
    def _load_blocklist(path: str) -> set[str]:
        p = Path(path)
        if not p.exists():
            return set()
        lines = p.read_text().splitlines()
        return {ln.strip().lower() for ln in lines if ln.strip() and not ln.startswith("#")}
