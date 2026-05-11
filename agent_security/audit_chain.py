"""
Hash-chained, tamper-evident audit log.
Each entry includes SHA-256 of the previous entry — breaking the chain signals tampering.
Writes to S3 with Object Lock (WORM / COMPLIANCE mode) so entries cannot be deleted.
For high-assurance deployments: anchor daily Merkle root to an external notary.
"""

import asyncio, hashlib, json, time
from dataclasses import dataclass, field


@dataclass
class AuditEntry:
    sequence:   int
    event:      dict
    prev_hash:  str
    entry_hash: str = ""
    written_at: float = field(default_factory=time.time)

    def compute_hash(self) -> str:
        payload = json.dumps({
            "seq"  : self.sequence,
            "event": self.event,
            "prev" : self.prev_hash,
            "ts"   : self.written_at,
        }, sort_keys=True).encode()
        return hashlib.sha256(payload).hexdigest()


class AuditChain:
    """
    Thread/async-safe append-only audit chain.
    Usage:
        chain = AuditChain(s3_client, bucket="audit-logs", prefix="agents/prod")
        await chain.append({"event_type": "violation", ...})
    """

    GENESIS_HASH    = "0" * 64
    RETENTION_YEARS = 1

    def __init__(self, s3_client, bucket: str, prefix: str):
        self.s3     = s3_client
        self.bucket = bucket
        self.prefix = prefix
        self._seq        = 0
        self._prev_hash  = self.GENESIS_HASH
        self._lock       = asyncio.Lock()

    async def append(self, event: dict) -> AuditEntry:
        async with self._lock:
            entry            = AuditEntry(self._seq, event, self._prev_hash)
            entry.entry_hash = entry.compute_hash()
            self._prev_hash  = entry.entry_hash
            self._seq       += 1

            retain_until = time.strftime(
                "%Y-%m-%dT%H:%M:%SZ",
                time.gmtime(time.time() + self.RETENTION_YEARS * 365 * 86400),
            )
            key = f"{self.prefix}/{entry.sequence:010d}_{entry.entry_hash[:12]}.json"

            # Write to S3 with COMPLIANCE Object Lock — cannot be overwritten or deleted
            await asyncio.to_thread(
                self.s3.put_object,
                Bucket=self.bucket,
                Key=key,
                Body=json.dumps({
                    "sequence"  : entry.sequence,
                    "event"     : entry.event,
                    "prev_hash" : entry.prev_hash,
                    "entry_hash": entry.entry_hash,
                    "written_at": entry.written_at,
                }).encode(),
                ContentType="application/json",
                ObjectLockMode="COMPLIANCE",
                ObjectLockRetainUntilDate=retain_until,
            )
            return entry

    async def verify_chain(self, start_seq: int = 0, end_seq: int | None = None) -> dict:
        """
        Re-reads the chain from S3 and verifies hash integrity.
        Returns {valid: bool, broken_at: int | None, entries_checked: int}.
        Useful as a scheduled integrity scan job.
        """
        paginator = self.s3.get_paginator("list_objects_v2")
        pages     = paginator.paginate(Bucket=self.bucket, Prefix=self.prefix)
        keys      = sorted(
            obj["Key"]
            for page in pages
            for obj in page.get("Contents", [])
        )

        prev_hash      = self.GENESIS_HASH
        entries_checked = 0

        for key in keys:
            raw     = await asyncio.to_thread(self.s3.get_object, Bucket=self.bucket, Key=key)
            record  = json.loads(raw["Body"].read())
            seq     = record["sequence"]

            if end_seq is not None and seq > end_seq:
                break
            if seq < start_seq:
                prev_hash = record["entry_hash"]
                continue

            # Re-compute and compare
            recomputed = AuditEntry(
                sequence   = record["sequence"],
                event      = record["event"],
                prev_hash  = record["prev_hash"],
                written_at = record["written_at"],
            ).compute_hash()

            if recomputed != record["entry_hash"]:
                return {"valid": False, "broken_at": seq, "entries_checked": entries_checked}
            if record["prev_hash"] != prev_hash:
                return {"valid": False, "broken_at": seq, "entries_checked": entries_checked,
                        "reason": "Chain link broken — prev_hash mismatch"}

            prev_hash = record["entry_hash"]
            entries_checked += 1

        return {"valid": True, "broken_at": None, "entries_checked": entries_checked}
