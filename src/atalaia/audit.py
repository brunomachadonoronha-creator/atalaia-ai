from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


@dataclass
class AuditRecord:
    timestamp: str
    session_id: str
    actor: str
    action: str
    scope: list[str]
    delegation_chain: list[dict[str, Any]] = field(default_factory=list)
    outcome: str = "allowed"
    prev_hash: str = "GENESIS"
    record_hash: str = ""

    def compute_hash(self) -> str:
        payload = asdict(self)
        payload.pop("record_hash", None)
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(canonical).hexdigest()


class HashChainedAuditLog:
    def __init__(self, path: Path = Path(".atalaia/audit.jsonl")) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._last_hash = self._read_last_hash()

    def _read_last_hash(self) -> str:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return "GENESIS"
        last_line = self.path.read_text(encoding="utf-8").strip().splitlines()[-1]
        return json.loads(last_line)["record_hash"]

    def append(
        self,
        *,
        session_id: str,
        actor: str,
        action: str,
        scope: list[str],
        outcome: str = "allowed",
        delegation_chain: list[dict[str, Any]] | None = None,
    ) -> AuditRecord:
        rec = AuditRecord(
            timestamp=datetime.now(timezone.utc).isoformat(),
            session_id=session_id,
            actor=actor,
            action=action,
            scope=scope,
            delegation_chain=delegation_chain or [],
            outcome=outcome,
            prev_hash=self._last_hash,
        )
        rec.record_hash = rec.compute_hash()
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(asdict(rec), ensure_ascii=False) + "\n")
        self._last_hash = rec.record_hash
        return rec

    def verify_chain(self) -> bool:
        if not self.path.exists():
            return True
        expected_prev = "GENESIS"
        for line in self.path.read_text(encoding="utf-8").splitlines():
            data = json.loads(line)
            if data["prev_hash"] != expected_prev:
                return False
            rec = AuditRecord(**data)
            if rec.compute_hash() != data["record_hash"]:
                return False
            expected_prev = data["record_hash"]
        return True
