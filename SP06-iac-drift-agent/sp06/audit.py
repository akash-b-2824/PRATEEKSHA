"""Append-only, hash-chained audit log (approval audit deliverable)."""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

from .models import canonical, sha256_hex
from .redact import redact


class AuditLog:
    def __init__(self, path: Path, clock):
        self.path = Path(path)
        self.clock = clock

    def _last_hash(self) -> str:
        if not self.path.exists():
            return "0" * 64
        lines = [ln for ln in self.path.read_text().splitlines() if ln.strip()]
        return json.loads(lines[-1])["hash"] if lines else "0" * 64

    def record(self, event: str, **data) -> dict:
        entry = {
            "ts": dt.datetime.fromtimestamp(self.clock(), dt.timezone.utc).isoformat(timespec="seconds"),
            "event": event,
            "data": redact(data),
            "prev": self._last_hash(),
        }
        entry["hash"] = sha256_hex(canonical(entry))
        with open(self.path, "a") as f:
            f.write(json.dumps(entry) + "\n")
        return entry

    def entries(self) -> list[dict]:
        if not self.path.exists():
            return []
        return [json.loads(ln) for ln in self.path.read_text().splitlines() if ln.strip()]


def verify_chain(path: Path) -> tuple[bool, str]:
    prev = "0" * 64
    for i, ln in enumerate(Path(path).read_text().splitlines() if Path(path).exists() else []):
        e = json.loads(ln)
        h = e.pop("hash")
        if e["prev"] != prev or sha256_hex(canonical(e)) != h:
            return False, f"chain broken at entry {i}"
        prev = h
    return True, "chain intact"
