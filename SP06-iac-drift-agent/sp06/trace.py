"""Demo trace: input event -> evidence -> tool call -> policy decision -> output."""
from __future__ import annotations

import json
from pathlib import Path

from .redact import redact


class Trace:
    def __init__(self, path: Path, clock):
        self.path, self.clock = Path(path), clock

    def step(self, agent: str, step: str, *, input=None, evidence=None, tool_call=None,
             decision=None, output=None) -> None:
        items = self.items()
        items.append(redact({"n": len(items) + 1, "ts": round(self.clock(), 3), "agent": agent, "step": step,
                             "input": input, "evidence": evidence, "tool_call": tool_call,
                             "policy_decision": decision, "output": output}))
        self.path.write_text(json.dumps(items, indent=2, default=str))

    def items(self) -> list:
        return json.loads(self.path.read_text()) if self.path.exists() else []
