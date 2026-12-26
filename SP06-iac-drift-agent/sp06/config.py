"""Lab settings. Quotas and guardrails live here, outside any LLM (NFR-04)."""
from __future__ import annotations

import os
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parents[1]


@dataclass
class Settings:
    runs_root: Path = ROOT / "runs"
    account_id: str = "111122223333"          # the one sandbox account (NFR-02 binding)
    workspace: str = "lab"
    allowed_regions: tuple = ("us-east-1", "eu-west-1")
    allowed_environments: tuple = ("sandbox", "dev")
    lab_budget_cap_usd: float = 25.0          # provider-style lab quota
    max_resources: int = 10
    approval_ttl_seconds: int = 900
    approved_resource_types: tuple = (
        "aws_vpc", "aws_subnet", "aws_s3_bucket",
        "aws_s3_bucket_public_access_block",
        "aws_s3_bucket_server_side_encryption_configuration",
        "aws_s3_bucket_versioning",
    )
    required_tags: tuple = ("Owner", "Environment", "Project", "ManagedBy")
    cleanup_token_env: str = "SP06_CLEANUP_TOKEN"
    backend: str = field(default_factory=lambda: os.environ.get("SP06_BACKEND", "sim"))
    clock: Callable[[], float] = time.time

    def __post_init__(self) -> None:
        self.runs_root = Path(self.runs_root)

    def approval_key(self) -> bytes:
        env = os.environ.get("SP06_APPROVAL_KEY")
        if env:
            return env.encode()
        self.runs_root.mkdir(parents=True, exist_ok=True)
        p = self.runs_root / ".approval_key"
        if not p.exists():
            p.write_text(secrets.token_hex(32))
            p.chmod(0o600)
        return p.read_text().encode()
