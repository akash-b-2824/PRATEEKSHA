"""Digest-bound approvals (NFR-02): account + workspace + plan digest + expiry, HMAC-signed."""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from pathlib import Path

from .config import Settings
from .models import canonical


class ApprovalError(Exception):
    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(f"{code}: {message}")


def plan_digest(plan_path: Path) -> str:
    return hashlib.sha256(Path(plan_path).read_bytes()).hexdigest()


def _sig(key: bytes, body: dict) -> str:
    return hmac.new(key, canonical(body).encode(), hashlib.sha256).hexdigest()


def issue(plan_path: Path, plan_id: str, approver: str, requester: str, policy_decision: dict, cfg: Settings) -> dict:
    if policy_decision["decision"] != "allow":
        raise ApprovalError("policy_denied", "cannot approve a plan the policy agent denied")
    if approver == requester:
        raise ApprovalError("separation_of_duties", "approver must differ from requester")
    body = {"plan_id": plan_id, "plan_digest": plan_digest(plan_path), "account": cfg.account_id,
            "workspace": cfg.workspace, "approver": approver, "issued_at": cfg.clock(),
            "expires_at": cfg.clock() + cfg.approval_ttl_seconds, "nonce": secrets.token_hex(8),
            "bounds": policy_decision["approval_bounds"]}
    return {**body, "signature": _sig(cfg.approval_key(), body)}


def verify(approval: dict, plan_path: Path, cfg: Settings) -> None:
    body = {k: v for k, v in approval.items() if k != "signature"}
    if not hmac.compare_digest(approval.get("signature", ""), _sig(cfg.approval_key(), body)):
        raise ApprovalError("bad_signature", "approval was not issued by this system or was modified")
    if cfg.clock() > approval["expires_at"]:
        raise ApprovalError("expired", "approval has expired; re-plan and re-review")
    if approval["account"] != cfg.account_id:
        raise ApprovalError("account_mismatch", "approval is bound to a different account")
    if approval["workspace"] != cfg.workspace:
        raise ApprovalError("workspace_mismatch", "approval is bound to a different workspace")
    if approval["plan_digest"] != plan_digest(plan_path):
        raise ApprovalError("digest_mismatch", "plan file changed after approval; re-plan and re-review")
