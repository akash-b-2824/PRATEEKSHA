"""Policy agent: deterministic security/budget/approval-bound rules (FR-03, NFR-03, NFR-04).

Python rules always run. If `opa` and `checkov` binaries exist their results are merged
(the more restrictive outcome wins). Rego equivalents live in policies/sandbox.rego.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from ..config import ROOT, Settings
from ..models import ResourceSpec

RULES = {
    "P001": "region must be in lab allowlist", "P002": "environment must be a lab environment",
    "P003": "delete/replace actions are denied by default", "P004": "estimated cost within request budget and lab cap",
    "P005": "resource count within lab quota", "P006": "required tags present on taggable resources",
    "P007": "S3 encryption, public access block and versioning enforced", "P008": "only approved resource types",
    "P009": "plan must target the sandbox account and workspace", "P010": "provider/backend/variable settings unchanged",
}
TAGGABLE = {"aws_vpc", "aws_subnet", "aws_s3_bucket"}


def _acts(plan):
    return [c for c in plan.get("resource_changes", []) if c["change"]["actions"] != ["no-op"]]


def evaluate(plan: dict, spec: ResourceSpec, selection: dict, cfg: Settings, *, integrity_ok: bool = True,
             allow_destroy: bool = False, workdir: Path | None = None) -> dict:
    v = []

    def add(rule, msg, addr=None):
        v.append({"rule": rule, "message": msg, "address": addr})

    r = spec.request
    if r.region not in cfg.allowed_regions:
        add("P001", f"region {r.region} not in {list(cfg.allowed_regions)}")
    if r.environment not in cfg.allowed_environments:
        add("P002", f"environment '{r.environment}' is not permitted in the lab")
    cost = selection["est_monthly_cost_usd"] if selection else 0.0
    if cost > r.budget_usd_month:
        add("P004", f"estimated ${cost:.2f}/mo exceeds request budget ${r.budget_usd_month:.2f}")
    if cost > cfg.lab_budget_cap_usd:
        add("P004", f"estimated ${cost:.2f}/mo exceeds lab cap ${cfg.lab_budget_cap_usd:.2f}")
    changes = _acts(plan)
    total_res = len([c for c in plan.get("resource_changes", []) if c["change"]["actions"] != ["delete"]])
    if total_res > cfg.max_resources:
        add("P005", f"{total_res} resources exceed lab quota {cfg.max_resources}")
    for c in plan.get("resource_changes", []):
        acts, a, t = c["change"]["actions"], c["address"], c["type"]
        if "delete" in acts and not allow_destroy:
            add("P003", f"{a} would be {'replaced' if 'create' in acts else 'deleted'}", a)
        if t not in cfg.approved_resource_types:
            add("P008", f"resource type {t} is not approved", a)
        after = c["change"]["after"]
        if acts == ["no-op"] or after is None:
            continue
        if t in TAGGABLE:
            missing = [k for k in cfg.required_tags if k not in after.get("tags", {})]
            if missing:
                add("P006", f"{a} missing required tags {missing}", a)
        if t == "aws_s3_bucket_public_access_block" and not all(after.get(k) is True for k in (
                "block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")):
            add("P007", f"{a} must block all public access", a)
        if t == "aws_s3_bucket_server_side_encryption_configuration" and after.get("sse_algorithm") not in ("AES256", "aws:kms"):
            add("P007", f"{a} must enable server-side encryption", a)
        if t == "aws_s3_bucket_versioning" and after.get("status") != "Enabled":
            add("P007", f"{a} must keep versioning enabled", a)
    m = plan.get("meta", {})
    if m and (m.get("account") != cfg.account_id or m.get("workspace") != cfg.workspace):
        add("P009", f"plan targets {m.get('account')}/{m.get('workspace')}, expected {cfg.account_id}/{cfg.workspace}")
    if not integrity_ok:
        add("P010", "provider/backend/variable files changed since generation")

    external = {"opa": _run_opa(plan, v), "checkov": _run_checkov(workdir)}
    for tool in external.values():
        for msg in tool.get("denials", []):
            add(tool["rule"], msg)
    actions = sorted({a for c in changes for a in c["change"]["actions"]})
    return {"decision": "deny" if v else "allow", "violations": v, "rules_checked": sorted(RULES),
            "est_monthly_cost_usd": cost, "external_checks": {k: {kk: vv for kk, vv in t.items() if kk != "denials"}
                                                              for k, t in external.items()},
            "approval_bounds": {"allowed_actions": actions, "max_changes": len(changes),
                                "account": cfg.account_id, "workspace": cfg.workspace,
                                "ttl_seconds": cfg.approval_ttl_seconds}}


def _run_opa(plan, existing) -> dict:
    if not shutil.which("opa"):
        return {"status": "not installed (Python rules enforced; Rego in policies/sandbox.rego)", "rule": "P003"}
    r = subprocess.run(["opa", "eval", "-I", "-f", "json", "-d", str(ROOT / "policies" / "sandbox.rego"),
                        "data.sp06.sandbox.deny"], input=json.dumps(plan), capture_output=True, text=True)
    if r.returncode != 0:
        return {"status": f"opa error: {r.stderr.strip()[:200]}", "rule": "P003", "denials": ["OPA evaluation failed (fail closed)"]}
    vals = json.loads(r.stdout)["result"][0]["expressions"][0]["value"]
    seen = {x["message"] for x in existing}
    return {"status": "ran", "rule": "P003", "denials": [m for m in vals if not any(m.split(' ', 1)[-1] in s for s in seen)]}


def _run_checkov(workdir) -> dict:
    if not workdir or not shutil.which("checkov"):
        return {"status": "not installed (S3/network checks covered by P006-P008)", "rule": "P007"}
    r = subprocess.run(["checkov", "-d", str(workdir), "--framework", "terraform", "-o", "json", "--quiet"],
                       capture_output=True, text=True)
    try:
        failed = json.loads(r.stdout).get("summary", {}).get("failed", 0)
    except Exception:
        return {"status": "checkov output unreadable", "rule": "P007", "denials": ["Checkov result unreadable (fail closed)"]}
    return {"status": "ran", "rule": "P007", "failed_checks": failed, "denials": [f"Checkov reported {failed} failed checks"] if failed else []}
