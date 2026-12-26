import json
import threading
from pathlib import Path

import pytest

from sp06.audit import verify_chain
from sp06.engine import LockError, SimConsole, SimRunner
from sp06.validator import independent_validate
from sp06.workflow import Workflow
from tests.conftest import REQ

VPC, BUCKET = "module.network.aws_vpc.this", "module.storage.aws_s3_bucket.this"


def provisioned(cfg):
    wf = Workflow.create(cfg, REQ)
    b = wf.prepare()
    assert b["policy"]["decision"] == "allow" and b["summary"] == {"create": 6}
    wf.approve(b["plan_id"])
    r = wf.apply(b["plan_id"])
    assert r["status"] == "applied" and r["verification"]["plan_empty"]
    return wf


def test_ac01_provision_and_empty_repeat_plan(cfg):
    wf = provisioned(cfg)
    assert all(c["passed"] for c in independent_validate(wf.dir))
    assert (wf.dir / "evidence").exists()


def test_ac02_restore_unauthorized_drift(cfg):
    wf = provisioned(cfg)
    SimConsole(wf.dir).set_tag(VPC, "Owner", "mallory")
    d = wf.detect_drift("unknown")
    assert d["report"]["recommendation"] == "restore_apply_plan"
    assert d["report"]["items"][0]["tag_changed"]["Owner"] == {"from": "akash", "to": "mallory"}
    assert d["restore_plan"]["summary"] == {"update": 1}
    wf.approve(d["restore_plan"]["plan_id"])
    assert wf.apply(d["restore_plan"]["plan_id"])["verification"]["plan_empty"]


def test_refresh_only_does_not_restore(cfg):
    wf = provisioned(cfg)
    SimConsole(wf.dir).set_tag(VPC, "Owner", "mallory")
    d = wf.detect_drift("unknown")
    wf.approve(d["refresh_plan"]["plan_id"])
    wf.apply(d["refresh_plan"]["plan_id"])
    cloud = json.loads((wf.dir / ".sandbox" / "cloud.json").read_text())["resources"][VPC]
    assert cloud["attrs"]["tags"]["Owner"] == "mallory"  # still drifted in the real world


def test_accept_intentional_drift_updates_code(cfg):
    wf = provisioned(cfg)
    SimConsole(wf.dir).set_tag(VPC, "CostCenter", "cc-1")
    d = wf.detect_drift("intentional")
    assert d["report"]["recommendation"] == "accept_update_code"
    r = wf.accept_drift()
    assert r["status"] == "applied" and r["verification"]["plan_empty"]
    assert json.loads((wf.dir / "terraform.tfvars.json").read_text())["extra_tags"] == {"vpc": {"CostCenter": "cc-1"}}


def test_intentional_claim_cannot_accept_security_drift(cfg):
    wf = provisioned(cfg)
    SimConsole(wf.dir).set_attr("module.storage.aws_s3_bucket_public_access_block.this", "block_public_acls", False)
    d = wf.detect_drift("intentional")
    assert d["report"]["recommendation"] == "restore_apply_plan"
    assert d["report"]["items"][0]["security_relevant"]
    assert wf.accept_drift()["status"] == "refused"


def test_deleted_resource_is_recreated_not_ignored(cfg):
    wf = provisioned(cfg)
    SimConsole(wf.dir).delete_resource(VPC)
    d = wf.detect_drift("unknown")
    assert d["report"]["items"][0]["deleted"] and d["restore_plan"]["summary"] == {"create": 1}


def test_ac03_tampered_plan_is_blocked_and_replanned(cfg):
    wf = provisioned(cfg)
    SimConsole(wf.dir).set_tag(VPC, "Owner", "mallory")
    d = wf.detect_drift("unknown")
    pid, path = d["restore_plan"]["plan_id"], Path(d["restore_plan"]["path"])
    wf.approve(pid)
    doc = json.loads(path.read_text())
    doc["plan"]["resource_changes"][0]["change"]["after"]["tags"]["Owner"] = "attacker"
    path.write_text(json.dumps(doc))
    r = wf.apply(pid)
    assert r["status"] == "blocked" and r["code"] == "digest_mismatch" and "new_plan" in r
    assert json.loads((wf.dir / ".sandbox" / "cloud.json").read_text())["resources"][VPC]["attrs"]["tags"]["Owner"] == "mallory"


def test_expired_approval_blocks(cfg, clock):
    wf = provisioned(cfg)
    SimConsole(wf.dir).set_tag(VPC, "Owner", "m")
    d = wf.detect_drift("unknown")
    pid = d["restore_plan"]["plan_id"]
    wf.approve(pid)
    clock.t += cfg.approval_ttl_seconds + 1
    r = wf.apply(pid)
    assert r["code"] == "expired" and "new_plan" in r


def test_forged_approval_blocks(cfg):
    wf = provisioned(cfg)
    SimConsole(wf.dir).set_tag(VPC, "Owner", "m")
    pid = wf.detect_drift("unknown")["restore_plan"]["plan_id"]
    wf.approve(pid)
    wf.ctx["approvals"][pid]["approver"] = "someone-else"
    assert wf.apply(pid)["code"] == "bad_signature"


def test_approval_bound_to_account_and_workspace(cfg):
    from dataclasses import replace
    wf = provisioned(cfg)
    SimConsole(wf.dir).set_tag(VPC, "Owner", "m")
    pid = wf.detect_drift("unknown")["restore_plan"]["plan_id"]
    wf.approve(pid)
    for field, val, code in (("account_id", "999999999999", "account_mismatch"), ("workspace", "prod", "workspace_mismatch")):
        other = Workflow(replace(cfg, **{field: val}), wf.run_id)
        other.ctx = wf.ctx
        assert other.apply(pid)["code"] in {code, "stale_plan"}


def test_stale_state_blocks_apply(cfg):
    wf = provisioned(cfg)
    SimConsole(wf.dir).set_tag(VPC, "Owner", "m")
    first = wf.detect_drift("unknown")["restore_plan"]["plan_id"]
    wf.approve(first)
    SimConsole(wf.dir).set_tag(BUCKET, "Owner", "n")
    second = wf._plan("other")  # unrelated plan, then applied first
    wf.approve(second["plan_id"])
    assert wf.apply(second["plan_id"])["status"] == "applied"
    r = wf.apply(first)
    assert r["status"] == "blocked" and r["code"] == "stale_plan"


def test_ac04_delete_denied_and_resource_intact(cfg):
    wf = provisioned(cfg)
    b = wf.change_request({**REQ, "want_storage": False})
    assert b["policy"]["decision"] == "deny" and b["reverted_working_config"]
    assert any(v["rule"] == "P003" for v in b["policy"]["violations"])
    assert wf.approve(b["plan_id"])["status"] == "refused"
    assert wf.apply(b["plan_id"])["code"] == "no_approval"
    assert BUCKET in SimConsole(wf.dir).known_addresses()
    follow = wf.detect_drift("unknown")  # working config was reverted: no leftover deletion
    assert not follow["restore_plan"]["summary"]


def test_cidr_change_is_replace_and_denied(cfg):
    wf = provisioned(cfg)
    b = wf.change_request({**REQ, "vpc_cidr": "10.30.0.0/24"})
    assert "delete+create" in b["summary"] and b["policy"]["decision"] == "deny"


def test_tampering_provider_settings_is_denied(cfg):
    wf = provisioned(cfg)
    (wf.dir / "versions.tf").write_text((wf.dir / "versions.tf").read_text().replace("us-east-1", "x") + "# changed\n")
    b = wf._plan("integrity")
    assert any(v["rule"] == "P010" for v in b["policy"]["violations"])


def test_cleanup_requires_separate_authorization(cfg, monkeypatch):
    wf = provisioned(cfg)
    monkeypatch.delenv(cfg.cleanup_token_env, raising=False)
    assert wf.cleanup("anything")["status"] == "denied"
    monkeypatch.setenv(cfg.cleanup_token_env, "tok")
    assert wf.cleanup("wrong")["status"] == "denied"
    assert wf.cleanup("tok")["status"] == "cleaned" and not SimConsole(wf.dir).known_addresses()


def test_audit_chain_detects_tampering(cfg):
    wf = provisioned(cfg)
    assert verify_chain(wf.dir / "audit.jsonl")[0]
    lines = (wf.dir / "audit.jsonl").read_text().splitlines()
    lines[2] = lines[2].replace("allow", "deny")
    (wf.dir / "audit.jsonl").write_text("\n".join(lines) + "\n")
    assert not verify_chain(wf.dir / "audit.jsonl")[0]


def test_state_lock_single_writer(cfg, tmp_path):
    wf = provisioned(cfg)
    runner2 = SimRunner(wf.dir, cfg.account_id, cfg.workspace)
    with wf.runner.lock():
        with pytest.raises(LockError):
            runner2.plan(tmp_path / "x.json")


def test_plan_files_and_dirs_are_private(cfg):
    import stat
    wf = provisioned(cfg)
    assert stat.S_IMODE(wf.dir.stat().st_mode) == 0o700
    assert all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in (wf.dir / "plans").glob("*.json"))


def test_generated_terraform_is_formatted_and_valid(cfg):
    wf = Workflow.create(cfg, REQ)
    wf.prepare()
    assert wf.runner.fmt_check()["ok"] and wf.runner.validate()["ok"]
