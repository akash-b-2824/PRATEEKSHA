import pytest

from sp06.agents import architecture, policy, requirements
from sp06.agents.requirements import RequestError
from sp06.catalog import Corpus
from sp06.redact import redact
from tests.conftest import REQ


def test_requirements_validates_and_normalizes():
    s = requirements.run(REQ)
    assert s.needs == ["network", "storage"] and s.required_tags["ManagedBy"] == "terraform"
    assert requirements.run(REQ).request_id == s.request_id  # deterministic


def test_requirements_free_text():
    s = requirements.run("owner=akash region=eu-west-1 env=dev budget=$15 storage=no")
    assert s.needs == ["network"] and s.request.budget_usd_month == 15


@pytest.mark.parametrize("bad", [
    {**REQ, "owner": "X"}, {**REQ, "region": "mars"}, {**REQ, "budget_usd_month": -1},
    {**REQ, "environment": "staging"}, {**REQ, "vpc_cidr": "10.0.0.1/24"}, {**REQ, "want_network": False, "want_storage": False},
])
def test_requirements_rejects_invalid(bad):
    with pytest.raises(RequestError):
        requirements.run(bad)


def test_architecture_picks_approved_module_and_rejects_others():
    sel = architecture.run(requirements.run({**REQ, "environment": "sandbox"}), Corpus())
    assert [s["module_id"] for s in sel["selected"]] == ["network-vpc-basic", "storage-s3-secure"]
    reasons = {r["module_id"]: r["reason"] for r in sel["rejected"]}
    assert "network-nat-gateway" in reasons and "storage-s3-public-website" in reasons
    assert sel["est_monthly_cost_usd"] == 0.46


def test_architecture_fails_when_over_budget():
    with pytest.raises(architecture.SelectionError):
        architecture.run(requirements.run({**REQ, "budget_usd_month": 0.1}), Corpus())


def test_policy_denies_prod_region_budget(cfg):
    spec = requirements.run({**REQ, "region": "ap-south-1", "environment": "prod", "budget_usd_month": 0.2})
    sel = {"est_monthly_cost_usd": 0.46}
    d = policy.evaluate({"resource_changes": [], "meta": {"account": cfg.account_id, "workspace": cfg.workspace}}, spec, sel, cfg)
    assert {v["rule"] for v in d["violations"]} >= {"P001", "P002", "P004"} and d["decision"] == "deny"


def test_policy_denies_wrong_account_and_unapproved_type(cfg):
    spec = requirements.run(REQ)
    plan = {"meta": {"account": "999999999999", "workspace": cfg.workspace}, "resource_changes": [
        {"address": "aws_instance.x", "type": "aws_instance", "change": {"actions": ["create"], "before": None, "after": {}}}]}
    rules = {v["rule"] for v in policy.evaluate(plan, spec, {"est_monthly_cost_usd": 0}, cfg)["violations"]}
    assert {"P008", "P009"} <= rules


def test_policy_blocks_weakened_s3(cfg):
    spec = requirements.run(REQ)
    plan = {"meta": {"account": cfg.account_id, "workspace": cfg.workspace}, "resource_changes": [
        {"address": "a", "type": "aws_s3_bucket_public_access_block", "change": {"actions": ["update"], "before": {},
         "after": {"block_public_acls": False, "block_public_policy": True, "ignore_public_acls": True, "restrict_public_buckets": True}}}]}
    assert any(v["rule"] == "P007" for v in policy.evaluate(plan, spec, {"est_monthly_cost_usd": 0}, cfg)["violations"])


def test_redaction():
    out = redact({"password": "x", "note": "key AKIAABCDEFGHIJKLMNOP", "nested": [{"api_key": "z"}]})
    assert out["password"] == "***REDACTED***" and "AKIA" not in out["note"] and out["nested"][0]["api_key"] == "***REDACTED***"


def test_rag_finds_runbook():
    top = Corpus().search("refresh-only plan does not restore infrastructure", kind="runbook", k=1)[0]
    assert top["doc"]["id"] == "RB-DRIFT-01"
