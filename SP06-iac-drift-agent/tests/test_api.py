from fastapi.testclient import TestClient

import sp06.api as api
from sp06.config import Settings
from tests.conftest import REQ


def test_api_end_to_end(tmp_path):
    api.cfg = Settings(runs_root=tmp_path)
    c = TestClient(api.app)
    assert c.get("/health").json()["status"] == "ok"
    assert c.post("/requests", json={**REQ, "region": "bad"}).status_code == 422
    r = c.post("/requests", json=REQ).json()
    rid, pid = r["run_id"], r["plan"]["plan_id"]
    assert c.post(f"/runs/{rid}/apply", json={}).json()["code"] == "no_approval"
    assert c.post(f"/runs/{rid}/approve", json={"approver": "akash"}).json()["code"] == "separation_of_duties"
    assert c.post(f"/runs/{rid}/approve", json={}).json()["status"] == "approved"
    assert c.post(f"/runs/{rid}/apply", json={}).json()["verification"]["plan_empty"]
    c.post(f"/runs/{rid}/sandbox/console-tag", json={"address": "module.network.aws_vpc.this", "key": "Owner", "value": "x"})
    d = c.post(f"/runs/{rid}/drift/detect", json={"intent": "unknown"}).json()
    assert d["report"]["recommendation"] == "restore_apply_plan"
    v = {x["check"]: x["passed"] for x in c.get(f"/runs/{rid}/validate").json()}
    assert v["state matches real resources"] is False  # validator independently sees the drift
    assert v["audit chain intact"]
    assert c.get(f"/runs/{rid}/trace").json() and c.get(f"/runs/{rid}/audit").json()
    assert c.get("/catalog/search", params={"q": "encrypted bucket"}).json()[0]["doc"]["id"] == "storage-s3-secure"
    assert c.get("/runs/nope/trace").status_code == 404


def test_dashboard_features(tmp_path):
    api.cfg = Settings(runs_root=tmp_path)
    c = TestClient(api.app)
    assert "SP-06" in c.get("/").text
    assert len(c.get("/catalog").json()) >= 9
    r = c.post("/requests", json=REQ).json()
    rid, plan = r["run_id"], r["plan"]
    assert plan["cost"]["monthly_usd"] == 0.46 and plan["changes"]
    c.post(f"/runs/{rid}/approve", json={})
    c.post(f"/runs/{rid}/apply", json={})
    assert not any(x["drifted"] for x in c.get(f"/runs/{rid}/resources").json()["resources"])
    vpc = "module.network.aws_vpc.this"
    c.post(f"/runs/{rid}/sandbox/console-tag", json={"address": vpc, "key": "CostCenter", "value": "cc-9"})
    assert any(x["drifted"] for x in c.get(f"/runs/{rid}/resources").json()["resources"])
    d = c.post(f"/runs/{rid}/drift/detect", json={"intent": "intentional"}).json()
    assert d["report"]["recommendation"] == "accept_update_code"
    assert c.post(f"/runs/{rid}/drift/accept").json()["verification"]["plan_empty"]
    h = c.get(f"/runs/{rid}/drift/history").json()
    assert h[0]["classification"] == "intentional" and h[0]["resolution"] == "accepted in code"
    c.post(f"/runs/{rid}/sandbox/console-tag", json={"address": vpc, "key": "Owner", "value": "x"})
    pid = c.post(f"/runs/{rid}/drift/detect", json={"intent": "unknown"}).json()["restore_plan"]["plan_id"]
    c.post(f"/runs/{rid}/approve", json={"plan_id": pid})
    c.post(f"/runs/{rid}/sandbox/tamper-plan", json={"plan_id": pid})
    assert c.post(f"/runs/{rid}/apply", json={"plan_id": pid}).json()["code"] == "digest_mismatch"
    ch = c.post(f"/runs/{rid}/change", json={**REQ, "want_storage": False}).json()
    assert ch["policy"]["decision"] == "deny"
    assert c.get(f"/runs/{rid}").json()["plans"] and c.get("/runs").json()[0]["run_id"] == rid
    assert c.delete(f"/runs/{rid}").json()["status"] == "reset" and c.delete("/runs/../etc").status_code in (400, 404)
