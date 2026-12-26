"""`python -m sp06 demo` runs the four acceptance scenarios end to end and writes artifacts/."""
from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

from .config import ROOT, Settings
from .engine import DestroyNotAuthorized, SimConsole
from .validator import independent_validate
from .workflow import Workflow

VPC, SUBNET, BUCKET = ("module.network.aws_vpc.this", "module.network.aws_subnet.private",
                       "module.storage.aws_s3_bucket.this")
REQUEST = {"owner": "akash", "region": "us-east-1", "environment": "sandbox", "budget_usd_month": 20}


def _h(t):
    print(f"\n=== {t} ===")


def run_demo(out: Path | None = None) -> bool:
    out = Path(out or ROOT / "artifacts")
    runs = out / "demo-runs"
    shutil.rmtree(runs, ignore_errors=True)
    out.mkdir(exist_ok=True)
    cfg = Settings(runs_root=runs)
    results: list[dict] = []

    def ac(name, ok, evidence):
        results.append({"id": name, "passed": bool(ok), "evidence": evidence})
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}: {evidence}")

    # ---- AC-01 -------------------------------------------------------------
    _h("AC-01 valid request -> generated module validates -> approved plan provisions resources")
    wf = Workflow.create(cfg, REQUEST)
    b1 = wf.prepare()
    print(f"  plan {b1['plan_id']} summary={b1['summary']} policy={b1['policy']['decision']} cost=${b1['policy']['est_monthly_cost_usd']}")
    wf.approve(b1["plan_id"])
    r1 = wf.apply(b1["plan_id"])
    console = SimConsole(wf.dir)
    ac("AC-01", r1["status"] == "applied" and r1["verification"]["plan_empty"] and len(console.known_addresses()) == 6,
       f"applied {r1['applied_changes']} resources; repeat plan empty={r1['verification']['plan_empty']}")

    # ---- AC-02 (intentional drift) -----------------------------------------
    _h("AC-02a console adds tag CostCenter (intentional) -> refresh-only -> accept by updating code")
    console.set_tag(VPC, "CostCenter", "cc-1234")
    d = wf.detect_drift(intent="intentional")
    rep = d["report"]
    print(f"  refresh-only found {[i['address'] for i in rep['items']]}; recommendation={rep['recommendation']}")
    acc = wf.accept_drift()
    ac("AC-02a", rep["recommendation"] == "accept_update_code" and acc["status"] == "applied"
       and acc["verification"]["plan_empty"], f"code updated {acc.get('code_change')}; repeat plan empty={acc['verification']['plan_empty']}")

    _h("AC-02b console changes Owner tag (unauthorized) -> refresh-only -> normal plan restores")
    console.set_tag(BUCKET, "Owner", "someone-else")
    d = wf.detect_drift(intent="unknown")
    rep, rp = d["report"], d["restore_plan"]
    print(f"  recommendation={rep['recommendation']} restore plan={rp['summary']} policy={rp['policy']['decision']}")
    wf.approve(rp["plan_id"])
    r2 = wf.apply(rp["plan_id"])
    owner = json.loads((wf.dir / ".sandbox" / "cloud.json").read_text())["resources"][BUCKET]["attrs"]["tags"]["Owner"]
    ac("AC-02b", rep["recommendation"] == "restore_apply_plan" and r2["status"] == "applied" and owner == "akash"
       and r2["verification"]["plan_empty"], f"Owner tag restored to {owner!r}; repeat plan empty={r2['verification']['plan_empty']}")

    # ---- AC-03 ---------------------------------------------------------------
    _h("AC-03 approve a plan, then alter it -> digest mismatch blocks apply, new review")
    console.set_tag(SUBNET, "Environment", "prod")
    d = wf.detect_drift("unknown")
    pid = d["restore_plan"]["plan_id"]
    wf.approve(pid)
    pf = Path(d["restore_plan"]["path"])
    doc = json.loads(pf.read_text())
    for c in doc["plan"]["resource_changes"]:
        if c["change"]["after"] and "tags" in c["change"]["after"]:
            c["change"]["after"]["tags"]["Owner"] = "attacker"
    pf.write_text(json.dumps(doc, indent=2, sort_keys=True))
    r3 = wf.apply(pid)
    print(f"  apply -> {r3['status']} ({r3.get('code')}); new plan: {r3.get('new_plan')}")
    still_drifted = json.loads((wf.dir / ".sandbox" / "cloud.json").read_text())["resources"][SUBNET]["attrs"]["tags"]["Environment"] == "prod"
    ac("AC-03", r3["status"] == "blocked" and r3["code"] == "digest_mismatch" and "new_plan" in r3 and still_drifted,
       "tampered plan was not applied; fresh plan created for re-review")
    wf.approve(r3["new_plan"]["plan_id"])
    r3b = wf.apply(r3["new_plan"]["plan_id"])
    print(f"  re-reviewed plan applied -> {r3b['status']}, repeat plan empty={r3b['verification']['plan_empty']}")

    # ---- AC-04 ---------------------------------------------------------------
    _h("AC-04 prohibited delete -> policy denies, resource remains")
    b4 = wf.change_request({**REQUEST, "want_storage": False})
    ap = wf.approve(b4["plan_id"])
    try:
        wf.runner.apply(Path(b4["path"]))
        bypass = "NOT BLOCKED"
    except DestroyNotAuthorized as e:
        bypass = f"engine refused: {e}"
    exists = BUCKET in console.known_addresses()
    print(f"  policy={b4['policy']['decision']} violations={[v['rule'] for v in b4['policy']['violations']][:3]}... approval={ap['status']} bypass={bypass}")
    ac("AC-04", b4["policy"]["decision"] == "deny" and ap["status"] == "refused" and exists and bypass.startswith("engine refused"),
       "delete denied by policy (P003), approval refused, direct apply refused, bucket still exists")

    # ---- independent validation + cleanup -------------------------------------
    _h("Independent validation (reads raw files, not the agents)")
    checks = independent_validate(wf.dir)
    for c in checks:
        print(f"  [{'PASS' if c['passed'] else 'FAIL'}] {c['check']} {c['detail']}")
    _h("D7 cleanup needs separate authorization")
    denied = wf.cleanup(None)
    os.environ[cfg.cleanup_token_env] = "lab-cleanup-authorization"
    cleaned = wf.cleanup("lab-cleanup-authorization")
    os.environ.pop(cfg.cleanup_token_env, None)
    print(f"  without token: {denied['status']}; with token: {cleaned['status']} ({len(cleaned.get('destroyed', []))} resources)")
    post = independent_validate(wf.dir, expect_resources=False)
    cleanup_ok = denied["status"] == "denied" and cleaned["status"] == "cleaned" and all(c["passed"] for c in post)

    # ---- artifacts ------------------------------------------------------------
    for sub in ("plans", "evidence"):
        shutil.rmtree(out / sub, ignore_errors=True)
    (out / "plans").mkdir()
    for p in (wf.dir / "plans").glob("*.json"):
        shutil.copy(p, out / "plans" / p.name)
    shutil.copytree(wf.dir / "evidence", out / "evidence")
    shutil.copy(wf.dir / "audit.jsonl", out / "approval-audit.jsonl")
    shutil.copy(wf.dir / "trace.json", out / "trace.json")
    policy_results = {pid: {"kind": v["kind"], "decision": v["policy"]["decision"], "violations": v["policy"]["violations"],
                            "summary": v["summary"]} for pid, v in wf.ctx["plans"].items()}
    (out / "policy-results.json").write_text(json.dumps(policy_results, indent=2))
    (out / "independent-validation.json").write_text(json.dumps({"before_cleanup": checks, "after_cleanup": post}, indent=2))
    ok = all(r["passed"] for r in results) and all(c["passed"] for c in checks) and cleanup_ok
    lines = ["# Acceptance report", "", "| Scenario | Result | Evidence |", "|---|---|---|"]
    lines += [f"| {r['id']} | {'PASS' if r['passed'] else 'FAIL'} | {r['evidence']} |" for r in results]
    lines += [f"| D7 cleanup | {'PASS' if cleanup_ok else 'FAIL'} | denied without token, destroyed {len(cleaned.get('destroyed', []))} with token |",
              f"| Independent validation | {'PASS' if all(c['passed'] for c in checks) else 'FAIL'} | {len(checks)} checks |",
              "", f"Backend: {wf.runner.name} (sandbox simulator unless SP06_BACKEND=terraform)"]
    (out / "acceptance-report.md").write_text("\n".join(lines) + "\n")
    (runs / ".approval_key").unlink(missing_ok=True)  # demo signing key is not an artifact
    print(f"\nOVERALL: {'PASS' if ok else 'FAIL'}  (artifacts in {out})")
    return ok
