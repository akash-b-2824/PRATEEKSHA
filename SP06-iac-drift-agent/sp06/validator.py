"""Independent validation: re-checks outcomes from raw files, without using the agents."""
from __future__ import annotations

import json
import re
import stat
from pathlib import Path

from .audit import verify_chain


def independent_validate(run_dir: Path, expect_resources: bool = True) -> list[dict]:
    run_dir = Path(run_dir)
    checks = []

    def chk(name, ok, detail=""):
        checks.append({"check": name, "passed": bool(ok), "detail": detail})

    ctx = json.loads((run_dir / "ctx.json").read_text())
    req = ctx["committed_spec"]["request"]
    cloud = json.loads((run_dir / ".sandbox" / "cloud.json").read_text())["resources"]
    state = json.loads((run_dir / "state" / "terraform.tfstate.json").read_text())["resources"]
    types = [r["type"] for r in cloud.values()]
    if expect_resources:
        chk("vpc present iff network requested", ("aws_vpc" in types) == req["want_network"])
        chk("bucket present iff storage requested", ("aws_s3_bucket" in types) == req["want_storage"])
        for addr, r in cloud.items():
            if "tags" in r["attrs"]:
                t = r["attrs"]["tags"]
                chk(f"required tags on {addr}", t.get("Owner") == req["owner"] and t.get("Environment") == req["environment"]
                    and t.get("ManagedBy") == "terraform", str({k: t.get(k) for k in ("Owner", "Environment", "ManagedBy")}))
        for addr, r in cloud.items():
            a = r["attrs"]
            if r["type"] == "aws_s3_bucket_public_access_block":
                chk("S3 public access fully blocked", all(a.values()))
            if r["type"] == "aws_s3_bucket_server_side_encryption_configuration":
                chk("S3 encryption enabled", a["sse_algorithm"] in ("AES256", "aws:kms"))
    chk("state matches real resources", state == cloud)
    ok, msg = verify_chain(run_dir / "audit.jsonl")
    chk("audit chain intact", ok, msg)
    events = [json.loads(ln) for ln in (run_dir / "audit.jsonl").read_text().splitlines()]
    applied_ids = [e["data"]["plan_id"] for e in events if e["event"] == "apply_started"]
    bad = []
    for pid in applied_ids:
        pf = run_dir / "plans" / f"{pid}.tfplan.json"
        if pf.exists() and any("delete" in c["change"]["actions"]
                               for c in json.loads(pf.read_text())["plan"]["resource_changes"]):
            bad.append(pid)
    chk("no applied plan contained delete/replace", not bad, f"{len(applied_ids)} applies checked")
    plans = list((run_dir / "plans").glob("*.json")) if (run_dir / "plans").exists() else []
    chk("plan files are owner-only (0600)", all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in plans), f"{len(plans)} files")
    leaked = [str(p.name) for p in run_dir.rglob("*.json*") if re.search(r"AKIA[0-9A-Z]{16}|BEGIN (RSA )?PRIVATE KEY", p.read_text())]
    chk("no secrets in run artifacts", not leaked, str(leaked))
    return checks
