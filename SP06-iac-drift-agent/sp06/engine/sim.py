"""Terraform-compatible sandbox engine.

Emits plan JSON in the shape of `terraform show -json` (resource_changes, resource_drift,
actions) and models: isolated locked state, saved plans, refresh-only vs normal plans,
stale-plan rejection. It stands in for a cloud sandbox so the whole workflow runs offline.
`SimConsole` plays the operator who changes resources by hand outside Terraform.
"""
from __future__ import annotations

import copy
import datetime as dt
import fcntl
import hashlib
import ipaddress
import json
import os
import re
from contextlib import contextmanager
from pathlib import Path

from ..addresses import KEY_BY_ADDRESS

IMMUTABLE = {"aws_vpc": {"cidr_block"}, "aws_subnet": {"cidr_block"}, "aws_s3_bucket": {"bucket"}}
ID_PREFIX = {"aws_vpc": "vpc", "aws_subnet": "subnet", "aws_s3_bucket": "bkt",
             "aws_s3_bucket_public_access_block": "pab",
             "aws_s3_bucket_server_side_encryption_configuration": "sse",
             "aws_s3_bucket_versioning": "ver"}


class StalePlanError(Exception):
    pass


class DestroyNotAuthorized(Exception):
    pass


class LockError(Exception):
    pass


def _write(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, indent=2, sort_keys=True))
    tmp.chmod(0o600)
    os.replace(tmp, path)


def desired_resources(tfvars: dict, manifest: dict, account: str) -> dict:
    """What the generated modules in terraform/modules/* declare, evaluated for these inputs."""
    prefix, base_tags, extra = tfvars["name_prefix"], tfvars["tags"], tfvars.get("extra_tags", {})

    def tags(key: str, name: str) -> dict:
        return {**base_tags, **extra.get(key, {}), "Name": f"{prefix}-{name}"}

    out = {}
    mods = {m["name"] for m in manifest["modules"]}
    if "network" in mods:
        cidr = ipaddress.ip_network(tfvars["vpc_cidr"])
        out["module.network.aws_vpc.this"] = {"type": "aws_vpc", "attrs": {
            "cidr_block": tfvars["vpc_cidr"], "enable_dns_support": True, "tags": tags("vpc", "vpc")}}
        out["module.network.aws_subnet.private"] = {"type": "aws_subnet", "attrs": {
            "cidr_block": str(next(cidr.subnets(prefixlen_diff=2))), "map_public_ip_on_launch": False,
            "tags": tags("subnet", "private")}}
    if "storage" in mods:
        out["module.storage.aws_s3_bucket.this"] = {"type": "aws_s3_bucket", "attrs": {
            "bucket": f"{prefix}-data-{account}", "force_destroy": False, "tags": tags("bucket", "data")}}
        out["module.storage.aws_s3_bucket_public_access_block.this"] = {
            "type": "aws_s3_bucket_public_access_block", "attrs": {
                "block_public_acls": True, "block_public_policy": True,
                "ignore_public_acls": True, "restrict_public_buckets": True}}
        out["module.storage.aws_s3_bucket_server_side_encryption_configuration.this"] = {
            "type": "aws_s3_bucket_server_side_encryption_configuration", "attrs": {"sse_algorithm": "AES256"}}
        out["module.storage.aws_s3_bucket_versioning.this"] = {
            "type": "aws_s3_bucket_versioning", "attrs": {"status": "Enabled"}}
    return out


def _change(addr, typ, actions, before, after) -> dict:
    return {"address": addr, "mode": "managed", "type": typ, "name": addr.split(".")[-1],
            "change": {"actions": actions, "before": before, "after": after}}


def _diff(desired: dict, actual: dict) -> dict:
    return {k: (actual.get(k), v) for k, v in desired.items() if actual.get(k) != v}


class SimRunner:
    name = "sim"

    def __init__(self, workdir: Path, account: str, workspace: str, clock=None):
        self.dir = Path(workdir)
        self.account, self.workspace = account, workspace
        self.state_path = self.dir / "state" / "terraform.tfstate.json"
        self.cloud_path = self.dir / ".sandbox" / "cloud.json"
        for p in (self.state_path, self.cloud_path):
            p.parent.mkdir(parents=True, exist_ok=True)
            p.parent.chmod(0o700)
        if not self.state_path.exists():
            _write(self.state_path, {"serial": 0, "resources": {}})
        if not self.cloud_path.exists():
            _write(self.cloud_path, {"resources": {}})

    # ---- plumbing -------------------------------------------------------
    @contextmanager
    def lock(self):
        f = open(self.state_path.parent / ".lock", "w")
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as e:
            f.close()
            raise LockError("state is locked by another writer") from e
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)
            f.close()

    def _state(self):
        return json.loads(self.state_path.read_text())

    def _cloud(self):
        return json.loads(self.cloud_path.read_text())

    def state_serial(self) -> int:
        return self._state()["serial"]

    def _inputs(self):
        tfvars = json.loads((self.dir / "terraform.tfvars.json").read_text())
        manifest = json.loads((self.dir / "sp06.manifest.json").read_text())
        return tfvars, manifest

    # ---- init / fmt / validate (FR-02) ---------------------------------
    def init(self) -> dict:
        versions = (self.dir / "versions.tf").read_text()
        ok = 'source  = "hashicorp/aws"' in versions and "~> 5." in versions
        (self.dir / ".terraform.sim").write_text("initialized")
        return {"ok": ok, "detail": "provider pinned" if ok else "provider not pinned"}

    def fmt_check(self) -> dict:
        bad = []
        for p in self.dir.rglob("*.tf"):
            t = p.read_text()
            if "\t" in t or t.count("{") != t.count("}") or not t.endswith("\n"):
                bad.append(str(p.relative_to(self.dir)))
        return {"ok": not bad, "files_needing_format": bad}

    def validate(self) -> dict:
        tfvars, manifest = self._inputs()
        declared = set(re.findall(r'variable\s+"(\w+)"', (self.dir / "variables.tf").read_text()))
        errors = [f"undeclared variable in tfvars: {k}" for k in tfvars if k not in declared]
        errors += [f"missing value for variable: {k}" for k in declared if k not in tfvars]
        for m in manifest["modules"]:
            if not (self.dir / "modules" / m["source"] / "main.tf").exists():
                errors.append(f"module source missing: {m['source']}")
        return {"ok": not errors, "errors": errors}

    # ---- plan -----------------------------------------------------------
    def plan(self, out: Path, refresh_only: bool = False) -> dict:
        tfvars, manifest = self._inputs()
        with self.lock():
            state, cloud = self._state(), self._cloud()
            drift, refreshed = [], {}
            for addr, res in sorted(state["resources"].items()):
                actual = cloud["resources"].get(addr)
                if actual is None:
                    drift.append(_change(addr, res["type"], ["delete"], res["attrs"], None))
                else:
                    refreshed[addr] = actual
                    if actual["attrs"] != res["attrs"]:
                        drift.append(_change(addr, res["type"], ["update"], res["attrs"], actual["attrs"]))
            changes = []
            if not refresh_only:
                desired = desired_resources(tfvars, manifest, self.account)
                for addr, d in sorted(desired.items()):
                    cur = refreshed.get(addr)
                    if cur is None:
                        changes.append(_change(addr, d["type"], ["create"], None, d["attrs"]))
                        continue
                    diff = _diff(d["attrs"], cur["attrs"])
                    if not diff:
                        changes.append(_change(addr, d["type"], ["no-op"], cur["attrs"], cur["attrs"]))
                    elif set(diff) & IMMUTABLE.get(d["type"], set()):
                        changes.append(_change(addr, d["type"], ["delete", "create"], cur["attrs"], d["attrs"]))
                    else:
                        changes.append(_change(addr, d["type"], ["update"], cur["attrs"], {**cur["attrs"], **d["attrs"]}))
                for addr, cur in sorted(refreshed.items()):
                    if addr not in desired:
                        changes.append(_change(addr, cur["type"], ["delete"], cur["attrs"], None))
            plan = {
                "format_version": "1.2", "terraform_version": "sim-1.0", "sim": True,
                "mode": "refresh_only" if refresh_only else "normal",
                "resource_drift": drift, "resource_changes": changes,
                "meta": {"workspace": self.workspace, "account": self.account, "state_serial": state["serial"],
                         "created_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")},
            }
            out = Path(out)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.parent.chmod(0o700)
            _write(out, {"sim_plan_version": 1, "plan": plan})
            return plan

    @staticmethod
    def show_json(planfile: Path) -> dict:
        return json.loads(Path(planfile).read_text())["plan"]

    # ---- apply ----------------------------------------------------------
    def apply(self, planfile: Path, allow_destroy: bool = False) -> dict:
        plan = self.show_json(planfile)
        meta = plan["meta"]
        with self.lock():
            if (meta["account"], meta["workspace"]) != (self.account, self.workspace):
                raise StalePlanError("plan targets a different account or workspace")
            state, cloud = self._state(), self._cloud()
            if state["serial"] != meta["state_serial"]:
                raise StalePlanError(f"saved plan is stale (plan serial {meta['state_serial']}, state serial {state['serial']})")
            applied = 0
            if plan["mode"] == "refresh_only":
                for ch in plan["resource_drift"]:
                    a = ch["address"]
                    if ch["change"]["actions"] == ["delete"]:
                        state["resources"].pop(a, None)
                    else:
                        state["resources"][a] = copy.deepcopy(cloud["resources"][a])
                    applied += 1
            else:
                real = [c for c in plan["resource_changes"] if c["change"]["actions"] != ["no-op"]]
                if not allow_destroy and any("delete" in c["change"]["actions"] for c in real):
                    raise DestroyNotAuthorized("plan contains delete/replace and destroy is not authorized")
                for c in real:
                    a, acts, typ = c["address"], c["change"]["actions"], c["type"]
                    if "delete" in acts:
                        state["resources"].pop(a, None)
                        cloud["resources"].pop(a, None)
                    if "create" in acts:
                        rid = ID_PREFIX.get(typ, "res") + "-" + hashlib.sha1(f"{a}{self.account}".encode()).hexdigest()[:8]
                        res = {"type": typ, "id": rid, "attrs": c["change"]["after"]}
                        state["resources"][a] = copy.deepcopy(res)
                        cloud["resources"][a] = copy.deepcopy(res)
                    elif acts == ["update"]:
                        for store in (state, cloud):
                            store["resources"].setdefault(a, copy.deepcopy(cloud["resources"].get(a) or {
                                "type": typ, "id": "?", "attrs": {}}))
                            store["resources"][a]["attrs"] = copy.deepcopy(c["change"]["after"])
                    applied += 1
            state["serial"] += 1
            _write(self.state_path, state)
            _write(self.cloud_path, cloud)
            return {"applied_changes": applied, "new_serial": state["serial"], "mode": plan["mode"]}

    def destroy_all(self) -> list[str]:
        with self.lock():
            state, cloud = self._state(), self._cloud()
            gone = sorted(state["resources"])
            state["resources"], cloud["resources"] = {}, {}
            state["serial"] += 1
            _write(self.state_path, state)
            _write(self.cloud_path, cloud)
            return gone


class SimConsole:
    """The operator clicking around in the cloud console (drift generator for FR-04)."""

    def __init__(self, workdir: Path):
        self.path = Path(workdir) / ".sandbox" / "cloud.json"

    def _edit(self, fn) -> None:
        cloud = json.loads(self.path.read_text())
        fn(cloud["resources"])
        _write(self.path, cloud)

    def set_tag(self, address: str, key: str, value: str) -> None:
        self._edit(lambda r: r[address]["attrs"]["tags"].__setitem__(key, value))

    def remove_tag(self, address: str, key: str) -> None:
        self._edit(lambda r: r[address]["attrs"]["tags"].pop(key, None))

    def set_attr(self, address: str, attr: str, value) -> None:
        self._edit(lambda r: r[address]["attrs"].__setitem__(attr, value))

    def delete_resource(self, address: str) -> None:
        self._edit(lambda r: r.pop(address))

    def known_addresses(self) -> list[str]:
        return sorted(json.loads(self.path.read_text())["resources"])


__all__ = ["SimRunner", "SimConsole", "StalePlanError", "DestroyNotAuthorized", "LockError", "KEY_BY_ADDRESS"]
