"""Runner that drives a real Terraform/OpenTofu binary. Same interface as SimRunner.

NOTE: written against the documented CLI but not exercised in this repo's CI (no cloud
credentials in the lab laptop). Use SP06_BACKEND=terraform in a sandbox account only.
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from .sim import DestroyNotAuthorized, StalePlanError


class TerraformRunner:
    name = "terraform"

    def __init__(self, workdir: Path, binary: str, account: str, workspace: str):
        self.dir, self.bin, self.account, self.workspace = Path(workdir), binary, account, workspace

    def _run(self, *args, check=True):
        env = {**os.environ, "TF_IN_AUTOMATION": "1", "TF_INPUT": "0"}
        r = subprocess.run([self.bin, *args], cwd=self.dir, capture_output=True, text=True, env=env)
        if check and r.returncode not in (0, 2):
            raise RuntimeError(f"{self.bin} {' '.join(args)} failed: {r.stderr.strip()[:500]}")
        return r

    def init(self):
        r = self._run("init", "-input=false", "-backend=true", check=False)
        return {"ok": r.returncode == 0, "detail": r.stderr.strip()[:300]}

    def fmt_check(self):
        r = self._run("fmt", "-check", "-recursive", check=False)
        return {"ok": r.returncode == 0, "files_needing_format": r.stdout.split()}

    def validate(self):
        r = self._run("validate", "-json", check=False)
        d = json.loads(r.stdout or "{}")
        return {"ok": d.get("valid", False), "errors": [x.get("summary") for x in d.get("diagnostics", [])]}

    def state_serial(self) -> int:
        p = self.dir / "state" / "terraform.tfstate"
        return json.loads(p.read_text())["serial"] if p.exists() else 0

    def plan(self, out: Path, refresh_only: bool = False) -> dict:
        out = Path(out)
        out.parent.mkdir(parents=True, exist_ok=True)
        args = ["plan", "-input=false", "-lock=true", f"-out={out}"] + (["-refresh-only"] if refresh_only else [])
        self._run(*args)
        out.chmod(0o600)
        plan = self.show_json(out)
        plan["mode"] = "refresh_only" if refresh_only else "normal"
        plan["meta"] = {"workspace": self.workspace, "account": self.account, "state_serial": self.state_serial()}
        return plan

    def show_json(self, planfile: Path) -> dict:
        return json.loads(self._run("show", "-json", str(planfile)).stdout)

    def apply(self, planfile: Path, allow_destroy: bool = False) -> dict:
        plan = self.show_json(planfile)
        if not allow_destroy and any("delete" in c["change"]["actions"] for c in plan.get("resource_changes", [])):
            raise DestroyNotAuthorized("plan contains delete/replace and destroy is not authorized")
        r = self._run("apply", "-input=false", "-lock=true", str(planfile), check=False)
        if r.returncode != 0:
            if "stale" in r.stderr.lower():
                raise StalePlanError(r.stderr.strip()[:300])
            raise RuntimeError(r.stderr.strip()[:500])
        return {"applied_changes": len(plan.get("resource_changes", [])), "new_serial": self.state_serial()}

    def destroy_all(self) -> list[str]:
        r = self._run("destroy", "-auto-approve", "-input=false")
        return [ln for ln in r.stdout.splitlines() if "Destroying" in ln]
