"""IaC agent: minimal Terraform root config calling approved modules; validate; patch tags."""
from __future__ import annotations

import json
import shutil
from pathlib import Path

from ..config import ROOT
from ..models import ResourceSpec, sha256_hex

VERSIONS = '''terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.40"
    }
  }

  backend "local" {
    path = "state/terraform.tfstate"
  }
}

provider "aws" {
  region              = var.region
  allowed_account_ids = [var.account_id]
}
'''

VARIABLES = '''variable "name_prefix" {
  type = string
}

variable "region" {
  type = string
}

variable "account_id" {
  type = string
}

variable "vpc_cidr" {
  type = string
}

variable "tags" {
  type = map(string)
}

variable "extra_tags" {
  type    = map(map(string))
  default = {}
}
'''

MODULE_BLOCKS = {
    "network": '''module "network" {
  source      = "./modules/network"
  name_prefix = var.name_prefix
  vpc_cidr    = var.vpc_cidr
  tags        = var.tags
  extra_tags  = var.extra_tags
}
''',
    "storage": '''module "storage" {
  source      = "./modules/storage"
  name_prefix = var.name_prefix
  account_id  = var.account_id
  tags        = var.tags
  extra_tags  = var.extra_tags
}
''',
}
PROTECTED = ("versions.tf", "variables.tf")


def protected_digest(workdir: Path) -> str:
    """Digest of provider/backend/variable declarations (NFR-03: protect provider settings)."""
    return sha256_hex("".join((Path(workdir) / f).read_text() for f in PROTECTED))


def generate(spec: ResourceSpec, selection: dict, workdir: Path, account_id: str) -> dict:
    wd = Path(workdir)
    wd.mkdir(parents=True, exist_ok=True)
    wd.chmod(0o700)
    mods = [{"name": s["need"], "source": s["need"], "module_id": s["module_id"]} for s in selection["selected"]]
    for m in mods:
        shutil.copytree(ROOT / "terraform" / "modules" / m["source"], wd / "modules" / m["source"], dirs_exist_ok=True)
    (wd / "versions.tf").write_text(VERSIONS)
    (wd / "variables.tf").write_text(VARIABLES)
    (wd / "main.tf").write_text("\n".join(MODULE_BLOCKS[m["name"]] for m in mods))
    prior = {}
    if (wd / "terraform.tfvars.json").exists():
        prior = json.loads((wd / "terraform.tfvars.json").read_text()).get("extra_tags", {})
    tfvars = {"name_prefix": spec.name_prefix, "region": spec.request.region, "account_id": account_id,
              "vpc_cidr": spec.request.vpc_cidr, "tags": spec.required_tags, "extra_tags": prior}
    (wd / "terraform.tfvars.json").write_text(json.dumps(tfvars, indent=2, sort_keys=True) + "\n")
    (wd / "sp06.manifest.json").write_text(json.dumps({"modules": mods}, indent=2))
    return {"files": sorted(str(p.relative_to(wd)) for p in wd.rglob("*.tf")) + ["terraform.tfvars.json"],
            "modules": [m["module_id"] for m in mods], "protected_digest": protected_digest(wd)}


def validate(runner) -> dict:
    """FR-02: format, schema (validate) and initialization."""
    init, fmt, val = runner.init(), runner.fmt_check(), runner.validate()
    return {"ok": init["ok"] and fmt["ok"] and val["ok"], "init": init, "fmt": fmt, "validate": val}


def accept_extra_tags(workdir: Path, patch: dict[str, dict[str, str]]) -> dict:
    """Update code to accommodate intentional drift: merge {resource_key: {tag: value}}."""
    p = Path(workdir) / "terraform.tfvars.json"
    tfvars = json.loads(p.read_text())
    for key, tags in patch.items():
        tfvars["extra_tags"].setdefault(key, {}).update(tags)
    p.write_text(json.dumps(tfvars, indent=2, sort_keys=True) + "\n")
    return tfvars["extra_tags"]
