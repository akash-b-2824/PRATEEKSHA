from __future__ import annotations

import shutil
from pathlib import Path

from .sim import DestroyNotAuthorized, LockError, SimConsole, SimRunner, StalePlanError  # noqa: F401


def make_runner(settings, workdir: Path):
    if settings.backend == "terraform":
        from .real import TerraformRunner
        binary = shutil.which("terraform") or shutil.which("tofu")
        if not binary:
            raise RuntimeError("SP06_BACKEND=terraform but neither terraform nor tofu is on PATH")
        return TerraformRunner(workdir, binary, settings.account_id, settings.workspace)
    return SimRunner(workdir, settings.account_id, settings.workspace)
