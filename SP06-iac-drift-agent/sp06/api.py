"""FastAPI surface. Bound to 127.0.0.1 by `python -m sp06 serve`."""
from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

from .agents.architecture import SelectionError
from .agents.requirements import RequestError
from .catalog import Corpus
from .config import Settings
from .engine import SimConsole
from .validator import independent_validate
from .workflow import Workflow

app = FastAPI(title="SP-06 IaC provisioning and drift agent", version="1.0.0")
cfg = Settings()
corpus = Corpus()
STATIC = Path(__file__).parent / "static"


def _wf(run_id: str) -> Workflow:
    try:
        return Workflow.load(cfg, run_id)
    except KeyError:
        raise HTTPException(404, "unknown run")


class ApproveBody(BaseModel):
    approver: str = "arb-reviewer"
    plan_id: str | None = None


class ApplyBody(BaseModel):
    plan_id: str | None = None


class DriftBody(BaseModel):
    intent: str = "unknown"


class TagBody(BaseModel):
    address: str
    key: str
    value: str


class CleanupBody(BaseModel):
    token: str | None = None


@app.get("/health")
def health():
    return {"status": "ok", "backend": cfg.backend, "account": cfg.account_id}


@app.get("/catalog/search")
def catalog_search(q: str, kind: str | None = None):
    return corpus.search(q, kind=kind, k=5)


@app.post("/requests")
def submit(body: dict):
    try:
        wf = Workflow.create(cfg, body)
        return {"run_id": wf.run_id, "plan": wf.prepare()}
    except RequestError as e:
        raise HTTPException(422, e.errors)
    except SelectionError as e:
        raise HTTPException(409, str(e))


@app.post("/runs/{run_id}/approve")
def approve(run_id: str, body: ApproveBody):
    return _wf(run_id).approve(body.plan_id, body.approver)


@app.post("/runs/{run_id}/apply")
def apply(run_id: str, body: ApplyBody):
    return _wf(run_id).apply(body.plan_id)


@app.post("/runs/{run_id}/drift/detect")
def drift_detect(run_id: str, body: DriftBody):
    return _wf(run_id).detect_drift(body.intent)


@app.post("/runs/{run_id}/drift/accept")
def drift_accept(run_id: str):
    return _wf(run_id).accept_drift()


@app.post("/runs/{run_id}/sandbox/console-tag")
def console_tag(run_id: str, body: TagBody):
    """Lab helper that plays the operator making a manual console change."""
    wf = _wf(run_id)
    try:
        SimConsole(wf.dir).set_tag(body.address, body.key, body.value)
    except KeyError:
        raise HTTPException(404, "unknown resource address")
    return {"status": "changed", "address": body.address}


@app.get("/runs/{run_id}/trace")
def trace(run_id: str):
    return _wf(run_id).trace.items()


@app.get("/runs/{run_id}/audit")
def audit(run_id: str):
    return _wf(run_id).audit.entries()


@app.get("/runs/{run_id}/validate")
def validate(run_id: str):
    return independent_validate(_wf(run_id).dir)


@app.post("/runs/{run_id}/cleanup")
def cleanup(run_id: str, body: CleanupBody):
    return _wf(run_id).cleanup(body.token)


# ---- dashboard + read models ---------------------------------------------
@app.get("/", include_in_schema=False)
def index():
    return FileResponse(STATIC / "index.html")


@app.get("/catalog")
def catalog_all():
    return [d for d in corpus.docs]


@app.get("/runs")
def runs():
    out = []
    for p in sorted(cfg.runs_root.glob("req-*/ctx.json")) if cfg.runs_root.exists() else []:
        ctx = json.loads(p.read_text())
        out.append({"run_id": p.parent.name, "owner": ctx["spec"]["request"]["owner"],
                    "environment": ctx["spec"]["request"]["environment"], "plans": len(ctx["plans"])})
    return out


@app.get("/runs/{run_id}")
def run_overview(run_id: str):
    return _wf(run_id).overview()


@app.get("/runs/{run_id}/resources")
def resources(run_id: str):
    return _wf(run_id).snapshot()


@app.get("/runs/{run_id}/drift/history")
def drift_history(run_id: str):
    return _wf(run_id).ctx.get("drift_history", [])


@app.post("/runs/{run_id}/change")
def change(run_id: str, body: dict):
    try:
        return _wf(run_id).change_request(body)
    except RequestError as e:
        raise HTTPException(422, e.errors)


@app.post("/runs/{run_id}/sandbox/tamper-plan")
def tamper(run_id: str, body: ApplyBody):
    wf = _wf(run_id)
    return wf.lab_tamper_plan(body.plan_id or wf.ctx["latest_plan_id"])


@app.delete("/runs/{run_id}")
def reset(run_id: str):
    if not re.fullmatch(r"req-[0-9a-f]{8}", run_id):
        raise HTTPException(400, "bad run id")
    target = (cfg.runs_root / run_id).resolve()
    if cfg.runs_root.resolve() not in target.parents:
        raise HTTPException(400, "bad path")
    shutil.rmtree(target, ignore_errors=True)
    return {"status": "reset"}


class AttrBody(BaseModel):
    address: str
    attr: str
    value: bool | str | int


class AddrBody(BaseModel):
    address: str


@app.post("/runs/{run_id}/sandbox/console-attr")
def console_attr(run_id: str, body: AttrBody):
    """Lab helper: operator flips a setting (for example disables S3 public access block) by hand."""
    try:
        SimConsole(_wf(run_id).dir).set_attr(body.address, body.attr, body.value)
    except KeyError:
        raise HTTPException(404, "unknown resource address")
    return {"status": "changed"}


@app.post("/runs/{run_id}/sandbox/console-delete")
def console_delete(run_id: str, body: AddrBody):
    """Lab helper: operator deletes a resource by hand."""
    try:
        SimConsole(_wf(run_id).dir).delete_resource(body.address)
    except KeyError:
        raise HTTPException(404, "unknown resource address")
    return {"status": "deleted"}


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    from fastapi.responses import Response
    return Response(status_code=204)
