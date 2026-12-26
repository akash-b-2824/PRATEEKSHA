"""Requirements agent: free text or JSON -> validated ResourceSpec."""
from __future__ import annotations

import re

from pydantic import ValidationError

from ..models import ResourceRequest, ResourceSpec, canonical, sha256_hex


class RequestError(ValueError):
    def __init__(self, errors):
        self.errors = errors
        super().__init__("; ".join(f"{e['field']}: {e['msg']}" for e in errors))


_ALIASES = {"budget": "budget_usd_month", "env": "environment", "cidr": "vpc_cidr"}


def parse_free_text(text: str) -> dict:
    """Parses `owner=alice region=us-east-1 environment=sandbox budget=20 storage=no`."""
    out: dict = {}
    for k, v in re.findall(r"([a-z_]+)\s*[=:]\s*([^\s,;]+)", text.lower()):
        k = _ALIASES.get(k, k)
        if k == "storage":
            out["want_storage"] = v not in ("no", "false", "none", "0")
        elif k == "network":
            out["want_network"] = v not in ("no", "false", "none", "0")
        elif k == "budget_usd_month":
            out[k] = float(v.lstrip("$"))
        else:
            out[k] = v
    return out


def run(raw: dict | str, request_id: str | None = None) -> ResourceSpec:
    data = parse_free_text(raw) if isinstance(raw, str) else dict(raw)
    try:
        req = ResourceRequest(**data)
    except ValidationError as e:
        raise RequestError([{"field": ".".join(map(str, x["loc"])), "msg": x["msg"]} for x in e.errors()]) from e
    except TypeError as e:
        raise RequestError([{"field": "request", "msg": str(e)}]) from e
    rid = request_id or "req-" + sha256_hex(canonical(req.model_dump()))[:8]
    needs = [n for n, want in (("network", req.want_network), ("storage", req.want_storage)) if want]
    if not needs:
        raise RequestError([{"field": "want_network/want_storage", "msg": "request must ask for at least one resource"}])
    return ResourceSpec(
        request_id=rid, request=req,
        name_prefix=f"{req.project}-{req.environment}-{rid[-4:]}",
        required_tags={"Owner": req.owner, "Environment": req.environment,
                       "Project": req.project, "ManagedBy": "terraform"},
        needs=needs)
