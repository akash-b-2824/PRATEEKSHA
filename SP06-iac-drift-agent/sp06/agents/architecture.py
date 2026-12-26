"""Architecture agent: picks approved modules via RAG under environment and cost constraints."""
from __future__ import annotations

from ..catalog import Corpus
from ..models import ResourceSpec

QUERIES = {
    "network": "network vpc private subnet low cost lab",
    "storage": "object storage bucket encrypted private low cost",
}


class SelectionError(RuntimeError):
    pass


def run(spec: ResourceSpec, corpus: Corpus) -> dict:
    selected, rejected, total = [], [], 0.0
    budget = spec.request.budget_usd_month
    env = spec.request.environment
    for need in spec.needs:
        hits = [h for h in corpus.search(QUERIES[need], kind="module", k=10) if need in h["doc"]["needs"]]
        chosen = None
        for h in hits:
            m = h["doc"]
            reason = None
            if not m["approved"]:
                reason = "module is not approved"
            elif env not in m["allowed_environments"]:
                reason = f"not allowed in environment '{env}'"
            elif total + m["monthly_cost_usd"] > budget:
                reason = f"cost ${m['monthly_cost_usd']:.2f}/mo exceeds remaining budget"
            if reason:
                rejected.append({"module_id": m["id"], "need": need, "reason": reason})
            elif chosen is None:
                chosen = h
        if chosen is None:
            raise SelectionError(f"no approved module satisfies need '{need}' in '{env}' within budget")
        m = chosen["doc"]
        total += m["monthly_cost_usd"]
        selected.append({"need": need, "module_id": m["id"], "source": m["source"], "score": chosen["score"],
                         "monthly_cost_usd": m["monthly_cost_usd"], "assumptions": m["assumptions"]})
    return {"selected": selected, "rejected": rejected, "est_monthly_cost_usd": round(total, 2),
            "cost_basis": "list-price assumptions per module (see catalog/corpus.json)"}
