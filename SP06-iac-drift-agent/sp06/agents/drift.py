"""Drift agent: interprets refresh-only and normal plan JSON (FR-04, FR-05)."""
from __future__ import annotations

from ..addresses import KEY_BY_ADDRESS
from ..catalog import Corpus

REQUIRED = ("Owner", "Environment", "Project", "ManagedBy")


def actionable(plan: dict) -> list[dict]:
    return [c for c in plan.get("resource_changes", []) if c["change"]["actions"] != ["no-op"]]


def _item(ch: dict) -> dict:
    acts, before, after = ch["change"]["actions"], ch["change"]["before"] or {}, ch["change"]["after"]
    item = {"address": ch["address"], "type": ch["type"], "tag_added": {}, "tag_removed": [],
            "tag_changed": {}, "attr_changed": {}, "deleted": acts == ["delete"]}
    if after is not None:
        bt, at = before.get("tags", {}), after.get("tags", {})
        item["tag_added"] = {k: v for k, v in at.items() if k not in bt}
        item["tag_removed"] = [k for k in bt if k not in at]
        item["tag_changed"] = {k: {"from": bt[k], "to": at[k]} for k in bt if k in at and bt[k] != at[k]}
        item["attr_changed"] = {k: {"from": before.get(k), "to": v} for k, v in after.items()
                                if k != "tags" and before.get(k) != v}
    protected_tag = any(k in REQUIRED for k in item["tag_removed"] + list(item["tag_changed"]))
    item["security_relevant"] = bool(item["deleted"] or item["attr_changed"] or protected_tag
                                     or any(k in REQUIRED for k in item["tag_added"]))
    return item


def interpret(refresh_plan: dict, normal_plan: dict, intent: str | dict, corpus: Corpus) -> dict:
    """intent: 'intentional' | 'unauthorized' | 'unknown', or per-address dict (human-declared)."""
    items = [_item(c) for c in refresh_plan.get("resource_drift", [])]
    if not items:
        return {"drift_detected": False, "items": [], "recommendation": "no_drift",
                "rationale": "Refresh-only plan found no differences between state and real resources.",
                "citations": ["RB-DRIFT-01"]}
    decisions, patch = [], {}
    for it in items:
        declared = intent.get(it["address"], "unknown") if isinstance(intent, dict) else intent
        additive_only = (it["tag_added"] and not it["tag_removed"] and not it["tag_changed"]
                         and not it["attr_changed"] and not it["deleted"])
        if it["security_relevant"]:
            d, why = "restore", "security-relevant change (required tag, attribute or deletion); never accepted as intentional (RB-SEC-01)"
        elif additive_only and declared == "intentional" and it["address"] in KEY_BY_ADDRESS:
            d, why = "accept", "additive non-required tag declared intentional by an operator (RB-DRIFT-02)"
            patch.setdefault(KEY_BY_ADDRESS[it["address"]], {}).update(it["tag_added"])
        else:
            d, why = "restore", f"change is {declared!r}/unclassified; default is to restore declared configuration (RB-DRIFT-03)"
        it["decision"], it["reason"] = d, why
        decisions.append(d)
    drifted = {i["address"] for i in items}
    unrelated = [c["address"] for c in actionable(normal_plan) if c["address"] not in drifted]
    destructive = [c["address"] for c in actionable(normal_plan) if "delete" in c["change"]["actions"]]
    if all(d == "accept" for d in decisions):
        rec, why = "accept_update_code", "All drift is intentional and low risk: update code, sync state with a refresh-only apply, expect an empty plan."
    elif destructive or unrelated:
        rec, why = "manual_review", f"Normal plan has unrelated or destructive changes (unrelated={unrelated}, delete/replace={destructive}); do not auto-restore."
    else:
        rec, why = "restore_apply_plan", "Restore declared configuration: review and apply the saved normal plan (update-in-place only)."
        if "accept" in decisions:
            why += " Mixed findings: re-declare intentional changes in code in a separate change after restoring."
    cites = sorted({"RB-DRIFT-01"} | {"RB-DRIFT-02" if rec == "accept_update_code" else "RB-DRIFT-03"}
                   | ({"RB-SEC-01"} if any(i["security_relevant"] for i in items) else set()))
    hits = corpus.search("drift " + rec.replace("_", " "), kind="runbook", k=2)
    return {"drift_detected": True, "items": items, "recommendation": rec, "rationale": why,
            "proposed_code_change": {"extra_tags": patch} if rec == "accept_update_code" else None,
            "citations": cites, "retrieved": [{"id": h["doc"]["id"], "score": h["score"]} for h in hits]}
