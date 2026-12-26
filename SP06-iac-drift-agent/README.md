# SP-06 AI-Powered Infrastructure Provisioning and Drift Management

A set of cooperating agents that turns a typed request into reviewed Terraform changes, detects manual console
changes (drift), and either accepts them (update the code) or restores them (normal plan). Every apply needs an
approval tied to the exact plan file.

> By default the project runs against a **built-in sandbox simulator** (no cloud account, no Terraform install,
> no cost). See [Simulated vs real](#simulated-vs-real).

---

## 1. Quick start (from zero)

### Requirements
- macOS or Linux
- Python 3.10 or newer (tested on 3.14)
- Nothing else. Terraform, OPA and Checkov are optional.

### Steps

```bash
# 1. Go to the project
cd ~/Desktop/SP06-iac-drift-agent

# 2. Create a virtual environment
python3 -m venv .venv

# 3. Install dependencies
.venv/bin/pip install -r requirements.txt

# 4. Run the tests (36 should pass)
.venv/bin/python -m pytest -q

# 5. Run the full demo (normal path, drift, stale approval, denied delete, cleanup)
.venv/bin/python -m sp06 demo
```

The demo prints each scenario with `[PASS]` or `[FAIL]` and ends with `OVERALL: PASS`.
All evidence is written to the `artifacts/` folder (see [Outputs](#4-outputs)).

### Start the dashboard and API (optional)

```bash
.venv/bin/python -m sp06 serve
```

The server binds to `127.0.0.1:8006` only.
- **Dashboard (Drift Guardian):** http://127.0.0.1:8006/
- **API docs:** http://127.0.0.1:8006/docs
Press `Ctrl+C` to stop it.

---

## 2. Use the dashboard

Open http://127.0.0.1:8006/ and follow the six-step bar at the top:

1. **Request:** fill the form and click *Generate & plan*. Try `prod` or region `ap-south-1` to see the policy deny it.
2. Click *Approve latest*, then *Apply approved plan*. The resource map fills in and *Verify* turns green.
3. **Operator console:** change something by hand (set a tag, open S3 public access, delete a resource). The affected card pulses yellow.
4. **Drift** tab: pick the intent, click *Detect drift*. Follow the recommendation: *Accept* (update code) or *Restore* (approve and apply).
5. **Tamper with plan file** after approving, then Apply. It is blocked and a new plan appears for review.
6. **Request storage removal** to see the delete denied. **Drift history**, **Audit trail** and **Module catalog** have their own tabs.

## 2b. Try it by hand through the API

Run these in a second terminal while the server is running.

```bash
# 1. Submit a request. Copy "run_id" and the plan_id from the response.
curl -s -X POST 127.0.0.1:8006/requests -H 'content-type: application/json' \
  -d '{"owner":"akash","region":"us-east-1","environment":"sandbox","budget_usd_month":20}'

# 2. Approve the plan (approver must differ from the owner). Replace RUN_ID.
curl -s -X POST 127.0.0.1:8006/runs/RUN_ID/approve -H 'content-type: application/json' -d '{"approver":"arb-reviewer"}'

# 3. Apply the approved plan. The response shows "plan_empty": true when the repeat plan has no changes.
curl -s -X POST 127.0.0.1:8006/runs/RUN_ID/apply -H 'content-type: application/json' -d '{}'

# 4. Act as an operator: change a tag by hand in the "console".
curl -s -X POST 127.0.0.1:8006/runs/RUN_ID/sandbox/console-tag -H 'content-type: application/json' \
  -d '{"address":"module.network.aws_vpc.this","key":"Owner","value":"someone-else"}'

# 5. Detect drift. Returns the report, the refresh-only plan and a restore plan.
curl -s -X POST 127.0.0.1:8006/runs/RUN_ID/drift/detect -H 'content-type: application/json' -d '{"intent":"unknown"}'

# 6. Approve and apply the restore plan (use its plan_id from step 5).
curl -s -X POST 127.0.0.1:8006/runs/RUN_ID/approve -H 'content-type: application/json' -d '{"plan_id":"PLAN_ID"}'
curl -s -X POST 127.0.0.1:8006/runs/RUN_ID/apply   -H 'content-type: application/json' -d '{"plan_id":"PLAN_ID"}'

# 7. Check everything independently, and read the trail.
curl -s 127.0.0.1:8006/runs/RUN_ID/validate
curl -s 127.0.0.1:8006/runs/RUN_ID/trace
curl -s 127.0.0.1:8006/runs/RUN_ID/audit
```

To accept an intentional change instead, add a non-required tag (for example `CostCenter`) in step 4, then call
`drift/detect` with `{"intent":"intentional"}` and `POST /runs/RUN_ID/drift/accept`.

Run state is stored under `runs/<run_id>/`. Delete that folder to start fresh.

### Use it from Python

```python
from sp06.config import Settings
from sp06.workflow import Workflow

wf = Workflow.create(Settings(), {"owner": "akash", "region": "us-east-1",
                                  "environment": "sandbox", "budget_usd_month": 20})
plan = wf.prepare()               # generate, validate, plan, policy check
wf.approve(plan["plan_id"])       # digest-bound approval
print(wf.apply(plan["plan_id"]))  # apply + repeat-plan verification
```

---

## 3. Features

**Workflow**
- Typed request with owner, region, environment and budget. Free text such as `owner=akash region=us-east-1 env=sandbox budget=20` also works.
- Module selection from an approved catalog using retrieval (RAG), with environment and cost limits. Unapproved or too-expensive modules are rejected with a reason.
- Terraform generation from approved modules (network and S3 storage), plus format, validate and init checks.
- Plans with machine-readable JSON evidence and policy results.
- Cost estimate per plan from list-price assumptions stored with each module.

**Drift management**
- Manual console changes are found with a refresh-only plan. A refresh-only plan only reports drift and does not restore anything.
- The drift agent compares the refresh-only plan with the normal plan and recommends one of:
  - `accept_update_code`: the change is an intentional, additive, non-required tag. The code is updated and state is synced.
  - `restore_apply_plan`: a normal plan puts the resource back to the declared configuration.
  - `manual_review`: the restore plan would delete or touch unrelated resources.
- Security-relevant drift (encryption, public access, versioning, required tags, deletions) can never be accepted as intentional.
- Resources deleted outside Terraform are recreated by the restore plan.

**Safety**
- Approval is signed and bound to the account, workspace, plan file digest and an expiry (15 minutes). Any change to the plan file, an expired approval, a forged approval or a stale state blocks the apply and creates a new plan for review.
- The approver must differ from the requester.
- Delete and replace actions are denied by policy and also refused by the engine, so two layers stop them.
- Ten policy rules (P001 to P010): region, environment, delete/replace, budget, resource quota, required tags, S3 security, approved resource types, account/workspace, and unchanged provider settings.
- Quotas and rules live in code (`sp06/config.py`, `sp06/agents/policy.py`), outside any model.
- State has a single-writer lock. Plan files are private (0600 in a 0700 folder). Secrets are redacted from traces and audit logs.
- Cleanup (destroy) needs a separate token (`SP06_CLEANUP_TOKEN`) and is never part of a normal approval.

**Dashboard and extras**
- Web dashboard with live resource map, plan viewer, policy verdicts and pipeline progress.
- Cost annotation on every plan, with the assumptions behind each line.
- Drift-history log: every detected drift classified as intentional, unauthorized or unclassified, with how it was resolved.
- Module-catalog browser with search over the approved modules and runbooks.
- Lab helpers for the demo: console tag change, open S3 public access, delete a resource, tamper with a plan, reset a run.

**Evidence and verification**
- Hash-chained audit log, so edits to past entries are detected.
- Trace of each step: input, retrieved evidence, tool call, policy decision, output.
- An independent validator re-checks results from the raw files without using the agents (12 checks).

### The six agents

| Agent | File | Job |
|---|---|---|
| Requirements | `sp06/agents/requirements.py` | Request to validated spec |
| Architecture | `sp06/agents/architecture.py` | Pick approved modules (RAG, cost, environment) |
| IaC | `sp06/agents/iac.py` | Generate and validate Terraform; patch tags |
| Drift | `sp06/agents/drift.py` | Interpret plans; accept vs restore |
| Policy | `sp06/agents/policy.py` | Security, budget and approval-bound rules |
| Execution | `sp06/agents/execution.py` | Apply the reviewed saved plan; verify |

`sp06/workflow.py` connects them.

---

## 4. Outputs

After `python -m sp06 demo`, look in `artifacts/`:

| File | What it is |
|---|---|
| `acceptance-report.md` | Pass/fail table for AC-01 to AC-04, cleanup and validation |
| `plans/` | Initial, drift (refresh-only), restore and re-review plans |
| `approval-audit.jsonl` | Hash-chained approval and apply audit |
| `policy-results.json` | Policy decision for every plan |
| `evidence/` | Initial plan, drift report and cleanup record |
| `trace.json` | Step-by-step demo trace |
| `independent-validation.json` | Results of the independent checks |

Other documents: `docs/state-handling.md` (state procedure), `terraform/modules/` (the Terraform modules).

---

## 5. Acceptance tests

| Test | Covered by |
|---|---|
| AC-01 valid request provisions resources | demo, `test_ac01_*` |
| AC-02 manual tag change, refresh-only evidence, restore | demo, `test_ac02_*` |
| AC-03 approve, then alter the plan: blocked, new review | demo, `test_ac03_*`, expiry, forged and stale tests |
| AC-04 prohibited delete denied, resource intact | demo, `test_ac04_*` |

Run only one group while developing:

```bash
.venv/bin/python -m pytest -q tests/test_workflow.py -k ac03
```

---

## 6. Configuration

| Setting | Where | Default |
|---|---|---|
| Sandbox account, allowed regions and environments, budget cap, resource quota, approval lifetime | `sp06/config.py` | `111122223333`, `us-east-1`/`eu-west-1`, `sandbox`/`dev`, $25, 10, 900 s |
| `SP06_BACKEND` | environment | `sim` (use `terraform` for the real CLI) |
| `SP06_APPROVAL_KEY` | environment | random key saved in `runs/.approval_key` |
| `SP06_CLEANUP_TOKEN` | environment | unset, so cleanup is denied |

---

## 7. Simulated vs real

- **Real:** the Terraform modules and the generated root configuration (real HCL), the policy rules, approvals, audit, and all tests.
- **Simulated:** the cloud. `sp06/engine/sim.py` produces plan JSON in the `terraform show -json` shape and models state, locking, saved plans and stale plans. `SimConsole` plays the operator making manual changes.
- **Not tested here:** `sp06/engine/real.py` (real Terraform/OpenTofu CLI, set `SP06_BACKEND=terraform`). Use it only in a disposable sandbox account with scoped credentials. OPA and Checkov run automatically if installed; the Rego files in `policies/` have not been run on this machine (`opa test policies` runs them).
- **Not used:** an LLM, LangGraph/LangChain, pgvector and Infracost. The agents are deterministic and retrieval is a local TF-IDF search.

## 8. Troubleshooting

| Problem | Fix |
|---|---|
| `ModuleNotFoundError: fastapi` | Run `.venv/bin/pip install -r requirements.txt`, and use `.venv/bin/python`, not plain `python3`. |
| Port 8006 in use | Stop the other server, or edit the port in `sp06/__main__.py`. |
| API returns `unknown run` | The run folder is missing. Submit the request again and use the new `run_id`. |
| `approval refused: separation_of_duties` | Use an approver name different from the request owner. |
| `blocked: digest_mismatch` / `stale_plan` / `expired` | Expected safety behavior. Approve the new plan from the response and apply it. |
| Start over | `rm -rf runs artifacts/demo-runs` then rerun. |

## 9. Limits

One provider (AWS resource shapes), one sandbox account, no production, no import of unmanaged resources, no destroy outside the cleanup path. Drift intent is declared by a person, never guessed by the agent.
