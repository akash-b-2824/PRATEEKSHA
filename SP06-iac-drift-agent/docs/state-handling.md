# State-handling procedure (NFR-01, NFR-03)

1. **Disposable, isolated state.** Each run has its own directory `runs/<request-id>/` (mode 0700) with
   `state/terraform.tfstate.json`. No shared or production state is ever referenced.
2. **Single writer.** Every plan and apply takes an exclusive file lock on the state directory. A second
   writer fails with `LockError` instead of waiting (tested).
3. **Saved plans only.** Apply accepts a plan file, never a live "plan and apply". Plan files are written 0600 in a
   0700 directory because real plan files can contain sensitive values.
4. **Stale plans.** A plan records the state serial it was made from. Apply refuses it if the serial moved.
5. **Protected settings.** `versions.tf` (provider pin, `allowed_account_ids`, backend) and `variables.tf` are hashed
   at generation. A changed hash makes policy P010 deny the next plan.
6. **No secrets in reports.** Traces and audit entries pass through `sp06/redact.py`. The validator scans run artifacts.
7. **Backup before risky work.** Copy `runs/<id>/state/` aside before any manual state operation. Manual `state rm`/`import` is out of scope.
8. **Cleanup.** Destroy is never part of a normal approval. It needs `SP06_CLEANUP_TOKEN` and a matching token argument,
   and writes `evidence/cleanup-record.json`.
