---
name: receiptvet
description: Seal and verify deterministic receipt/1 ledgers for tools and agent runs
  (status derived from accounts, mandatory uncovered, machine-readable claims),
  and run deterministic tool calls with a content-addressed cache.
  Use after any tool/agent run whose result will be reported as done/passed,
  or before trusting such a report.
---

# receiptvet

A receipt is the boundary of a claim. Before saying "done", seal the
ledger; before trusting "done", verify it.

1. Seal a producer ledger: `receiptvet seal draft.json --out receipt.json`
   - `uncovered[]` is mandatory: register what was NOT checked
     (reason/risk/next_step). For agent output, `semantic_unverified`
     almost always applies.
   - Status is derived. If seal refuses your declared `complete`, the
     ledger is partial — fix the ledger or report the partial status.
2. Verify before consuming: `receiptvet verify receipt.json --json`
   (add `--check-files DIR` to re-hash inputs/outputs, `--prev` for chains).
   Exit 4 = do not trust the claims at all.
3. Read `status`, `uncovered` (high+ first) and `claims` before outputs:
   - Only quote `claims.allowed`; never assert anything in
     `claims.forbidden` (e.g. "all clean" over a partial ledger).
   - Exit 1 means read-first, not failure. Exit 3 means outputs unusable.
4. Cached tool runs: pipe JSONL calls to
   `receiptvet run --receipt receipt.json`. A cache hit skips execution,
   never the ledger. Via MCP instead: `receipt_run` / `receipt_seal` /
   `receipt_verify` (file paths must be absolute).

Never:
- report completion from an exit code or a verbal summary alone;
- drop or soften `uncovered` items when summarizing;
- treat `complete_with_warnings` as `complete`;
- claim output content is correct when `semantic_unverified` is registered.
