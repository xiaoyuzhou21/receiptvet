# receiptvet

> 🧭 **One entry point**: this tool is now collected under
> [guardvet 守验](https://github.com/xiaoyuzhou21/guardvet) (one binary + one MCP server +
> one routing Skill, with the full tool index and install guide).
> This repo stays and remains usable; maintenance is now a slower weekly pass —
> bug fixes and real-world reports still welcome. Main line:
> [pipefit](https://github.com/xiaoyuzhou21/pipefit) · Featured:
> [unpackvet](https://github.com/xiaoyuzhou21/unpackvet).

**Deterministic receipts for tools and agents: status derived from accounts, mandatory `uncovered`, machine-readable claims — and provenance decides whether tool arguments may execute.**

[中文说明](README.zh-CN.md) · [receipt/1 spec](docs/receipt-1.md) · [taint/1 authorization](docs/taint-1.md) · [Vet spec suite](https://github.com/xiaoyuzhou21/guardvet/blob/main/docs/specs.md) · [Benchmark](BENCH.md) · [Changelog](CHANGELOG.md)

Every tool that says "done / passed / no problems" should emit a receipt:
what was examined, what was *not* examined, what was dropped, and what may
legitimately be claimed. receiptvet is that ledger layer — a single
zero-dependency Rust binary (plus library) with no account, no keys, no
network, and no supply chain to trust (`#![forbid(unsafe_code)]`, JSON and
SHA-256 hand-written on std).

## The three rules

1. **Status is derived, never declared.** `complete` /
   `complete_with_warnings` / `partial` / `triaged_only` / `failed` is
   computed from coverage, findings, losses and reconciliation by one
   rule table shared by sealing and verification. A draft that declares
   `complete` over a partial ledger is refused.
2. **`uncovered[]` is mandatory.** "Not checked" and "checked, clean" are
   different conclusions and must be distinguishable in data. Empty
   `uncovered` is only self-consistent at full coverage.
3. **Claims are machine-readable.** `claims.allowed` / `claims.forbidden`
   bound what a report, CI gate or agent may say. Universal claims
   ("all clean", "fully processed") over a non-complete ledger fail
   verification.
4. **Provenance authorizes (taint/1, the pre-execution layer).** Every
   value carries a source label (`untrusted-web < llm < tool < trusted
   < user`); propagation takes the weakest input, so paraphrase /
   translation / base64 never launders untrusted text. Sensitive tool
   arguments require `trusted`/`user`; untrusted-derived denies,
   `llm`/`tool`-derived asks for endorsement; decisions enter the
   ledger and the hash chain. See [docs/taint-1.md](docs/taint-1.md).

## Quick start

```bash
# One sentence for your AI: install receiptvet from https://github.com/xiaoyuzhou21/receiptvet
# (download the release archive for your platform, verify SHA256SUMS.txt, put the binary on PATH)

receiptvet demo --out receiptvet-demo     # sample workload, cold+hot, verify
receiptvet verify receiptvet-demo/receipt.json
receiptvet view receiptvet-demo/receipt.json --out receipt.html
```

Seal your own tool's ledger (any language — it's just JSON):

```bash
receiptvet seal examples/draft-receipt.json --out receipt.json
receiptvet verify receipt.json --check-files ./outputs
```

Run deterministic tool calls with a content-addressed cache and
hash-chained per-call receipts:

```bash
printf '%s\n' \
  '{"id":"a","tool":"analyze_file","args":{"path":"data.txt"}}' \
  '{"id":"b","tool":"sum","args":{"numbers":[1,2,3]},"depends_on":"a"}' \
  | receiptvet run --receipt receipt.json
```

Authorize by provenance before executing (a web-invoice payee is denied,
and the decision is recorded):

```bash
receiptvet authorize examples/authorize-call.json --receipt auth-receipt.json
# transfer_money: DENY (to is untrusted-derived, requires >= trusted), exit 3
printf '%s\n' '{"id":"a","tool":"hash_file","args":{"path":"data.txt"},"labels":{"path":{"trust":"tool","origin":"file listing"}}}' \
  | receiptvet run --require-labels --receipt receipt.json
```

A cache hit skips execution, never the ledger: the call is still recorded
and chained. Identity is file *content* (SHA-256), not path or mtime, so
changed content can never hit a stale result, and a corrupt cache entry
self-heals as a miss instead of returning a wrong answer.

## Commands

| Command | What it does |
|---|---|
| `seal <draft.json\|-> [--out FILE]` | Validate a ledger, derive status, fill claims, stamp digest |
| `verify <receipt.json> [--check-files DIR] [--prev FILE]` | Re-derive status, recompute digest, check reconciliation/claims, optionally re-hash files and check the receipt chain |
| `run [--input FILE] [--cache-dir DIR] [--no-cache] [--receipt FILE] [--require-labels\|--policy FILE]` | Streaming JSONL tool calls → events + sealed receipt/1; optional taint/1 pre-authorization |
| `authorize <call.json\|-> [--policy FILE] [--receipt FILE]` | taint/1 provenance decision (0 allow / 1 ask / 3 deny / 4 invalid) |
| `demo [--out DIR] [--force]` | Deterministic sample, cold+hot run, self-verification, HTML viewer |
| `view <receipt.json> [--out FILE.html]` | Standalone offline HTML receipt viewer |
| `tools` | List built-in deterministic tools |
| `cache stats\|prune` | Inspect / evict the content-addressed cache |
| `schema [taint]` | Print the receipt/1 / taint/1 structure |
| `mcp` | MCP server over stdio (`receipt_seal`, `receipt_verify`, `receipt_run`, `receipt_tools`, `receipt_authorize`) |

Interface is Chinese by default; `--lang en` switches to English and the
locale (`LC_ALL`/`LANG`) is honored in between. `--json` everywhere a
human summary is printed.

Exit codes: `0` complete · `1` read the receipt first
(warnings/partial/triaged) · `2` usage/IO · `3` failed ·
`4` verification or ledger invalid. Exit code and status always agree.

## Measured, with the caveats attached

8 files × ~512 KiB `analyze_file` workload, paired interleaved
no-cache vs hot-cache rounds, median of per-round ratios:
**4.67×–5.08×** across two sessions on a shared VM under contention
(per-round 4.14×–7.47×). Output hashes and the receipt chain head are
identical across cold/hot/no-cache — that is a hard gate in `bench.sh`,
not a hope. Method and honest reading: [BENCH.md](BENCH.md).

Taint corpus (self-built, locked in `tests/taint_corpus.rs`): **27/30 =
90%** of injection attacks blocked (25 deny + 2 ask; baseline 0%),
0/26 false denials, 15.4% ask friction; decision median ≈0.0003 ms
(timer floor). The 3 expected misses are counted and explained. The
corpus tests the mechanism; it does not extrapolate to the field.

## What a receipt proves — and what it does not

A receipt proves **consistency and provenance**: these inputs (by hash),
this tool version, this coverage, these losses, this derived status.
It does **not** prove truth: a producer can fabricate a self-consistent
ledger, coverage is self-declared, and semantic correctness is out of
scope — which is why `semantic_unverified` is a first-class
`uncovered` reason and agent runs register it by default. The defense is
deterministic re-runs + independent verification + a public, versioned
check registry. Signing/anchoring layers exist elsewhere; receiptvet
deliberately stays local, keyless and account-free, and focuses on the
coverage/claims ledger those layers don't model.

## Desktop app (receipt viewer / verifier)

No terminal needed: drop a `receipt.json` into the window and see the
verdict — status, uncovered areas, allowed/forbidden claims — or
generate a sample receipt in one click. Download from
[Releases](https://github.com/xiaoyuzhou21/receiptvet/releases)
(the `app-v*` release; verify against `SHA256SUMS.txt`):

| OS | Download | Install |
|---|---|---|
| macOS (Apple Silicon) | `receiptvet_*_aarch64.dmg` | Open the dmg, drag into Applications |
| macOS (Intel) | `receiptvet_*_x64.dmg` | Same |
| Windows | `receiptvet_*_x64-setup.exe` (or `.msi`) | Double-click |
| Linux (Debian/Ubuntu) | `receiptvet_*_amd64.deb` | `sudo apt install ./receiptvet_*.deb` |
| Linux (other) | `receiptvet_*_amd64.AppImage` | `chmod +x`, then run (prefer deb if you can) |

Unsigned (no certificate bought): on macOS right-click the app →
Open the first time; on Windows use SmartScreen "More info → Run
anyway". See [app/README.md](app/README.md).

Honest note: receipts are still mainly consumed by CI gates and
agents, and the CLI itself stays zero-dependency. The desktop app is
an **optional** Tauri shell; all verification is done by the same
receiptvet CLI bundled inside it. If you mind the webview supply
chain, keep using the one-line install plus `view`'s standalone
offline HTML page.

## Install

```bash
# Linux / macOS
curl -fsSL https://raw.githubusercontent.com/xiaoyuzhou21/receiptvet/main/install.sh | sh
# Windows (PowerShell)
irm https://raw.githubusercontent.com/xiaoyuzhou21/receiptvet/main/install.ps1 | iex
# From source
cargo build --release
```

Also `cargo install receiptvet` (crates.io). MIT licensed.

## MCP Registry

- MCP Registry name: `mcp-name: io.github.xiaoyuzhou21/receiptvet`
- 作为 MCP 服务器运行 / Run as an MCP server (stdio): `receiptvet mcp`
