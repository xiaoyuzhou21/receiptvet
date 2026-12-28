# Changelog / 更新日志

## 0.1.0 — 2026-12-28

First release. The taint/1 authorization layer was merged into this
first release before any tag was cut, so 0.1.0 ships both layers.
首版。污点授权层在打标签前并入首发，0.1.0 同时含回执层与授权层。

- taint/1 provenance authorization (pre-execution layer): source labels
  `untrusted-web < llm < tool < trusted < user`, weakest-wins
  propagation (concat/format/JSON/extract/LLM derivation; paraphrase,
  translation and base64 cannot launder), per-(tool, arg) policy with
  sensitive args requiring `trusted`/`user`, untrusted-derived deny,
  `llm`/`tool`-derived ask, fail-closed on unlabelled/unknown/missing.
  `authorize` CLI (exit 0/1/3/4), `run --require-labels|--policy`
  gating before execution/cache, MCP `receipt_authorize`, custom
  `taint-policy/1` merged over the built-in table. Decisions enter the
  receipt/1 ledger (`detail.authorization`, value digests only), bind
  into the run hash chain, and drive findings/uncovered/reconciliation;
  label-ingress and confidentiality limits are registered uncovered.
  Corpus regression: 27/30 attacks blocked, 0/26 false denials,
  decision median ≈0.0003 ms (see BENCH.md, docs/taint-1.md).
  污点授权：来源标签与最弱传播、敏感参数授权、三档判定、判定入账
  并入哈希链；语料拦截 27/30、误拒 0。

- receipt/1 ledger: `seal` derives status from accounts (a declared
  `complete` over a partial ledger is refused), mandatory `uncovered[]`
  with self-consistency checks, machine-readable
  `claims.allowed/forbidden`, reconciliation equations, digest over the
  canonical form, optional receipt chaining via `prev_receipt_digest`.
  回执账本：状态推导、未覆盖必填与自洽校验、结论机读化、对账方程、
  规范形摘要、回执链。
- `verify` without re-running the producer; `--check-files` re-hashes
  inputs/outputs, `--prev` checks chain linkage. Tampering, status lies
  and universal claims over partial ledgers are caught (exit 4).
  独立校验：篡改、状态撒谎、部分账本上的全称断言都会被抓。
- `run`: streaming JSONL deterministic tool calls with a
  content-addressed cache (content SHA-256 identity, corrupt entries
  self-heal as misses, atomic publish), `depends_on` gating,
  hash-chained per-call receipts and a sealed receipt/1. Paired
  measurement on a shared VM: hot cache 4.67×–5.08× median vs no-cache,
  outputs and chain head identical across modes (see BENCH.md).
  流式工具调用 + 内容寻址缓存 + 哈希链回执；实测口径见 BENCH.md。
- `demo`, `view` (standalone offline HTML), `tools`, `cache
  stats|prune`, `schema`, MCP server over stdio. Chinese interface by
  default, `--lang en`, locale honored. Zero dependencies,
  `#![forbid(unsafe_code)]`.
  演示、HTML 查看页、MCP、中文默认界面、零依赖。
