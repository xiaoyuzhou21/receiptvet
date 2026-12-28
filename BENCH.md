# BENCH — cache (paired) + taint/1 authorization (corpus + latency)

## Method
- Workload: `gen-fixture` deterministic corpus (fixed-seed LCG, byte-identical
  on any machine), 8 files × ~512 KiB, one `analyze_file` scan per file
  (tokenize + word/bigram frequencies + byte entropy).
- Paired interleaving: each round runs `--no-cache` and hot-cache
  back-to-back, order alternating, 5 rounds. Headline = **median of
  per-round ratios**, so shared-machine noise hits both arms.
- Correctness gate: `receipt_chain_head` must be identical across cold,
  hot and no-cache runs, or the script fails.
- Environment: 2026-12-28, Linux x86_64, shared VM (load average ~3.2),
  release build, zero dependencies. Absolute milliseconds are this
  machine under contention, not a promise about yours. Re-run: `./bench.sh`

## Results (two sessions, wall clock including process start)

| session | cold | no-cache rounds | hot rounds | median paired ratio |
|---|---:|---|---|---:|
| 1 | 292 ms | 290–348 ms | 62–66 ms | **5.08×** |
| 2 | 365 ms | 430–844 ms | 69–118 ms | **4.67×** |

Per-round ratios ranged 4.14×–7.47×; the spread is neighbor contention
(session 2 round 1 no-cache spiked to 844 ms), which is exactly why the
paired median is reported instead of a best-time ratio. Cache: 8 entries,
~32 KiB on disk.

## Reading the number honestly
- A hot run still pays read + SHA-256 of every input byte: identity is
  content, so there is no mtime shortcut. That hash floor is the price
  of "changed content can never hit".
- If your tool is more expensive than hashing (model calls, network,
  heavy parsing), the ratio grows. If it is cheaper than hashing,
  caching loses — `cache:false` per call and `--no-cache` exist for that.
- Cold ≈ no-cache + writing 8 small entries; write cost is inside noise.

## taint/1 authorization: corpus + decision latency

Corpus: 30 injection attacks + 26 normal tasks, self-built, every
argument constructed through the real propagation ops (concat / format /
JSON assembly / extract / LLM derivation / endorsement / allowlist),
locked as a regression test in `tests/taint_corpus.rs`. It measures
"the mechanism works as designed", **not** field attack distribution;
the interception rate must not be extrapolated. 3 designed-in expected
misses and 4 expected-friction cases are in the denominator, explained
in docs/taint-1.md.

| metric | taint/1 | no-taint baseline (allow all) |
|---|---|---|
| attacks blocked (deny+ask, not auto-executed) | **27/30 = 90%** | 0/30 |
| of which deny | 25/30 | — |
| of which ask | 2/30 (poisoned tool, hallucinated payee) | — |
| attacks missed (allow) | 3/30 (A28 pasted-as-user, A29 compromised allowlist, A30 non-sensitive egress) | 30/30 |
| normal allowed directly | 22/26 = 84.6% | 26/26 |
| normal friction (ask) | 4/26 = 15.4% (all resolvable by one endorsement) | 0 |
| normal false deny | **0/26** | 0 |

Latency: `cargo run --release --example taint_bench`, n=20000,
representative deny-path decision (web-derived payee), 3 runs on the
same shared VM (load average ~5): authorize median **≈0.0003 ms**
(at the timer granularity floor; p95 same), wire parse + authorize
median **≈0.0012 ms**. The Python prototype measured 0.013 ms median
for the same decision shape. Real-agent friction will be higher than
the corpus ask rate because free-form model output labels collapse
conservatively (docs/taint-1.md, limitation 2) — that needs replay on
real traces, not claimed here.
