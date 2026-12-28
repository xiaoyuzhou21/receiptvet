# BENCH — content-addressed cache, paired measurement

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
