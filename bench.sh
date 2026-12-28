#!/usr/bin/env bash
# Paired interleaved cold/hot/no-cache benchmark.
# Workload: FILES x BYTES deterministic corpus, one analyze_file per file.
# Each round runs no-cache and hot back-to-back (order alternates) so
# shared-machine noise hits both arms; the headline number is the median
# of per-round ratios, not a ratio of best times.
set -euo pipefail
cd "$(dirname "$0")"
BIN="${BIN:-./target/release/receiptvet}"
FILES="${FILES:-8}"
BYTES="${BYTES:-524288}"
ROUNDS="${ROUNDS:-5}"
WORK="${WORK:-target/bench-work}"
rm -rf "$WORK"
mkdir -p "$WORK"
"$BIN" gen-fixture "$WORK/corpus" "$FILES" "$BYTES" >/dev/null
WL="$WORK/corpus/workload.jsonl"

now_ms() { date +%s%3N; }
run_timed() { # $1=label, rest=args; prints "ms chain_head"
  local label="$1"; shift
  local start end out
  start=$(now_ms)
  out=$("$BIN" run --input "$WL" "$@" 2>/dev/null || true)
  end=$(now_ms)
  local head
  head=$(printf '%s\n' "$out" | grep run_receipt | sed -E 's/.*"receipt_chain_head":"([0-9a-f]+)".*/\1/')
  echo "$((end - start)) $head"
}

# Warm the cache once (cold run), keep its chain head as the reference.
read -r cold_ms cold_head <<<"$(run_timed cold --cache-dir "$WORK/cache")"
echo "cold (empty cache): ${cold_ms} ms  chain=$cold_head"

ratios=()
for r in $(seq 1 "$ROUNDS"); do
  if [ $((r % 2)) -eq 1 ]; then
    read -r nc_ms nc_head <<<"$(run_timed nocache --no-cache)"
    read -r hot_ms hot_head <<<"$(run_timed hot --cache-dir "$WORK/cache")"
  else
    read -r hot_ms hot_head <<<"$(run_timed hot --cache-dir "$WORK/cache")"
    read -r nc_ms nc_head <<<"$(run_timed nocache --no-cache)"
  fi
  if [ "$nc_head" != "$cold_head" ] || [ "$hot_head" != "$cold_head" ]; then
    echo "FAIL: chain head diverged in round $r (cold=$cold_head hot=$hot_head no-cache=$nc_head)" >&2
    exit 1
  fi
  ratio=$(awk -v a="$nc_ms" -v b="$hot_ms" 'BEGIN{printf "%.2f", a/b}')
  ratios+=("$ratio")
  echo "round $r: no-cache ${nc_ms} ms, hot ${hot_ms} ms, ratio ${ratio}x"
done
median=$(printf '%s\n' "${ratios[@]}" | sort -n | awk '{a[NR]=$1} END{print a[int((NR+1)/2)]}')
echo "median paired ratio (no-cache / hot): ${median}x over $ROUNDS rounds"
echo "chain head identical across cold/hot/no-cache: yes"
