#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# arm-bench.sh -- on-device (Raspberry Pi / cloud aarch64) build + validate +
# benchmark run for the CLLS-VANET NEON work. Produces one timestamped
# results/ directory with everything needed for the M2.3 / M3 report tables.
#
#   ./scripts/arm-bench.sh [soak_secs] [iters]
#       soak_secs : per-instance thermal-soak duration   (default 600 = 10 min)
#       iters     : per-instance fixed-iteration bench    (default 2000)
#
# What it does, in order:
#   1. records the environment (CPU, clock, governor, cooling, throttle state)
#   2. tries to pin the CPU governor to "performance"  (needs sudo; skipped if not)
#   3. configures + builds TWO trees:
#        build/arm-portable  -- CLLS_ENABLE_NEON=OFF, -mcpu=native
#        build/arm-neon      -- the arm64-neon-native preset (NEON kernels)
#   4. runs ctest on the NEON tree  -- the M2.3 correctness gate
#      (ClllsNttNeon.* must be coefficient-identical to schoolbook)
#   5. per instance i1/i2/i3, on BOTH trees:
#        - fixed-iteration bench   (full latency distribution)
#        - --batch sweep           (RSU batch verify, M3)
#      and on the NEON tree only:
#        - --soak <soak_secs>      (sustained load + SoC telemetry; the tail)
#   6. re-checks throttle state and writes a one-screen SUMMARY.txt
#
# Nothing here needs network or root; governor pinning is best-effort.
# SPDX-License-Identifier: Apache-2.0
# ---------------------------------------------------------------------------
set -euo pipefail

SOAK_SECS="${1:-600}"
ITERS="${2:-2000}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="results/arm-${TS}"
mkdir -p "$OUT"

log()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
have() { command -v "$1" >/dev/null 2>&1; }

# --- 0. sanity ------------------------------------------------------------
ARCH="$(uname -m)"
if [[ "$ARCH" != aarch64 && "$ARCH" != arm64 ]]; then
  echo "WARNING: uname -m = '$ARCH', not aarch64 -- the NEON build will fall" >&2
  echo "         back to portable C and the numbers are not the Pi target." >&2
fi
for t in cmake ctest gcc; do
  have "$t" || { echo "FATAL: '$t' not found on PATH" >&2; exit 1; }
done
have ninja || echo "note: ninja not found, cmake will use its default generator" >&2

# --- 1. environment snapshot -------------------------------------------
snapshot_env() {
  echo "timestamp_utc: $TS"
  echo "uname: $(uname -a)"
  echo "arch: $ARCH"
  cmake --version | head -1
  gcc --version | head -1
  echo
  echo "--- /proc/cpuinfo (model) ---"
  grep -m1 -E 'model name|Model|Hardware|Revision' /proc/cpuinfo || true
  grep -c ^processor /proc/cpuinfo | sed 's/^/cores: /'
  echo
  echo "--- cpufreq ---"
  for c in /sys/devices/system/cpu/cpu[0-9]*/cpufreq; do
    [[ -d "$c" ]] || continue
    printf '%s gov=%s cur=%s max=%s\n' "${c%/cpufreq}" \
      "$(cat "$c/scaling_governor" 2>/dev/null)" \
      "$(cat "$c/scaling_cur_freq" 2>/dev/null)" \
      "$(cat "$c/scaling_max_freq" 2>/dev/null)"
  done
  echo
  echo "--- thermal ---"
  for z in /sys/class/thermal/thermal_zone*/temp; do
    [[ -r "$z" ]] && printf '%s: %s\n' "$z" "$(cat "$z")"
  done
  if have vcgencmd; then
    echo "vcgencmd measure_temp: $(vcgencmd measure_temp 2>/dev/null || true)"
    echo "vcgencmd get_throttled: $(vcgencmd get_throttled 2>/dev/null || true)"
    echo "  (0x0 = healthy; bit0 undervolt-now, bit2 throttled-now,"
    echo "   bit16 undervolt-since-boot, bit18 throttled-since-boot)"
  fi
}
snapshot_env | tee "$OUT/env.txt"

# --- 2. governor pinning (best effort) ---------------------------------
log "attempting to pin CPU governor to 'performance'"
if have cpupower && sudo -n true 2>/dev/null; then
  sudo cpupower frequency-set -g performance || true
elif sudo -n true 2>/dev/null; then
  for g in /sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_governor; do
    echo performance | sudo tee "$g" >/dev/null || true
  done
else
  echo "  no passwordless sudo -- leaving governor as-is."
  echo "  for stable numbers run:  sudo cpupower frequency-set -g performance"
fi

# --- 3. configure + build --------------------------------------------
configure_build() {
  local name="$1"; shift
  local dir="build/arm-${name}"
  log "configure  build/arm-${name}"
  cmake -S . -B "$dir" -DCMAKE_BUILD_TYPE=Release "$@" \
    2>&1 | tee "$OUT/configure-${name}.log"
  log "build  build/arm-${name}"
  cmake --build "$dir" -j"$(nproc)" 2>&1 | tee "$OUT/build-${name}.log"
}

# portable C NTT baseline (no cross toolchain file -- host == target)
configure_build portable \
  -DCLLS_ENABLE_NEON=OFF \
  -DCMAKE_C_FLAGS="-mcpu=native" -DCMAKE_CXX_FLAGS="-mcpu=native"

# NEON kernels (the deliverable path)
if [[ "$ARCH" == aarch64 || "$ARCH" == arm64 ]]; then
  log "configure  build/arm-neon  (preset arm64-neon-native)"
  if cmake --preset arm64-neon-native 2>&1 | tee "$OUT/configure-neon.log"; then
    :
  else
    echo "preset failed; falling back to explicit flags" >&2
    configure_build neon -DCLLS_ENABLE_NEON=ON \
      -DCMAKE_C_FLAGS="-mcpu=native" -DCMAKE_CXX_FLAGS="-mcpu=native"
  fi
  if [[ -d build/arm64-neon-native ]]; then
    ln -sfn arm64-neon-native build/arm-neon
    log "build  build/arm64-neon-native"
    cmake --build build/arm64-neon-native -j"$(nproc)" \
      2>&1 | tee "$OUT/build-neon.log"
  fi
else
  echo "not aarch64 -- skipping NEON tree" | tee "$OUT/build-neon.log"
fi

NEON_DIR="build/arm-neon"
[[ -e "$NEON_DIR" ]] || NEON_DIR="build/arm-portable"

# --- 4. correctness gate --------------------------------------------
log "ctest  ($NEON_DIR)  -- M2.3 correctness gate"
if ctest --test-dir "$NEON_DIR" --output-on-failure 2>&1 | tee "$OUT/ctest.log"; then
  :
else
  echo "!! ctest FAILED -- NEON path is NOT validated; NEON-tree bench numbers" >&2
  echo "   below are suspect. See $OUT/ctest.log" >&2
fi

# --- 5. benchmarks ---------------------------------------------------
LASTCPU="$(( $(nproc) - 1 ))"

bench_tree() {
  local tree="$1" tag="$2" N b
  for N in 1 2 3; do
    b="$tree/src/bench/clls_bench_i${N}"
    [[ -x "$b" ]] || { echo "missing $b" >&2; continue; }
    log "[$tag] i${N} fixed-iteration bench ($ITERS)"
    taskset -c "$LASTCPU" "$b" "$ITERS" 2>&1 | tee "$OUT/bench-${tag}-i${N}.log"
    log "[$tag] i${N} batch sweep"
    taskset -c "$LASTCPU" "$b" --batch 2>&1 | tee "$OUT/batch-${tag}-i${N}.log"
  done
}

bench_tree build/arm-portable portable
[[ "$NEON_DIR" != build/arm-portable ]] && bench_tree "$NEON_DIR" neon

# soak only on the path we will actually ship (NEON if present)
for N in 1 2 3; do
  b="$NEON_DIR/src/bench/clls_bench_i${N}"
  [[ -x "$b" ]] || continue
  log "soak i${N}  (${SOAK_SECS}s sustained Sign+Verify + SoC telemetry)"
  taskset -c "$LASTCPU" "$b" --soak "$SOAK_SECS" 2>&1 | tee "$OUT/soak-i${N}.log"
done

# --- 6. summary ----------------------------------------------------
log "post-run throttle check"
{
  if have vcgencmd; then
    echo "vcgencmd get_throttled (after): $(vcgencmd get_throttled 2>/dev/null || true)"
    echo "vcgencmd measure_temp  (after): $(vcgencmd measure_temp  2>/dev/null || true)"
  fi
  for z in /sys/class/thermal/thermal_zone*/temp; do
    [[ -r "$z" ]] && printf '%s: %s\n' "$z" "$(cat "$z")"
  done
} | tee "$OUT/throttle-after.txt"

{
  echo "CLLS-VANET aarch64 run  $TS"
  echo "repo: $(git -C "$REPO_ROOT" rev-parse --short HEAD 2>/dev/null || echo '(no git)')"
  echo
  echo "Sign median / p99 / worst  (ms), fixed-iteration bench:"
  for tag in portable neon; do
    for N in 1 2 3; do
      f="$OUT/bench-${tag}-i${N}.log"
      [[ -f "$f" ]] || continue
      awk -v t="$tag" -v n="$N" '/^Sign / {
        printf "  %-8s i%s   median=%s  p99=%s  worst=%s\n", t, n, $4, $6, $8 }' "$f"
    done
  done
  echo
  echo "Soak (NEON tree) cold vs hot Sign, and budget misses:"
  for N in 1 2 3; do
    f="$OUT/soak-i${N}.log"
    [[ -f "$f" ]] || continue
    echo "  i${N}:"
    grep -E '^[[:space:]]+(cold|hot)[[:space:]]|> 10 ms:|Throttle bits seen' "$f" \
      | sed 's/^/    /'
  done
  echo
  echo "full logs: $OUT/"
} | tee "$OUT/SUMMARY.txt"

log "done -- results in $OUT/"
