# M1–M4 plan: Path A integration + NTT + batch verify

_Written 2026-09-01. Decisions: Path A (scheme-first), then Optimization 1 (NTT),
then Optimization 5 (RSU batch verification). See `docs/M0-progress.md` "Session 3"
for why Path A over Path B._

## Status (2026-09-01)

- **M1 — DONE.** `src/clls/` + `src/bench/` landed, 3-instance, γ1=2^19 / β=τ·η.
  Full suite 63/63 (39 M0 + 24 new). Bench PASS all 3 instances. KAT oracle
  still PASS. Numbers captured in **`docs/M1-report.md`**.
- **M2.1 — DONE.** `src/clls/clls_ntt.{h,c}` — `poly_mul_ntt` (zetas +
  ntt/invntt_tomont lifted read-only from `third_party/dilithium/ref`),
  `poly.h` declares it, `poly.c`'s `poly_mul()` dispatches to it under
  `CLLS_POLYMUL_NTT`. Compiles clean under `-Wall -Wextra -Werror`, all 3
  instances.
- **M2.2 — DONE.** `tests/unit/test_clls_ntt.cpp` (`test_clls_ntt_i{1,2,3}`):
  NTT vs schoolbook coefficient-exact on 2000 random + 1000 scheme-shape
  pairs + round-trip + edge cases per instance — **12/12 green**. Default
  flipped: `CLLS_POLYMUL` now **`ntt`** (`-DCLLS_POLYMUL=schoolbook`
  restores the baseline). Full suite **75/75**, KAT oracle still PASS.
  Before/after in **`docs/M2-report.md`** (Set-Keys ~4–5×, Verify ~2.5–3×,
  Setup ~2×; Extract/Sign ~1.4–1.7× retry-noisy).
- **M2.4 — DONE.** `src/clls/clls_prof.{h,c}` (exclusive-time profiler,
  `-DCLLS_PROFILE` only) + `src/bench/profbench.c` -> `clls_profbench_i{N}`.
  Result: in **Sign/Extract, SHAKE beats the NTT 3.4–4.5x**, but ~64 pts
  of that is the documented 24-bit `poly_uniform_gamma1` shortcut
  (1/16 accept). In **Verify, SHAKE ≈ NTT** (0.97x i1 → 0.57x i3,
  NTT-leaning as instances grow). Revised optimization order in
  **`docs/M2-report.md`** M2.4: (1) fix `poly_uniform_gamma1` bit-packing
  [new, highest value, free], (2) NEON NTT, (3) batch verify [done],
  (4) NEON Keccak.
- **M3 — DONE.** `src/clls/clls_batch.{h,c}` -- `clls_verify_batch()`
  shares the `A`-matrix forward NTT across the batch. n=1 bit-identical to
  `clls_verify` (`test_clls_batch_i{1,2,3}`, 12 tests). Steady-state
  throughput **~1.26x (i1) / 1.42x (i2) / 1.59x (i3)**, saturated by n=8;
  grows with `K*L`. Numbers in **`docs/M3-report.md`**. Full suite
  **93/93**, KAT oracle PASS.
- **M2.4b — DONE.** `poly_uniform_gamma1` rewritten to Dilithium's
  bit-packed 20-bit `polyz_unpack` layout — same output distribution,
  reject rate `~15/16 -> 1/2^20`. ExpandMask fell from ~64% of Sign to
  ~7%; Sign SHAKE/NTT ratio 4.5x -> ~0.9x (now NTT-leaning like Verify).
  New `tests/unit/test_clls_sampling.cpp` (`test_clls_sampling_i{1,2,3}`,
  21 tests: range / uniformity / determinism + eta / in-ball coverage).
  Full suite **114/114**, ASan+UBSan clean, KAT PASS. See
  `docs/M2-report.md` §M2.4b.
- **M2.3 (NEON NTT) — STAGED, needs ARM hardware to validate.** neon-ntt
  Cortex-A72 asm kernels lifted into `src/clls/neon/`; `poly_mul_ntt`
  dispatches to `poly_mul_ntt_neon` under `-DCLLS_ENABLE_NEON` (AArch64
  only, x86 builds unaffected — 114/114 still green). `ClllsNttNeon`
  differential test added (compiles only with the flag). On-device
  checklist: **`docs/M2.3-neon-prep.md`**. Pi arrives 2026-09-03; a cloud
  ARM box (Hetzner/AWS/GCP/Oracle) can validate + give a ratio estimate
  sooner. Top remaining lever for both Sign and Verify.

## Source material

`clls-vanet.zip` (at repo root) — a self-contained from-scratch CLLS impl from a
prior chat. Extracted contents:

| zip file | LOC | role in Path A |
|---|---|---|
| `include/params.h` | 47 | Instance-1-only params → replaced by `src/clls/clls_params.h` (3 instances, γ1/β per A1/A2) |
| `src/fips202.c` + `include/fips202.h` | 136+36 | portable SHAKE256 (`keccak_state`, init/absorb/finalize/squeeze). Keep as-is for `src/clls`. |
| `src/poly.c` + `include/poly.h` | 145+64 | ring arith + 6 decomposition prims, **schoolbook** `poly_mul`. Keep; NTT swaps `poly_mul` internals later. |
| `src/polyvec.c` + `include/polyvec.h` | 200+55 | polyvec/polymat, ExpandA/ExpandMask/sample_eta/sample_in_ball, `poly_encode` (4 B/coeff) |
| `src/clls.c` + `include/clls.h` | 477+111 | **the 7 algorithms.** γ1/β fixes + parameterization. |
| `src/randombytes.c` + `include/randombytes.h` | 19+6 | RNG. Replace with a seedable test RNG for reproducible `ctest`. |
| `src/bench.c` | 209 | CL-overhead split + latency-distribution harness → `src/bench/` |
| `Makefile` | 22 | discard; repo uses CMake |

Documented shortcuts in the zip (carry as tracked debt, none bias the CL-overhead
split — they hit Extract and Sign symmetrically):
1. ~~24-bit rejection sampling in `poly_uniform_gamma1`~~ — **FIXED in M2.4b**
   (Dilithium bit-packed 20-bit `polyz_unpack` layout, same distribution).
2. `poly_encode` = 4 bytes/coeff canonical, not the paper's compact wire format.
3. Not constant-time (research/bench prototype — out of scope, state explicitly).
4. `CLLS_B = 3` assumption for `Power2Round_q(d_a, b)` in Algorithm 4 (b not
   pinned in the paper excerpt; mirrors V-PISL `b = ceil(log2 η)`).

---

## M1 — land the scheme on the repo (Path A)

### M1.1 Directory + params
- `src/clls/clls_params.h` — the 3 instances (k,l,η,ω,d,τ,n,q) selected by
  `-DCLLS_INSTANCE={1,2,3}`, with **`CLLS_GAMMA1 = (1<<19)` [A1]** and
  **`CLLS_BETA = (CLLS_TAU*CLLS_ETA)` [A2]**, plus `-DCLLS_GAMMA1_VERBATIM` /
  `-DCLLS_BETA_VERBATIM` A/B switches matching the core's.
- A `params` ctest (like `tools/param_check`) that asserts `src/clls` numbers ==
  `src/core/clls_params` numbers for the same instance → drift is caught.

### M1.2 Adapt the zip .c files (minimal edits)
- Replace each `#include "params.h"` with `#include "clls_params.h"`; keep the
  `CLLS_*` macro names (they already match what `clls.c` uses).
- `clls.c`: no algorithm changes. γ1/β now flow from `clls_params.h`, so the
  existing `CLLS_GAMMA1 - CLLS_BETA` / `CLLS_GAMMA2 - CLLS_BETA` checks just work.
  Confirm `CLLS_B` still compiles for η∈{5,6,7} (Instances 2/3).
- `randombytes.c`: add `clls_randombytes_seed(const uint8_t seed[32])` +
  ChaCha20/SHAKE-based deterministic stream for tests; keep `/dev/urandom` path
  for the bench default.

### M1.3 CMake
- `src/clls/CMakeLists.txt`: `clls_scheme_i{1,2,3}` OBJECT libs, one per instance
  (`-DCLLS_INSTANCE=N`), sources = adapted zip `.c`. `-Wall -Wextra -Werror`
  (our code now, not third-party).
- `src/bench/CMakeLists.txt`: `clls_bench_i{1,2,3}` executables linking the
  matching scheme lib. `bench` CLI unchanged (`./clls_bench_i1 [iters]`).
- Wire both into root `CMakeLists.txt`. New option `CLLS_BUILD_BENCH` (default ON).

### M1.4 Tests (`tests/`)
- `test_clls_scheme_i{1,2,3}` (GoogleTest): Setup→Extract→verify-partial→
  Set-Keys→Sign→Verify round-trip passes; tampered message rejected; wrong-`w1`
  rejected; Extract/Sign retry counts finite. Deterministic RNG seed.
- Register in ctest with labels `scheme;i{N}`.

### M1.5 Acceptance
- `ctest --preset x86-c` green (39 existing + new scheme tests × 3).
- `./clls_bench_i1 200` prints PASS + the CL-overhead split + latency
  distribution + VANET-budget check. Capture the numbers in `docs/M1-report.md`
  (the schoolbook "before" baseline).
- KAT oracle still PASS (unaffected — separate build).

---

## M2 — Optimization 1: NTT

Goal: replace schoolbook O(n²) `poly_mul` with NTT-based O(n log n), portable C
first, then NEON on the Pi. Report before/after with the M1.5 profiling.

### M2.1 Portable-C NTT (x86, now)
- `src/clls/clls_ntt.c` — zetas table for `q=8380417, n=256, root=1753`
  (identical to Dilithium; lift the table + `ntt()` / `invntt_tomont()` structure
  from `third_party/dilithium/ref/ntt.c` — parameter-independent, depends only on
  q,n).
- `poly_mul_ntt(c,a,b)`: does the full domain round-trip internally
  (`ntt(a); ntt(b); pointwise_montgomery(c); invntt_tomont(c); montgomery_reduce`)
  so its **external contract is byte-identical to schoolbook `poly_mul`**.
- Keep `poly_mul_schoolbook` compiled always (needed for the differential test
  and the "before" bench number).
- Switch: `-DCLLS_POLYMUL=ntt|schoolbook` (default `ntt` once M2.2 passes).

### M2.2 Differential test (the correctness gate)
- `test_poly_ntt_differential`: N random poly pairs, assert
  `poly_mul_ntt(a,b) == poly_mul_schoolbook(a,b)` coefficient-for-coefficient,
  all 3 instances. Must pass before `ntt` becomes default.
- Re-run `test_clls_scheme_*` with `CLLS_POLYMUL=ntt` → scheme still correct.

### M2.3 NEON NTT (Pi, Thursday+)
- Lift kernels from `third_party/neon-ntt/dilithium3/` (Cortex-A72 = Pi 4 core;
  A76 = Pi 5). `<arm_neon.h>`, guarded by `-DCLLS_ENABLE_NEON` / `arm64-neon`
  preset (already scaffolded in M0).
- Same differential test on the Pi. Portable-C NTT stays as the ARM fallback +
  cross-check.
- Re-run bench on Pi: schoolbook vs portable-NTT vs NEON-NTT, vs 10–25 ms budget.

### M2.4 Profiling note (brief's caveat)
Before sinking time into NEON, run the CL-overhead profiler and check whether
Keccak/SHAKE dominates over NTT (one AVX-512 Dilithium study found it does). If
so, Optimization 2 (NEON Keccak, also liftable from `neon-ntt`) moves ahead of
further NTT work. Report either way.

---

## M3 — Optimization 5: RSU-side batch verification

Goal: an RSU verifying `n` vehicles' signatures at once restructures the shared
`A·(·)` work from `n` matrix-vector products into one matrix-**matrix** product —
the *only* place Strassen/AlphaTensor-class fast-matmul is mathematically
applicable (brief is explicit: do **not** claim it for single-sig ops).

### M3.1 API
- `src/clls/clls_batch.c`:
  `int clls_verify_batch(const clls_signature *sigs, const poly *const *w1s,
   const uint8_t *const *ids, const size_t *idlens, const uint8_t *const *msgs,
   const size_t *msglens, size_t n, uint8_t *results /*out, n bytes*/)`.
- Shared work done once: `ExpandA` + `poly_ntt` on each `A[i][j]` (n-independent);
  then for the `A·z` term, stack the `n` transformed `z` vectors as columns of a
  `L × n` matrix `Z_hat` and compute `A_hat · Z_hat` as a genuine `(K×L)·(L×n)`
  pointwise-accumulate over the ring — one batched pass instead of `n`.
- Per-signature tail (challenge recompute `H2`, `UseHint`, norm/hint-count checks)
  stays per-signature.

### M3.2 Baseline vs batched
- `clls_verify_batch` with `n=1` must equal `clls_verify`.
- Naive baseline for comparison = call `clls_verify` in a loop.
- Fast-matmul: once it's a real `L×n` matrix, a Strassen-style recursive
  multiply becomes applicable for large `n`; implement only if time permits and
  benchmark the crossover. Default stays the straightforward batched pass.

### M3.3 Tests + bench
- `test_clls_batch`: mixed valid/invalid batch, per-entry `results[]` correct;
  `n=1` matches scalar `clls_verify`.
- Bench mode: `./clls_bench_i1 --batch <n>` — throughput (sigs/sec) and per-sig
  latency for the loop baseline vs batched, across `n ∈ {1,8,32,90,180}`
  (180 ≈ max vehicles in DSRC range, per brief).

---

## M4 — wrap-up / reporting

- `docs/M1-report.md` … `docs/M3-report.md` — numbers per milestone, both
  platforms (x86 now, Pi from Thursday), always mean + median + p95 + p99 +
  worst-case, vs the 10–25 ms budget.
- Update CI (`.github/workflows/ci.yml`): add the scheme tests + differential
  test to the x86 + arm64 jobs.
- Parallel workstream (not blocking): Scyther model of the Setup/Extract/Sign/
  Verify message flow — `docs/scyther/`.

## Build/switch summary (after M1–M3)

| CMake option | default | effect |
|---|---|---|
| `CLLS_GAMMA1_VERBATIM` | OFF | ON → γ1 = (q−1)/16 (paper literal) |
| `CLLS_BETA_VERBATIM` | OFF | ON → β = 375/325/275 (paper Table 3) |
| `CLLS_POLYMUL` | `ntt` | `schoolbook` → the pre-Optimization-1 baseline |
| `CLLS_ENABLE_NEON` | OFF | ON (arm64) → NEON NTT/Keccak kernels |
| `CLLS_BUILD_BENCH` | ON | build the `clls_bench_i{N}` harnesses |
