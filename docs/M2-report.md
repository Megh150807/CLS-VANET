# M2 report: Optimization 1 (NTT)

_2026-09-01. Machine: dev box, Fedora x86-64, GCC 16.2.1, Release `-O3`.
Portable-C NTT only — M2.3 (NEON on the Raspberry Pi) is pending hardware
(arriving 2026-09-03)._

## M2.1 — portable-C NTT

`src/clls/clls_ntt.{h,c}`: `poly_mul_ntt(c,a,b)` does a full domain
round-trip internally (`clls_ntt` → pointwise mul → `clls_invntt_tomont`
→ Montgomery descale → `reduce32`), so its external contract is identical
to `poly_mul_schoolbook`. Zetas table + `ntt`/`invntt_tomont` structure +
Montgomery reduction lifted **read-only** from
`third_party/dilithium/ref/{ntt,reduce}.c` (parameter-independent: Q, N,
ROOT_OF_UNITY are the same across all 3 CLLS instances). Nothing under
`third_party/` was modified.

## M2.2 — differential-test gate ✅

`tests/unit/test_clls_ntt.cpp`, run per instance (`test_clls_ntt_i{1,2,3}`),
deterministic (fixed `mt19937_64` seed):

| test | what | result |
|---|---|---|
| `ForwardInverseRoundTrip` | 200 random polys: `invntt(ntt(x))` descaled == `x` | pass ×3 |
| `MultiplicationMatchesSchoolbookRandom` | 2000 random poly pairs, full centered range | pass ×3 |
| `MultiplicationMatchesSchoolbookSchemeShapes` | 1000 pairs of (B_τ challenge × η-secret) **and** (A[i][j] full [0,Q) × random) | pass ×3 |
| `HandlesZeroAndConstantOperands` | `a·0`, `a·1` | pass ×3 |

Coefficient-for-coefficient identical to `poly_mul_schoolbook` in every
case. **12/12 green.** Full suite after wiring: **75/75** (63 + 12).
KAT oracle: still **PASS**.

## Default flipped

`CLLS_POLYMUL` cache default `schoolbook` → **`ntt`** (root `CMakeLists.txt`).
`poly.c`'s `poly_mul()` now dispatches to `poly_mul_ntt` for the scheme
libs, bench, and `test_clls_scheme`. `-DCLLS_POLYMUL=schoolbook` still
rebuilds the pre-Optimization-1 baseline (`docs/M1-report.md`).

## Before / after — schoolbook vs NTT (mean latency, ms)

Deterministic algorithms (no rejection loop — the clean signal):

| op | Instance 1 | Instance 2 | Instance 3 |
|---|---|---|---|
| Setup      | 0.283 → 0.123  (**2.3×**) | 0.486 → 0.245  (**2.0×**) | 0.775 → 0.330  (**2.3×**) |
| Set-Private/Public-Key | 0.184 → 0.035  (**5.3×**) | 0.334 → 0.081  (**4.1×**) | 0.561 → 0.119  (**4.7×**) |
| Verify     | 0.255 → 0.097  (**2.6×**) | 0.425 → 0.175  (**2.4×**) | 0.668 → 0.223  (**3.0×**) |

Rejection-loop algorithms (mean is retry-count-dominated and noisy at
N≈1000; ratio tracks the poly_mul share of the per-attempt work):

| op | Instance 1 | Instance 2 | Instance 3 |
|---|---|---|---|
| Extract-Partial-Private-Key | 2.65 → 1.67 (~1.6×) | 5.07 → 3.72 (~1.4×) | 9.08 → 5.21 (~1.7×) |
| Sign | 2.56 → 1.61 (~1.6×) | 5.31 → 3.81 (~1.4×) | 8.38 → 5.10 (~1.6×) |

(N = 1000 for i1/i2, 400 for i3. Extract/Sign retry counts differ run to
run — the RNG is not seeded in the bench — so treat those ratios as
approximate. Set-Keys, which is a single `polymat_mul_l` with no
rejection, is the cleanest measure of the raw poly_mul speedup: ~4–5×.)

## CL-overhead isolation (NTT build)

| Instance | Dilithium-core-equivalent | CL-specific (knob-lock) |
|---|---:|---:|
| 1 | 49.4% | 50.6% |
| 2 | 48.5% | 51.5% |
| 3 | 49.0% | 51.0% |

Essentially unchanged from the schoolbook baseline (~47/53 → ~50/50) —
expected, since NTT speeds up `polymat_mul_l`, which every one of the 5
measured algorithms calls. The split is a structural property of the
scheme, not of the multiplication backend.

## VANET budget (Sign, within 25 ms)

| Instance | schoolbook | NTT |
|---|---:|---:|
| 1 | 100% | 100% |
| 2 | 98.8% | 99.6% |
| 3 | 94.9% | 99.0% |

## M2.4 — profiling checkpoint: does Keccak dominate the NTT? ✅

Tool: `src/clls/clls_prof.{h,c}` (hierarchical exclusive-time profiler,
compiled in only under `-DCLLS_PROFILE`) + `src/bench/profbench.c` ->
`clls_profbench_i{1,2,3}`. Deterministic RNG; 250 Sign/Verify iters.
`clls.i{N}.smoke.profbench` ctest guards the instrumented build.

Category `%` is of that operation's measured wall time; buckets are
exclusive (a SHAKE call inside a hash is not also counted as hashing).

### Sign  (the recurring VANET op; includes rejection retries)

| category | i1 | i2 | i3 |
|---|--:|--:|--:|
| SHAKE  ExpandMask (`poly_uniform_gamma1`) | 64.3% | 64.4% | 63.5% |
| SHAKE  hashing (mu / H1 / H2)             | 12.3% | 10.9% | 10.1% |
| SHAKE  sample_in_ball                     |  0.4% |  0.3% |  0.2% |
| NTT   forward + inverse + pointwise       | 17.3% | 19.3% | 21.6% |
| decompose / hint                          |  4.5% |  3.9% |  3.5% |
| **SHAKE total / NTT total**               | **77% / 17% (4.5x)** | **76% / 19% (3.9x)** | **74% / 22% (3.4x)** |

### Verify  (the RSU op; no rejection loop)

| category | i1 | i2 | i3 |
|---|--:|--:|--:|
| SHAKE  hashing (mu / H2)                  | 43.7% | 38.0% | 32.9% |
| NTT   forward + inverse + pointwise       | 46.4% | 53.4% | 59.2% |
| decompose / hint                          |  4.1% |  3.6% |  3.2% |
| **SHAKE total / NTT total**               | **45% / 46% (0.97x)** | **39% / 53% (0.73x)** | **34% / 59% (0.57x)** |

Setup is roughly balanced (SHAKE/NTT ≈ 1.1–1.8x). Extract mirrors Sign
(SHAKE ≈ 3.3–4.5x NTT).

### Reading it

1. **In Sign / Extract, Keccak dominates the NTT by 3.4–4.5x** — but ~64
   points of that is our own **documented 24-bit `poly_uniform_gamma1`
   shortcut** (`docs/M1-plan.md` "Documented shortcuts" #1). With
   γ1 = 2²⁰ and a 24-bit candidate, the accept rate is ≈ 2²⁰/2²⁴ = **1/16**
   — ~16 Keccak draws per coefficient. Dilithium's own bit-packed 20-bit
   gamma1 sampler is ~100% accept.
   → **The single highest-value Sign optimization is fixing that sampler**
   (Dilithium-style packed 20-bit rejection). Pure implementation debt:
   no SIMD, no algorithm change, ~10x less Keccak in the dominant bucket.
   It should land *before* both NEON NTT and NEON Keccak.
2. **After** that fix, Sign's SHAKE will fall to hashing-only (~mu+H2),
   which is the same shape as Verify — where **SHAKE and NTT are already
   balanced, tilting to NTT as the instance grows** (0.97x → 0.57x from
   i1 → i3). So for Verify (and post-fix Sign) the NTT is still material:
   **NEON NTT (M2.3) stays first**, then NEON Keccak (Opt 2) for the
   hashing that remains.
3. Caveat: `clock_gettime` bracketing (~20–30 ns/pair) slightly inflates
   the high-call-count NTT buckets (~300–1200 begin/end pairs per Sign),
   so "SHAKE dominates" is if anything *conservative* on the NTT side.

### Revised optimization order (this supersedes the M1-plan sequence)

1. ~~`poly_uniform_gamma1` bit-packing fix~~ — **DONE, see M2.4b below.**
2. **NEON NTT (M2.3)** — helps Verify now, helps post-fix Sign.
3. **RSU batch verification (M3)** — done; ~1.3–1.6x, stacks with NEON.
4. **NEON Keccak (Opt 2)** — for the mu/H2 hashing that is left.

## M2.4b — `poly_uniform_gamma1` bit-packing fix ✅ (2026-09-01)

`poly_uniform_gamma1` in `src/clls/polyvec.c` rewritten to Dilithium's
bit-packed 20-bit candidate layout (2 coeffs per 5 bytes, little-endian
nibble split — the `polyz_unpack` GAMMA1 == 2¹⁹ layout). **Output
distribution is unchanged** — still uniform over `[-(γ1-1), γ1-1]`; only
the SHAKE256 stream consumption differs. Reject rate `1/2²⁰` (default) vs
the old `~15/16`.

New tests: `tests/unit/test_clls_sampling.cpp` (`test_clls_sampling_i{1,2,3}`,
7 tests each): coefficient range, full-range coverage, chi²/mean
uniformity (n ≈ 100k–200k), determinism + seed-sensitivity, nonce
separation, plus previously-absent coverage of `sample_eta` and
`sample_in_ball`. Full suite **114/114**; ASan+UBSan clean; KAT PASS.

### Effect — Sign profile, re-measured

| | i1 | i2 | i3 |
|---|--:|--:|--:|
| ExpandMask share of Sign | 64% → **~7%** | 64% → **~7%** | 64% → **~7%** |
| ExpandMask abs (µs/op, i1) | 1219 → **57** (21×) | — | — |
| **Sign SHAKE / NTT ratio** | 4.5x → **0.9x** | 3.9x → **0.7x** | 3.4x → **0.6x** |

Sign is now NTT-leaning, the same shape as Verify. End-to-end Sign
(N=200, retry-noisy): i1 median 1.6 → **0.73 ms**, i3 ~5 → **~1.1 ms**.

**Consequence for the order:** with SHAKE no longer dominating Sign, the
remaining levers are exactly as for Verify — NTT first (M2.3), then Keccak
hashing. The revised order above holds; step 1 is closed.

## Not done

- **M2.3** — NEON NTT from `third_party/neon-ntt/dilithium3/`, on the Pi
  (Cortex-A72). Portable-C NTT stays as the ARM fallback + on-device
  differential-test cross-check.
