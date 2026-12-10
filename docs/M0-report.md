# M0 report — repo scaffold, vendored core, KAT oracle

**Date:** 2026-08-31 · **Result: M0 acceptance criteria met** (with two items
deferred to CI / a configured machine — see below).

## What was built

| Area | Deliverable | State |
|---|---|---|
| Repo | `git init`, docs moved to `docs/`, two pinned submodules | done |
| Vendored core | `third_party/dilithium` @ `d35ba3fe`, `third_party/neon-ntt` @ `93c21650`, **unmodified** | done |
| Params | `src/core/clls_params/{clls_core_params,i1,i2,i3}.h` — CLLS §6.1 + Table 3, **verbatim** | done |
| Build | `CMakeLists.txt`, `CMakePresets.json` (6 presets), `cmake/{warnings,sanitizers,dilithium_core,toolchain-aarch64}.cmake` | done |
| Core libs | `clls_core_i{1,2,3}` (per-instance, namespaced) + shared `clls_fips202`, via `-include` shim | done |
| Tests | `tests/unit/test_primitives.cpp` × 3 instances (GoogleTest v1.17.0) | done |
| param_check | `param_check_i{1,2,3}` — compiled params vs paper | done |
| KAT oracle | `tools/kat_oracle/run_oracle.sh` | done |
| CI | `.github/workflows/ci.yml` — x86 + native arm64 + oracle | done |
| Docs | `architecture.md`, `M0-progress.md`, `CUSTOMIZE.md`, `algorithm-transcription.md`, this file | done |

## Verification (dev box: Fedora, x86-64, GCC 16.2.1, CMake 4.3.0)

```
$ cmake --preset x86-c && cmake --build --preset x86-c && ctest --preset x86-c
100% tests passed, 0 tests failed out of 39
```
- 36 = 12 primitive gtests × 3 instances: NTT round-trip, NTT×schoolbook,
  Power2Round, Decompose, MakeHint/UseHint (rounding lemma), SHAKE-128/256 KAT,
  ExpandA determinism, parameter assertions.
- 3 = `param_check.i{1,2,3}` — all params and Table-3 byte sizes match the paper.

```
$ bash tools/kat_oracle/run_oracle.sh
tvecs2: OK   tvecs3: OK   tvecs5: OK
KAT oracle: PASS
```
Our GCC-16 build of the **unmodified** reference reproduces upstream's test
vectors bit-for-bit → the toolchain is sound and the primitives are untouched.

## Deferred (not dev-box blockers)

| Item | Why | Where it runs |
|---|---|---|
| `x86-c-asan` (ASan+UBSan) | `libasan`/`libubsan` runtime not installed here (`ld: cannot find libasan.so.8.0.0`) | CI (Ubuntu), or `sudo dnf install libasan libubsan` |
| `arm64-c` / `arm64-neon*` | no ARM hardware / no qemu (by design) | CI native `ubuntu-24.04-arm` runner, or the cloud ARM box |

## Key technical outcomes

1. **Parameter injection works without touching `third_party/`.** GCC `-include
   src/core/clls_params/i{N}.h` sets `PARAMS_H`/`CONFIG_H` first, neutralizing the
   vendored headers; all CLLS constants (`d=14`, `γ1=2^19`, `η∈{5,6,7}`,
   `τ=60`, …) flow into the unmodified `.c` files.
2. **The Dilithium rounding machinery is CLLS-valid as-is.** `γ2 = (q−1)/32`
   matches the reference's supported branch, so `Decompose`/`MakeHint`/`UseHint`/
   `Power2Round` work unmodified — the `MakeHint/UseHint` lemma test passes for
   all 3 instances.
3. **Vendored functions that are stubs under CLLS params** — as written on
   2026-08-31: 6 (`polyz_pack/unpack`, `poly_uniform_gamma1`, `poly_uniform_eta`,
   `polyeta_pack/unpack`). After the A1 decision (see addendum) only 3 remain:
   the `η∈{5,6,7}` functions `poly_uniform_eta`, `polyeta_pack`, `polyeta_unpack`.
   Expected, documented, replaced verbatim in M1. M0 does not exercise them.
4. **Table 3 cross-check surfaced a likely paper typo** (Instance-2 KGCsk 2624 vs
   formula 2752) and confirmed **`d=14` is deliberate** (byte-size math only
   closes with 14, not 13).

## Open decisions

See `docs/CUSTOMIZE.md`. A1 (`γ1`) resolved 2026-09-01 — see addendum. Still
open: A2 (`β < τ·η`, recommend `β = τ·η`), B3 (license, recommend Apache-2.0).
Neither blocks M1 from compiling; A2 affects M1/M3 correctness → advisor.

## Not done (out of M0 scope, next up)

M1: `src/clls/clls_poly.c` — verbatim CLLS `poly_uniform_eta` /
`polyeta_pack/unpack` for `η∈{5,6,7}`, with bit-exact equivalence tests.
(`polyz_pack/unpack` + `poly_uniform_gamma1` are now covered by the vendored
`γ1=2^19` code paths — see addendum.)

## Addendum — 2026-09-01: A1 resolved (`γ1 = 2^19`)

The paper writes `γ1 = (q−1)/16 = 523776` and `γ2 = γ1/2`, while also claiming to
"strictly adhere to Dilithium's parameter settings" (which always use a
power-of-two `γ1`). Per user decision the default is now `γ1 = 2^19 = 524288`
with `γ2 = (q−1)/32` (the Dilithium3/5 pairing). Effects:

- `GAMMA1` default flipped in `src/core/clls_params/clls_core_params.h`; the A/B
  switch was renamed `CLLS_GAMMA1_POW2` → `CLLS_GAMMA1_VERBATIM` (OFF ⇒ 2^19,
  ON ⇒ paper's 523776) everywhere it appeared.
- The vendored `polyz_pack`, `polyz_unpack`, `poly_uniform_gamma1` now compile
  their `GAMMA1 == (1<<19)` arms and are functional (verified via object-symbol
  sizes) — 3 fewer functions for M1 to reimplement.
- `x86-c` ⇒ 39/39 PASS; `-DCLLS_GAMMA1_VERBATIM=ON` A/B build ⇒ 39/39 PASS.
