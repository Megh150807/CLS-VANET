# M0 progress & handoff state

_Last updated: 2026-08-31, mid-session. Author: Claude (autonomous run while user napping)._

This file is the durable state record so work survives context compaction. It is
**not** a deliverable — see `docs/CUSTOMIZE.md` for the list of things the user
must decide, and `docs/M0-report.md` (written at M0 completion) for results.

## Decisions locked by the user

- Base core: `pq-crystals/dilithium` `ref/` (pinned submodule `d35ba3fe…`), **unmodified**.
- NEON kernels: lift from `neon-ntt` (pinned submodule `93c21650…`), Cortex-A72-tuned.
- CLLS parameters: **implement verbatim from the paper** (not FIPS-204).
- New code (CLLS layer, harness, tests): **C++20**, require GCC ≥ 12.
  Vendored crypto stays C11 behind `extern "C"`.
- ARM: no Pi yet, no qemu/hypervisor on dev machine (explicit). All ARM build+test
  happens on a free cloud ARM box (Oracle Ampere A1 / Graviton) the user will set up,
  or GitHub-hosted native arm64 runners in CI. x86 work proceeds locally now.
- Proceed autonomously through M0, then M1, then onward.

## CLLS parameters — transcribed verbatim (paper §6.1 + Table 3)

Common: `n=256`, `q=8380417`, `d=14`, `γ1=2^19=524288`, `γ2=(q−1)/32=261888`,
`τ=60`, `b=⌈log2 η⌉=3`, `ROOT_OF_UNITY=1753`.

> **A1 resolved (2026-09-01):** the paper writes `γ1=(q−1)/16=523776`, `γ2=γ1/2`.
> Per user decision we use `γ1=2^19` (Dilithium3/5 value) and keep `γ2=(q−1)/32`.
> `-DCLLS_GAMMA1_VERBATIM` restores the paper literal for an A/B build.

| Instance | k | l | η | β | ω |
|---|---|---|---|---|---|
| 1 | 3 | 2 | 7 | 375 | 64 |
| 2 | 4 | 3 | 6 | 325 | 80 |
| 3 | 5 | 4 | 5 | 275 | 96 |

Derived packed sizes (bytes/poly), cross-checked against Table 3:
`POLYT1=288` (9 bit), `POLYT0=448` (14 bit), `POLYETA=128` (4 bit), `POLYZ=640`
(20 bit), `POLYW1=128` (γ2=(q−1)/32), `CTILDEBYTES=40` (CLLS challenge encoding:
256 position bits + 60 sign bits + 4 pad).

Table 3 cross-checks that PASS: KGCpk `32+288k` (896/1184/1472), Userpk `288k`
(864/1152/1440), Sig `640l+ω+k+40` (1387/2044/2701).
Table 3 discrepancy (documented, treated as paper typo): Instance-2 KGCsk/Usersk
listed as 2624 but the paper's own text formula `64+576k+128l` gives 2752.
Instances 1 and 3 match the formula exactly.

## Deviations from stock Dilithium

1. **γ1 — RESOLVED (2026-09-01): use `2^19`.** Paper writes `(q−1)/16 = 523776`
   + `γ2 = γ1/2`, but also claims to "strictly adhere to Dilithium's parameter
   settings"; user chose `γ1 = 2^19`, `γ2 = (q−1)/32` (Dilithium3/5 values).
   - With `γ1 = 2^19` the vendored `polyz_pack`, `polyz_unpack`,
     `poly_uniform_gamma1` hit their `#elif GAMMA1==(1<<19)` arms and **work
     unmodified** (verified: non-empty bodies in `clls_core_i*` objects).
   - `-DCLLS_GAMMA1_VERBATIM` restores `523776` for A/B (re-stubs those 3).
2. **η ∈ {5,6,7} ⇒ 3 stubs remain for M1.** Vendored `poly_uniform_eta`
   (`rej_eta` body empty → would infinite-loop), `polyeta_pack`, `polyeta_unpack`
   miss their `#if ETA==2 / #elif ETA==4` arms.
   - M0 impact: **none** — M0 tests + KAT oracle don't exercise them.
   - M1: implement verbatim `clls_poly_uniform_eta`, `clls_polyeta_pack/unpack`
     in `src/clls/clls_poly.c`; the CLLS layer calls those, never the vendored
     names.
3. **β < τ·η** for all instances (I1: 375 < 420). Unusual; no derivation in the
   paper. **[CUSTOMIZE A2 — awaiting user]** recommendation is β = τ·η
   (420/360/300) with paper values behind `-DCLLS_BETA_VERBATIM`. Still verbatim
   in code. See `docs/CUSTOMIZE.md` A2.

## Repo state (what exists as of this write)

```
CL-research/
  .git/                    initialized this session
  .gitmodules              -> third_party/dilithium (d35ba3fe…), third_party/neon-ntt (93c21650…)
  docs/
    architecture.md        full plan (written earlier this session)
    CLLS-VANET-optimization-brief.md   (moved from repo root)
    reference/Optimization.pdf          (moved from repo root)
    M0-progress.md         <- this file
  third_party/dilithium/   pinned, unmodified
  third_party/neon-ntt/    pinned, unmodified
  (empty dirs created: src/core src/clls src/bench tests/unit tests/integration tools cmake .github/workflows)
```

## M0 task checklist

- [x] T1 repo init + docs moved + submodules pinned
- [x] T2 CMakeLists.txt + CMakePresets.json + cmake/{warnings,sanitizers,toolchain-aarch64}.cmake
- [x] T3 cmake/dilithium_core.cmake — builds clls_core_i{1,2,3} + shared clls_fips202 via -include shim
- [x] T4 src/core/clls_params/{clls_core_params.h,i1,i2,i3}.h verbatim + tools/param_check (3 exes, all PASS)
- [x] T5 tools/kat_oracle/run_oracle.sh — PASS (tvecs2/3/5 OK vs upstream SHA256SUMS)
- [x] T6 tests/unit/test_primitives.cpp + tests/CMakeLists.txt (GoogleTest v1.17.0 FetchContent)
- [x] T7 docs/algorithm-transcription.md + docs/CUSTOMIZE.md + docs/M0-report.md
- [x] T8 .github/workflows/ci.yml (x86 + KAT + arm64 native runner, no qemu)
- [x] README.md ; LICENSE deferred [CUSTOMIZE: license choice — see CUSTOMIZE.md B3]

## M0 COMPLETE (2026-08-31). Stopped here per user instruction — not starting M1.
Final: `x86-c` + `x86-avx2` => 39/39 pass; KAT oracle PASS. Next session = M1
(see docs/M0-report.md "Not done"). Open decisions in docs/CUSTOMIZE.md (A1/A2
should go to the advisor).

## Build/test status (session 2, 2026-08-31)

- `cmake --preset x86-c && cmake --build --preset x86-c && ctest --preset x86-c`
  => **39/39 PASS** (12 primitive gtests x 3 instances + 3 param_check).
- The `-include i{N}.h` force-include shim works: all 3 CLLS cores compile
  against the unmodified vendored ref with d=14, gamma1=2^19, eta in {5,6,7}.

## Session 3 (2026-09-01): CUSTOMIZE decisions applied

- **A1 done in code:** `GAMMA1` default flipped to `2^19`; switch renamed
  `CLLS_GAMMA1_POW2` → `CLLS_GAMMA1_VERBATIM` (OFF = 2^19, ON = paper 523776)
  across `clls_core_params.h`, `dilithium_ref.hpp`, `param_check.c`,
  `test_primitives.cpp`, root `CMakeLists.txt`, `cmake/dilithium_core.cmake`,
  `tests/CMakeLists.txt`, `tools/param_check/CMakeLists.txt`.
  `x86-c` => 39/39 PASS; `CLLS_GAMMA1_VERBATIM=ON` A/B build => 39/39 PASS.
  gamma1 stub count dropped from 6 to 3 (only the eta functions remain).
- **A2 done in code (user: "keep anything STANDARD ... follows dilithium"):**
  `BETA` default = `TAU*ETA` (420/360/300); new `CLLS_BETA_VERBATIM` switch
  restores the paper's Table 3 values (375/325/275). Same 8-ish files as A1
  plus the option in root `CMakeLists.txt`. `x86-c` => 39/39 PASS;
  `CLLS_BETA_VERBATIM=ON` A/B build => 39/39 PASS.
- **B1:** Raspberry Pi arriving **Thu 2026-09-03** = primary ARM target;
  Oracle Ampere A1 = cloud/CI backup. See CUSTOMIZE.md B1.
- **B3 done:** Apache-2.0. `LICENSE` + `NOTICE` added, `README` updated.
- **B2:** user installing libasan/libubsan; asan preset unchanged.
- **clls-vanet.zip received** (`/home/meghtikra/CL-research/clls-vanet.zip`): a
  self-contained from-scratch CLLS impl from another chat — own fips202/poly/
  polyvec (schoolbook mult), all 7 algorithms in `clls.c` (477 lines), plus a
  `bench.c` CL-overhead + latency-distribution harness. Uses γ1=(q-1)/16 and
  β=375 (both now superseded by A1/A2). **Integration path is an OPEN decision
  — see below.**

## Session 3 — OPEN: how to integrate clls-vanet.zip

The zip reimplements primitives from scratch (the M0 brief explicitly says not
to) and its scheme code targets that hand-rolled API, not the vendored
`clls_core_i{N}` Dilithium core. Two coherent paths:

- **Path A — scheme-first:** land `clls.c` + `bench.c` (+ the zip's poly/polyvec/
  fips202 as `src/clls` reference primitives) into the repo's CMake, fix
  γ1→2^19 / β→τ·η to match A1/A2, get `bench` producing the CL-overhead +
  latency numbers now. NTT/NEON swap becomes Optimization 1 later (replace the
  schoolbook `poly_mul` internals; KAT oracle + a differential test de-risk it).
  Fast, delivers the profiling deliverable immediately; carries the zip's crypto
  shortcuts (24-bit rej. sampling, 4-byte encode, not constant-time, CLLS_B=3)
  as tracked debt.
- **Path B — core-first:** port `clls.c`'s primitive calls onto the unmodified
  vendored core (NTT-domain, Montgomery, different signatures). Matches the
  brief; NEON path drops in cleanly; no reimplemented primitives. But it's a
  large careful crypto port before anything runs, and delays the profiling
  numbers.

Recommendation: **Path A now → migrate to Path B incrementally** as Optimization
1. Awaiting user confirmation.

### RESOLVED 2026-09-01: Path A, + NTT + batch verify in scope

User: "go with path A. And add the NTT and matrix batching." Full plan in
**`docs/M1-plan.md`** (M1 = land scheme on repo; M2 = Optimization 1 NTT
portable-C then NEON; M3 = Optimization 5 RSU batch verification). No code
written yet — next session starts M1.1.
- `dilithium_ref.hpp` includes the shim, re-exposes params as `namespace clls`
  constexpr, then `#undef`s the short macros (N,Q,D,K,L,...) so they don't
  poison C++ TUs (gtest `template<size_t N>`). This was the fix for the gtest
  build failure (was misdiagnosed as GCC16 incompat; it was macro leakage).
- **ASan/UBSan blocked locally**: `ld: cannot find /usr/lib64/libasan.so.8.0.0`
  — `libasan`/`libubsan` runtime packages not installed on this Fedora box.
  Not a code bug. `x86-c-asan` preset stays defined for CI (Ubuntu runners) /
  a machine with the runtime. [CUSTOMIZE: `sudo dnf install libasan libubsan`]
- GoogleTest pinned to `v1.17.0` (git tag, shallow).
- Toolchain: GCC 16.2.1, CMake 4.3.0, Ninja. ccache is on PATH (harmless).
- `.gitignore` covers build/, _deps/, .Rhistory, etc. Submodules are proper
  gitlinks (mode 160000). Nothing committed yet (user has not asked).

## Design notes for the implementation

- **Param injection mechanism:** GCC `-include <abs>/src/core/clls_params/iN.h`
  force-included before vendored TUs. That header sets `#define PARAMS_H` and
  `#define CONFIG_H` first, neutralizing `ref/params.h` and `ref/config.h`
  (their `#ifndef` guards then skip), then defines all constants + the
  `DILITHIUM_NAMESPACE(s) -> clls_iN_##s` macros. `third_party/` stays byte-identical.
- **3 instances = 3 OBJECT libs** `clls_core_i1/i2/i3`, each its own namespace,
  built from `ntt.c reduce.c rounding.c poly.c polyvec.c packing.c fips202.c
  symmetric-shake.c`. `randombytes.c` NOT included — tests link a deterministic RNG.
- Vendored core compiled `-O3 -w` (warnings silenced; it is third-party and we
  have chosen not to touch it; the stub-function warnings are expected). `src/`
  code compiled `-Wall -Wextra -Werror`.
- **KAT oracle** is separate: it `make`s the pristine `third_party/dilithium/ref`
  as upstream intends (modes 2/3/5), runs `test/test_vectors{2,3,5}`, and
  `sha256sum`s the output against `third_party/dilithium/SHA256SUMS`
  (`tvecs2/3/5`). Proves our build of the untouched primitives is bit-correct.
- **GoogleTest** via FetchContent, pinned `v1.15.2`. `FETCHCONTENT_SOURCE_DIR`
  escape hatch documented for offline.
- Presets: `x86-c` (primary, must be green), `x86-avx2` (vendored avx2/ modes
  2/3/5, secondary), `arm64-c` / `arm64-neon` (defined, run on cloud box).

## Environment facts (dev machine)

- Fedora, x86-64, 22 cores. GCC 16.2.1, CMake 4.3.0, ninja, podman (no docker),
  python3. NO cross-compiler, NO qemu (and must not install per user).
- Network works (submodule clone succeeded, FetchContent will work).
- ECC plugin active, `hook_profile: strict`. GateGuard fact-forcing gate fires on
  first touch of every new file and the first Bash call. Working within it
  (first attempt denied, immediate retry allowed).

## Session 4 — 2026-09-01 — M1 + M2.1 executed

User: "reach till M2.1. Start." Done:

- **M1 (Path A):** `src/clls/` created from `clls-vanet.zip` — `clls_params.h`
  (3 instances via `-DCLLS_INSTANCE`, γ1=2^19 [A1], β=τ·η [A2], `*_VERBATIM`
  switches), `fips202.{h,c}`, `poly.{h,c}` (schoolbook `poly_mul` baseline),
  `polyvec.{h,c}`, `clls.{h,c}` (the 7 algorithms, unchanged logic),
  `randombytes.{h,c}` (+ `clls_randombytes_seed` deterministic mode for tests).
  `src/clls/CMakeLists.txt` → `clls_scheme_i{1,2,3}` OBJECT libs, `-Wall
  -Wextra -Werror`. `src/bench/` → `clls_bench_i{1,2,3}` (option
  `CLLS_BUILD_BENCH`, default ON). Tests: `test_clls_params_i{N}` (9) +
  `test_clls_scheme_i{N}` (15) — 63/63 total, KAT oracle still PASS.
  Numbers → **`docs/M1-report.md`** (schoolbook "before" baseline).
- **M2.1:** `src/clls/clls_ntt.{h,c}` — `poly_mul_ntt` (zetas + ntt/invntt
  lifted read-only from `third_party/dilithium/ref/{ntt,reduce}.c`).
- **M2.2:** `tests/unit/test_clls_ntt.cpp` — NTT vs schoolbook
  coefficient-exact (2000 random + 1000 scheme-shape pairs + round-trip +
  edge cases per instance), **12/12 green**. `CLLS_POLYMUL` default flipped
  `schoolbook` → **`ntt`** (root `CMakeLists.txt`;
  `-DCLLS_POLYMUL=schoolbook` restores the pre-Opt-1 baseline). Full suite
  **75/75**, KAT oracle still PASS. Before/after → **`docs/M2-report.md`**
  (Set-Keys ~4–5×, Verify ~2.5–3×, Setup ~2×; Extract/Sign ~1.4–1.7×).
- `clls-vanet.zip` still sits untracked at repo root (not gitignored —
  kept as provenance for now).

## Session 5 — 2026-09-01 — M2.4 + M3 executed

User: "M2.4 and M3, try that."

- **M2.4 (profiling checkpoint):** `src/clls/clls_prof.{h,c}` — hierarchical
  exclusive-time profiler, active only under `-DCLLS_PROFILE`, zero-cost
  macros otherwise. Instrumented the 4 SHAKE samplers (`polyvec.c`), the
  mu/H1/H2 hashes (`clls.c`), the NTT transforms + pointwise (`clls_ntt.c`),
  and decompose/power2round (`poly.c`). `src/bench/profbench.c` →
  `clls_profbench_i{1,2,3}` (compiles `src/clls/*.c` directly with
  `-DCLLS_PROFILE`, never the production objects).
  **Finding:** Sign/Extract are SHAKE-bound (SHAKE 3.4–4.5× the NTT), but
  ~64 pts of that is our documented 24-bit `poly_uniform_gamma1` shortcut
  (~1/16 accept rate for γ1=2²⁰). Verify is SHAKE≈NTT, NTT-leaning as the
  instance grows (0.97× i1 → 0.57× i3). Revised optimization order (see
  `docs/M2-report.md` M2.4): (1) fix `poly_uniform_gamma1` bit-packing
  [new, free, biggest Sign win], (2) NEON NTT, (3) batch verify [done],
  (4) NEON Keccak.
- **M3 (RSU batch verification):** `src/clls/clls_batch.{h,c}` —
  `clls_verify_batch()` forward-transforms each `A[i][j]` once for the whole
  batch instead of once per signature. Refactor: `hash_H1/hash_H2` +
  new `clls_hash_mu` exposed via `src/clls/clls_hash.h` (was `static` in
  `clls.c`) so the per-sig verify tail reuses the exact scalar code.
  `tests/unit/test_clls_batch.cpp` (`test_clls_batch_i{1,2,3}`, 12 tests):
  n=1 bit-identical to `clls_verify`, mixed valid/invalid matches the
  scalar loop per entry. `bench.c --batch` sweep {1,8,32,90,180}.
  **Result:** steady-state throughput ~1.26× (i1) / 1.42× (i2) / 1.59× (i3),
  saturated by n=8, grows with K·L. Numbers → `docs/M3-report.md`.
- Also: `#include <stddef.h>` added to `clls_params.h` (latent — headers
  used `size_t` but relied on `.c` files pulling `<string.h>` first).
  Smoke ctests `clls.i{N}.smoke.{profbench,batchbench}` added.
- Full suite **93/93** (75 + 12 batch + 6 smoke), 0 warnings, KAT oracle
  PASS. Clean from-scratch build verified.
- **M2.4b (`poly_uniform_gamma1` fix):** rewrote the ExpandMask sampler to
  Dilithium's bit-packed 20-bit `polyz_unpack` layout (2 coeffs / 5 bytes).
  Identical output distribution (uniform `[-(γ1-1), γ1-1]`), reject rate
  `~15/16 -> 1/2^20`. ExpandMask: ~64% of Sign -> ~7%; i1 ExpandMask
  1219 -> 57 µs/op (21×). Sign SHAKE/NTT ratio 4.5x -> ~0.9x. New
  `tests/unit/test_clls_sampling.cpp` (21 tests: range, chi²/mean
  uniformity, determinism, nonce separation, + eta / sample_in_ball).
  Reviewed via /ecc:cpp-testing + /ecc:cpp-coding-standards (minor fixes:
  named the profiler enum, `NELEMS` macro in profbench, deleted copy/move
  on the test `Batch` struct). Full suite **114/114**, ASan+UBSan clean
  (bar the pre-existing missing-`libasan.so` link failure on
  `test_primitives`, unrelated), KAT PASS.
- **M2.3 (NEON NTT) — staged this session, not yet validated on ARM.**
  Lifted neon-ntt's Cortex-A72 asm kernels (`__asm_NTT.S` / `__asm_iNTT.S`
  / `__asm_poly.S` + macro `.i` files + twiddle tables) read-only into
  `src/clls/neon/`. `src/clls/clls_ntt_neon.{h,c}` wraps them;
  `poly_mul_ntt()` dispatches to `poly_mul_ntt_neon` under
  `-DCLLS_ENABLE_NEON` (guarded to AArch64 in `src/clls/CMakeLists.txt` —
  a warning + portable fallback on non-ARM, so x86 is untouched: still
  114/114, 0 warnings, KAT PASS). `ClllsNttNeon` differential test block
  added to `test_clls_ntt.cpp` (`#ifdef`-guarded). On-device checklist +
  known open questions: **`docs/M2.3-neon-prep.md`**.
- **Next: validate M2.3 on ARM** — Pi 2026-09-03, or a cheap cloud ARM
  instance (Hetzner CAX11 / AWS c7g / GCP T2A) now for an early
  NEON-vs-scalar ratio. Absolute latency / VANET-budget numbers must come
  from the Pi (Cortex-A72), not a Neoverse cloud core.
- Nothing committed (user has not asked).
