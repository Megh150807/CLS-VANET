# Customization points — decisions & inputs needed from you

Everything the autonomous M0 run had to assume, pick a default for, or leave
open. Grouped by urgency. Search the codebase for `[CUSTOMIZE]` to find the
exact spots in context.

---

## A. Blocking — needed before M1/M2/M3 can be *correct* (not before they compile)

### A1. `γ1` — RESOLVED (2026-09-01): use `2^19`
- **Where:** `src/core/clls_params/clls_core_params.h` (`GAMMA1`), and
  `poly_uniform_gamma1` / `polyz_pack` / `polyz_unpack`.
- **The tension:** the paper (§6.1) writes `γ1 = (q−1)/16 = 523776` and
  `γ2 = γ1/2`, but also states it "strictly adheres to Dilithium's parameter
  settings" — and every real Dilithium set uses `γ1 ∈ {2^17, 2^19}`. `523776`
  vs `2^19 = 524288` differ by 512; a non-power-of-two `γ1` would force a custom
  bit-unpacking + rejection sampler.
- **Decision (user):** use `γ1 = 2^19` (the Dilithium3/5 value) — "keep power of
  two, standard". `γ2` stays `(q−1)/32` (the Dilithium3/5 pairing; the paper's
  `γ2 = γ1/2` relation is dropped — real Dilithium3/5 is not exactly 2:1 either).
- **Consequence:** the vendored `polyz_pack` / `polyz_unpack` /
  `poly_uniform_gamma1` now hit their `GAMMA1 == (1<<19)` arms and **work
  unmodified** — M1's custom-poly work shrinks to just the `η ∈ {5,6,7}`
  functions.
- **A/B variant:** `-DCLLS_GAMMA1_VERBATIM=ON` restores the paper's literal
  `523776` (turns those 3 functions back into stubs; needs the M1 replacements).
  Keep it available so the thesis can report both if asked.

### A2. `β < τ·η` for all three instances — needs your call
- **Where:** `clls_core_params.h` (`BETA`); used in the `‖z‖∞ ≥ γ1 − β` and
  `‖r0‖∞ ≥ γ2 − β` rejection checks (signer) and `‖z‖∞ < γ1 − β` (verifier).
- Paper Table 3: β = 375/325/275, while τ·η = 420/360/300. Dilithium always
  sets **β = τ·η exactly**.
- **What β actually is:** not a free knob. `c` is a challenge with τ nonzero
  ±1 coefficients; `s1,s2` have coefficients in `[−η, η]`. So every coefficient
  of `c·s` is bounded by `τ·η` in absolute value, and `β` is *defined* to be
  that worst-case bound. Two things rely on `β ≥ ‖c·s‖∞`:
  1. **Rejection-sampling zero-knowledge.** The proof that the published `z`
     leaks nothing about `s1` requires rejecting whenever `‖z‖∞ ≥ γ1 − β` with
     `β` the true bound. If `β < τ·η`, a fraction of `(c, s1)` pairs violate
     `‖c·s1‖∞ ≤ β`, so those transcripts aren't perfectly simulatable → a small,
     unquantified distinguishing gap. No proof covers `β < τ·η`.
  2. **Correctness margin.** The verifier recovers `w1` via `UseHint`; the
     argument that it succeeds needs `‖c·s2‖∞ ≤ β` together with `‖c·t0‖∞ < γ2`.
     With `β` too small, honest signatures whose `‖c·s2‖∞` lands in `(β, τ·η]`
     get extra rejections (slower signing) or, at the edge, fail to verify.
  Making `β` *larger* than needed only wastes signing throughput; making it
  *smaller* than `τ·η` removes a security/correctness margin for no clear gain
  (the CLLS paper gives no derivation for 375/325/275).
- **Options:** (a) set **β = τ·η** = 420/360/300 — provably standard, costs a
  few % signing throughput; (b) keep the paper's 375/325/275 verbatim and
  document the gap; (c) ask the authors how they derived them.
- **Recommendation:** (a) as the default, with the paper's values behind a
  `-DCLLS_BETA_VERBATIM` switch for A/B, and raise it with the advisor — a
  smaller-than-standard β is a claim the thesis would have to defend.
- **Default currently in code:** still verbatim 375/325/275 (unchanged pending
  your decision).

### A3. Instance-2 KGCsk size: paper Table 3 says 2624, the paper's own formula says 2752
- **Where:** `tools/param_check/param_check.c` (`EXP_KGCSK` for instance 2),
  `tests/unit/test_primitives.cpp` (`Params.Table3KeyAndSigSizes`).
- Formula `64 + 576k + 128l` gives 2752 for (k,l)=(4,3); Instances 1 and 3 match
  their table entries exactly, so 2624 looks like a typo.
- **Default taken:** use the formula (2752); a comment flags it.

### A4. Algorithm transcription ambiguities (Extract / Sign / Verify)
- See `docs/algorithm-transcription.md`. A few lines in Algorithm 2 / 6 / 7 are
  OCR-ambiguous (which seed feeds `CRH`, exact `MakeHint` operands, `t1` vs `w1`
  in the challenge hash input). Pin these against a clean PDF before `src/clls`
  Extract/Sign/Verify (M2/M3). Not an M0 blocker.

---

## B. Environment / infra — needed for the full deliverable, not for local dev

### B1. ARM test machine — Raspberry Pi arriving Thu 2026-09-03 (+ Oracle A1 backup)
- **Update 2026-09-01:** user has a Raspberry Pi arriving **Thursday 2026-09-03**
  — that becomes the primary ARM target (Cortex-A72/A76 depending on Pi 4/5,
  which is what the neon-ntt kernels are tuned for). Oracle Cloud Ampere A1
  (Neoverse-N1) stays as a cloud/CI backup.
- **To do Thursday:** flash Raspberry Pi OS Lite 64-bit (Bookworm+),
  `sudo apt install build-essential cmake ninja-build git`, `git clone
  --recursive`, then `cmake --preset arm64-c && ctest --preset arm64-c`, then
  `arm64-neon`. Record the Pi model (`cat /proc/cpuinfo`) here.

### B1b. ARM test machine — Oracle Cloud Ampere A1 (cloud/CI backup)
- **Status:** no Raspberry Pi yet; no qemu / hypervisor on the dev box (your call).
- **Default taken:** `arm64-c` / `arm64-neon` presets + toolchain file are
  defined but NOT built locally. `cmake/toolchain-aarch64.cmake` warns and
  no-ops without a cross-compiler.
- **Decision (user):** target **Oracle Cloud free-tier Ampere A1** (up to 4
  OCPU / 24 GB, Cortex-A76-class `Neoverse-N1`). User will provision it.
  - **To do once it exists:** create the instance (Ubuntu 24.04 arm64), install
    `build-essential cmake ninja-build git`, `git clone --recursive`, run
    `cmake --preset arm64-c && ctest --preset arm64-c` then `arm64-neon`.
    Provide SSH details here (or a CI self-hosted runner token) so the bench
    workstream can drive it.
  - Note: A1 is Neoverse-N1, not the Cortex-A72 the NEON kernels are tuned for.
    Good enough for correctness + relative CL-overhead numbers; headline latency
    still wants a physical Pi 4/5 (Cortex-A72) later.
- CI also has a GitHub-hosted native `ubuntu-24.04-arm` runner job (no emulation).

### B2. ASan / UBSan don't link on this box
- `ld: cannot find /usr/lib64/libasan.so.8.0.0` — `libasan` / `libubsan` runtime
  packages aren't installed for GCC 16 here.
- **Fix (your call, needs sudo):** `sudo dnf install libasan libubsan`
- Not a code bug; `x86-c-asan` works on CI and any box with the runtime. M0
  acceptance uses the plain `x86-c` suite (39/39 green).

### B3. License — RESOLVED (2026-09-01): Apache-2.0
- `LICENSE` (verbatim Apache-2.0 text) and `NOTICE` (project + third-party
  attributions) added; `README.md` License section updated.
- **Left to you:** put your name on the copyright line in `NOTICE` (currently
  "the CLLS-VANET project authors"). Optional: add SPDX headers
  (`// SPDX-License-Identifier: Apache-2.0`) to `src/` files as they land.

### B4. GoogleTest version pin
- `tests/CMakeLists.txt` pins `v1.17.0` (git tag). Offline:
  `-DFETCHCONTENT_SOURCE_DIR_GOOGLETEST=/path/to/googletest`.

---

## C. Design defaults you may want to revisit later

### C1. Deterministic vs hedged (randomized) signing
- `clls_core_params.h` does NOT set `DILITHIUM_RANDOMIZED_SIGNING` (CLLS.Sign is
  ours, M3). Decide deterministic vs hedged when implementing Sign.

### C2. KGC⇄user secure channel model (Extract, Algorithm 2)
- Plan assumes an *abstract* channel for benchmarking (cost = serialization +
  user-side re-verification), real TLS/PSK is a Scyther-workstream concern.

### C3. The 6 vendored stub functions
- With CLLS params, vendored `poly.c` gives empty/nonfunctional `polyz_pack`,
  `polyz_unpack`, `poly_uniform_gamma1`, `poly_uniform_eta`, `polyeta_pack`,
  `polyeta_unpack`. `POLY_UNIFORM_ETA_NBLOCKS` is predefined in the shim so it
  compiles. **M1** implements verbatim `clls_*` replacements in
  `src/clls/clls_poly.c`; the CLLS layer must call those, never the vendored
  names. Tracked, not a surprise.

### C4. `third_party/` is never edited
- All parameter injection is via `-include src/core/clls_params/i{N}.h`. A diff
  inside `third_party/dilithium` or `third_party/neon-ntt` means something broke.
