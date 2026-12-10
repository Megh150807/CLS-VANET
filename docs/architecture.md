# CLLS-on-Dilithium VANET Optimization — Implementation Plan & Architecture

**Status:** draft for advisor review · **Date:** 2026-08-31
**Source documents:** `CLLS-VANET-optimization-brief.md` (faculty scope), `Optimization.pdf`
(Xu, Yu, Yue, Liu — *CLLS: Efficient certificateless lattice-based signature in VANETs*,
Computer Networks 255 (2024) 110858)

This document is the plan only. No code has been written yet. It exists to be
reviewed and corrected before implementation starts. Section 12 lists everything
that still needs a decision or confirmation.

---

## 1. What we are building (recap)

A real, optimized C implementation of the **CLLS** certificateless signature
scheme layered on an **untouched Dilithium arithmetic core**, plus a benchmark
harness, targeting the 3GPP TS 22.186 real-time authentication budget (10–25 ms).

Two **locked** deliverables:

1. **NEON SIMD vectorization** of the NTT / polynomial-multiplication arithmetic
   CLLS inherits from Dilithium. Primary target: ARM NEON (AArch64). Secondary:
   x86-64 AVX2.
2. **CL-overhead isolation profiling** — instrument the code to separately time
   (a) vanilla-Dilithium-equivalent work and (b) the certificateless wrapper
   (Extract-Partial-Private-Key round-trip, identity-binding hashes, secret-value
   combination), across all three CLLS parameter instances, measured before and
   after the NEON work.

Ranked optional work: NEON Keccak/SHAKE-256 (conditional on profiling), full
latency-distribution reporting (mean + p95/p99 + worst case), stretch:
RSU-side batch verification as a genuine matrix-matrix product.

Parallel, independent workstream: model the CLLS Setup/Extract/Sign/Verify
message flow in **Scyther** (optionally cross-check in Tamarin/ProVerif).

Per advisor decision (2026-08-31): implement **all three parameter instances**
from the start.

---

## 2. Key finding: CLLS is *not* parameter-identical to Dilithium

The brief assumes "CLLS follows Dilithium's parameter sets ... Dilithium2/3/5-equivalent
tiers." That is true only at the **security-tier** level. The published CLLS
scheme defines its **own three parameter instances** (paper Table 3), and several
constants differ from FIPS 204 / ML-DSA:

| Constant | Dilithium2 / 3 / 5 (FIPS 204) | CLLS Instance 1 / 2 / 3 (paper Table 3 + §6.1) |
|---|---|---|
| `(k, l)` | (4,4) / (6,5) / (8,7) | **(3,2) / (4,3) / (5,4)** |
| `η` (secret coeff bound) | 2 / 4 / 2 | **7 / 6 / 5** |
| `β` | 78 / 196 / 120 | **375 / 325 / 275** |
| `ω` (max hint weight) | 80 / 55 / 75 | **64 / 80 / 96** |
| `τ` (challenge nonzeros) | 39 / 49 / 60 | **60 for all three** (`B_60`) |
| `d` (dropped bits) | 13 | **14** (used consistently in §7.1 storage math) |
| `γ1` | 2^17 / 2^19 / 2^19 | paper writes **(q−1)/16 = 523776**; we use **2^19** for all three (see §12 A1) |
| `γ2` | (q−1)/88 / (q−1)/32 / (q−1)/32 | paper writes **γ1/2**; we use **(q−1)/32** (the Dilithium3/5 value) |
| `q`, `n` | 8380417, 256 | **8380417, 256 (identical)** |

**Consequences for the plan:**

- We cannot simply call a frozen ML-DSA-44/65/87 implementation and wrap it. We
  need a Dilithium core whose parameters we can **re-declare** to CLLS's values.
- Because `q` and `n` are unchanged, the **NTT constants (zetas table, Montgomery
  reduction, Barrett reduction) and the Keccak permutation are parameter-set-independent**.
  The NEON kernels for NTT and Keccak port cleanly regardless of `k/l/η/d/γ/τ`.
  The parameter-dependent parts (packing sizes, sampling bounds, rejection checks,
  poly-vector loop counts) are plain C, not the NEON hot path.
- We will keep a **stock, unmodified FIPS 204 build** alongside the CLLS build,
  purely as a **known-answer-test (KAT) oracle** for the primitives (NTT round-trip,
  SHAKE output, Power2Round/Decompose/MakeHint/UseHint identities). This is the
  "known-correct target to compare against" the brief asks for in Optimization 1.

- `d = 14`, `τ = 60`, and `η ∈ {7,6,5}` are the most load-bearing divergences.
  They must be transcribed from the paper, not assumed. `γ1` is set to `2^19`
  (not the paper's literal `(q−1)/16`) — see §12 A1. See §12.

---

## 3. Base implementation: comparative analysis

Four candidates were evaluated. The landscape shifted in **August 2026: PQClean
was archived**; its maintainers redirect to the PQ Code Package org. The brief's
suggestion to use "the PQClean fork" predates that.

### 3.1 Candidates

| # | Project | What it is | AArch64/NEON | x86 AVX2 | Re-parameterizable | Maintained (Aug 2026) | License |
|---|---|---|---|---|---|---|---|
| A | **pq-crystals/dilithium** `ref/` | Canonical NIST/FIPS-204 reference; the paper's ref [38] | No (in-tree) | Yes (`avx2/`) | **Yes** — `params.h` / `config.h`, readable, editable | Yes | CC0 / Apache-2.0 |
| B | **pq-code-package/mldsa-native** | Actively-maintained successor lib; C90 frontend + swappable backends; used by AWS-LC, liboqs | **Yes** (Neon backend) | Yes (AVX2 backend) | No — fixed FIPS-204 param sets via `MLD_CONFIG_PARAMETER_SET` | Yes (very active) | Apache-2.0 / ISC / MIT |
| C | **PQClean** (`ml-dsa-*/{clean,aarch64}`) | Frozen clean impls for vendoring | Yes (from mldsa-native) | No | No — frozen per-directory param sets, namespaced macros | **Archived Aug 2026** | CC0 + per-impl |
| D | **neon-ntt** (TCHES 2022) | Research code: NEON NTT **and** NEON Keccak, tuned for **Cortex-A72** | **Yes** (NTT + Keccak) | No | Partially (research code) | No (paper artifact) | CC0 / permissive |

### 3.2 Analysis against this project's needs

**Need 1 — inject CLLS's custom parameters (`d=14`, `η∈{7,6,5}`, `(k,l)`, `τ=60`, …).**
Only **A** makes this easy: `params.h` is a flat set of `#define`s and the
reference code reads them directly. **B** and **C** bake parameters per build
target and expose them only through a fixed enum; forcing non-FIPS values means
patching generated headers and fighting the build system — exactly the kind of
"contaminating the measurement by modifying the core" the brief warns against.

**Need 2 — call internal primitives from the CL layer.** CLLS's Extract, Sign,
Verify, Set-Private-Key all call `ExpandA`, `ExpandMask`, `Power2Round`,
`Decompose`, `HighBits`/`LowBits`, `MakeHint`, `UseHint`, `SampleInBall`, NTT,
and pointwise poly mul directly. **A**'s `ref/` exposes every one of these as a
plain non-static function (`poly_power2round`, `polyvec_matrix_expand`,
`poly_challenge`, `ntt`, …). **B/C** namespace-mangle symbols and treat most as
implementation-private.

**Need 3 — a clean profiling boundary (deliverable #2).** Achieved by *our*
module structure (§5), not the base repo. **A**'s flat, readable `ref/` is the
easiest to instrument and to reason about line-by-line against the paper.

**Need 4 — a NEON code path (deliverable #1).** This is where **A** is weakest:
no in-tree AArch64. But the NEON NTT/Keccak kernels depend only on `q, n` (§2),
so we lift them:
  - **D (neon-ntt)** is tuned for **Cortex-A72 = the Raspberry Pi 4 core exactly**
    (Pi 4 = 4×A72; Pi 5 = A76; Pi 3 = A53). It ships NEON NTT *and* NEON Keccak —
    directly serving Optimization 2. It is the best technical reference.
  - **B (mldsa-native)** Neon backend is production-grade and CI-tested; useful as
    a second implementation to cross-check our ported kernels and our numbers.

**Need 5 — correctness oracle.** **A** built unmodified in FIPS-204 mode is the
gold-standard KAT source. **B** is a good second oracle (independent codebase,
same KATs).

### 3.3 Recommendation

> **Base the cryptographic core on `pq-crystals/dilithium` (`ref/`), vendored at a
> pinned commit and left byte-for-byte unmodified except for a separate
> `clls_params.h` overlay. Lift the NEON NTT and NEON Keccak kernels from
> `neon-ntt` (Cortex-A72-tuned) as the vectorized backend. Use
> `mldsa-native` and a stock FIPS-204 `pq-crystals` build as independent
> correctness/number cross-checks.**

Rationale in one line each:

- **pq-crystals/dilithium** — only option that cleanly takes CLLS's non-FIPS
  parameters; canonical; matches the paper's own reference; flat and instrumentable.
- **neon-ntt** — the NEON kernels are written for the exact Pi 4 microarchitecture
  and are the only permissively-licensed source that also vectorizes Keccak
  (Optimization 2).
- **not mldsa-native as the base** — excellent library, but its fixed FIPS-204
  parameters are the wrong shape for a faithful CLLS reproduction; keep it as a
  cross-check.
- **not PQClean** — archived August 2026; no reason to build new work on a dead tree.

If the advisor prefers a single-repo story for simplicity, the fallback is
`mldsa-native` with CLLS approximated by ML-DSA parameters — but that changes the
scheme being measured and should be an explicit, documented deviation, not a
default.

---

## 4. Running / testing ARM without a Raspberry Pi or a hypervisor

The dev machine is Fedora x86-64, no hypervisor (no KVM). Options, split by what
they are actually good for. **The dividing line that matters: functional
correctness vs. benchmark-grade timing.**

### 4.1 Functional correctness (free, works today, no hypervisor)

| Option | How | Notes |
|---|---|---|
| **Cross-compile + `qemu-user`** | `dnf install gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu qemu-user qemu-user-static`; build with the cross GCC (`-march=armv8-a+simd`), run the AArch64 ELF directly (binfmt_misc runs it transparently) | The primary inner dev loop. Fast to build (native x86 compile), runs NEON code, validates correctness. **Instruction timings are meaningless** — QEMU TCG does dynamic binary translation, no pipeline/cache model. |
| **Docker `--platform linux/arm64`** | `docker run --privileged --rm tonistiigi/binfmt --install arm64`, then `docker buildx` / `docker run --platform=linux/arm64`. Uses `qemu-user` under the hood. | Reproducible build + CI story. Same timing caveat. Good for "does it build and pass tests on arm64" gating. |
| **`qemu-system-aarch64` (full-system TCG)** | Boot a Raspberry Pi OS Lite (arm64) or Ubuntu-arm64 cloud image; no KVM needed, pure emulation. | Gives a real kernel + `perf` userspace, useful for exercising `clock_gettime`, syscall paths, packaging. Slow. Still **not** timing-accurate. |

### 4.2 Benchmark-grade timing (needs real silicon or a cycle-accurate model)

The headline deliverable is latency vs. a 10–25 ms budget. Emulated numbers
cannot support that claim. Two credible no-Pi paths:

| Option | What you get | Cost / effort | Caveat |
|---|---|---|---|
| **Cloud ARM instance** — Oracle Cloud **Ampere A1** (free tier: 4 OCPU / 24 GB, Neoverse-N1), AWS **Graviton** (`t4g`/`c7g`), Hetzner **CAX**, GitHub Actions arm64 runners | Real ARMv8-A cycle counts, `perf`, `PMU` counters, `cntvct_el0` timer | Free (Oracle) to cheap | **Server-class** Neoverse cores ≠ Pi's Cortex-A72/A76. Numbers are "server ARM," a legitimate point on the brief's hardware gradient but not the embedded claim. |
| **gem5 cycle-accurate simulation** | Defensible cycle counts for a **modelled Cortex-A72** (`O3CPU` + A72-like config) or A76, on the exact dev box, no hardware | Moderate setup; simulation is ~10⁴–10⁵× slower than native, so limit to targeted micro-runs, not 1000-iteration sweeps | Model, not silicon; must state assumptions. Strong for a paper: "gem5, O3CPU modelling ARM Cortex-A72 (Raspberry Pi 4 core)." |

### 4.3 Recommendation

> **Inner loop:** cross-compile + `qemu-user`, wrapped in a Docker `linux/arm64`
> image for reproducibility and CI. This covers all functional correctness and
> lets NEON code be developed and validated now.
>
> **Benchmark data:** a **physical Raspberry Pi 4 (and/or 5)** remains strongly
> advised for the headline claim — a Pi 4 is ~$35–70 and is the hardware the
> project's thesis is about. As a bridge / supplement: run the same harness on a
> **free Oracle Ampere A1** instance for a real-ARM data point now, and
> optionally add a **gem5 Cortex-A72 model** run for a cycle-accurate embedded
> estimate without hardware.
>
> Every latency table will be explicitly labelled with the execution substrate
> (`native-A72`, `native-Neoverse-N1`, `gem5-A72`, `qemu` = correctness only).

Docker/QEMU numbers will **never** appear in a latency table.

---

## 5. Repository architecture

```
clls-vanet/
├── third_party/
│   ├── dilithium/                 # pq-crystals/dilithium, pinned commit, UNMODIFIED
│   │   ├── ref/                   #   portable C core — the arithmetic "safe"
│   │   └── avx2/                  #   x86 vectorized core (secondary target)
│   ├── neon-ntt/                  # NEON NTT + NEON Keccak kernels (A72-tuned), pinned
│   └── mldsa-native/              # cross-check only, not linked into the main build
│
├── src/
│   ├── core/
│   │   ├── clls_params.h          # CLLS Instance 1/2/3 constants (d=14, η, k, l, τ=60…)
│   │   ├── backend.h              # selects C vs NEON vs AVX2 primitive implementations
│   │   └── backend_neon/          # our NEON glue + any CL-specific vectorized paths
│   │
│   ├── clls/                      # THE CERTIFICATELESS LAYER — the "knob-lock"
│   │   ├── clls.h                 # public API + typed key/sig structs
│   │   ├── clls_setup.c           # Algorithm 1  — KGC master keygen
│   │   ├── clls_extract.c         # Algorithm 2  — Extract-Partial-Private-Key (KGC+user)
│   │   ├── clls_secret.c          # Algorithm 3  — Set-Secret-Value  (local, never sent)
│   │   ├── clls_privkey.c         # Algorithm 4  — Set-Private-Key
│   │   ├── clls_pubkey.c          # Algorithm 5  — Set-Public-Key
│   │   ├── clls_sign.c            # Algorithm 6  — CLLS.Sign
│   │   ├── clls_verify.c          # Algorithm 7  — CLLS.Verify
│   │   ├── clls_hash.c            # H1, H2, CRH as typed wrappers over SHAKE-256
│   │   └── clls_channel.c         # the KGC⇄user secure-channel round-trip (serialize,
│   │                              #   transmit stub, independent re-verification)
│   │
│   ├── bench/
│   │   ├── timer.h                # clock_gettime(CLOCK_MONOTONIC_RAW) + cycle counter
│   │   │                          #   (rdtscp on x86, cntvct_el0 / PMU on AArch64)
│   │   ├── span.c / span.h        # nested named timing spans -> CL-core vs CL-layer
│   │   ├── dist.c / dist.h        # per-op sample vectors; mean/median/p95/p99/max/histogram
│   │   ├── bench_setup.c … bench_verify.c
│   │   └── bench_main.c           # runs N≥1000 iters per op per instance, emits CSV/JSON
│   │
│   └── tools/
│       └── kat_oracle.c           # builds against unmodified FIPS-204 params, checks
│                                  #   primitive identities vs pq-crystals KAT vectors
│
├── test/
│   ├── test_primitives.c          # NTT round-trip, SHAKE KAT, Power2Round/UseHint identities
│   ├── test_clls_roundtrip.c      # setup→extract→secret→privkey→pubkey→sign→verify == 1
│   ├── test_clls_negative.c       # tampered σ, wrong ID, replaced pk, KGC-only forgery attempt
│   └── test_neon_equiv.c          # NEON output ≡ portable-C output, bit-exact, all instances
│
├── formal/
│   └── scyther/
│       ├── clls.spdl              # protocol model: KGC⇄user extract + OBU⇄OBU sign/verify
│       └── claims.md              # authentication, secrecy(x_a), non-repro, replay, MITM
│
├── docker/
│   ├── Dockerfile.x86            # Fedora/Debian build, AVX2, native tests
│   └── Dockerfile.arm64         # cross-toolchain + qemu-user, functional tests only
│
├── bench-results/                # committed CSV/JSON + generated plots, one dir per run
│   └── <date>-<host>-<substrate>/
│
├── docs/
│   ├── architecture.md           # this file
│   ├── algorithm-transcription.md # line-by-line CLLS algs from the PDF, ambiguities resolved
│   └── results.md                # the deliverable writeup (breakdown tables, plots)
│
├── CMakeLists.txt                # or Makefile; multi-target (x86-c, x86-avx2, arm64-c, arm64-neon)
└── README.md
```

**Design rule:** `third_party/dilithium/ref/` is never edited. CLLS parameter
values enter through `src/core/clls_params.h`, which is included *instead of* the
stock `params.h` via an include-path shim in our build targets. This keeps the
profiling boundary — "core vs wrapper" — identical to the directory boundary
`third_party/` vs `src/clls/`.

---

## 6. Mapping CLLS's 7 algorithms to modules

Structural classification per the brief's "safe + knob-lock" model:

| Alg | Name | Nature | Reused Dilithium machinery | New CL logic |
|---|---|---|---|---|
| 1 | Setup | ≈ Dilithium KeyGen | `ExpandA`, sample `s1,s2`, `t=As1+s2`, `Power2Round` | choice of `d=14`; defines `H1,H2` |
| 2 | **Extract-Partial-Private-Key** | **substantially new** | `ExpandMask`, `Decompose`, `MakeHint`, `UseHint`, `SampleInBall` | KGC rejection loop, `d_a=c1·s1+r_a`, dual (KGC+user) verification, secure-channel round-trip |
| 3 | Set-Secret-Value | trivial, new | — | sample `x_a ← S_η^k`, never transmitted |
| 4 | Set-Private-Key | new combination | `Power2Round` (twice, with `b` and `d`) | `w = A·d_a0 + x_a`; assembles `sk_a` |
| 5 | Set-Public-Key | trivial, new | — | `pk_a = w1` |
| 6 | Sign | ≈ Dilithium Sign | `ExpandMask`, NTT, `HighBits`, `MakeHint`, rejection loop, `SampleInBall` | operates on `(d_a0, x_a)` instead of `(s1,s2)`; challenge via `H2` with `ID` bound in |
| 7 | Verify | ≈ Dilithium Verify | `UseHint`, `ExpandA`, norm + hint-weight checks | recompute `H2` with `ID`; verify against `w1` |

**Implementation order** (easiest / most-reused first, riskiest last):

1. `clls_params.h` + KAT oracle + primitive tests (proves the core is wired correctly).
2. Algorithm 1 (Setup) — closest to Dilithium KeyGen.
3. Algorithms 3, 5 (Set-Secret-Value, Set-Public-Key) — trivial.
4. Algorithm 4 (Set-Private-Key) — small, watch the two `Power2Round` radices.
5. Algorithms 6, 7 (Sign, Verify) — adapt Dilithium Sign/Verify; get a round-trip
   passing with a *stubbed* partial key first.
6. Algorithm 2 (Extract) — the hard one. KGC-side rejection loop, `h1` hint
   construction, user-side `UseHint` re-derivation and `H1` re-check, reject/retry
   protocol. Build against `docs/algorithm-transcription.md`.
7. `clls_channel.c` — serialize `(d_a, h1, c1)`, model the secure channel, wire
   the user-side independent verification and re-request path.

**Known transcription ambiguities to resolve from the PDF before coding Alg 2/6/7**
(these are OCR-level uncertainties in the plan author's reading, not the paper's):

- Alg 2 line 19: exact arguments to `MakeHint` for `h1` (`z` and `r` operands).
- Alg 6 line 09: `μ := CRH(ρ? || M)` — which seed (`ρ1`/`ρ2`/`K1`) is prepended.
- Alg 6 line 13 / Alg 7 line 04: challenge hash input — `t1` vs `w1`, and exact
  field order `(·|| ID || μ || Y1)`.
- Alg 4: radix `b = ⌈log2 η⌉` vs `b = ⌈log2(η)⌉ + 1`; confirm against §6.1.
- Whether `pk_a = w1` alone is sufficient for Verify or whether Verify also needs
  `(ρ, t1)` from the KGC public key (Alg 7 line 01 uses `ρ`).

These go in `docs/algorithm-transcription.md` as the single source of truth.

---

## 7. Deliverable #2 — CL-overhead isolation profiling

### 7.1 Mechanism

A lightweight nested-span timer (`src/bench/span.*`):

```c
SPAN_BEGIN("sign.total");
  SPAN_BEGIN("sign.core.expand_mask");   ... SPAN_END();
  SPAN_BEGIN("sign.core.ntt");           ... SPAN_END();
  SPAN_BEGIN("sign.core.rejection_loop");... SPAN_END();
  SPAN_BEGIN("sign.cl.challenge_hash_H2");... SPAN_END();   // ID-binding hash
  SPAN_BEGIN("sign.cl.secret_combine");  ... SPAN_END();   // c2·d_a0 + y over CL key
SPAN_END();
```

- Each span records `CLOCK_MONOTONIC_RAW` delta **and** a cycle count
  (`rdtscp` / `cntvct_el0`; on AArch64 with PMU access, `pmccntr_el0`).
- Spans are tagged `core` or `cl`. The report rolls them up into a
  **"% of op time in Dilithium-core vs CL-layer"** table per operation
  (Setup / Extract / Sign / Verify) per instance (1/2/3).
- Rejection-sampling retries are counted separately (feeds §9).
- Extract additionally reports the **round-trip / channel cost** as its own bucket
  (serialize + user-side `UseHint` + `H1` re-check), since vanilla Dilithium never
  pays it.

### 7.2 Cross-checks against the paper

The paper's Table 8 gives operation-count formulas (`Signing = 2·T_h + M_v`,
`Verification = T_h + M_v`, `KeyGen = 2·T_h + 4·M_v`) and Table 7 gives micro-op
costs (`T_h = 18.62 ms`, `M_v = 5.32 ms` on an i7-9750). Our profiler will report
measured `T_h` and `M_v` equivalents so we can (a) sanity-check our implementation
against the paper's model and (b) show where the paper's simple linear model
diverges from measured reality (e.g. rejection-loop variance, SHAKE-in-`ExpandA`
cost not captured by `M_v`).

### 7.3 Runs

Profiling is run **before** and **after** each NEON optimization stage, on each
substrate, for all three instances. Output: `bench-results/<run>/profile.csv` +
generated stacked-bar plots (core vs CL, per op).

Expected reportable finding either way: NEON shrinks the `core` bucket while the
`cl` bucket (hashing, secret-combine, channel) is largely untouched — so the CL
overhead *fraction* rises after optimization even though absolute latency falls.

---

## 8. Deliverable #1 — NEON NTT vectorization (+ Optimization 2, Keccak)

### 8.1 Approach

1. **Profile first** (§7, brief's explicit caveat): confirm whether NTT or
   Keccak/SHAKE dominates. At least one AVX-512 Dilithium study found Keccak
   dominant. Decision gate before spending engineering time.
2. Introduce `src/core/backend.h` — a thin dispatch layer over the primitives
   (`ntt`, `invntt`, `pointwise`, `poly_reduce`, Keccak `f1600`). Portable-C path =
   `third_party/dilithium/ref`. NEON path = ported `neon-ntt` kernels.
3. Port `neon-ntt`'s **NEON NTT** first (well-precedented, A72-tuned, matches Pi 4).
4. Bit-exact equivalence test (`test_neon_equiv.c`) vs portable C, all instances,
   before any timing claim.
5. Re-profile. If Keccak is (still) a large fraction, port `neon-ntt`'s
   **NEON Keccak** (2-way / 4-way parallel `f1600`) — **Optimization 2**. Wire it
   into `ExpandA` (matrix expansion, naturally batched) and `ExpandMask`.
6. Re-profile. Report speedups per op per instance per substrate, with the
   core-vs-CL split from §7.

### 8.2 x86 AVX2 (secondary)

`third_party/dilithium/avx2/` already exists. The `backend.h` layer selects it on
x86. Lower priority per the brief; mostly free since the code exists — we just
need our CL layer to call through the dispatch layer, not hardcode `ref`.

### 8.3 What is genuinely new here

Not "invent NEON NTT" (exists). The contribution is: (a) integrating and measuring
it **in the CLLS context** for the first time, (b) the before/after core-vs-CL
breakdown, (c) whichever of NTT-only vs NTT+Keccak actually moves the VANET-budget
needle on Pi-class hardware, reported honestly.

---

## 9. Optimization 4 — full latency distribution

Near-zero extra code: `src/bench/dist.*` already retains every per-iteration
sample. For every benchmark run we report, per op per instance per substrate:

- mean, median, **p95, p99, p99.9, max**, min, stddev
- retry-count distribution for the rejection loops (Extract, Sign)
- a histogram / ECDF plot
- **explicit comparison of `max` (not `mean`) against the 10–25 ms budget**

This directly addresses the brief's point that every prior paper (CLLS, NTRU-CLS,
LB-CLAS, V-PISL) reports means only, while rejection sampling makes the tail the
number that matters for a hard real-time deadline.

Sample size: **≥ 1000 iterations** per op (matching prior VANET-crypto
methodology), configurable up to 10⁴–10⁵ on native hardware.

---

## 10. Optimization 5 (stretch) — RSU-side batch verification

Only start if #1–#4 are done with time left. Restructure RSU verification of
*N* vehicles' signatures from *N* matrix-vector products `A·zᵢ` into one
matrix-matrix product `A·Z` (vehicles' `zᵢ` as columns of `Z`).

**Precision point carried from the brief:** matrix-multiplication algorithms
(Strassen, AlphaTensor-discovered) are *only* mathematically applicable here — in
the batched `A·Z` product — and **not** to a single signature's `A·z`
(matrix-vector, already at its multiplication-count floor). The writeup must state
this explicitly to pre-empt the common wrong assumption.

Realistic batch sizes from the brief: up to ~180 vehicles in range,
600–1800 msg/s. Benchmark `N ∈ {1, 10, 30, 60, 120, 180}`.

---

## 11. Formal verification workstream (parallel, independent)

Scope: the **protocol design** (Dolev-Yao attacker over the Setup/Extract/Sign/Verify
message flow), not the arithmetic or the NEON code.

- **Model in Scyther first** (`formal/scyther/clls.spdl`): fastest to a readable
  model, well-precedented in VANET authentication literature, emits concrete
  attack traces.
- Roles: `KGC`, `OBU_signer`, `OBU_verifier`. Messages: identity submission →
  `(d_a, h1, c1)` over secure channel → full public key broadcast → `(M, σ)` broadcast.
- Claims: entity authentication, secrecy of `x_a` (and of `s1, s2`), message
  integrity / non-repudiation, replay resistance, MITM resistance, KGC-cannot-forge
  (the no-escrow property).
- **Cross-check in Tamarin or ProVerif** if time permits — consistent results
  across ≥2 tools is standard practice (Belfaik et al. 2024) and strengthens the claim.

This can proceed in parallel with all the performance work; only dependency is a
settled understanding of the message flow (§6, `algorithm-transcription.md`).

---

## 12. Open questions / things to confirm before implementation

**For the advisor:**

1. **Base-repo recommendation (§3.3):** OK to use `pq-crystals/dilithium` as the
   core + lift `neon-ntt` kernels, rather than a single vendored library? Or is a
   single-repo `mldsa-native` story (with CLLS approximated by FIPS-204 params, as
   a documented deviation) preferred?
2. **CLLS's non-standard parameters (§2):** confirm we implement the paper's
   Table 3 / §6.1 values verbatim (`d=14`, `τ=60`, `γ1=2^19`, `η∈{7,6,5}`, …),
   accepting that the core then no longer matches FIPS 204 KATs (we keep a
   separate FIPS build only as a primitive oracle).
3. **Benchmark hardware (§4):** is acquiring a physical Raspberry Pi 4/5 in scope?
   If not, is the "Oracle Ampere A1 (real server-ARM) + optional gem5-A72 model"
   substitute acceptable for the headline latency claims, with the substrate
   labelled on every table?
4. **AVX2 secondary target:** keep it in scope (it's mostly free) or drop entirely
   to focus on NEON?
5. **`perf` vs `clock_gettime`:** the brief mentions both. Plan assumes
   `clock_gettime` + cycle counter as primary (portable, works under the dev loop),
   `perf stat`/PMU as a supplementary native-hardware cross-check. OK?

**To resolve from the PDF (not blocking the plan, blocks coding Alg 2/6/7):**

6. The algorithm-transcription ambiguities listed at the end of §6 — will be
   settled in `docs/algorithm-transcription.md` and sent for a correctness review
   before Extract is implemented.

**Deferred (not needed yet):**

7. Secure-channel model for KGC⇄user in Extract — real (TLS/PSK) vs abstract
   (in-process, cost = serialization only). Plan assumes abstract for benchmarking,
   with serialization cost measured; real channel is a protocol-verification concern (§11).
8. Whether to also model V2V vs V2I (RSU) message flows separately in Scyther.

---

## 13. Suggested milestone ordering

| M | Deliverable | Gate |
|---|---|---|
| M0 | Repo scaffold, vendored deps pinned, build matrix (4 targets) green, KAT oracle passes | core wired correctly |
| M1 | CLLS Algs 1,3,4,5 + round-trip with stubbed Extract; `test_clls_roundtrip` passes | scheme skeleton works |
| M2 | CLLS Algs 6,7 (Sign/Verify) over real keys; negative tests pass | signing works |
| M3 | CLLS Alg 2 (Extract) full KGC+user round-trip incl. reject/retry | scheme complete, all instances |
| M4 | Profiling harness + distribution reporting; **baseline** core-vs-CL tables, all instances, on native-ARM + x86 | deliverable #2 (pre-opt) |
| M5 | `backend.h` + ported NEON NTT; bit-exact equivalence; **re-profile** | deliverable #1 (NTT) |
| M6 | Conditional: NEON Keccak if profiling warrants; re-profile | Optimization 2 |
| M7 | Results writeup: all tables/plots, vs 10–25 ms budget, mean + tail | deliverables reported |
| F0..F3 | (parallel) Scyther model + claims + optional Tamarin cross-check | security workstream |
| S0 | (stretch) batch verification, if time remains | Optimization 5 |
