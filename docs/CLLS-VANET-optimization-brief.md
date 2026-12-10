# CLLS-on-Dilithium VANET Optimization — Project Brief for Implementation

## 1. Background and Context (read this first)

This project builds on academic research into post-quantum authentication for
Vehicular Ad Hoc Networks (VANETs). The chain of reasoning that led here:

- **VANETs** (Vehicular Ad Hoc Networks) let vehicles (OBUs — On-Board Units)
  and roadside infrastructure (RSUs — Roadside Units) authenticate each other
  over DSRC/WAVE wireless links. Real-time authentication latency budgets for
  safety-critical use cases (e.g. platooning) are **10–25 ms**, per 3GPP TS 22.186.
- Classical VANET authentication (certificate-based, ECC/RSA) is fast but
  **quantum-vulnerable** (breakable by Shor's algorithm).
- **Lattice-based cryptography** (specifically CRYSTALS-Dilithium / ML-DSA,
  NIST FIPS 204) is quantum-resistant and standardized, but its raw
  signing/verification cost and key/signature sizes are larger than ECC.
- **Certificateless cryptography (CLE/CLS)** solves two problems classical PKI
  and identity-based crypto each have on their own:
  - PKI/certificates require certificate issuance, transmission, and CRL
    (Certificate Revocation List) checking — high overhead.
  - Identity-based schemes (IBS) have a Key Generation Center (KGC) that can
    compute a user's *entire* private key — this is the **key escrow** problem
    (a corrupt/compromised KGC can impersonate anyone).
  - Certificateless schemes split the private key into two parts: a
    **partial private key** from the KGC (tied to identity, like IBS) and a
    **secret value** chosen locally by the vehicle (never sent to the KGC).
    The KGC alone cannot forge signatures (no escrow); no certificate is
    needed to bind identity to public key.
- **CLLS** ("Efficient certificateless lattice-based signature in VANETs",
  ScienceDirect, 2024) is a published scheme that layers this
  certificateless construction **on top of vanilla Dilithium**, avoiding
  Gaussian sampling/trapdoors (which are the expensive part of most prior
  lattice-CL schemes). Security rests on MSIS and MLWE hardness (same
  hardness assumptions as Dilithium itself).

**Mental model: Dilithium is "the safe" (the hard cryptographic math — NTT,
matrix-vector operations, rejection sampling, hash-based Fiat-Shamir
signing). CLLS is "the knob-lock" wrapped around the safe — it doesn't touch
the safe's internal mechanism, it changes *who is allowed to turn the knob*,
by requiring both a KGC-issued partial key AND a locally-held secret value
before a valid signature can be produced.**

### The identified research gap

Across every published lattice-CL-VANET scheme we reviewed (CLLS, NTRU-CLS,
LB-CLAS, and the closely related identity-based V-PISL scheme), **every
paper is a construction paper**: they design the scheme, prove security,
and benchmark once — usually on an unoptimized reference implementation
(e.g. V-PISL was benchmarked in Python/SageMath on a laptop CPU with no
SIMD). None of them:

1. Apply systems-level implementation optimization (SIMD vectorization) to
   the underlying Dilithium arithmetic.
2. Separately measure/report how much latency the certificateless *wrapper*
   adds on top of vanilla Dilithium's own cost (we are calling this the
   "CL-overhead").
3. Report **worst-case / tail latency**, not just the mean. Dilithium uses
   *rejection sampling* (candidate values are generated and thrown away
   until one satisfies statistical bounds) — this makes signing time highly
   variable, not constant. Published benchmarks (see V-PISL Figs. 6–8) show
   individual runs spiking to 4-5x the reported average, but the papers'
   own text does not analyze this despite showing it in their own charts.

### CLLS's actual published construction (Xu, Yu, Yue, Liu — Computer Networks 255 (2024) 110858)

CLLS defines **7 algorithms**, split cleanly along the "safe + knob-lock"
boundary described above:

1. **Setup** (run by KGC): generates master key pair `(sk, pk)`. Structurally
   near-identical to vanilla Dilithium key generation — samples `s1, s2`,
   computes `t = As1 + s2`, splits via `Power2Round` into `(t1, t0)`.
   `pk = (ρ, t1)`, `sk = (ρ, K, s1, s2, t0)`.
2. **Extract-Partial-Private-Key** (KGC + user round-trip): **this is the
   CLLS-specific "knob-lock" mechanism, not present in vanilla Dilithium at
   all.** KGC samples fresh randomness `r_a`, computes `R_A = A·r_a`, derives
   a challenge `c1` via hash `H1`, computes partial private key
   `d_a = c1·s1 + r_a`, checks rejection-sampling bounds (retry from KGC-side
   randomness if violated), computes a hint `h1` via `MakeHint`, and sends
   `(d_a, h1, c1)` to the user over a secure channel. The user independently
   verifies this via `UseHint` and `H1` before accepting — if verification
   fails, the user rejects and re-requests. This the primary target for the
   CL-overhead isolation deliverable — it is genuinely new protocol logic
   with its own rejection-sampling loop, KGC-side and user-side verification
   hashing, and a network round-trip cost that vanilla Dilithium never pays.
3. **Set-Secret-Value** (user, local): user samples their own secret `x_a`
   locally — **never transmitted to the KGC.** This is the second half of
   the certificateless split (partial key from KGC + local secret = full key).
4. **Set-Private-Key** (user, local): combines partial key `d_a` with secret
   `x_a`: computes `(d_a1, d_a0) = Power2Round(d_a, b)`, `w = A·d_a0 + x_a`,
   `(w1, w0) = Power2Round(w, d)`. Full private key:
   `sk_a = (K1, ρ2, d_a0, x_a, w0)`.
5. **Set-Public-Key** (user, local): full public key `pk_a = w1`.
6. **Sign**: structurally near-identical to vanilla Dilithium Sign — same
   `ExpandMask` / rejection-sampling loop / `MakeHint` machinery — operating
   over the CLLS-specific key components (`d_a0`, `x_a`) instead of
   Dilithium's `(s1, s2)`. Output: `σ = (z, h2, c2)`.
7. **Verify**: structurally near-identical to vanilla Dilithium Verify —
   `UseHint`, recompute challenge `c2` via `H2`, check bound `||z||∞ < γ1-β`
   and hint-count bound.

**Security**: Type I adversary (no KGC private key, can replace public keys)
and Type II adversary (has KGC private key, cannot replace public keys) —
this is the standard Al-Riyami-Paterson CL security model. CLLS proves
SUF-CMA (strong unforgeability) against both, under the MSIS hardness
assumption, via a forking-lemma reduction — stronger than the EUF-CMA
achieved by prior lattice-CL schemes it compares against.

**No Gaussian sampling, no trapdoor generation anywhere in the scheme** —
this is CLLS's central design choice and the reason it claims efficiency
gains over prior lattice-CL-VANET work.

### CLLS's own reported baseline timing — critical motivating data

Benchmarked on **Windows 11, Intel i7-9750 @ 2.6GHz** (a desktop/laptop-class
CPU — not embedded hardware), averaged over 1000 runs, using the PBC
(Pairing-Based Cryptography) library for timing instrumentation. Reported
in Table 7/8 and Fig. 4 of the paper:

**Micro-operation costs** (Table 7):
| Operation | Time |
|---|---|
| Hash operation (`T_h`) | 18.62 ms |
| Gaussian sampling (`S_G`, N/A for CLLS itself, listed for comparison schemes) | 23.03 ms |
| Original image sampling (`S_M`, N/A for CLLS, comparison schemes only) | 35.42 ms |
| Matrix-vector multiplication (`M_v`) | 5.32 ms |

**CLLS's own operation-count formulas** (Table 8) — directly useful as a
target structure for the CL-overhead isolation profiling:
| Operation | Formula |
|---|---|
| Key generation | `2·T_h + 4·M_v` |
| Signing | `2·T_h + M_v` |
| Verification | `T_h + M_v` |

**CLLS's total reported latency** (Fig. 4, red bars — "Our scheme"):
| Operation | Time | vs. VANET 10–25ms budget |
|---|---|---|
| Key Generation | ~58.5 ms | 2.3×–5.8× over (one-time cost, lower priority) |
| **Signing** | **~42.6 ms** | **1.7×–4.3× over budget** |
| Verification | ~23.9 ms | borderline (inside 25ms ceiling, still over 10ms floor) |

**This is the single strongest motivating data point in this project.**
CLLS explicitly avoids Gaussian sampling/trapdoors specifically to be
"practical for VANETs" — yet its own reported Signing cost, benchmarked on
a capable desktop CPU (not even embedded/ARM hardware), already exceeds
the 3GPP TS 22.186 real-time authentication budget by up to 4.3×. This
number is expected to be substantially worse on the ARM/Pi target hardware
this project actually cares about (per the established hardware gradient:
desktop CPU → laptop CPU → Jetson-class ARM → Cortex-M-class ARM, each
step showing worse latency in prior literature reviewed for this project).

### What this project delivers (as scoped by faculty advisor)

Two locked deliverables:

1. **NTT optimization**: SIMD-vectorize the Number-Theoretic Transform /
   polynomial multiplication arithmetic that CLLS inherits from Dilithium,
   targeting **ARM NEON** (not x86 AVX2 — see hardware section below).
2. **CL-overhead isolation/profiling**: instrument the implementation to
   separately time (a) vanilla Dilithium operations and (b) the
   certificateless-layer additions (KGC partial-key extraction, secret-value
   combination, extra identity-binding hashes), producing a clean
   before/after breakdown of what the "knob-lock" costs on top of "the safe."

Everything below is scoped as *possible* additional optimizations to
implement and benchmark, ranked by priority, to be run on both target
platforms.

---

## 2. Target Hardware (both required)

| Platform | Role | Architecture | SIMD ISA |
|---|---|---|---|
| **Raspberry Pi** (Pi 3/4/5, Raspberry Pi OS Lite, 64-bit, Bookworm or later) | Realistic embedded RSU/OBU stand-in | ARMv8-A (AArch64) | **NEON** |
| **PC** (Fedora Linux, or whatever the dev machine runs) | Baseline / high-resource comparison point | x86-64 | AVX2 (optional secondary target — see note) |

**Important**: NEON (ARM) and AVX2 (Intel/x86) are **different instruction
sets** with different intrinsics headers (`<arm_neon.h>` vs `<immintrin.h>`)
and different code paths. Code must be written twice (or with a portable
abstraction layer / preprocessor macros) if both platforms are to be
benchmarked with vectorized code. The **primary target is NEON on Pi**,
since that's the hardware-realistic claim (ARM is standard in embedded
automotive/RSU-class systems). The PC run is useful as an upper-bound
reference point and to validate correctness against a bigger/faster CPU,
but the AVX2 port is secondary priority if time is short.

All benchmarks must run on **both platforms** so we can report a spread
from "true resource-constrained embedded" (Pi) to "generous desktop-class"
(PC) — mirroring the tiered hardware comparison already established in the
literature review (Cortex-M0+ worst case, laptop CPU, Jetson-class,
server CPU).

Baseline implementation should build from the **pq-crystals/dilithium**
reference C implementation (or the PQClean fork, which has a cleaner
modular structure and existing AArch64 support) — do **not** reimplement
NTT/Keccak/sampling from mathematical first principles. These primitives
are NIST-competition-hardened; reimplementing them from scratch risks
subtle correctness/security bugs for zero research value, and would
contaminate the CL-overhead isolation measurement (any performance
difference should come from the CL-layer addition, not from
reinventing already-solved primitives).

The certificateless layer (Setup/Extract/Sign/Verify per CLLS's published
construction) should be implemented as a clearly separated module on top
of the untouched reference core, so the profiling boundary in deliverable
#2 falls out naturally from the code structure.

---

## 3. Candidate Software Optimizations (4–5, ranked)

### Optimization 1 — NEON SIMD vectorization of NTT (CORE — required)

**What**: Vectorize the polynomial multiplication (NTT butterfly
operations, modular reduction) that Dilithium/CLLS performs repeatedly in
`ExpandA`, `Sign`, and `Verify`. Reference: prior work has shown 2x
(AVX2, `V-PISL`-adjacent related work) up to double-digit multiples
(10.73x–19.41x on Jetson-class ARM hardware for plain Dilithium via
parallel implementation) speedups from this class of optimization —
applied to plain Dilithium, never yet to a certificateless VANET variant.

**Why it matters**: this is the most well-precedented, lowest-risk
optimization — NIST's own reference implementations ship both
portable-C and hand-vectorized code paths, so there is a known-correct
target to compare against for validation.

**Caveat to flag**: profiling (see Optimization 3) should be done
**before** committing significant engineering time here — at least one
independent AVX-512 Dilithium profiling study found that Keccak/SHAKE-256
hashing, not NTT, dominates runtime. If that holds for our
implementation too, NTT optimization alone may yield a smaller total
speedup than expected; this should be reported honestly either way.

### Optimization 2 — NEON SIMD vectorization of Keccak/SHAKE-256

**What**: SHAKE-256 (built on the Keccak permutation) is called
repeatedly throughout Setup, Extract, Sign, and Verify — for `ExpandA`,
`ExpandMask`, `CRH` (collision-resistant hash), and challenge-generation
hashing. Vectorized (multi-lane parallel) Keccak implementations exist in
the AVX-512 literature; ARM NEON equivalents are less common but the
technique (running multiple independent Keccak permutation instances in
parallel SIMD lanes) is architecture-agnostic in principle.

**Why it matters**: if profiling (see Optimization 3) shows Keccak
dominates over NTT — as at least one prior AVX-512 Dilithium study found —
this could be the *actual* highest-value optimization target, and skipping
it in favor of NTT-only work risks optimizing the wrong bottleneck.

**Priority**: do the profiling pass (Optimization 3) first; this
optimization is conditional on what that reveals.

### Optimization 3 — CL-overhead isolation profiling (CORE — required)

**What**: Instrument the code (using `perf` on Linux, or manual
`clock_gettime()` timestamping around each function) to separately
measure:
  - Time spent in vanilla-Dilithium-equivalent operations (matrix
    generation, NTT calls, rejection-sampling loop, hashing) — same as
    what plain Dilithium would spend.
  - Time spent in CLLS-specific additions: KGC partial-key extraction,
    identity-binding hash computations, secret-value combination steps.

**Output**: a breakdown table/chart (e.g. "% of total Sign time spent in
Dilithium-core vs. CL-layer") for each of Setup/Extract/Sign/Verify,
across both PARM I/II/III-equivalent security levels if the scheme
supports parameter tiers (CLLS follows Dilithium's parameter sets, so this
likely means Dilithium2/3/5-equivalent tiers).

**Why it matters**: this is deliverable #2 as scoped by the advisor, and
it is genuinely novel — no published CL-VANET or IBS-VANET paper we
reviewed reports this split. It's also comparatively cheap: once the code
is instrumented, this is "free" additional data from every benchmark run.

**Should be run**: before AND after NEON optimization (Optimization 1/2),
to see whether the optimization shrinks the Dilithium-core cost while
leaving CL-layer cost untouched (an interesting, reportable finding either
way).

### Optimization 4 — Full latency distribution reporting (mean + worst-case tail)

**What**: Instead of reporting only the mean of N runs (the standard in
every paper reviewed — CLLS, NTRU-CLS, LB-CLAS, V-PISL all report means
only), retain and report the **full distribution**: mean, median, 95th/99th
percentile, and worst-case observed latency, across at least 1000
iterations (matching the sample size used in prior VANET-crypto
benchmarking literature, e.g. V-PISL's methodology).

**Why it matters**: Dilithium's rejection sampling makes signing time
inherently variable (geometrically-distributed retry count). Published
benchmarks on constrained ARM hardware (Cortex-M0+) show 70ms best-case
vs. 540ms+ worst-case for a 158.9ms average — a >7x spread. For a
safety-critical real-time system with a hard 10-25ms deadline, the
worst-case number matters far more than the mean, and no reviewed paper
reports it properly (V-PISL's own Figures 6–8 show ~5x spikes over their
reported average, but their text claims "minimal fluctuation" — an
inconsistency worth citing).

**Cost**: near-zero extra implementation effort — this is a change to what
data is kept/reported from the same benchmark runs already being
performed for Optimizations 1–3, not new code.

### Optimization 5 (stretch goal) — RSU-side batch verification (matrix-matrix restructuring)

**What**: When an RSU verifies signatures from many vehicles at once
(realistic VANET scenario: up to ~180 vehicles in range, 600-1800
messages/sec at DSRC's 100-300ms broadcast interval), restructure
verification from repeated matrix-vector operations (`A·s` for one
vehicle at a time) into a single matrix-matrix operation (`A·S`, stacking
multiple vehicles' vectors into columns of `S`).

**Why it matters — and an important precision point**: this is the *only*
place where "faster matrix multiplication" algorithms (Strassen,
AlphaTensor-discovered algorithms) become mathematically applicable to
this scheme. A single signature's `A·s` is matrix-**vector**
multiplication — there is no redundancy for Strassen/AlphaTensor-style
algorithms to exploit there; the multiplication count is already at its
floor. Only when multiple vehicles' operations are batched into a genuine
matrix-matrix product does that class of algorithm have anything to work
with. **Do not claim Strassen/AlphaTensor applies to single-signature
operations — this is a common and incorrect assumption to avoid.**

**Priority**: explicitly a stretch goal, not core-scoped by the advisor.
Implement only if Optimizations 1–4 are complete with time remaining.

---

## 4. Formal Protocol Verification / Stress-Testing

Once the certificateless authentication protocol logic (Setup / Extract /
Sign / Verify message flows — the *protocol*, not the underlying
arithmetic) is implemented, it should be modeled and checked against
standard security properties (authentication, secrecy, non-repudiation,
resistance to replay/man-in-the-middle) using a formal protocol
verification tool. These tools model the protocol at the level of message
exchanges and cryptographic operations (treated symbolically), not at the
bit/arithmetic level — they check the *protocol design*, not the NEON
code's correctness.

The four most commonly used, freely available tools in this space
(confirmed current as of 2024–2025 literature comparisons):

| Tool | License/Cost | Approach | Notes |
|---|---|---|---|
| **Scyther** | Free, open-source | Symbolic model checking, unbounded verification | User-friendly, generates concrete attack traces if a flaw is found; good first choice for a VANET authentication protocol given its use in prior VANET-authentication literature |
| **AVISPA** | Free, open-source | Push-button automated validation; bundles multiple back-end analyzers (OFMC, CL-AtSe, SATMC, TA4SP) | Well-established, widely used in prior VANET/IoT authentication papers; has its own protocol specification language (HLPSL) |
| **ProVerif** | Free, open-source | Applied pi-calculus, symbolic reasoning, can prove unbounded security (not just bounded falsification) | Good for proving properties hold for *all* possible protocol runs, not just finding attacks in a bounded search |
| **Tamarin Prover** | Free, open-source | Both bounded and unbounded verification; supports more complex/algebraic properties than Scyther | More powerful but steeper learning curve; used in more recent/complex protocol verification work |

**Recommendation**: start with **Scyther** for an initial pass (fastest to
get a working model and readable output, well-precedented in VANET
authentication literature), then optionally cross-check the same protocol
model in **Tamarin** or **ProVerif** if time permits, since using more than
one tool and getting consistent results strengthens the security claim
(this is standard practice — see the comparative literature: Belfaik et
al. 2024, "A Comparative Study of Protocols' Security Verification Tools:
Avispa, Scyther, ProVerif, and Tamarin").

**Scope note**: this formal verification step is checking the
**authentication protocol design** (does the Setup/Extract/Sign/Verify
message flow, as specified by CLLS, actually resist standard attacker
models like Dolev-Yao?) — it is a complementary, separate piece of work
from the NEON/profiling performance work above. It validates *security*,
not *speed*. Both should be reported, but they are independent
work-streams and can be developed in parallel.

---

## 5. Summary of What to Build

1. Fork/clone `pq-crystals/dilithium` reference implementation (or
   PQClean's AArch64-supporting fork) as the untouched cryptographic core.
2. Implement CLLS's 7 algorithms (Setup, Extract-Partial-Private-Key,
   Set-Secret-Value, Set-Private-Key, Set-Public-Key, Sign, Verify) as a
   separate module on top of that core, following the full construction
   specified in Section 6 above. Note that Sign/Verify reuse Dilithium's
   own `MakeHint`/`UseHint`/`Decompose`/`Power2Round`/rejection-sampling
   machinery almost unchanged — only Extract-Partial-Private-Key is
   substantially new protocol logic requiring careful implementation from
   the paper's Algorithm 2 spec (KGC/user round-trip with independent
   verification and possible rejection/retry on both sides).
3. Instrument both layers separately for timing (Optimization 3).
4. Add NEON-vectorized NTT (Optimization 1), profile again.
5. If profiling shows Keccak dominates, add NEON-vectorized SHAKE-256/Keccak
   (Optimization 2), profile again.
6. Report full latency distributions, not just means (Optimization 4), for
   every benchmark run, on both Pi (NEON) and PC (baseline/AVX2 if time
   allows).
7. Compare all results against the 10–25ms VANET real-time budget
   (3GPP TS 22.186).
8. Separately: model the CLLS authentication protocol's message flow in
   Scyther (and optionally Tamarin/ProVerif) to verify standard security
   properties hold.
9. (Stretch) implement RSU-side batch verification as genuine matrix-matrix
   operation (Optimization 5), being precise that this is the only place
   faster-matrix-multiplication techniques are mathematically applicable.
