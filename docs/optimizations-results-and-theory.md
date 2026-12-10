# CLLS-VANET — optimizations, results, and the theory behind them

**Draft for review. 2026-09-08.**

_This document explains what we measured, what we changed to get there, and
the cryptographic and networking theory that makes those numbers mean what
they mean. It synthesises the per-milestone reports into one narrative. Every latency number 
here is measured on real hardware; every size number is exact from the
packing code. Modelled quantities are labelled as such._

---

## 0. Scope and headline

The project has two locked deliverables:

1. **ARM NEON SIMD vectorisation** of the number-theoretic transform (NTT) /
   polynomial multiplication that dominates the scheme's arithmetic.
2. **Certificateless-overhead isolation** — measuring what the
   "certificateless" machinery costs on top of a bare lattice signature.

A third piece was added after the compute results came in clean: an
**analytical VANET network-overhead model**, because a signed beacon is a
radio frame before it is a CPU workload.

**Headline results:**

| question | answer |
|---|---|
| Is CLLS real-time on an embedded ARM board? | **Yes.** Sign 1–3 ms, Verify 0.2–0.4 ms on a Raspberry Pi 4. All three parameter sets clear the 3GPP 25 ms V2X budget; i1/i2 essentially always, i3 at 99.95 %. |
| Did the NEON optimisation work? | **Yes.** 1.8–2.0× on Sign and Verify vs portable C, 123/123 correctness tests pass on real aarch64, output bit-identical to the reference. |
| What does "certificateless" cost? | **~45 % of total crypto time** (the Extract + Set-Key algorithms), structurally stable across all instances and all optimisation stages. It is a per-epoch issuance cost, not a per-beacon cost. |
| Is the scheme deployable in a dense VANET? | **Only at low vehicle density.** The limit is signature *size* on the 802.11p channel (~15–27 vehicles per 10 MHz channel), not compute. This is the general post-quantum-in-VANET penalty. |

---

## 1. The scheme, and why it costs what it costs

### 1.1 What CLLS is

CLLS (Xu, Yu, Yue, Liu, *"CLLS: Efficient certificateless lattice-based
signature in VANETs"*, Computer Networks 255 (2024) 110858) is a
**certificateless** signature scheme built on the arithmetic of
CRYSTALS-Dilithium (now NIST ML-DSA).

- **Certificateless** means there is no X.509 certificate chain and no
  full PKI, but also no key escrow: a Key Generation Centre (KGC) issues a
  *partial* private key bound to the vehicle's identity, and the vehicle
  combines it with a secret value only it knows. The KGC cannot forge the
  vehicle's signatures (unlike identity-based crypto), and no certificate
  has to be transmitted or verified (unlike conventional PKI). For V2X
  this is attractive: identities are licence-plate-like, revocation is
  KGC-side, and the beacon carries no cert.
- **Lattice-based** means the security rests on the same hard problems as
  Dilithium — **Module-LWE** (recover a secret from noisy linear
  equations) and **Module-SIS** (find a short solution to an
  underdetermined linear system). Both are believed hard *even for a
  quantum computer* — that is the whole reason to move off ECDSA. The
  arithmetic all happens in `R_q = Z_q[x]/(x^256 + 1)`: degree-255
  polynomials whose 256 coefficients are integers mod `q = 8 380 417`.
  Think of every key and signature component as a length-256 integer
  vector with a multiplication rule (multiply the polynomials, then wrap
  `x^256 → −1`). **Almost everything expensive in the scheme is one of
  those polynomial multiplications**, which is what §3 onward is about.

### 1.2 The seven algorithms and their cost class

| # | algorithm | who runs it | when | cost class |
|---|---|---|---|---|
| 1 | Setup | KGC | once per epoch | Dilithium-core-equivalent |
| 2 | Extract-Partial-Private-Key | KGC ↔ vehicle | once per vehicle per epoch | **CL-specific** (no Dilithium equivalent) |
| 3 | Set-Secret-Value | vehicle | once per epoch | trivial (sample `x_a`) |
| 4 | Set-Private-Key | vehicle | once per epoch | **CL-specific** |
| 5 | Set-Public-Key | vehicle | once per epoch | trivial (`pk_a := w1`) |
| 6 | **Sign** | vehicle | **every beacon (10 Hz)** | Dilithium-core-equivalent |
| 7 | **Verify** | every neighbour / RSU | **every received beacon** | Dilithium-core-equivalent |

The two algorithms that matter for the real-time VANET budget are **Sign**
and **Verify**. Everything else is per-epoch setup. Algorithms 2 and 4 are
the "certificateless" cost that deliverable 2 isolates.

### 1.3 Security foundation (why there are three instances)

The three parameter sets i1 / i2 / i3 are three NIST-style security levels.
The ring, modulus, and challenge weight are fixed; the module dimensions
`(k, l)` grow:

| instance | (k, l) | η | ω | β = τ·η | ~security level |
|---|---|---|---|---|---|
| i1 | (3, 2) | 7 | 64 | 420 | ≈ Dilithium2 |
| i2 | (4, 3) | 6 | 80 | 360 | ≈ Dilithium3 |
| i3 | (5, 4) | 5 | 96 | 300 | ≈ Dilithium5 |

`n = 256`, `q = 8 380 417`, `τ = 60` (challenge Hamming weight),
`d = 14` (Power2Round split), `γ1 = 2^19 = 524 288`, `γ2 = (q−1)/32 = 261 888`
for all three.

**Why the cost grows with instance:** every signature attempt computes the
matrix–vector product `A · vector`, which is `k · l` polynomial
multiplications (i1: 6, i2: 12, i3: 20). That factor is set by the security
level and cannot be optimised away — it is a lower bound on per-attempt
work.

### 1.4 Fiat–Shamir with aborts — the rejection loop

This is the single most important thing to understand about the latency
distribution.

Dilithium-family signatures produce a response `z = c·s + y`, where `s` is
the secret, `c` the challenge, and `y` a fresh random mask. If `z` were
sent as-is it would leak `s`. The fix (Lyubashevsky's "Fiat–Shamir with
aborts"): **reject and restart** whenever any coefficient of `z` is large
enough to reveal information — specifically when `‖z‖∞ ≥ γ1 − β`. After
rejection, `z` is provably uniform over a box that is independent of `s`,
which is what gives the zero-knowledge property and hence unforgeability.

**The rejection loop is load-bearing. It cannot be removed** — removing it
breaks the security proof. It can only be *tuned*.

**Why CLLS retries more than the Dilithium level it inherits:** the reject
threshold is `γ1 − β` with `β = τ·η`. CLLS uses `η ∈ {5, 6, 7}` where the
comparable Dilithium levels use `η ∈ {2, 4}`. Larger η → larger β → a
narrower acceptance band → more restarts. Measured:

| instance | avg Sign retries | max seen (2000-iter run) |
|---|--:|--:|
| i1 | 4.15 | 40 |
| i2 | 5.87 | 70 |
| i3 | 6.70 | 65 |

Each retry is a full `A·y` product plus a SHAKE mask expansion. This is
the entire reason the Sign latency has a long tail (section 6.4).

### 1.5 A parameter ambiguity we flagged (and how we handled it)

The paper's Table 3 gives numeric values for `γ1` and `β` that do **not**
follow from any stated derivation, and differ from the "natural"
Dilithium-consistent choices:

| parameter | Dilithium-consistent (our default) | paper verbatim |
|---|---|---|
| γ1 | 2^19 = 524 288 | 523 776 |
| β (i1 / i2 / i3) | τ·η = 420 / 360 / 300 | 375 / 325 / 275 |

We build with the derived defaults and keep the verbatim values behind
compile switches (`-DCLLS_GAMMA1_VERBATIM`, `-DCLLS_BETA_VERBATIM`) so
either interpretation can be reproduced and compared. All results in this
document use the derived defaults. This is a reproducibility footnote worth
raising with the authors.

---

## 2. What we built — and what we did not touch

**Invariant: the vendored Dilithium arithmetic core is never modified.**
`third_party/` is read-only. The NTT, modular reduction, and Keccak
primitives are the pq-crystals reference implementation, byte-for-byte.
This is the "safe + knob-lock" principle: the scheme layer parameterises
and orchestrates, the arithmetic is upstream and audited.

| path | what it is | ours or lifted |
|---|---|---|
| `third_party/dilithium/` | Dilithium reference arithmetic (NTT, reduce, Keccak) | upstream, unmodified |
| `third_party/neon-ntt/` | Cortex-A72 SIMD kernels, *"Neon NTT"* (Becker et al., TCHES 2022:1) | upstream, unmodified |
| `src/clls/` | the 7-algorithm CLLS scheme, all 3 instances | ours |
| `src/clls/neon/` | read-only copies of the A72 asm kernels, namespaced | lifted, not edited |
| `src/bench/`, `src/clls/clls_prof.*` | benchmark + hierarchical profiler + `--soak` mode | ours |
| `tools/param_check/` | checks packed sizes against paper Table 3 | ours |
| `tools/vanet_model/` | the analytical network-overhead model | ours |

**Every optimisation must be provably output-identical to the reference
before it becomes the default path.** That is enforced by a differential
test (below) and a KAT (known-answer test) oracle against the unmodified
core.

---

## 3. Primer and theory behind the optimisations

_This section assumes no cryptography or computer-architecture background.
Three ideas carry the whole optimisation story, and each has a close
analogue in networking / signal processing:_

| concept | analogy from your field | what it buys |
|---|---|---|
| **NTT** (number-theoretic transform) | the FFT you know from OFDM — but in exact integer arithmetic mod a prime, not floating-point complex numbers | each polynomial multiply ~30× cheaper (`O(n²) → O(n log n)`) |
| **SIMD** (ARM NEON) | processing four subcarriers / packets per instruction instead of one per loop iteration | the NTT another ~2× cheaper on the ARM board |
| **batch verification** | parsing a shared header once for a batch of packets instead of once per packet | a roadside unit amortises shared work across many vehicles |

### 3.1 Why polynomial multiplication is the target

All five non-trivial algorithms call `polymat_mul_l` — the `A · vector`
product over `R_q`. Schoolbook multiplication of two 256-coefficient
polynomials is `O(n²)` = 65 536 coefficient multiply-accumulates, and the
scheme does `k·l` of them *per signature attempt*, times the retry count.
For i3 that is 20 × ~6.7 ≈ 134 schoolbook poly-mults per signature. This
is where the time goes.

### 3.2 The number-theoretic transform (NTT)

**Background.** Multiplying two 256-coefficient polynomials is a
*convolution* of their coefficient vectors — the same operation as an FIR
filter — and done naively it is `O(n²)`: 256 × 256 = 65 536 integer
multiply-accumulates. In signal processing you dodge that cost with the
FFT: transform both signals, multiply them *pointwise*, inverse-transform.
**The NTT is exactly that trick, but carried out in modular integer
arithmetic.** Every operation is `mod q` for a prime `q`, so there is no
floating-point rounding and the result is an exact integer — which
matters, because the signature check compares integers for equality and a
one-bit error fails it. Where the FFT uses the complex number
`e^{−2πi/N}`, the NTT uses an integer `ω` with `ω^N ≡ 1 (mod q)`;
`q = 8 380 417 = 2^23 − 2^13 + 1` is chosen precisely so that such an `ω`
exists for `N = 512`. The payoff is the same as in DSP:

```
poly_mul(a, b):  ntt(a); ntt(b);  pointwise_multiply;  invntt(result)
```

turns one `O(n²)` convolution into **256 independent single
multiplications** plus two transforms — `O(n log n)`, roughly a 30×
drop in multiply count for `n = 256`, before any hardware acceleration.

**Montgomery arithmetic** is a second, smaller trick used *inside* every
one of those multiplies. A CPU has no fast instruction for "`mod q`" when
`q` is not a power of two — a hardware divide is ~20× slower than a
multiply. Montgomery's method computes `a·b mod q` using only multiplies
and bit-shifts, at the price of carrying a hidden scale factor `R = 2^32`
on every value. The one consequence for us: `invntt(ntt(x))` comes back as
`x · R mod q`, not `x`, so the pipeline ends with exactly one "un-scaling"
step (`montgomery_reduce`). That contract is identical in the portable C
and the NEON code — and mismatching it *in a test* (not in the kernel) was
the only real bug we hit on the Pi (§4.2).

### 3.3 Why the NTT vectorises well on NEON

**Background.** *SIMD* — Single Instruction, Multiple Data — is a CPU
feature where one instruction operates on a short vector of values at
once. ARM's NEON unit has 128-bit registers, each holding **four 32-bit
integers**, so a single NEON multiply does four coefficient multiplies in
the time an ordinary instruction does one. The analogy: instead of a loop
that handles one subcarrier (or one packet) per iteration, you handle four
per step. The catch — SIMD only helps code that runs the *same* operation
on *every* element with *no data-dependent branch*. A loop whose `if`
depends on the data (like the rejection test in Sign) does not vectorise;
a fixed arithmetic pattern (like the NTT) does. That is the real reason
the NTT, and not the rest of Sign, is the part worth vectorising.

The NTT is built from one operation, the **butterfly**, applied in a
regular pattern:

```
(a, b)  ->  (a + ζ·b,  a − ζ·b)      mod q
```

- The same two arithmetic ops run on every pair — no data-dependent
  branching. ARM NEON does **4 × int32 per 128-bit vector register**, so
  four butterflies execute per instruction.
- Barrett / Montgomery reduction is branch-free, so it also vectorises.
- The *"Neon NTT"* paper's kernels go further: they **merge transform
  layers** and hand-schedule the instruction stream to the Cortex-A72's
  specific multiply and load latencies, keeping the SIMD pipeline full.
  Their benchmark target in that paper is a Raspberry Pi 4 — the same
  board we deploy on.

That is why the NTT (and the pointwise multiply) is the part of the scheme
worth vectorising, and why we lifted existing expert kernels rather than
writing our own.

### 3.4 Why SHAKE/Keccak had to be fixed *first* (the M2.4 finding)

Before vectorising the NTT we profiled Sign with a hierarchical
exclusive-time profiler (`src/clls/clls_prof.*`, compiled in only under
`-DCLLS_PROFILE`). "SHAKE" / "Keccak" below is the SHA-3-family
extendable-output hash the scheme uses wherever it needs pseudo-randomness
(the mask `y`, the challenge, the message digest). The result was a
surprise:

| Sign cost bucket (portable C, i1) | share |
|---|--:|
| SHAKE — mask expansion (`poly_uniform_gamma1`) | **64 %** |
| SHAKE — message / challenge hashing | 12 % |
| NTT (forward + inverse + pointwise) | 17 % |
| decompose / hint | 5 % |

Keccak was outweighing the NTT **4.5×**. The cause was a documented
shortcut in our own code: `poly_uniform_gamma1` was sampling 24-bit
candidates and rejecting to the 20-bit `γ1` range — a ~1/16 accept rate,
so ~16 Keccak draws per coefficient. Dilithium's real sampler uses a
bit-packed 20-bit layout (2 coefficients per 5 bytes) with a ~100 %
accept rate.

**We rewrote `poly_uniform_gamma1` to the bit-packed layout.** The output
distribution is unchanged (still uniform over `[−(γ1−1), γ1−1]`); only the
SHAKE stream consumption changed. Effect:

| | before | after |
|---|--:|--:|
| mask-expansion share of Sign | 64 % | ~7 % |
| mask-expansion absolute (µs/op, i1) | 1219 | 57 (**21×**) |
| Sign SHAKE : NTT ratio | 4.5× | 0.9× |

After this fix Sign is NTT-bound, the same shape as Verify — **which is
what made the NEON NTT the correct next optimisation.** New uniformity
tests (`test_clls_sampling.cpp`: range, full coverage, χ²/mean at
n ≈ 100–200 k, determinism, nonce separation) guard the rewrite.

### 3.5 Batch verification theory (M3)

**Background.** A roadside unit (RSU) in range of many vehicles verifies
every beacon it hears. Each verification repeats a fixed block of work
that depends only on the *shared* public parameters, not on the individual
signature — concretely, transforming the public matrix `A` into the NTT
domain. Doing that once and reusing it across the batch is the same
amortisation you would apply to a shared packet header, or to a
routing-table lookup you would rather not redo per packet. It only helps
the shared part: the per-signature work (hashing the message, recomputing
the challenge) still runs once per beacon, so the gain is modest
(~1.3–1.6× on x86), not proportional to the batch size.

An RSU verifying `n` vehicles in one pass shares the public matrix `A`
across the whole batch. Scalar `clls_verify` recomputes `ntt(A[i][j])` on
every call; batched, that transform is done **once for the batch**:

| transform | scalar (per sig) | batched |
|---|---|---|
| `A[i][j]` forward NTT | `k·l` every call | `k·l` once for the batch |
| output inverse NTT | `k·l` | `k` per sig |

This is the one place in the scheme where the work is a genuine
matrix-by-matrix product. The per-signature parts (the `H2` challenge
recompute, `c2·w1`, norm and hint checks) are untouched, so the batch
saturates by `n = 8` and the ceiling is set by the M2.4 profile split.

---

## 4. Optimisation 1 — ARM NEON vectorisation of the NTT

### 4.1 Approach

- Read-only copies of `__asm_NTT.S`, `__asm_iNTT.S`, `__asm_poly.S` and
  their macro library into `src/clls/neon/`, renamed/namespaced.
- Namespaced C wrappers (`clls_ntt_neon`, `clls_invntt_tomont_neon`,
  `clls_poly_pointwise_montgomery_neon`, `poly_mul_ntt_neon`) with an
  external contract identical to `poly_mul_schoolbook`.
- `poly_mul_ntt()` gains an `#ifdef CLLS_ENABLE_NEON` branch. Everything
  downstream — `poly_mul`, `polymat_mul_l`, the scheme, batch verify —
  then uses NEON transparently with no further changes.
- The x86 build is completely unaffected (`CLLS_ENABLE_NEON` compiles the
  whole NEON translation unit to nothing off-target).

### 4.2 Correctness — the gate

On the actual Raspberry Pi (aarch64, GCC 14.2, PREEMPT_RT kernel):

- **123 / 123 ctest pass**, including the NEON differential tests: 2000
  random polynomial products + 1000 "scheme-shape" products (sparse
  ternary challenge × η-bounded secret, and full-range `A[i][j]` × mask)
  per instance, **coefficient-for-coefficient identical to schoolbook**.
- The forward/inverse round-trip test initially failed on all three
  instances. Root cause was in the *test*, not the kernel: it compared
  `invntt_neon(ntt_neon(x))` directly against `x`, but the kernel (like
  the portable path) leaves the result in the Montgomery domain. A probe
  confirmed the scale factor was exactly `4 193 792 = 2^32 mod q` on every
  coefficient, and `montgomery_reduce(result) == x` exactly. Adding the
  one descale the portable test already does → 123/123.
- KAT oracle against the unmodified core: still PASS.

### 4.3 Results — measured on Raspberry Pi 4B

Pi 4B Rev 1.5, 4 × Cortex-A72 @ **1.8 GHz**, PREEMPT_RT kernel
`6.12.75-rt16-v8+`, `performance` governor, actively cooled, single core
pinned with `taskset`. 2000 iterations per algorithm per instance.
**Median latency (ms), portable-C NTT → NEON NTT:**

| operation | i1 | i2 | i3 |
|---|---|---|---|
| Setup | 0.40 → 0.31 (1.3×) | 0.66 → 0.48 (1.4×) | 1.00 → 0.69 (1.5×) |
| **Sign** | 1.71 → **0.97** (**1.8×**) | 3.31 → **1.74** (**1.9×**) | 5.62 → **2.79** (**2.0×**) |
| **Verify** | 0.34 → **0.19** (**1.7×**) | 0.53 → **0.28** (**1.9×**) | 0.77 → **0.38** (**2.0×**) |

The speedup grows with instance because larger `(k, l)` means a larger
share of the work is in the NTT that NEON attacks. Setup gains least — it
is more balanced between hashing and NTT.

### 4.4 The batch-verify regression (reported honestly)

On ARM, batch verify currently **regresses ~10 %** (0.90× "speedup",
i1/i2/i3 alike):

| instance | scalar loop µs/sig | batch µs/sig |
|---|--:|--:|
| i1 | 196 | 218 |
| i2 | 282 | 307 |
| i3 | 380 | 403 |

Cause: scalar `clls_verify` picks up the NEON pointwise-multiply kernel
via the shared `poly_mul` path, but `clls_batch.c`'s inner
accumulate-over-the-ring loop is still scalar C. On x86 (no NEON) the
batch won ~1.3–1.6×; on ARM the un-vectorised batch loop loses that.

**Fix is identified and scoped:** `polyvecl_pointwise_acc_montgomery` is
already compiled in `src/clls/neon/clls_neon_poly.S` but currently unused;
wiring it into `clls_batch.c` restores the batch advantage and stacks it
with NEON. Not urgent — single-signature Verify is already 0.2–0.4 ms, and
batch verification only matters for RSU aggregate throughput, not the OBU
real-time path.

---

## 5. Deliverable 2 — certificateless-overhead isolation

### 5.1 What "CL overhead" means precisely

A conventional PKI signature scheme would need: a plain lattice signature
(≈ Dilithium) **plus** a certificate to bind the public key to an
identity, which must be transmitted and verified. CLLS replaces the
certificate with two extra algorithms:

- **Extract-Partial-Private-Key** (Alg. 2): a KGC ↔ vehicle interaction
  with its *own* rejection loop on the KGC side and an independent
  re-verification on the vehicle side.
- **Set-Private-Key** (Alg. 4): the vehicle folds the partial key with its
  local secret (`Power2Round` is a Dilithium helper that splits a value
  into high and low bits; the step also does one `A·d_a0 + x_a` polynomial
  product).

Neither has a vanilla-Dilithium equivalent. `Setup`, `Sign`, `Verify` are
structurally Dilithium KeyGen / Sign / Verify operating on the CL key
material.

### 5.2 Method

`bench.c` times every algorithm across many iterations, sums the wall time
in each of the two classes, and reports the ratio. Because both classes
contain rejection-loop algorithms (Sign; Extract), the ratio is measured,
not derived.

### 5.3 Result

| build | Dilithium-core-equivalent | **CL-specific** |
|---|--:|--:|
| M1 schoolbook (x86) | 52–54 % | 46–48 % |
| M2 portable NTT (x86) | ~50 % | ~50 % |
| **M3+M2.3 NEON (Pi 4B)** | 55–57 % | **43–45 %** |

**The certificateless mechanism costs roughly as much as Setup + Sign +
Verify combined**, and the split is stable across all three instances and
across the entire schoolbook → NTT → NEON optimisation chain. That
stability is the real finding: NTT and NEON speed up `polymat_mul_l`,
which *every* algorithm calls, so the *ratio* is a structural property of
the scheme, not of the arithmetic backend. (Run-to-run movement in the
table is rejection-retry noise — the bench RNG is not seeded — not a real
trend.)

### 5.4 Interpretation for VANET

The CL overhead is almost entirely **Extract**, which runs **once per
vehicle per epoch** at KGC registration — not on the beacon path. On the
Pi, Extract median is 1.0 / 1.8 / 2.4 ms (i1/i2/i3) with a p99 of
5–15 ms. A KGC registering thousands of vehicles per epoch sees this as
throughput, not latency; a vehicle sees it once. It does **not** consume
any part of the 10–25 ms per-beacon budget.

---

## 6. Results — compute latency vs the VANET real-time budget

### 6.1 Hardware and methodology (why these numbers are trustworthy)

- **Real hardware only.** Emulated-ARM timings were never used in any
  latency table. All ARM numbers are from the physical Pi 4B above.
- **Thermal soak.** Beyond the 2000-iteration bench, each instance ran a
  **10-minute sustained Sign+Verify soak** (150 k–420 k signatures),
  logging SoC temperature, clock, and the `vcgencmd get_throttled`
  register every 5 s. The payload is **mutated every iteration** — a
  10-digit sequence stamp in the beacon string — because `clls_sign` is
  deterministic in `(key, message)`: signing one fixed message forever
  would repeat identical work and never exercise the rejection tail.
- **Cold vs hot window.** The soak compares the first 10 % of signatures
  against the last 10 % to catch thermal drift.

### 6.2 Per-algorithm latency, NEON build (ms)

| i1 (k=3,l=2,η=7) | mean | median | p95 | p99 | worst |
|---|--:|--:|--:|--:|--:|
| Setup | 0.31 | 0.31 | 0.32 | 0.33 | 0.38 |
| Extract-PPK | 1.25 | 1.00 | 3.32 | 4.93 | 9.79 |
| Set-Private/Public-Key | 0.05 | 0.05 | 0.05 | 0.06 | 0.12 |
| **Sign** | 1.24 | **0.97** | 3.29 | 5.13 | 9.51 |
| **Verify** | 0.19 | **0.19** | 0.20 | 0.20 | 0.25 |

| i2 (k=4,l=3,η=6) | mean | median | p95 | p99 | worst |
|---|--:|--:|--:|--:|--:|
| Setup | 0.48 | 0.48 | 0.48 | 0.49 | 0.56 |
| Extract-PPK | 2.39 | 1.78 | 6.83 | 10.21 | 17.29 |
| **Sign** | 2.37 | **1.74** | 6.42 | 9.79 | 23.79 |
| **Verify** | 0.28 | **0.28** | 0.28 | 0.29 | 0.31 |

| i3 (k=5,l=4,η=5) | mean | median | p95 | p99 | worst |
|---|--:|--:|--:|--:|--:|
| Setup | 0.69 | 0.69 | 0.70 | 0.71 | 0.79 |
| Extract-PPK | 3.60 | 2.39 | 10.05 | 15.02 | 27.66 |
| **Sign** | 3.57 | **2.79** | 10.02 | 14.54 | 29.90 |
| **Verify** | 0.38 | **0.38** | 0.38 | 0.38 | 0.45 |

Verify is near-deterministic — p99 ≈ mean — because it has no rejection
loop.

### 6.3 Against 3GPP TS 22.186 (10–25 ms V2X budget)

**Fixed 2000-iteration bench:**

| instance | Sign within 10 ms | Sign within 25 ms |
|---|--:|--:|
| i1 | 2000/2000 (100 %) | 2000/2000 (100 %) |
| i2 | 1981/2000 (99.0 %) | 2000/2000 (100 %) |
| i3 | 1898/2000 (94.9 %) | 1998/2000 (99.9 %) |

**10-minute thermal soak (the better statistics):**

| instance | signatures | Sign > 10 ms | Sign > 25 ms | worst | throttle |
|---|--:|--:|--:|--:|--:|
| i1 | 416 975 | 43 (0.01 %) | **0** | 13.6 ms | none (0x0) |
| i2 | 223 520 | 2 449 (1.10 %) | **2 (0.001 %)** | 21.5 ms | none (0x0) |
| i3 | 150 317 | 7 688 (5.11 %) | **75 (0.05 %)** | 33.0 ms | none (0x0) |

The SoC held 37–39 °C and 1.8 GHz for the whole run; the cold window and
hot window are statistically identical. **No thermal throttling** on this
(cooled) board. Note the two i2 and 75 i3 signatures that exceed 25 ms:
the tail is real (section 6.4), and a cold-start / uncooled board would
make it worse — this is the load-bearing caveat for a fielded unit.

### 6.4 The rejection tail — and why i2/i3 cannot be brought to i1's average

Sign latency is well described by a **compound-geometric model**:

```
T_sign  =  T_fixed  +  τ · k ,      k ~ Geometric(1 / E[k]),   k ≥ 1
```

- `T_fixed` — the one-off cost per signature (hashing `mu`, `sample_in_ball`,
  the final hint/pack). Not retunable.
- `τ` — the marginal cost of one rejected attempt (one `A·y` product + one
  mask expansion). Set by `k·l`, i.e. the security level. **Not retunable.**
- `E[k]` — the expected attempt count. Driven by `β = τ·η`. **Retunable via
  η** (this is the `CLLS_ETA_REDUCED` proposal).

Calibrated on the Pi NEON data: `(T_fixed, τ, E[k])` ≈
`(0.051, 0.231, 5.15)` for i1, `(0.065, 0.335, 6.87)` for i2,
`(0.081, 0.453, 7.70)` for i3 (ms). Validation: the model predicts **71**
of 150 317 i3 signatures exceed 25 ms; the soak measured **75**. Good
enough to reason with.

**Consequence:** `T_fixed` and `τ` scale with `k·l`, so i2 ≈ 1.5× i1 and
i3 ≈ 2× i1 on the floor, *permanently*. You can shave the tail by reducing
η (fewer retries), but you cannot move the per-attempt matrix cost — that
is the security level. So "make i3 hit i1's numbers" is not achievable;
"make i1 the reference instance and characterise i2/i3 against it" is the
right framing.

### 6.5 Versus the paper's reported timings

The paper reports **Sign ≈ 42.6 ms, Verify ≈ 23.9 ms**. Those are
**analytical estimates**, summed from borrowed per-operation constants —
notably a hash-to-point constant `T_h ≈ 18.62 ms` that is ~1000× slower
than a real SHAKE256 call on any modern core. They are not measurements of
a running implementation.

Our measured Pi numbers (a deliberately modest embedded target) beat those
estimates by:

| | paper estimate | our Pi 4B (NEON) | ratio |
|---|--:|--:|--:|
| Sign (i1 median) | 42.6 ms | 0.97 ms | ~44× |
| Verify (i1) | 23.9 ms | 0.19 ms | ~123× |

The honest framing for review: **the paper's performance claims are
conservative back-of-envelope figures; this project provides the first
real implementation benchmark of CLLS, and the scheme is far faster than
its own paper suggests.**

---

## 7. Results — network overhead (analytical model, M4)

### 7.1 Why compute was not the whole story

A signed beacon is a broadcast radio frame before it is a CPU workload. It
must win channel access under contention, occupy airtime proportional to
its size, and then be verified against the queue of every other vehicle's
beacons. The question the model answers: **is CLLS real-time *on the air*,
and how many vehicles can one channel carry?**

### 7.2 Model

Mean-field analytical (not discrete-event — that is the ns-3/Veins
follow-up). Components:

| component | basis |
|---|---|
| PHY / MAC | IEEE 802.11p 10 MHz OFDM, IEEE 1609.4 AC_VI EDCA, broadcast |
| airtime, channel-busy ratio (CBR) | exact from frame size + PHY constants |
| packet delivery ratio vs CBR | linear fit to Bansal & Kenney / ETSI TR 101 613 field + sim data |
| Sign latency | the compound-geometric fit from §6.4 (Pi-measured) |
| Verify latency | Pi-measured, near-deterministic |
| receiver verification queue | M/G/1 (Pollaczek–Khinchine) |

Beacon rate 10 Hz, app payload 100 B, 300 000 Monte-Carlo trials.
**Airtime and CBR are exact; PDR and near-saturation behaviour are
first-order.**

### 7.3 The headline: it is signature *size*, not compute

**Per-beacon frame and airtime (6 Mbps broadcast):**

| scheme | signature | pubkey | frame (PK cached) | airtime (PK cached) |
|---|--:|--:|--:|--:|
| CLLS i1 | 1387 B | 864 B | 1539 B | **2.10 ms** |
| CLLS i2 | 2044 B | 1152 B | 2196 B | **2.98 ms** |
| CLLS i3 | 2701 B | 1440 B | 2853 B | **3.85 ms** |
| ECDSA + IEEE 1609.2 | 72 B | 125 B | 224 B | **0.34 ms** |

A CLLS beacon occupies **6–11× the airtime** of the conventional ECDSA
beacon it would replace. (The signature is ~92 % `z`; see §7.5.)

**Max vehicles per 10 MHz channel before CBR = 0.6:**

| scheme | PK cached, 6 Mbps | PK cached, 12 Mbps |
|---|--:|--:|
| CLLS i1 | **27** | 52 |
| CLLS i2 | **19** | 37 |
| CLLS i3 | **15** | 29 |
| ECDSA + 1609.2 | **144** | 228 |

The DSRC communication range implies up to ~180 vehicles. **CLLS supports
15–27 on a single channel; ECDSA ~144.** CLLS cannot carry a dense-traffic
VANET on one 10 MHz channel. This is the general post-quantum-in-VANET
penalty — the paper's "2× smaller than prior lattice CLS" helps but does
not escape it.

### 7.4 Below the density ceiling, the scheme meets the deadline

| scheme | N veh | CBR | PDR | e2e p50 | e2e p99 | P(≤ 25 ms) |
|---|--:|--:|--:|--:|--:|--:|
| CLLS i1 | 30 | 0.65 | 0.61 | 3.6 ms | 7.8 ms | **1.000** |
| CLLS i2 | 30 | 0.91 | 0.47 | 6.4 ms | 14.7 ms | **1.000** |
| CLLS i3 | 10 | 0.39 | 0.75 | 6.8 ms | 19.9 ms | **0.998** |

Where the channel is not saturated, **every instance meets the 25 ms
budget**. The failure mode is binary — fine below the ceiling, total loss
above it. The residual sub-10 ms misses are the Sign rejection tail
(§6.4), not the channel.

**Verification queue is never the CLLS limit.** CLLS verify is 3–6× faster
than ECDSA on the Pi (lattice verification has no big-integer modular
exponentiation), so a single Pi core clears > 2600 verifies/s against a
worst-case in-range arrival rate of ~1800/s shared over 4 cores. ECDSA, by
contrast, hits an OBU-side verification-queue limit at high density where
CLLS still has headroom.

### 7.5 Reducing signature bytes — the design space

**Generic compression does not work.** Rejection sampling makes `z`
(≈ 92 % of the signature) uniform over its interval and independent of the
key — that is the zero-knowledge property. Uniform data has no redundancy;
gzip/zstd on a signature recover 1–3 %. `c̃` (32–40 B) and the hint
(67–101 B) are already minimal.

The levers that exist, in increasing cost:

| lever | effect (i2 frame) | mechanism | cost / risk |
|---|--:|---|---|
| **Public-key caching** — send userPK + KGCpk once per epoch, beacons carry a key-id | 3348 → **2196 B** (−34 %) | already the "PK cached" assumption above | receivers must hold the cached key; cold-join needs a pull or wait |
| **γ1 = 2^19 → 2^17** (`CLLS_GAMMA1_VERBATIM` is a build switch) | ~2000 B | 2 fewer bits per `z` coefficient | ~2–3× more Sign retries → worse tail |
| **η reduced** (`CLLS_ETA_REDUCED`) → smaller β | ~2050 B | narrower `z` packing | needs an MLWE/MSIS margin re-derivation + security review |
| **Amortised signing** — sign every N-th beacon, TESLA-style MAC chain between | ~200 B avg | one signature covers N frames | delayed authentication, loose time sync, key-disclosure schedule — a protocol redesign |
| **Second radio channel** — 1609.4 already splits control/service | ~doubles capacity | orthogonal spectrum | channel-switching / DCC policy |

Not available without leaving CLLS: a Falcon-class ~650 B signature is a
different scheme (NTRU lattice, Gaussian sampling, hard to make
constant-time). CLLS at 1387 B (i1) is already near the Dilithium-family
minimum for its security level.

---

## 8. Limitations and open items

| item | status |
|---|---|
| ns-3 / Veins discrete-event simulation (real PHY, mobility, fading; refine PDR) | proposed follow-up; the analytical model is its sanity check |
| Scyther formal verification of the KGC issuance + authenticated broadcast | proposed; no protocol-security proof done yet |
| `CLLS_ETA_REDUCED` parameter retune + one-page MLWE/MSIS margin check | proposed; would shrink both the Sign tail and the signature |
| Batch-verify NEON kernel (`polyvecl_pointwise_acc_montgomery`) | dead code present; ~1 day to wire in |
| NEON Keccak for the residual `mu`/`H2` hashing | next arithmetic lever after the NTT |
| γ1 / β verbatim-vs-derived ambiguity in the paper's Table 3 | flagged; A/B switches in place; worth raising with the authors |
| ECDSA baseline sign/verify | order-of-magnitude (OpenSSL on A72), not measured in-project |

---

## 9. Consolidated results

### Compute — measured, Raspberry Pi 4B @ 1.8 GHz, NEON, PREEMPT_RT

| | i1 | i2 | i3 |
|---|--:|--:|--:|
| Setup | 0.31 ms | 0.48 ms | 0.69 ms |
| Extract-PPK (per epoch, KGC) | 1.00 ms (p99 4.9) | 1.78 ms (p99 10.2) | 2.39 ms (p99 15.0) |
| **Sign** median | **0.97 ms** | **1.74 ms** | **2.79 ms** |
| Sign p99 / soak-worst | 5.1 / 13.6 ms | 9.8 / 21.5 ms | 14.5 / 33.0 ms |
| **Verify** | **0.19 ms** | **0.28 ms** | **0.38 ms** |
| avg Sign retries | 4.15 | 5.87 | 6.70 |
| NEON speedup (Sign / Verify) | 1.8× / 1.7× | 1.9× / 1.9× | 2.0× / 2.0× |
| soak Sign > 25 ms | 0 / 417 k | 2 / 224 k (0.001 %) | 75 / 150 k (0.05 %) |
| correctness (aarch64) | 123 / 123 ctest, KAT PASS, output bit-identical to reference | | |

### Network — analytical model (802.11p, 10 MHz, 6 Mbps, PK cached)

| | i1 | i2 | i3 | ECDSA-1609 |
|---|--:|--:|--:|--:|
| beacon frame | 1539 B | 2196 B | 2853 B | 224 B |
| beacon airtime | 2.10 ms | 2.98 ms | 3.85 ms | 0.34 ms |
| max vehicles / channel (CBR ≤ 0.6) | 27 | 19 | 15 | 144 |
| e2e P(≤ 25 ms) below saturation | 1.000 | 1.000 | 0.998 | 1.000 |

### One-line summary

> **Compute is solved** — NEON makes CLLS real-time on a Raspberry Pi,
> faster than the paper's own estimates by 40–120×, within the 25 ms V2X
> budget for all three instances. **The channel is the constraint** — a
> 1.4–2.7 KB post-quantum signature limits one 10 MHz DSRC channel to
> ~15–27 vehicles, versus ~144 for classical ECDSA. That gap is a property
> of lattice cryptography, not of this implementation; closing it needs
> public-key caching plus either a parameter retune or amortised signing.

---

## Appendix — where everything lives

| artefact | path |
|---|---|
| scheme source (7 algorithms, 3 instances) | `src/clls/` |
| NEON kernels (read-only lift) | `src/clls/neon/` |
| benchmark + profiler + soak | `src/bench/`, `src/clls/clls_prof.*` |
| network model | `tools/vanet_model/vanet_overhead.py` |
| Pi benchmark raw logs | `results/arm-20260908T133412Z/` |
| x86 benchmark raw logs | `results/x86-20260908T160532Z/` |
| network model output | `results/vanet/` |
| per-milestone reports | `docs/M1-report.md` … `docs/M4-network-overhead.md` |
| wire packet + beacon protocol | `src/clls/clls_pack.{h,c}`, `src/clls/clls_beacon.{h,c}`, `docs/M5-packet-protocol.md` |
| this document | `docs/optimizations-results-and-theory.md` |
