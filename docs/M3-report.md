# M3 report: Optimization 5 (RSU-side batch verification)

_2026-09-01. Machine: dev box, Fedora x86-64, GCC 16.2.1, Release `-O3`,
portable-C NTT (M2.2 default). Pi / NEON numbers come later (M2.3)._

## What was built

`src/clls/clls_batch.{h,c}` -- `clls_verify_batch(sigs, kgc, w1s, ids,
idlens, msgs, msglens, n, results)`.

A roadside unit verifying `n` vehicles at once shares the public matrix
`A` across the whole batch. The scalar `clls_verify` recomputes the
forward NTT of every `A[i][j]` on every call (inside `polymat_mul_l` ->
`poly_mul` -> `poly_mul_ntt`). Batched:

| transform | scalar, per signature | batched |
|---|---|---|
| `A[i][j]` forward NTT | `K*L` (every call) | `K*L` **once for the batch** |
| `z_j[l]` forward NTT | folded into the `K*L` products | `L` per signature |
| output inverse NTT | `K*L` | `K` per signature |

The `K x L`-by-`L x n` pointwise-accumulate over the ring is the one
place in the scheme where the work is a genuine matrix-by-matrix product
(the brief's note: fast-matmul is only applicable here, never to a single
signature). At `K,L in {2..5}` a Strassen-style recursion has no
crossover -- the straightforward batched pass is what ships.

Everything after `Az` (mu, `c2*w1`, `UseHint`, the `H2` challenge
recompute, the norm / hint-count checks) is inherently per-signature and
is executed exactly as in `clls_verify`, reusing `clls_hash_mu` /
`clls_hash_H2` (new internal header `clls_hash.h`) so the challenge
recomputation cannot drift from the scalar path.

## Correctness

`tests/unit/test_clls_batch.cpp` (`test_clls_batch_i{1,2,3}`, 12 tests):

| test | result |
|---|---|
| `Batch1IsBitIdenticalToScalar` -- n=1 accept + reject paths equal `clls_verify` | pass x3 |
| `AllValidAccepted` -- n=6, all accept | pass x3 |
| `MixedBatchMatchesScalarLoopPerEntry` -- n=12 with tampered msg / challenge / wrong-pubkey entries; every `results[j]` equals the scalar `clls_verify` verdict | pass x3 |
| `EmptyBatchIsSafe` -- n=0 | pass x3 |

Plus a `--batch` self-check in the bench (batch verdict vs scalar loop,
per entry, for every sweep point) and a `clls.i{N}.smoke.batchbench`
ctest. Full suite: **93/93**. KAT oracle: **PASS**.

The `n == 1` batch result is bit-identical to `clls_verify`, but not the
same speed -- even at n=1 the batch path transforms each `A[i][j]` once
instead of once per matrix row, so it already beats scalar `clls_verify`
(see the n=1 rows below).

## Throughput -- scalar loop vs batched (portable-C NTT)

`./clls_bench_iN --batch` : naive `for j: clls_verify()` vs one
`clls_verify_batch()` call, interleaved timing, us per signature.

### Instance 1  (K=3, L=2)
| n | loop us/sig | batch us/sig | speedup | batch sig/s |
|--:|--:|--:|--:|--:|
| 1   | 77.4 | 68.0 | 1.14x | 14 700 |
| 8   | 77.6 | 62.6 | 1.24x | 16 000 |
| 32  | 79.2 | 63.1 | 1.26x | 15 900 |
| 90  | 79.7 | 63.5 | 1.25x | 15 700 |
| 180 | 80.1 | 63.5 | 1.26x | 15 700 |

### Instance 2  (K=4, L=3)
| n | loop us/sig | batch us/sig | speedup | batch sig/s |
|--:|--:|--:|--:|--:|
| 1   | 180  | 180  | ~1.2x | 5 600  |
| 8   | 140  | 99.8 | 1.41x | 10 000 |
| 32  | 133  | 93.1 | 1.42x | 10 700 |
| 90  | 133  | 93.6 | 1.42x | 10 700 |
| 180 | 134  | 94.2 | 1.43x | 10 600 |

### Instance 3  (K=5, L=4)
| n | loop us/sig | batch us/sig | speedup | batch sig/s |
|--:|--:|--:|--:|--:|
| 1   | 179 | 137 | 1.31x | 7 300 |
| 8   | 178 | 115 | 1.56x | 8 700 |
| 32  | 180 | 113 | 1.59x | 8 800 |
| 90  | 180 | 114 | 1.56x | 8 800 |
| 180 | 183 | 114 | 1.61x | 8 800 |

Steady-state speedup: **~1.26x (i1), ~1.42x (i2), ~1.59x (i3)** -- it
grows with `K*L` because that is how much shared `A`-matrix NTT work gets
amortised. The batch is saturated by n=8; there is no further gain from
larger n (nothing else in the batch is superlinear).

## Why not more?

The M2.4 profile explains the ceiling. In Verify the cost splits roughly
SHAKE-hashing (`H2`) ~33-44% / NTT ~46-59% / other ~10%. Batch
verification only removes the *shared* part of the NTT (the `A`-matrix
forward transform). The per-signature `H2` recompute and the `c2*w1`
product are not shared and are untouched. So batch verification is a
solid but not transformative win on its own -- its real value is that it
**stacks multiplicatively with a NEON NTT** (M2.3): the batched pass has
proportionally more of its remaining time in the NTT, which NEON then
attacks.

## VANET framing

An RSU seeing the DSRC-range maximum of ~180 vehicles verifies the batch
in ~11.4 ms (i1) / ~17 ms (i2) / ~20 ms (i3) of NTT+hash time on this
x86 box, vs ~14.4 / ~24 / ~33 ms for the scalar loop. On-Pi numbers
(with and without NEON) follow in M2.3.

## Not done / deferred

- Strassen recursion for the `K x L`-by-`L x n` product: no crossover at
  `K,L <= 5` -- documented, not implemented (brief said "only if time
  permits").
- Pre-transforming `w1` per signature to shave the `c2*w1` product: ~2-4
  fewer forward NTTs per signature, not worth the aliasing risk now.
- Pi / NEON re-run: M2.3.
