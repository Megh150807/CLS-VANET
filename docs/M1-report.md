# M1 report: CLLS scheme landed on the repo (Path A)

_2026-09-01. Preset: `x86-c` (schoolbook `poly_mul`, the M1 baseline — see
`docs/M1-plan.md`). Machine: dev box, Fedora x86-64, GCC 16.2.1, Release
build (`-O3`, no sanitizers). 200 iterations per algorithm per instance._

## What landed

`src/clls/` (own primitives, adapted from `clls-vanet.zip` per Path A) +
`src/bench/`, parameterized for all 3 CLLS instances, with the resolved
`γ1 = 2^19` [A1] and `β = τ·η` [A2] baked into `src/clls/clls_params.h`.
9 params tests + 15 scheme tests (round-trip accept, tampered-message
reject, wrong-public-key reject, finite rejection-sampling retries,
deterministic-RNG reproducibility) × 3 instances, all green. Full suite:
**63/63** (39 from M0 + 24 new). KAT oracle (unmodified vendored core):
**PASS**, unaffected.

## Correctness

All 3 instances: `PASS: all 200 rounds verified correctly` — valid
signatures accepted, tampered messages rejected, partial-key self-checks
passed, 0 correctness failures.

## Per-algorithm latency (mean / median / p95 / p99 / worst, ms)

| Instance 1 (k=3,l=2,η=7,ω=64) | mean | median | p95 | p99 | worst |
|---|---:|---:|---:|---:|---:|
| Setup (KGC keygen) | 0.264 | 0.220 | 0.374 | 0.461 | 0.737 |
| **Extract-Partial-Private-Key (KGC)** | 2.448 | 1.525 | 7.931 | 12.651 | 12.926 |
| **Set-Private/Public-Key (user)** | 0.170 | 0.143 | 0.243 | 0.291 | 0.467 |
| Sign | 2.480 | 1.585 | 7.942 | 10.190 | 23.911 |
| Verify | 0.236 | 0.200 | 0.342 | 0.348 | 0.542 |

| Instance 2 (k=4,l=3,η=6,ω=80) | mean | median | p95 | p99 | worst |
|---|---:|---:|---:|---:|---:|
| Setup | 0.446 | 0.406 | 0.685 | 0.780 | 0.864 |
| **Extract-Partial-Private-Key** | 4.940 | 3.390 | 12.396 | 21.689 | 24.701 |
| **Set-Private/Public-Key** | 0.313 | 0.285 | 0.478 | 0.489 | 0.640 |
| Sign | 4.949 | 3.815 | 14.653 | 27.191 | 28.919 |
| Verify | 0.396 | 0.358 | 0.609 | 0.732 | 0.950 |

| Instance 3 (k=5,l=4,η=5,ω=96) | mean | median | p95 | p99 | worst |
|---|---:|---:|---:|---:|---:|
| Setup | 0.638 | 0.621 | 0.681 | 1.105 | 1.482 |
| **Extract-Partial-Private-Key** | 7.243 | 4.653 | 22.575 | 35.614 | 41.253 |
| **Set-Private/Public-Key** | 0.463 | 0.451 | 0.495 | 0.803 | 1.124 |
| Sign | 7.873 | 5.274 | 22.447 | 34.519 | 49.806 |
| Verify | 0.551 | 0.541 | 0.582 | 0.937 | 1.186 |

Bold rows = the CL-specific ("knob-lock") algorithms; the other three are
structurally Dilithium-core-equivalent (see below). Confirms the brief's
critique of mean-only reporting: Instance 3's Extract p99/worst (35.6/41.3
ms) is ~5-6x its mean (7.2 ms), driven by rejection-sampling tail variance
(schoolbook `poly_mul` compounds this — NTT is expected to compress it,
see M2 below).

## CL-overhead isolation (Setup + Sign + Verify vs Extract + Set-Keys)

| Instance | Dilithium-core-equivalent | CL-specific (knob-lock) |
|---|---:|---:|
| 1 | 53.2% | 46.8% |
| 2 | 52.4% | 47.6% |
| 3 | 54.0% | 46.0% |

The certificateless mechanism (Extract-Partial-Private-Key +
Set-Private/Public-Key, which have **no vanilla-Dilithium equivalent**)
costs roughly as much as all three core-equivalent algorithms combined,
across all 3 instances — consistent across parameter scale. This is the
schoolbook-`poly_mul` baseline; M2/M3 report whether NTT and batching
shift this ratio (both apply inside `polymat_mul_l`, called by every one
of the 5 algorithms measured here, so the ratio itself may hold roughly
steady even as absolute latency drops).

## Rejection-sampling behavior

| Instance | Extract avg retries | Extract max | Sign avg retries | Sign max |
|---|---:|---:|---:|---:|
| 1 | 4.10 | 32 | 4.29 | 36 |
| 2 | 6.12 | 38 | 6.01 | 39 |
| 3 | 6.76 | 45 | 7.45 | 37 |

Retries grow with instance (larger K/L → more polys to satisfy the
`‖·‖∞` + highbits-match + hint-count conditions simultaneously per
attempt), driving the tail latency above.

## VANET real-time budget (3GPP TS 22.186: 10–25 ms), Sign latency

| Instance | within 10ms | within 25ms |
|---|---:|---:|
| 1 | 197/200 (98.5%) | 200/200 (100.0%) |
| 2 | 178/200 (89.0%) | 197/200 (98.5%) |
| 3 | 146/200 (73.0%) | 194/200 (97.0%) |

All 3 instances clear the *outer* 25 ms budget at ≥97%; only Instance 1
reliably clears the *inner* 10 ms target. This is the schoolbook baseline
this project's optimizations (NTT, then NEON) are meant to move — see
`docs/M2-report.md` (pending) once M2 lands.

## Acceptance checklist (docs/M1-plan.md M1.5)

- [x] `ctest --preset x86-c` green: 63/63.
- [x] `./clls_bench_i{1,2,3} 200` → PASS + CL-overhead split + latency
      distribution + VANET-budget check (above).
- [x] KAT oracle still PASS.
