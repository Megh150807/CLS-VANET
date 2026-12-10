/*
 * clls_ntt.h -- Optimization 1 (docs/M1-plan.md, M2): NTT-based poly_mul,
 * O(n log n) instead of poly_mul_schoolbook's O(n^2).
 *
 * clls_ntt/clls_invntt_tomont are parameter-independent (they only depend
 * on CLLS_Q=8380417, CLLS_N=256, ROOT_OF_UNITY=1753 -- identical across all
 * 3 CLLS instances), lifted from third_party/dilithium/ref/{ntt,reduce}.c
 * (read-only reference; third_party/ is never edited -- this is a fresh,
 * independent copy for src/clls, per Path A owning its own primitives).
 *
 * poly_mul_ntt (declared in poly.h, defined in clls_ntt.c) is the function
 * with the schoolbook-matching external contract; clls_ntt/clls_invntt_tomont
 * are exposed here for the M2.2 differential/round-trip test and for M3's
 * batch verification (shared ExpandA + NTT across signatures).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef CLLS_NTT_H
#define CLLS_NTT_H

#include "poly.h"

/* In-place forward NTT. Output is in bit-reversed order (matches the
 * vendored Dilithium convention). No reduction after each butterfly add/
 * sub -- caller must keep inputs within the bounds this pipeline is used
 * with (see poly_mul_ntt: called on centered-reduced poly coefficients,
 * the same operand shapes -- ExpandA output x eta/gamma1-bounded, and
 * sparse B_TAU challenge x eta/gamma2-bounded -- the real Dilithium
 * reference uses this exact code for). */
void clls_ntt(int32_t a[CLLS_N]);

/* In-place inverse NTT, result multiplied by the Montgomery factor R
 * (2^32 mod Q) -- see clls_ntt.c. Pair with clls_montgomery_reduce to
 * descale back to the plain domain (poly_mul_ntt does this). */
void clls_invntt_tomont(int32_t a[CLLS_N]);

/* Montgomery reduction: for a with |a| <= Q*2^31, returns r == a*2^-32
 * (mod Q), -Q < r < Q. */
int32_t clls_montgomery_reduce(int64_t a);

#endif /* CLLS_NTT_H */
