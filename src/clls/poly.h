/*
 * poly.h
 *
 * Single-polynomial arithmetic over R_q = Z_q[X]/(X^n + 1), plus the six
 * decomposition helper functions used throughout CLLS's Setup / Extract /
 * Sign / Verify (Algorithms 1-6 in CLLS Section 5.2, identical in
 * structure to Dilithium's own Power2Round/Decompose/MakeHint/UseHint).
 *
 * NOTE ON MULTIPLICATION: this baseline uses schoolbook O(n^2)
 * polynomial multiplication (poly_mul below), NOT the NTT. This is a
 * deliberate scoping choice for the first correctness-focused build:
 * it is simple to verify correct, has no NTT-domain bugs to chase, and
 * gives us a clean "before" number. NTT (and its NEON-vectorized form)
 * is the next milestone (docs/M1-plan.md, M2) -- poly_mul_ntt lives in
 * clls_ntt.h/.c and is switched in via -DCLLS_POLYMUL=ntt once the
 * differential test against this schoolbook baseline passes.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef CLLS_POLY_H
#define CLLS_POLY_H

#include "clls_params.h"

typedef struct {
    int32_t coeffs[CLLS_N];
} poly;

/* Reduce a coefficient into (-Q/2, Q/2] */
int32_t reduce32(int64_t a);

void poly_zero(poly *p);
void poly_add(poly *c, const poly *a, const poly *b);
void poly_sub(poly *c, const poly *a, const poly *b);
void poly_reduce(poly *p);

/* Schoolbook multiplication in R_q = Z_q[X]/(X^n+1). Baseline only --
 * see NOTE above. c must not alias a or b. */
void poly_mul_schoolbook(poly *c, const poly *a, const poly *b);

/* NTT-based multiplication (clls_ntt.c) -- same external contract as
 * poly_mul_schoolbook (docs/M1-plan.md M2.1/M2.2). Always compiled (see
 * src/clls/CMakeLists.txt) so -DCLLS_POLYMUL=ntt and the future
 * differential test can select/compare it regardless of the build's
 * default; poly_mul() below only calls it when CLLS_POLYMUL_NTT is
 * defined. */
void poly_mul_ntt(poly *c, const poly *a, const poly *b);

/* Active multiplication routine: poly_mul_schoolbook unless -DCLLS_POLYMUL=ntt
 * selects poly_mul_ntt (clls_ntt.h) instead. Same external contract either
 * way -- see clls_ntt.h. */
void poly_mul(poly *c, const poly *a, const poly *b);

/* infinity norm: max |coeff|, coefficients centered in (-Q/2, Q/2] */
int32_t poly_norm_inf(const poly *p);

/* CLLS Algorithm 1: Power2Round_q(r, d) -> (r1, r0) such that
 * r = r1 * 2^d + r0,  r0 in (-2^(d-1), 2^(d-1)] */
void poly_power2round(poly *r1, poly *r0, const poly *r);

/* CLLS Algorithm 2: Decompose_q(r, alpha) -> (r1, r0) such that
 * r = r1*alpha + r0 (mod q), high bits r1 change by at most 1 */
void poly_decompose(poly *r1, poly *r0, const poly *r, int32_t alpha);

/* CLLS Algorithm 3 / 4: HighBits / LowBits, thin wrappers on Decompose */
void poly_highbits(poly *r1, const poly *r, int32_t alpha);
void poly_lowbits(poly *r0, const poly *r, int32_t alpha);

/* CLLS Algorithm 5: MakeHint(z, r, alpha) -> hint vector h in {0,1}^n */
void poly_make_hint(poly *h, const poly *z, const poly *r, int32_t alpha);

/* CLLS Algorithm 6: UseHint(h, r, alpha) -> recovered high bits r1 */
void poly_use_hint(poly *r1, const poly *h, const poly *r, int32_t alpha);

/* count of nonzero (i.e. == 1) coefficients in a {0,1}-valued hint poly */
int poly_hint_popcount(const poly *h);

#endif /* CLLS_POLY_H */
