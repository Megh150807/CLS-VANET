/*
 * polyvec.h -- vectors/matrices of polynomials, and the sampling
 * functions CLLS calls throughout: ExpandA, ExpandMask, sample_eta
 * (used for s1/s2/x_id), and sample_in_ball (the B_60 challenge
 * distribution used for c1, c2).
 *
 * All sampling is via rejection sampling from a SHAKE256 stream seeded
 * with domain-separated inputs, following the standard Dilithium
 * approach referenced by CLLS Section 5.1.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef CLLS_POLYVEC_H
#define CLLS_POLYVEC_H

#include "poly.h"

typedef struct { poly vec[CLLS_L]; } polyvecl;
typedef struct { poly vec[CLLS_K]; } polyveck;
typedef struct { poly mat[CLLS_K][CLLS_L]; } polymat;

void polyvecl_zero(polyvecl *v);
void polyveck_zero(polyveck *v);

void polyvecl_add(polyvecl *c, const polyvecl *a, const polyvecl *b);
void polyveck_add(polyveck *c, const polyveck *a, const polyveck *b);
void polyveck_sub(polyveck *c, const polyveck *a, const polyveck *b);

int32_t polyvecl_norm_inf(const polyvecl *v);
int32_t polyveck_norm_inf(const polyveck *v);

/* w = A * s  (k x l matrix times l-vector -> k-vector), via poly_mul */
void polymat_mul_l(polyveck *w, const polymat *A, const polyvecl *s);

/* CLLS's ExpandA: seed rho -> uniformly random k x l matrix over R_q */
void expand_A(polymat *A, const uint8_t rho[SEEDBYTES]);

/* CLLS's ExpandMask: seed -> l-vector uniform in S^l_{gamma1-1} */
void expand_mask(polyvecl *y, const uint8_t *seed, size_t seedlen);

/* sample a k-vector or l-vector uniform in S_eta (coeffs in [-eta,eta]) */
void sample_eta_k(polyveck *v, const uint8_t *seed, size_t seedlen);
void sample_eta_l(polyvecl *v, const uint8_t *seed, size_t seedlen);

/* sample the B_60 challenge polynomial (tau=60 coeffs are +-1, rest 0) */
void sample_in_ball(poly *c, const uint8_t *seed, size_t seedlen);

/* Simple canonical byte encoding of a poly/vec, for building hash inputs.
 * (Not the compact bit-packed wire format from the paper's storage
 * analysis -- that's a separate serialization concern, not needed for
 * the correctness/timing experiments this build targets.) */
void poly_encode(uint8_t *out, const poly *p);          /* CLLS_N*4 bytes */
void polyveck_encode(uint8_t *out, const polyveck *v);  /* CLLS_K*CLLS_N*4 */
void polyvecl_encode(uint8_t *out, const polyvecl *v);  /* CLLS_L*CLLS_N*4 */

#endif /* CLLS_POLYVEC_H */
