/*
 * clls.h -- CLLS: certificateless lattice-based signature, per
 *
 *   Xu, Yu, Yue, Liu. "CLLS: Efficient certificateless lattice-based
 *   signature in VANETs." Computer Networks 255 (2024) 110858.
 *
 * The 7-algorithm structure matches the paper's Section 4.1/6.1 exactly:
 *   Setup, Extract-Partial-Private-Key, Set-Secret-Value, Set-Private-Key,
 *   Set-Public-Key, Sign, Verify.
 *
 * "Safe + knob-lock" mapping (see docs/M1-plan.md for full context):
 *   - Setup, Sign, Verify: structurally identical in cost-shape to
 *     vanilla Dilithium's own KeyGen/Sign/Verify -- this is "the safe."
 *   - Extract-Partial-Private-Key: has NO vanilla-Dilithium equivalent.
 *     This is the actual certificateless mechanism -- "the knob-lock."
 *   - Set-Secret-Value / Set-Private-Key / Set-Public-Key: the local
 *     key-combination step, also CL-specific (no Dilithium equivalent).
 *
 * This split is what the CL-overhead isolation profiling (see
 * src/bench/bench.c) is built to measure and report separately.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef CLLS_H
#define CLLS_H

#include "clls_params.h"
#include "poly.h"
#include "polyvec.h"

/* ---- KGC state (Algorithm 1: Setup) ---- */
typedef struct {
    uint8_t rho[SEEDBYTES];
    polymat A;
    polyveck t1;   /* public */
    poly t0_arr[CLLS_K]; /* low bits of t, part of KGC secret */

    /* KGC secret key sk = (rho, K, s1, s2, t0) */
    uint8_t K[SEEDBYTES];
    polyvecl s1;
    polyveck s2;
} clls_kgc_state;

/* Output of Extract-Partial-Private-Key (Algorithm 2) */
typedef struct {
    polyvecl d_a;      /* partial private key */
    poly h1[CLLS_K];   /* hint vector (per-poly, K of them) */
    poly c1;           /* challenge poly used to derive d_a */
} clls_partial_key;

/* User's full key pair, after Set-Secret-Value / Set-Private-Key /
 * Set-Public-Key (Algorithms 3-5) */
typedef struct {
    /* private */
    uint8_t K1[SEEDBYTES];
    uint8_t rho2[SEEDBYTES];
    polyvecl d_a0;
    polyveck x_a;
    poly w0[CLLS_K];
    /* public */
    poly w1[CLLS_K];
} clls_user_keys;

typedef struct {
    polyvecl z;
    poly h2[CLLS_K];
    poly c2;
} clls_signature;

/* Algorithm 1 -- run by KGC once at system setup */
void clls_setup(clls_kgc_state *kgc);

/* Algorithm 2 -- KGC side: produce a partial private key for `id`.
 * Returns number of rejection-sampling retries taken (>=0), useful for
 * the tail-latency / rejection-sampling variance analysis. */
int clls_extract_partial_private_key(clls_partial_key *out,
                                      const clls_kgc_state *kgc,
                                      const uint8_t *id, size_t idlen);

/* User-side verification of a received partial key (paper's step 22:
 * user independently recomputes and checks c1 before accepting).
 * Returns 1 if valid, 0 if the user should reject and re-request. */
int clls_verify_partial_key(const clls_kgc_state *kgc,
                             const uint8_t *id, size_t idlen,
                             const clls_partial_key *pk);

/* Algorithm 3 -- user, local: sample secret value x_a */
void clls_set_secret_value(polyveck *x_a, uint8_t K1[SEEDBYTES],
                            uint8_t rho2[SEEDBYTES]);

/* Algorithm 4 + 5 -- user, local: combine partial key + secret value
 * into the full key pair */
void clls_set_private_public_key(clls_user_keys *keys,
                                  const clls_kgc_state *kgc,
                                  const clls_partial_key *pkey,
                                  const polyveck *x_a,
                                  const uint8_t K1[SEEDBYTES],
                                  const uint8_t rho2[SEEDBYTES]);

/* Algorithm 6 -- Sign. Returns number of rejection-sampling retries. */
int clls_sign(clls_signature *sig, const clls_kgc_state *kgc,
              const clls_user_keys *keys,
              const uint8_t *id, size_t idlen,
              const uint8_t *msg, size_t msglen);

/* Algorithm 7 -- Verify. Returns 1 (accept) or 0 (reject). */
int clls_verify(const clls_signature *sig, const clls_kgc_state *kgc,
                 const poly w1[CLLS_K],
                 const uint8_t *id, size_t idlen,
                 const uint8_t *msg, size_t msglen);

#endif /* CLLS_H */
