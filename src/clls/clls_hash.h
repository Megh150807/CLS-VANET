/*
 * clls_hash.h -- internal (not part of the public CLLS API): the message
 * digest mu and the two Fiat-Shamir challenge hashes H1 / H2.
 *
 * These live in clls.c (used by Setup/Extract/Sign/Verify) and are shared
 * with clls_batch.c so RSU-side batch verification (docs/M1-plan.md, M3)
 * recomputes the per-signature challenge with byte-identical code to the
 * scalar clls_verify path -- no re-implementation, no drift.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef CLLS_HASH_H
#define CLLS_HASH_H

#include "poly.h"
#include "polyvec.h"

/* mu = SHAKE256(rho || msg), CRHBYTES out. Domain digest bound into H2. */
void clls_hash_mu(uint8_t mu[CRHBYTES], const uint8_t rho[SEEDBYTES],
                  const uint8_t *msg, size_t msglen);

/* H1(t1 || ID || R_A1) -> challenge poly c1 in B_TAU (Extract / verify-partial). */
void clls_hash_H1(poly *c1, const polyveck *t1, const uint8_t *id,
                  size_t idlen, const poly h_r_a1[CLLS_K]);

/* H2(t1 || ID || mu || Y1) -> challenge poly c2 in B_TAU (Sign / Verify). */
void clls_hash_H2(poly *c2, const polyveck *t1, const uint8_t *id,
                  size_t idlen, const uint8_t mu[CRHBYTES],
                  const poly y1[CLLS_K]);

#endif /* CLLS_HASH_H */
