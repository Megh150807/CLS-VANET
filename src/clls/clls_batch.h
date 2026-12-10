/*
 * clls_batch.h -- Optimization 5 (docs/M1-plan.md, M3): RSU-side batch
 * verification.
 *
 * A roadside unit verifying many vehicles' signatures at once shares the
 * public matrix A across all of them. Instead of n independent
 * matrix-vector products A*z_j (each doing its own forward NTTs on A),
 * batch verification transforms A once, transforms each z_j once, and
 * computes all n products from the shared NTT-domain A. This is the one
 * place in the scheme where the work is a genuine matrix-by-matrix
 * multiply (K x L by L x n) -- see the brief on why fast-matmul is only
 * applicable here, never to a single signature.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef CLLS_BATCH_H
#define CLLS_BATCH_H

#include "clls.h"

/* Verify n signatures that all share the system context `kgc` (rho, A,
 * t1). Entry j carries its own signature, public key w1s[j] (K polys),
 * identity ids[j]/idlens[j] and message msgs[j]/msglens[j].
 *
 * On return, results[j] is 1 (accept) or 0 (reject) -- exactly what
 *   clls_verify(&sigs[j], kgc, w1s[j], ids[j], idlens[j],
 *               msgs[j], msglens[j])
 * would return for that entry. n == 1 is bit-identical to clls_verify
 * (checked by tests/unit/test_clls_batch.cpp).
 *
 * Return value: the number of accepted signatures (0..n). n == 0 returns 0.
 */
int clls_verify_batch(const clls_signature *sigs,
                      const clls_kgc_state *kgc,
                      const poly *const *w1s,
                      const uint8_t *const *ids, const size_t *idlens,
                      const uint8_t *const *msgs, const size_t *msglens,
                      size_t n, uint8_t *results);

#endif /* CLLS_BATCH_H */
