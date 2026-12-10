/*
 * clls_attest.h -- KGC-signed attestation binding a vehicle's id to its
 * public key (id, w1), closing the gap ProVerif found in the
 * unauthenticated PK_ANNOUNCE design (docs/M5-packet-protocol.md,
 * tools/proverif/): nothing previously checked that an announced w1 was
 * ever legitimately issued through the KGC, so any attacker could mint
 * a fresh (id, w1) pair with no KGC involvement at all and have it
 * accepted at face value.
 *
 * The fix does not need a new cryptographic primitive. The KGC's own
 * long-term key pair `(rho, t1)`/`(s1, s2)` is already, structurally, a
 * plain Dilithium-style key pair (`clls_setup` computes it exactly the
 * way vanilla Dilithium KeyGen does). So the KGC just registers *itself*
 * as one more CLLS "vehicle", under a reserved id, using the *existing*
 * Extract -> Set-Secret-Value -> Set-Private/Public-Key -> Sign/Verify
 * pipeline (Algorithms 2-7) -- no new signing scheme, no new key type,
 * no code path that hasn't already been built and tested.
 *
 * Deployment shape (see docs/M5-packet-protocol.md): the attestor's
 * public key `attestor_w1`, alongside the existing pre-provisioned
 * `(kgc->rho, kgc->t1)`, is distributed to every vehicle out of band at
 * manufacture -- the same trust anchor Extract itself already assumes,
 * just one more public value in the same bundle. At vehicle
 * registration (the showroom, per the same one-time trusted-channel
 * model Extract uses), the vehicle sends its freshly-derived `w1` back
 * to the KGC over that channel, the KGC signs `clls_kgc_attest`, and the
 * vehicle carries the resulting attestation forever after -- broadcast
 * once inside `PK_ANNOUNCE` (clls_beacon.h), never re-fetched live. This
 * does not weaken CLLS's no-escrow property: the KGC learns `w1` (which
 * is public anyway, broadcast to the world regardless) but never learns
 * `x_a` or `d_a0`, so attesting `w1` gives it no signing/impersonation
 * power over the vehicle's actual beacon key.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef CLLS_ATTEST_H
#define CLLS_ATTEST_H

#include "clls.h"

/* Reserved id the KGC uses for itself when acting as attestor. Must not
 * collide with any real vehicle id -- a deployment's id-assignment
 * policy (out of this project's scope, same as the rest of enrollment)
 * is responsible for that, exactly as it already must avoid assigning
 * duplicate ids to two different vehicles. */
#define CLLS_ATTESTOR_ID ((const uint8_t *)"KGC-ATTESTATION-AUTHORITY")
#define CLLS_ATTESTOR_IDLEN 25u

/* One-time KGC-side bootstrap: derive the KGC's own attestor key pair,
 * via the ordinary Extract + Set-Secret-Value + Set-Private/Public-Key
 * pipeline under CLLS_ATTESTOR_ID. Run once, right after clls_setup;
 * the result is kept at the KGC for issuing attestations, and its
 * public part (attestor_keys->w1) is what gets pre-provisioned to every
 * vehicle. Returns the Extract retry count (>=0) on success, -1 if the
 * safety cap was hit (see clls_extract_partial_private_key). */
int clls_attestor_bootstrap(clls_user_keys *attestor_keys, const clls_kgc_state *kgc);

/* Sign an attestation binding target_id -> target_w1. Registration-time
 * only (showroom / enrollment channel) -- not part of the per-beacon
 * hot path. Returns the Sign retry count (>=0) on success, -1 if the
 * safety cap was hit (see clls_sign). */
int clls_kgc_attest(clls_signature *attestation, const clls_kgc_state *kgc,
                     const clls_user_keys *attestor_keys,
                     const uint8_t *target_id, uint8_t target_idlen,
                     const poly target_w1[CLLS_K]);

/* Verify an attestation. `kgc_pub` needs rho/A(pre-expanded)/t1 --
 * exactly what clls_verify itself reads. `attestor_w1` is the KGC's
 * pre-provisioned attestor public key. Returns 1 (accept) or 0 (reject),
 * same convention as clls_verify. */
int clls_kgc_verify_attestation(const clls_signature *attestation,
                                 const clls_kgc_state *kgc_pub,
                                 const poly attestor_w1[CLLS_K],
                                 const uint8_t *target_id, uint8_t target_idlen,
                                 const poly target_w1[CLLS_K]);

#endif /* CLLS_ATTEST_H */
