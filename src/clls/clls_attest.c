/*
 * clls_attest.c -- see clls_attest.h.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <string.h>
#include "clls_attest.h"
#include "clls_pack.h"

/* target_idlen is a uint8_t (max 255); CLLS_USERPK_BYTES is the packed
 * w1 size for this instance -- both bounded at compile time. */
#define ATTEST_MSG_MAXLEN (255u + CLLS_USERPK_BYTES)

/* Canonical attestation message: target_id || pack(target_w1). Same
 * bytes built on both the sign and verify side, by construction (this
 * is the only place either builds it) -- mirrors clls_beacon.c's
 * build_beacon_prefix pattern. */
static size_t build_attestation_msg(uint8_t *buf, const uint8_t *target_id,
                                     uint8_t target_idlen,
                                     const poly target_w1[CLLS_K]) {
    memcpy(buf, target_id, target_idlen);
    clls_pack_userpk(buf + target_idlen, target_w1);
    return (size_t)target_idlen + CLLS_USERPK_BYTES;
}

int clls_attestor_bootstrap(clls_user_keys *attestor_keys, const clls_kgc_state *kgc) {
    clls_partial_key pkey;
    int er = clls_extract_partial_private_key(&pkey, kgc, CLLS_ATTESTOR_ID,
                                               CLLS_ATTESTOR_IDLEN);
    if (er < 0) return -1;

    polyveck xa;
    uint8_t K1[SEEDBYTES], rho2[SEEDBYTES];
    clls_set_secret_value(&xa, K1, rho2);
    clls_set_private_public_key(attestor_keys, kgc, &pkey, &xa, K1, rho2);
    return er;
}

int clls_kgc_attest(clls_signature *attestation, const clls_kgc_state *kgc,
                     const clls_user_keys *attestor_keys,
                     const uint8_t *target_id, uint8_t target_idlen,
                     const poly target_w1[CLLS_K]) {
    uint8_t msg[ATTEST_MSG_MAXLEN];
    size_t msglen = build_attestation_msg(msg, target_id, target_idlen, target_w1);
    return clls_sign(attestation, kgc, attestor_keys, CLLS_ATTESTOR_ID,
                      CLLS_ATTESTOR_IDLEN, msg, msglen);
}

int clls_kgc_verify_attestation(const clls_signature *attestation,
                                 const clls_kgc_state *kgc_pub,
                                 const poly attestor_w1[CLLS_K],
                                 const uint8_t *target_id, uint8_t target_idlen,
                                 const poly target_w1[CLLS_K]) {
    uint8_t msg[ATTEST_MSG_MAXLEN];
    size_t msglen = build_attestation_msg(msg, target_id, target_idlen, target_w1);
    return clls_verify(attestation, kgc_pub, attestor_w1, CLLS_ATTESTOR_ID,
                        CLLS_ATTESTOR_IDLEN, msg, msglen);
}
