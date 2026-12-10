/*
 * clls_beacon.h -- the VANET wire protocol: two frame types built on top
 * of clls_pack.h's compact encoding, matching what
 * docs/M4-network-overhead.md modeled analytically (frame = header +
 * app payload + signature; a separate "send the public key once per
 * epoch" message instead of re-sending it every beacon).
 *
 * Frame layout (all multi-byte integers big-endian):
 *
 *   version(1) type(1) key_epoch(2) id_len(1) id[id_len]  <- common header
 *
 *   BEACON (type=1):
 *     ... header ... seq(4) timestamp_ms(8) app_len(2) app[app_len] sig[CLLS_SIGBYTES]
 *
 *   PK_ANNOUNCE (type=2):
 *     ... header ... userpk[CLLS_USERPK_BYTES] attestation[CLLS_SIGBYTES]
 *
 * What gets signed: everything in a BEACON frame *before* the signature
 * field -- version, type, key_epoch, id, seq, timestamp_ms, app. Putting
 * seq/timestamp_ms inside the signed bytes is deliberate: clls_sign is
 * deterministic in (key, msg) (see src/bench/bench.c's --soak mode, which
 * has to mutate its beacon payload every iteration for exactly this
 * reason), so a receiver needs the signed content itself to change per
 * beacon -- that's also what makes replay (non-increasing seq) and
 * staleness (timestamp_ms outside a window) detectable.
 *
 * Trust model (see docs/M5-packet-protocol.md for the full history --
 * this superseded an earlier, broken design that trusted a bare
 * unauthenticated (id, w1) pair, which ProVerif modeling
 * (tools/proverif/) showed lets an attacker mint a whole fake identity
 * with zero KGC involvement): PK_ANNOUNCE carries the sender's userpk
 * *plus a KGC-signed attestation* binding that specific (id, w1) pair
 * (clls_attest.h). A receiver must verify the attestation against the
 * KGC's pre-provisioned attestor public key (clls_kgc_verify_attestation)
 * before trusting the binding -- an unattested PK_ANNOUNCE is not
 * evidence of anything. The KGC's own (rho, t1) and attestor key are
 * themselves pre-provisioned trust anchors (like a root CA cert), out
 * of this protocol's scope -- clls_pack_kgcpk (clls_pack.h) exists for
 * that enrollment-time provisioning step.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef CLLS_BEACON_H
#define CLLS_BEACON_H

#include "clls.h"
#include "clls_attest.h"
#include "clls_pack.h"

#define CLLS_FRAME_BEACON      1u
#define CLLS_FRAME_PK_ANNOUNCE 2u

#define CLLS_ID_MAXLEN  32u
#define CLLS_APP_MAXLEN 256u

/* Common-header + BEACON-payload size for an id of length idlen and an
 * app payload of length app_len (everything but the version/type bytes'
 * own trivial overhead -- exposed so a caller can size a buffer without
 * guessing): 5 (hdr, incl. id_len byte) + idlen + 4 (seq) + 8 (ts)
 * + 2 (app_len) + app_len + CLLS_SIGBYTES. */
#define CLLS_BEACON_FRAME_LEN(idlen, app_len) \
    (5u + (idlen) + 4u + 8u + 2u + (app_len) + CLLS_SIGBYTES)
#define CLLS_PK_ANNOUNCE_FRAME_LEN(idlen) \
    (5u + (idlen) + CLLS_USERPK_BYTES + CLLS_SIGBYTES)

/* Build + sign a BEACON frame into `out` (capacity `outcap`). Returns the
 * frame length on success, 0 if outcap is too small or idlen/app_len
 * exceed CLLS_ID_MAXLEN/CLLS_APP_MAXLEN. Signs internally (calls
 * clls_sign) -- kgc/keys are the same objects clls_sign already takes. */
size_t clls_beacon_encode(uint8_t *out, size_t outcap, uint16_t key_epoch,
                           const uint8_t *id, uint8_t idlen,
                           uint32_t seq, uint64_t timestamp_ms,
                           const uint8_t *app, uint16_t app_len,
                           const clls_kgc_state *kgc, const clls_user_keys *keys);

typedef struct {
    uint16_t key_epoch;
    uint8_t id[CLLS_ID_MAXLEN];
    uint8_t idlen;
    uint32_t seq;
    uint64_t timestamp_ms;
    uint8_t app[CLLS_APP_MAXLEN];
    uint16_t app_len;
    clls_signature sig;
} clls_beacon_t;

/* Parse a BEACON frame's fields (does NOT verify the signature -- cheap
 * enough to do for every received frame so a receiver can filter/queue
 * before spending a Verify on it, same split RSU batch verification
 * uses). Returns 0 on success, 1 if malformed/truncated/wrong type or
 * clls_unpack_sig rejects the embedded signature bytes. */
int clls_beacon_decode(clls_beacon_t *out, const uint8_t *frame, size_t len);

/* Verify a decoded beacon's signature against the sender's public key.
 * `kgc_pub` needs only rho/A (pre-expanded)/t1 populated -- exactly what
 * clls_verify itself reads (see clls.c); its secret fields are ignored.
 * Returns 1 (accept) or 0 (reject) -- same convention as clls_verify. */
int clls_beacon_verify(const clls_beacon_t *b, const clls_kgc_state *kgc_pub,
                        const poly w1[CLLS_K]);

/* PK_ANNOUNCE: carries a KGC-signed attestation over (id, w1) -- see the
 * trust-model note above. `attestation` must already be a valid
 * clls_kgc_attest() output for this exact (id, w1); encode does not
 * verify it (that would need the KGC's secret state, which a sender
 * doesn't have and shouldn't need at broadcast time -- the attestation
 * is obtained once, at registration, and carried from then on). */
size_t clls_pk_announce_encode(uint8_t *out, size_t outcap, uint16_t key_epoch,
                                const uint8_t *id, uint8_t idlen,
                                const poly w1[CLLS_K],
                                const clls_signature *attestation);

typedef struct {
    uint16_t key_epoch;
    uint8_t id[CLLS_ID_MAXLEN];
    uint8_t idlen;
    poly w1[CLLS_K];
    clls_signature attestation;
} clls_pk_announce_t;

/* Parse a PK_ANNOUNCE frame's fields (does NOT verify the attestation --
 * same decode/verify split as clls_beacon_decode/clls_beacon_verify).
 * Returns 0 on success, 1 if malformed/truncated/wrong type or the
 * embedded attestation bytes are rejected by clls_unpack_sig. */
int clls_pk_announce_decode(clls_pk_announce_t *out, const uint8_t *frame, size_t len);

/* Verify a decoded PK_ANNOUNCE's attestation against the KGC's
 * pre-provisioned attestor public key. This is the check that must pass
 * before a receiver trusts/caches the (id, w1) binding at all -- an
 * unattested or wrongly-attested announcement must never be cached.
 * Returns 1 (accept) or 0 (reject). */
int clls_pk_announce_verify(const clls_pk_announce_t *a, const clls_kgc_state *kgc_pub,
                             const poly attestor_w1[CLLS_K]);

#endif /* CLLS_BEACON_H */
