/*
 * clls_beacon.c -- see clls_beacon.h.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <string.h>
#include "clls_beacon.h"

/* ---- big-endian integer helpers -------------------------------------- */
static void put_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}
static void put_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}
static void put_u64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (56 - 8 * i));
}
static uint16_t get_u16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}
static uint32_t get_u32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static uint64_t get_u64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v = (v << 8) | p[i];
    return v;
}

/* Everything in a BEACON frame before the signature -- this is what gets
 * signed (encode) and re-derived to check the signature against
 * (verify). Both call sites must produce byte-identical output for the
 * same field values, which holds by construction since this is the only
 * place either of them builds it. Returns 0 if it doesn't fit `cap`. */
static size_t build_beacon_prefix(uint8_t *buf, size_t cap, uint16_t key_epoch,
                                   const uint8_t *id, uint8_t idlen,
                                   uint32_t seq, uint64_t timestamp_ms,
                                   const uint8_t *app, uint16_t app_len) {
    size_t need = 5u + idlen + 4u + 8u + 2u + app_len;
    if (need > cap) return 0;

    uint8_t *p = buf;
    *p++ = 1; /* version */
    *p++ = (uint8_t)CLLS_FRAME_BEACON;
    put_u16(p, key_epoch); p += 2;
    *p++ = idlen;
    memcpy(p, id, idlen); p += idlen;
    put_u32(p, seq); p += 4;
    put_u64(p, timestamp_ms); p += 8;
    put_u16(p, app_len); p += 2;
    memcpy(p, app, app_len); p += app_len;
    return (size_t)(p - buf);
}

size_t clls_beacon_encode(uint8_t *out, size_t outcap, uint16_t key_epoch,
                           const uint8_t *id, uint8_t idlen,
                           uint32_t seq, uint64_t timestamp_ms,
                           const uint8_t *app, uint16_t app_len,
                           const clls_kgc_state *kgc, const clls_user_keys *keys) {
    if (idlen > CLLS_ID_MAXLEN || app_len > CLLS_APP_MAXLEN) return 0;
    if (CLLS_BEACON_FRAME_LEN(idlen, app_len) > outcap) return 0;

    size_t prefixlen = build_beacon_prefix(out, outcap, key_epoch, id, idlen,
                                            seq, timestamp_ms, app, app_len);
    if (prefixlen == 0) return 0;

    /* msg = the prefix just written into `out` -- signing over the frame
     * bytes themselves, not a separately re-encoded copy. */
    clls_signature sig;
    clls_sign(&sig, kgc, keys, id, idlen, out, prefixlen);
    clls_pack_sig(out + prefixlen, &sig);
    return prefixlen + CLLS_SIGBYTES;
}

int clls_beacon_decode(clls_beacon_t *out, const uint8_t *frame, size_t len) {
    if (len < 5) return 1;
    if (frame[0] != 1 || frame[1] != CLLS_FRAME_BEACON) return 1;

    uint16_t key_epoch = get_u16(frame + 2);
    uint8_t idlen = frame[4];
    if (idlen > CLLS_ID_MAXLEN) return 1;

    size_t off = 5u + idlen;
    if (off + 4u + 8u + 2u > len) return 1;

    const uint8_t *id = frame + 5;
    uint32_t seq = get_u32(frame + off); off += 4;
    uint64_t timestamp_ms = get_u64(frame + off); off += 8;
    uint16_t app_len = get_u16(frame + off); off += 2;
    if (app_len > CLLS_APP_MAXLEN) return 1;
    if (off + app_len + CLLS_SIGBYTES != len) return 1; /* exact length only */

    const uint8_t *app = frame + off;
    const uint8_t *sigbytes = frame + off + app_len;

    out->key_epoch = key_epoch;
    out->idlen = idlen;
    memcpy(out->id, id, idlen);
    out->seq = seq;
    out->timestamp_ms = timestamp_ms;
    out->app_len = app_len;
    memcpy(out->app, app, app_len);
    return clls_unpack_sig(&out->sig, sigbytes);
}

int clls_beacon_verify(const clls_beacon_t *b, const clls_kgc_state *kgc_pub,
                        const poly w1[CLLS_K]) {
    /* clls_beacon_decode already enforces these bounds before populating
     * a clls_beacon_t, but this function is public API in its own right
     * -- a caller that builds or mutates one by hand (bypassing decode)
     * must not be able to drive build_beacon_prefix's memcpy past the
     * true CLLS_ID_MAXLEN/CLLS_APP_MAXLEN sizes of b->id/b->app. Without
     * this, an out-of-range idlen (e.g. up to 255 with a small app_len)
     * can still satisfy build_beacon_prefix's own need<=cap check while
     * reading past the 32-byte id[] field into adjacent struct memory. */
    if (b->idlen > CLLS_ID_MAXLEN || b->app_len > CLLS_APP_MAXLEN) return 0;

    uint8_t prefix[5u + CLLS_ID_MAXLEN + 4u + 8u + 2u + CLLS_APP_MAXLEN];
    size_t prefixlen = build_beacon_prefix(prefix, sizeof(prefix), b->key_epoch,
                                            b->id, b->idlen, b->seq,
                                            b->timestamp_ms, b->app, b->app_len);
    if (prefixlen == 0) return 0;
    return clls_verify(&b->sig, kgc_pub, w1, b->id, b->idlen, prefix, prefixlen);
}

size_t clls_pk_announce_encode(uint8_t *out, size_t outcap, uint16_t key_epoch,
                                const uint8_t *id, uint8_t idlen,
                                const poly w1[CLLS_K],
                                const clls_signature *attestation) {
    if (idlen > CLLS_ID_MAXLEN) return 0;
    size_t framelen = CLLS_PK_ANNOUNCE_FRAME_LEN(idlen);
    if (framelen > outcap) return 0;

    uint8_t *p = out;
    *p++ = 1;
    *p++ = (uint8_t)CLLS_FRAME_PK_ANNOUNCE;
    put_u16(p, key_epoch); p += 2;
    *p++ = idlen;
    memcpy(p, id, idlen); p += idlen;
    clls_pack_userpk(p, w1); p += CLLS_USERPK_BYTES;
    clls_pack_sig(p, attestation);
    return framelen;
}

int clls_pk_announce_decode(clls_pk_announce_t *out, const uint8_t *frame, size_t len) {
    if (len < 5) return 1;
    if (frame[0] != 1 || frame[1] != CLLS_FRAME_PK_ANNOUNCE) return 1;

    uint16_t ke = get_u16(frame + 2);
    uint8_t il = frame[4];
    if (il > CLLS_ID_MAXLEN) return 1;
    if (5u + il + CLLS_USERPK_BYTES + CLLS_SIGBYTES != len) return 1;

    out->key_epoch = ke;
    out->idlen = il;
    memcpy(out->id, frame + 5, il);
    clls_unpack_userpk(out->w1, frame + 5u + il);
    return clls_unpack_sig(&out->attestation, frame + 5u + il + CLLS_USERPK_BYTES);
}

int clls_pk_announce_verify(const clls_pk_announce_t *a, const clls_kgc_state *kgc_pub,
                             const poly attestor_w1[CLLS_K]) {
    return clls_kgc_verify_attestation(&a->attestation, kgc_pub, attestor_w1,
                                        a->id, a->idlen, a->w1);
}
