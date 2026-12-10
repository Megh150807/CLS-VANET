/*
 * clls_pack.c -- see clls_pack.h.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <string.h>
#include "clls_pack.h"

/* ---------------------------------------------------------------------
 * Generic little-endian bit-packer: `nvals` values of `nbits` bits each
 * (nbits <= 24 for the u32 accumulator math below; both CLLS widths --
 * 20 for z, 9 for t1 -- fit), packed LSB-first within each value and
 * across the byte stream. Same convention Dilithium's poly{z,t1}_pack
 * use, generalized so CLLS's own bit widths don't need hand-unrolled
 * per-width shift constants (see clls_pack.h header comment).
 * ------------------------------------------------------------------- */
static void pack_bits(uint8_t *out, const uint32_t *vals, int nvals, int nbits) {
    uint64_t acc = 0;
    int accbits = 0;
    int obyte = 0;
    const uint32_t mask = (1u << nbits) - 1u;
    for (int i = 0; i < nvals; i++) {
        acc |= (uint64_t)(vals[i] & mask) << accbits;
        accbits += nbits;
        while (accbits >= 8) {
            out[obyte++] = (uint8_t)(acc & 0xFF);
            acc >>= 8;
            accbits -= 8;
        }
    }
    if (accbits > 0)
        out[obyte++] = (uint8_t)(acc & 0xFF);
}

static void unpack_bits(uint32_t *vals, int nvals, int nbits, const uint8_t *in) {
    uint64_t acc = 0;
    int accbits = 0;
    int ibyte = 0;
    const uint32_t mask = (1u << nbits) - 1u;
    for (int i = 0; i < nvals; i++) {
        while (accbits < nbits) {
            acc |= (uint64_t)in[ibyte++] << accbits;
            accbits += 8;
        }
        vals[i] = (uint32_t)(acc & mask);
        acc >>= nbits;
        accbits -= nbits;
    }
}

/* ---------------------------------------------------------------------
 * z: coefficients in [-(GAMMA1-1), GAMMA1]. Same encoding Dilithium's
 * own GAMMA1==2^19 polyz_pack uses: t = GAMMA1 - coeff in [0, 2*GAMMA1-1]
 * (fits 20 bits for both the default 2^19 and -DCLLS_GAMMA1_VERBATIM
 * builds -- checked at compile time in polyvec.c's poly_uniform_gamma1).
 * ------------------------------------------------------------------- */
static void polyz_pack_(uint8_t *r, const poly *a) {
    uint32_t t[CLLS_N];
    for (int i = 0; i < CLLS_N; i++)
        t[i] = (uint32_t)(CLLS_GAMMA1 - a->coeffs[i]);
    pack_bits(r, t, CLLS_N, 20);
}

static void polyz_unpack_(poly *a, const uint8_t *r) {
    uint32_t t[CLLS_N];
    unpack_bits(t, CLLS_N, 20, r);
    for (int i = 0; i < CLLS_N; i++)
        a->coeffs[i] = CLLS_GAMMA1 - (int32_t)t[i];
}

/* ---------------------------------------------------------------------
 * t1 (== w1 for the user public key, and the KGC's own t1): standard
 * non-negative representatives, D=14 -> 9-bit coefficients (poly_power2round
 * leaves r1 in [0, (Q-1)>>D], max 511 for CLLS's Q -- fits 9 bits).
 * ------------------------------------------------------------------- */
static void polyt1_pack_(uint8_t *r, const poly *a) {
    uint32_t t[CLLS_N];
    for (int i = 0; i < CLLS_N; i++)
        t[i] = (uint32_t)a->coeffs[i];
    pack_bits(r, t, CLLS_N, 9);
}

static void polyt1_unpack_(poly *a, const uint8_t *r) {
    uint32_t t[CLLS_N];
    unpack_bits(t, CLLS_N, 9, r);
    for (int i = 0; i < CLLS_N; i++)
        a->coeffs[i] = (int32_t)t[i];
}

void clls_pack_userpk(uint8_t out[CLLS_USERPK_BYTES], const poly w1[CLLS_K]) {
    for (int i = 0; i < CLLS_K; i++)
        polyt1_pack_(out + (size_t)i * CLLS_POLYT1_PACKEDBYTES, &w1[i]);
}

void clls_unpack_userpk(poly w1[CLLS_K], const uint8_t in[CLLS_USERPK_BYTES]) {
    for (int i = 0; i < CLLS_K; i++)
        polyt1_unpack_(&w1[i], in + (size_t)i * CLLS_POLYT1_PACKEDBYTES);
}

void clls_pack_kgcpk(uint8_t out[CLLS_KGCPK_BYTES], const uint8_t rho[SEEDBYTES],
                      const poly t1[CLLS_K]) {
    memcpy(out, rho, SEEDBYTES);
    clls_pack_userpk(out + SEEDBYTES, t1);
}

void clls_unpack_kgcpk(uint8_t rho[SEEDBYTES], poly t1[CLLS_K],
                        const uint8_t in[CLLS_KGCPK_BYTES]) {
    memcpy(rho, in, SEEDBYTES);
    clls_unpack_userpk(t1, in + SEEDBYTES);
}

/* ---------------------------------------------------------------------
 * c2: the transmitted B_TAU challenge polynomial itself (not a hash
 * seed -- see clls_pack.h). 32-byte position bitmap (which of the 256
 * coefficients are nonzero) + 8-byte sign bitmap (one bit per set
 * position, ascending index, 60 used + 4 pad bits).
 * ------------------------------------------------------------------- */
static void pack_c2(uint8_t out[CLLS_C2_PACKEDBYTES], const poly *c2) {
    memset(out, 0, CLLS_C2_PACKEDBYTES);
    int signbit = 0;
    for (int j = 0; j < CLLS_N; j++) {
        int32_t v = c2->coeffs[j];
        if (v != 0) {
            out[j >> 3] |= (uint8_t)(1u << (j & 7));
            if (v < 0)
                out[32 + (signbit >> 3)] |= (uint8_t)(1u << (signbit & 7));
            signbit++;
        }
    }
}

/* Returns 0 on success, 1 if the bitmap doesn't have exactly CLLS_TAU
 * set bits (the only structural invariant of a well-formed c2 that's
 * cheap to check here; the full B_TAU-shape + value check happens
 * implicitly when clls_verify recomputes and compares the challenge). */
static int unpack_c2(poly *c2, const uint8_t in[CLLS_C2_PACKEDBYTES]) {
    poly_zero(c2);
    int signbit = 0;
    int count = 0;
    for (int j = 0; j < CLLS_N; j++) {
        if (in[j >> 3] & (uint8_t)(1u << (j & 7))) {
            if (count >= CLLS_TAU) return 1; /* more set bits than TAU allows */
            int neg = (in[32 + (signbit >> 3)] >> (signbit & 7)) & 1;
            c2->coeffs[j] = neg ? -1 : 1;
            signbit++;
            count++;
        }
    }
    return count == CLLS_TAU ? 0 : 1;
}

/* ---------------------------------------------------------------------
 * hint h2: Dilithium's pack_sig/unpack_sig hint section, ported
 * verbatim (third_party/dilithium/ref/packing.c pack_sig/unpack_sig).
 * ------------------------------------------------------------------- */
static void pack_hint(uint8_t out[CLLS_HINT_PACKEDBYTES], const poly h2[CLLS_K]) {
    memset(out, 0, CLLS_HINT_PACKEDBYTES);
    int k = 0;
    for (int i = 0; i < CLLS_K; i++) {
        for (int j = 0; j < CLLS_N; j++)
            if (h2[i].coeffs[j] != 0)
                out[k++] = (uint8_t)j;
        out[CLLS_OMEGA + i] = (uint8_t)k;
    }
}

/* Returns 0 on success, 1 if malformed (out-of-order / out-of-range
 * boundary bytes) -- same contract as Dilithium's unpack_sig. */
static int unpack_hint(poly h2[CLLS_K], const uint8_t in[CLLS_HINT_PACKEDBYTES]) {
    int k = 0;
    for (int i = 0; i < CLLS_K; i++) {
        poly_zero(&h2[i]);
        if (in[CLLS_OMEGA + i] < k || in[CLLS_OMEGA + i] > CLLS_OMEGA)
            return 1;
        for (int j = k; j < in[CLLS_OMEGA + i]; j++) {
            if (j > k && in[j] <= in[j - 1]) return 1; /* strong-unforgeability ordering */
            h2[i].coeffs[in[j]] = 1;
        }
        k = in[CLLS_OMEGA + i];
    }
    return 0;
}

size_t clls_pack_sig(uint8_t out[CLLS_SIGBYTES], const clls_signature *sig) {
    uint8_t *p = out;
    pack_c2(p, &sig->c2);
    p += CLLS_C2_PACKEDBYTES;
    for (int i = 0; i < CLLS_L; i++) {
        polyz_pack_(p, &sig->z.vec[i]);
        p += CLLS_POLYZ_PACKEDBYTES;
    }
    pack_hint(p, sig->h2);
    return CLLS_SIGBYTES;
}

int clls_unpack_sig(clls_signature *sig, const uint8_t in[CLLS_SIGBYTES]) {
    const uint8_t *p = in;
    if (unpack_c2(&sig->c2, p)) return 1;
    p += CLLS_C2_PACKEDBYTES;
    for (int i = 0; i < CLLS_L; i++) {
        polyz_unpack_(&sig->z.vec[i], p);
        p += CLLS_POLYZ_PACKEDBYTES;
    }
    if (unpack_hint(sig->h2, p)) return 1;
    return 0;
}
