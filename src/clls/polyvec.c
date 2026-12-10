/*
 * polyvec.c -- see polyvec.h.
 *
 * NOTE on ExpandMask sampling: poly_uniform_gamma1 uses Dilithium's
 * bit-packed 20-bit candidate layout (2 coeffs per 5 bytes), reject rate
 * ~1/2^20. This replaced an earlier 24-bit-candidate sampler whose
 * ~15/16 reject rate the M2.4 profiler flagged as ~64% of Sign's cost
 * (docs/M2-report.md M2.4). The output distribution is identical
 * (uniform over [-(GAMMA1-1), GAMMA1-1]); only the SHAKE256 stream
 * consumption changed.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>
#include "polyvec.h"
#include "fips202.h"
#include "clls_prof.h"

void polyvecl_zero(polyvecl *v) {
    for (int i = 0; i < CLLS_L; i++) poly_zero(&v->vec[i]);
}
void polyveck_zero(polyveck *v) {
    for (int i = 0; i < CLLS_K; i++) poly_zero(&v->vec[i]);
}

void polyvecl_add(polyvecl *c, const polyvecl *a, const polyvecl *b) {
    for (int i = 0; i < CLLS_L; i++) poly_add(&c->vec[i], &a->vec[i], &b->vec[i]);
}
void polyveck_add(polyveck *c, const polyveck *a, const polyveck *b) {
    for (int i = 0; i < CLLS_K; i++) poly_add(&c->vec[i], &a->vec[i], &b->vec[i]);
}
void polyveck_sub(polyveck *c, const polyveck *a, const polyveck *b) {
    for (int i = 0; i < CLLS_K; i++) poly_sub(&c->vec[i], &a->vec[i], &b->vec[i]);
}

int32_t polyvecl_norm_inf(const polyvecl *v) {
    int32_t m = 0;
    for (int i = 0; i < CLLS_L; i++) {
        int32_t n = poly_norm_inf(&v->vec[i]);
        if (n > m) m = n;
    }
    return m;
}
int32_t polyveck_norm_inf(const polyveck *v) {
    int32_t m = 0;
    for (int i = 0; i < CLLS_K; i++) {
        int32_t n = poly_norm_inf(&v->vec[i]);
        if (n > m) m = n;
    }
    return m;
}

void polymat_mul_l(polyveck *w, const polymat *A, const polyvecl *s) {
    for (int i = 0; i < CLLS_K; i++) {
        poly acc, term;
        poly_zero(&acc);
        for (int j = 0; j < CLLS_L; j++) {
            poly_mul(&term, &A->mat[i][j], &s->vec[j]);
            poly_add(&acc, &acc, &term);
        }
        poly_reduce(&acc);
        w->vec[i] = acc;
    }
}

/* ---- rejection samplers, all driven by a SHAKE256 stream ---- */

static void poly_uniform_q(poly *p, const uint8_t seed[SEEDBYTES],
                            uint16_t nonce) {
    CLLS_PROF_BEGIN(CLLS_PROF_SHAKE_UNIFORM);
    keccak_state st;
    uint8_t in[SEEDBYTES + 2];
    memcpy(in, seed, SEEDBYTES);
    in[SEEDBYTES] = (uint8_t)(nonce & 0xFF);
    in[SEEDBYTES + 1] = (uint8_t)(nonce >> 8);

    shake256_init(&st);
    shake256_absorb(&st, in, sizeof(in));
    shake256_finalize(&st);

    int ctr = 0;
    uint8_t buf[3];
    while (ctr < CLLS_N) {
        shake256_squeeze(buf, 3, &st);
        uint32_t t = (uint32_t)buf[0] | ((uint32_t)buf[1] << 8) |
                     ((uint32_t)buf[2] << 16);
        t &= 0x7FFFFFu; /* 23 bits */
        if (t < (uint32_t)CLLS_Q) {
            p->coeffs[ctr++] = (int32_t)t;
        }
    }
    CLLS_PROF_END(CLLS_PROF_SHAKE_UNIFORM);
}

void expand_A(polymat *A, const uint8_t rho[SEEDBYTES]) {
    for (int i = 0; i < CLLS_K; i++)
        for (int j = 0; j < CLLS_L; j++)
            poly_uniform_q(&A->mat[i][j], rho, (uint16_t)((i << 8) | j));
}

/* 20-bit candidates, packed 2 per 5 bytes in the same little-endian
 * nibble layout as Dilithium's polyz_unpack (GAMMA1 == 2^19 case). A
 * candidate t in [0, 2*(GAMMA1-1)] maps to coefficient GAMMA1-1-t, giving
 * the symmetric output range [-(GAMMA1-1), GAMMA1-1] -- the exact same
 * uniform distribution the earlier 24-bit-candidate sampler produced,
 * only the SHAKE256 stream is consumed differently. The reject rate is
 * now (2^20 - (2*GAMMA1-1)) / 2^20: exactly 1/2^20 for the 2^19 default,
 * ~1e-3 for the -DCLLS_GAMMA1_VERBATIM value -- versus the ~15/16 the old
 * code threw away (M2.4 finding, docs/M2-report.md). */
#if (2 * CLLS_GAMMA1 - 1) > 0xFFFFF
#error "poly_uniform_gamma1: CLLS_GAMMA1 too large for 20-bit candidate sampling"
#endif
#define CLLS_GAMMA1_SQUEEZE (5 * ((CLLS_N + 1) / 2)) /* 2 coeffs per 5 bytes */

static void poly_uniform_gamma1(poly *p, const uint8_t *seed, size_t seedlen,
                                 uint16_t nonce) {
    CLLS_PROF_BEGIN(CLLS_PROF_SHAKE_GAMMA1);
    keccak_state st;
    shake256_init(&st);
    shake256_absorb(&st, seed, seedlen);
    uint8_t nb[2] = { (uint8_t)(nonce & 0xFF), (uint8_t)(nonce >> 8) };
    shake256_absorb(&st, nb, 2);
    shake256_finalize(&st);

    const int32_t tmax = 2 * (CLLS_GAMMA1 - 1); /* inclusive upper bound for t */
    int ctr = 0;
    while (ctr < CLLS_N) {
        uint8_t buf[CLLS_GAMMA1_SQUEEZE];
        shake256_squeeze(buf, sizeof(buf), &st);
        for (size_t i = 0; i + 5 <= sizeof(buf) && ctr < CLLS_N; i += 5) {
            uint32_t t0 = ((uint32_t)buf[i] |
                           ((uint32_t)buf[i + 1] << 8) |
                           ((uint32_t)buf[i + 2] << 16)) & 0xFFFFFu;
            uint32_t t1 = (((uint32_t)buf[i + 2] >> 4) |
                           ((uint32_t)buf[i + 3] << 4) |
                           ((uint32_t)buf[i + 4] << 12)) & 0xFFFFFu;
            if ((int32_t)t0 <= tmax && ctr < CLLS_N)
                p->coeffs[ctr++] = CLLS_GAMMA1 - 1 - (int32_t)t0;
            if ((int32_t)t1 <= tmax && ctr < CLLS_N)
                p->coeffs[ctr++] = CLLS_GAMMA1 - 1 - (int32_t)t1;
        }
    }
    CLLS_PROF_END(CLLS_PROF_SHAKE_GAMMA1);
}

void expand_mask(polyvecl *y, const uint8_t *seed, size_t seedlen) {
    for (int i = 0; i < CLLS_L; i++)
        poly_uniform_gamma1(&y->vec[i], seed, seedlen, (uint16_t)i);
}

static void poly_uniform_eta(poly *p, const uint8_t *seed, size_t seedlen,
                              uint16_t nonce) {
    CLLS_PROF_BEGIN(CLLS_PROF_SHAKE_ETA);
    keccak_state st;
    shake256_init(&st);
    shake256_absorb(&st, seed, seedlen);
    uint8_t nb[2] = { (uint8_t)(nonce & 0xFF), (uint8_t)(nonce >> 8) };
    shake256_absorb(&st, nb, 2);
    shake256_finalize(&st);

    int ctr = 0;
    uint8_t buf[1];
    while (ctr < CLLS_N) {
        shake256_squeeze(buf, 1, &st);
        uint8_t lo = (uint8_t)(buf[0] & 0x0F);
        uint8_t hi = (uint8_t)(buf[0] >> 4);
        /* eta=7 -> valid candidates 0..14 (15 values), reject 15 */
        if (lo <= 2 * CLLS_ETA && ctr < CLLS_N)
            p->coeffs[ctr++] = (int32_t)CLLS_ETA - (int32_t)lo;
        if (hi <= 2 * CLLS_ETA && ctr < CLLS_N)
            p->coeffs[ctr++] = (int32_t)CLLS_ETA - (int32_t)hi;
    }
    CLLS_PROF_END(CLLS_PROF_SHAKE_ETA);
}

void sample_eta_k(polyveck *v, const uint8_t *seed, size_t seedlen) {
    for (int i = 0; i < CLLS_K; i++)
        poly_uniform_eta(&v->vec[i], seed, seedlen, (uint16_t)i);
}
void sample_eta_l(polyvecl *v, const uint8_t *seed, size_t seedlen) {
    for (int i = 0; i < CLLS_L; i++)
        poly_uniform_eta(&v->vec[i], seed, seedlen, (uint16_t)(0x100 + i));
}

void sample_in_ball(poly *c, const uint8_t *seed, size_t seedlen) {
    CLLS_PROF_BEGIN(CLLS_PROF_SHAKE_BALL);
    keccak_state st;
    shake256_init(&st);
    shake256_absorb(&st, seed, seedlen);
    shake256_finalize(&st);

    uint8_t signbytes[8];
    shake256_squeeze(signbytes, 8, &st);
    uint64_t signs = 0;
    for (int i = 0; i < 8; i++) signs |= ((uint64_t)signbytes[i]) << (8 * i);

    poly_zero(c);
    int start = CLLS_N - CLLS_TAU;
    for (int i = start; i < CLLS_N; i++) {
        uint8_t b;
        do {
            shake256_squeeze(&b, 1, &st);
        } while (b > (uint8_t)i);
        c->coeffs[i] = c->coeffs[b];
        c->coeffs[b] = (signs & 1) ? -1 : 1;
        signs >>= 1;
    }
    CLLS_PROF_END(CLLS_PROF_SHAKE_BALL);
}

void poly_encode(uint8_t *out, const poly *p) {
    for (int i = 0; i < CLLS_N; i++) {
        int32_t v = p->coeffs[i];
        out[4*i+0] = (uint8_t)(v & 0xFF);
        out[4*i+1] = (uint8_t)((v >> 8) & 0xFF);
        out[4*i+2] = (uint8_t)((v >> 16) & 0xFF);
        out[4*i+3] = (uint8_t)((v >> 24) & 0xFF);
    }
}
void polyveck_encode(uint8_t *out, const polyveck *v) {
    for (int i = 0; i < CLLS_K; i++)
        poly_encode(out + i * CLLS_N * 4, &v->vec[i]);
}
void polyvecl_encode(uint8_t *out, const polyvecl *v) {
    for (int i = 0; i < CLLS_L; i++)
        poly_encode(out + i * CLLS_N * 4, &v->vec[i]);
}
