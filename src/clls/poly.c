/*
 * poly.c -- see poly.h for design notes (schoolbook mult is the
 * deliberate, documented baseline; NTT is clls_ntt.c, wired in via
 * -DCLLS_POLYMUL=ntt once the differential test passes -- docs/M1-plan.md).
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "poly.h"
#include "clls_prof.h"

int32_t reduce32(int64_t a) {
    int64_t r = a % CLLS_Q;
    if (r < 0) r += CLLS_Q;
    if (r > CLLS_Q / 2) r -= CLLS_Q;
    return (int32_t)r;
}

/* standard representative in [0, q) */
static int32_t mod_plus(int64_t a) {
    int64_t r = a % CLLS_Q;
    if (r < 0) r += CLLS_Q;
    return (int32_t)r;
}

/* centered representative of (a mod alpha) in (-alpha/2, alpha/2] */
static int32_t mod_pm(int64_t a, int32_t alpha) {
    int64_t r = a % alpha;
    if (r < 0) r += alpha;
    if (r > alpha / 2) r -= alpha;
    return (int32_t)r;
}

void poly_zero(poly *p) {
    for (int i = 0; i < CLLS_N; i++) p->coeffs[i] = 0;
}

void poly_add(poly *c, const poly *a, const poly *b) {
    for (int i = 0; i < CLLS_N; i++)
        c->coeffs[i] = a->coeffs[i] + b->coeffs[i];
}

void poly_sub(poly *c, const poly *a, const poly *b) {
    for (int i = 0; i < CLLS_N; i++)
        c->coeffs[i] = a->coeffs[i] - b->coeffs[i];
}

void poly_reduce(poly *p) {
    for (int i = 0; i < CLLS_N; i++)
        p->coeffs[i] = reduce32(p->coeffs[i]);
}

void poly_mul_schoolbook(poly *c, const poly *a, const poly *b) {
    int64_t acc[2 * CLLS_N];
    for (int i = 0; i < 2 * CLLS_N; i++) acc[i] = 0;

    for (int i = 0; i < CLLS_N; i++) {
        if (a->coeffs[i] == 0) continue;
        for (int j = 0; j < CLLS_N; j++)
            acc[i + j] += (int64_t)a->coeffs[i] * (int64_t)b->coeffs[j];
    }
    /* reduce mod (X^n + 1): X^n == -1 */
    for (int i = 0; i < CLLS_N; i++) {
        int64_t v = acc[i] - acc[i + CLLS_N];
        c->coeffs[i] = reduce32(v);
    }
}

void poly_mul(poly *c, const poly *a, const poly *b) {
#ifdef CLLS_POLYMUL_NTT
    poly_mul_ntt(c, a, b);
#else
    poly_mul_schoolbook(c, a, b);
#endif
}

int32_t poly_norm_inf(const poly *p) {
    int32_t m = 0;
    for (int i = 0; i < CLLS_N; i++) {
        int32_t v = p->coeffs[i];
        if (v < 0) v = -v;
        if (v > m) m = v;
    }
    return m;
}

void poly_power2round(poly *r1, poly *r0, const poly *r) {
    CLLS_PROF_BEGIN(CLLS_PROF_DECOMPOSE);
    for (int i = 0; i < CLLS_N; i++) {
        int32_t rr = mod_plus(r->coeffs[i]);
        int32_t two_d = 1 << CLLS_D;
        int32_t rem = rr % two_d;
        if (rem > two_d / 2) rem -= two_d;
        int32_t hi = (rr - rem) >> CLLS_D;
        r0->coeffs[i] = rem;
        r1->coeffs[i] = hi;
    }
    CLLS_PROF_END(CLLS_PROF_DECOMPOSE);
}

void poly_decompose(poly *r1, poly *r0, const poly *r, int32_t alpha) {
    CLLS_PROF_BEGIN(CLLS_PROF_DECOMPOSE);
    for (int i = 0; i < CLLS_N; i++) {
        int32_t rr = mod_plus(r->coeffs[i]);
        int32_t r0v = mod_pm(rr, alpha);
        int32_t r1v;
        if (rr - r0v == CLLS_Q - 1) {
            r1v = 0;
            r0v = r0v - 1;
        } else {
            r1v = (rr - r0v) / alpha;
        }
        r0->coeffs[i] = r0v;
        r1->coeffs[i] = r1v;
    }
    CLLS_PROF_END(CLLS_PROF_DECOMPOSE);
}

void poly_highbits(poly *r1, const poly *r, int32_t alpha) {
    poly tmp0;
    poly_decompose(r1, &tmp0, r, alpha);
}

void poly_lowbits(poly *r0, const poly *r, int32_t alpha) {
    poly tmp1;
    poly_decompose(&tmp1, r0, r, alpha);
}

void poly_make_hint(poly *h, const poly *z, const poly *r, int32_t alpha) {
    poly r1, rz, v1;
    poly_highbits(&r1, r, alpha);
    poly_add(&rz, r, z);
    poly_reduce(&rz);
    poly_highbits(&v1, &rz, alpha);
    for (int i = 0; i < CLLS_N; i++)
        h->coeffs[i] = (r1.coeffs[i] != v1.coeffs[i]) ? 1 : 0;
}

void poly_use_hint(poly *r1, const poly *h, const poly *r, int32_t alpha) {
    int32_t m = (CLLS_Q - 1) / alpha;
    poly d1, d0;
    poly_decompose(&d1, &d0, r, alpha);
    for (int i = 0; i < CLLS_N; i++) {
        if (h->coeffs[i] == 1) {
            if (d0.coeffs[i] > 0)
                r1->coeffs[i] = ((d1.coeffs[i] + 1) % m + m) % m;
            else
                r1->coeffs[i] = ((d1.coeffs[i] - 1) % m + m) % m;
        } else {
            r1->coeffs[i] = d1.coeffs[i];
        }
    }
}

int poly_hint_popcount(const poly *h) {
    int c = 0;
    for (int i = 0; i < CLLS_N; i++)
        if (h->coeffs[i] != 0) c++;
    return c;
}
