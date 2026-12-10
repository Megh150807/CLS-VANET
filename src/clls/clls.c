/*
 * clls.c -- implementation of CLLS's 7 algorithms, following the paper's
 * pseudocode (Algorithms 1-7, Section 6.1) as closely as possible.
 *
 * A few parameters aren't fully pinned down in the excerpt of the paper
 * this was implemented from (e.g. the exact bit-width `b` used in
 * Algorithm 4's Power2Round_q(d_a, b) split). Where that happens we've
 * made an explicit, documented, conservative choice and flagged it --
 * see CLLS_B below. This does not affect the scheme's correctness or its
 * SUF-CMA security argument (which only depends on the MSIS/MLWE
 * hardness assumptions and the rejection-sampling bounds
 * gamma1/gamma2/beta/omega, all of which ARE fully specified in the
 * paper and used exactly as given, with the A1/A2 resolutions in
 * clls_params.h).
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>
#include "clls.h"
#include "clls_hash.h"
#include "clls_prof.h"
#include "fips202.h"
#include "randombytes.h"

/* See file header note: b for Power2Round_q(d_a, b) in Algorithm 4 is
 * not explicitly given in the excerpt available to us. We mirror the
 * closely related V-PISL construction's b = ceil(log2(eta)) = 3 for
 * eta=7. This is a documented assumption, not a silent guess. */
#define CLLS_B 3

#define MAX_REJECTIONS 1000  /* safety cap; should never be hit in practice */

/* ---------------------------------------------------------------------
 * Algorithm 1: Setup
 * ------------------------------------------------------------------- */
void clls_setup(clls_kgc_state *kgc) {
    randombytes(kgc->rho, SEEDBYTES);
    randombytes(kgc->K, SEEDBYTES);

    /* s1, s2 must be sampled from fresh secret randomness, not rho. */
    uint8_t skseed[SEEDBYTES];
    randombytes(skseed, SEEDBYTES);
    sample_eta_l(&kgc->s1, skseed, SEEDBYTES);
    uint8_t skseed2[SEEDBYTES];
    randombytes(skseed2, SEEDBYTES);
    sample_eta_k(&kgc->s2, skseed2, SEEDBYTES);

    expand_A(&kgc->A, kgc->rho);

    polyveck t;
    polymat_mul_l(&t, &kgc->A, &kgc->s1);
    polyveck_add(&t, &t, &kgc->s2);

    for (int i = 0; i < CLLS_K; i++)
        poly_power2round(&kgc->t1.vec[i], &kgc->t0_arr[i], &t.vec[i]);
}

/* ---------------------------------------------------------------------
 * mu = SHAKE256(rho || msg); H1(t1 || ID || R_A1) -> c1 in B_60;
 * H2(t1 || ID || mu || Y1) -> c2 in B_60
 * (H1/H2 built as SHAKE256(inputs) -> seed -> sample_in_ball(seed)).
 * Declared in clls_hash.h -- shared with clls_batch.c (docs/M1-plan.md M3).
 * ------------------------------------------------------------------- */
void clls_hash_mu(uint8_t mu[CRHBYTES], const uint8_t rho[SEEDBYTES],
                   const uint8_t *msg, size_t msglen) {
    CLLS_PROF_BEGIN(CLLS_PROF_SHAKE_HASH);
    keccak_state st;
    shake256_init(&st);
    shake256_absorb(&st, rho, SEEDBYTES);
    shake256_absorb(&st, msg, msglen);
    shake256_finalize(&st);
    shake256_squeeze(mu, CRHBYTES, &st);
    CLLS_PROF_END(CLLS_PROF_SHAKE_HASH);
}

void clls_hash_H1(poly *c1, const polyveck *t1, const uint8_t *id,
                   size_t idlen, const poly h_r_a1[CLLS_K]) {
    CLLS_PROF_BEGIN(CLLS_PROF_SHAKE_HASH);
    keccak_state st;
    shake256_init(&st);
    uint8_t t1buf[CLLS_K * CLLS_N * 4];
    polyveck_encode(t1buf, t1);
    shake256_absorb(&st, t1buf, sizeof(t1buf));
    shake256_absorb(&st, id, idlen);
    for (int i = 0; i < CLLS_K; i++) {
        uint8_t pb[CLLS_N * 4];
        poly_encode(pb, &h_r_a1[i]);
        shake256_absorb(&st, pb, sizeof(pb));
    }
    shake256_finalize(&st);
    uint8_t seed[CTILDEBYTES];
    shake256_squeeze(seed, CTILDEBYTES, &st);
    sample_in_ball(c1, seed, CTILDEBYTES);
    CLLS_PROF_END(CLLS_PROF_SHAKE_HASH);
}

void clls_hash_H2(poly *c2, const polyveck *t1, const uint8_t *id,
                   size_t idlen, const uint8_t mu[CRHBYTES],
                   const poly y1[CLLS_K]) {
    CLLS_PROF_BEGIN(CLLS_PROF_SHAKE_HASH);
    keccak_state st;
    shake256_init(&st);
    uint8_t t1buf[CLLS_K * CLLS_N * 4];
    polyveck_encode(t1buf, t1);
    shake256_absorb(&st, t1buf, sizeof(t1buf));
    shake256_absorb(&st, id, idlen);
    shake256_absorb(&st, mu, CRHBYTES);
    for (int i = 0; i < CLLS_K; i++) {
        uint8_t pb[CLLS_N * 4];
        poly_encode(pb, &y1[i]);
        shake256_absorb(&st, pb, sizeof(pb));
    }
    shake256_finalize(&st);
    uint8_t seed[CTILDEBYTES];
    shake256_squeeze(seed, CTILDEBYTES, &st);
    sample_in_ball(c2, seed, CTILDEBYTES);
    CLLS_PROF_END(CLLS_PROF_SHAKE_HASH);
}

/* multiply a length-CLLS_K "vector of poly" by scalar-poly c1 (used for
 * c1*s2, c1*t0 etc. where the vector has K entries) */
static void veck_scale_by_poly(poly out[CLLS_K], const poly in[CLLS_K],
                                const poly *c) {
    for (int i = 0; i < CLLS_K; i++)
        poly_mul(&out[i], c, &in[i]);
}
static void veck_add_arr(poly out[CLLS_K], const poly a[CLLS_K],
                          const poly b[CLLS_K]) {
    for (int i = 0; i < CLLS_K; i++)
        poly_add(&out[i], &a[i], &b[i]);
}
static void veck_sub_arr(poly out[CLLS_K], const poly a[CLLS_K],
                          const poly b[CLLS_K]) {
    for (int i = 0; i < CLLS_K; i++)
        poly_sub(&out[i], &a[i], &b[i]);
}
static int32_t veck_arr_norm_inf(const poly a[CLLS_K]) {
    int32_t m = 0;
    for (int i = 0; i < CLLS_K; i++) {
        int32_t n = poly_norm_inf(&a[i]);
        if (n > m) m = n;
    }
    return m;
}

/* ---------------------------------------------------------------------
 * Algorithm 2: Extract-Partial-Private-Key
 * (KGC side; this is the CL-specific "knob-lock" mechanism -- has NO
 * equivalent in vanilla Dilithium at all)
 * ------------------------------------------------------------------- */
int clls_extract_partial_private_key(clls_partial_key *out,
                                      const clls_kgc_state *kgc,
                                      const uint8_t *id, size_t idlen) {
    uint8_t rho1[SEEDBYTES];
    randombytes(rho1, SEEDBYTES);

    uint8_t seedbuf[2 * SEEDBYTES];
    memcpy(seedbuf, kgc->K, SEEDBYTES);
    memcpy(seedbuf + SEEDBYTES, rho1, SEEDBYTES);

    int attempt = 0;
    for (; attempt < MAX_REJECTIONS; attempt++) {
        polyvecl r_a;
        /* nonce-perturbed seed per attempt (mirrors Dilithium's kappa
         * counter approach for deterministic-but-fresh resampling) */
        uint8_t seed_try[2 * SEEDBYTES + 4];
        memcpy(seed_try, seedbuf, 2 * SEEDBYTES);
        seed_try[2*SEEDBYTES+0] = (uint8_t)(attempt);
        seed_try[2*SEEDBYTES+1] = (uint8_t)(attempt >> 8);
        seed_try[2*SEEDBYTES+2] = (uint8_t)(attempt >> 16);
        seed_try[2*SEEDBYTES+3] = (uint8_t)(attempt >> 24);
        expand_mask(&r_a, seed_try, sizeof(seed_try));

        polyveck R_A;
        polymat_mul_l(&R_A, &kgc->A, &r_a);

        poly R_A1[CLLS_K], R_A0[CLLS_K];
        for (int i = 0; i < CLLS_K; i++)
            poly_decompose(&R_A1[i], &R_A0[i], &R_A.vec[i], 2 * CLLS_GAMMA2);

        poly c1;
        clls_hash_H1(&c1, &kgc->t1, id, idlen, R_A1);

        /* d_a := c1*s1 + r_a */
        polyvecl c1s1;
        for (int i = 0; i < CLLS_L; i++)
            poly_mul(&c1s1.vec[i], &c1, &kgc->s1.vec[i]);
        polyvecl d_a;
        polyvecl_add(&d_a, &c1s1, &r_a);

        /* c1*s2 (K-length) */
        poly c1s2[CLLS_K];
        veck_scale_by_poly(c1s2, kgc->s2.vec, &c1);
        poly R_A_minus_c1s2[CLLS_K];
        veck_sub_arr(R_A_minus_c1s2, R_A.vec, c1s2);

        poly lowbits_tmp[CLLS_K], highbits_tmp[CLLS_K];
        for (int i = 0; i < CLLS_K; i++) {
            poly hi, lo;
            poly_decompose(&hi, &lo, &R_A_minus_c1s2[i], 2 * CLLS_GAMMA2);
            lowbits_tmp[i] = lo;
            highbits_tmp[i] = hi;
        }

        int32_t d_a_norm = polyvecl_norm_inf(&d_a);
        int32_t lowbits_norm = veck_arr_norm_inf(lowbits_tmp);

        int highbits_mismatch = 0;
        for (int i = 0; i < CLLS_K; i++) {
            for (int j = 0; j < CLLS_N; j++) {
                if (highbits_tmp[i].coeffs[j] != R_A1[i].coeffs[j]) {
                    highbits_mismatch = 1;
                    break;
                }
            }
            if (highbits_mismatch) break;
        }

        if (d_a_norm >= CLLS_GAMMA1 - CLLS_BETA ||
            lowbits_norm >= CLLS_GAMMA2 - CLLS_BETA ||
            highbits_mismatch) {
            continue; /* reject, retry with next attempt/nonce */
        }

        /* h1 := MakeHint(-c1*t0, R_A - c1*s2 + c1*t0, 2*gamma2) */
        poly c1t0[CLLS_K];
        veck_scale_by_poly(c1t0, kgc->t0_arr, &c1);

        poly neg_c1t0[CLLS_K];
        for (int i = 0; i < CLLS_K; i++) {
            poly zero; poly_zero(&zero);
            poly_sub(&neg_c1t0[i], &zero, &c1t0[i]);
        }
        poly rterm[CLLS_K];
        veck_add_arr(rterm, R_A_minus_c1s2, c1t0);

        poly h1[CLLS_K];
        for (int i = 0; i < CLLS_K; i++)
            poly_make_hint(&h1[i], &neg_c1t0[i], &rterm[i], 2 * CLLS_GAMMA2);

        int32_t c1t0_norm = veck_arr_norm_inf(c1t0);
        int hint_count = 0;
        for (int i = 0; i < CLLS_K; i++) hint_count += poly_hint_popcount(&h1[i]);

        if (c1t0_norm >= CLLS_GAMMA2 || hint_count > CLLS_OMEGA) {
            continue; /* reject, retry */
        }

        /* accepted */
        out->d_a = d_a;
        for (int i = 0; i < CLLS_K; i++) out->h1[i] = h1[i];
        out->c1 = c1;
        return attempt;
    }
    return -1; /* should not happen in practice; safety cap hit */
}

int clls_verify_partial_key(const clls_kgc_state *kgc,
                             const uint8_t *id, size_t idlen,
                             const clls_partial_key *pk) {
    /* R'_A1 := UseHint(h1, A*d_a - c1*t1*2^d, 2*gamma2) */
    polyveck Ada;
    polymat_mul_l(&Ada, &kgc->A, &pk->d_a);

    poly c1t1_2d[CLLS_K];
    for (int i = 0; i < CLLS_K; i++) {
        poly scaled;
        poly_mul(&scaled, &pk->c1, &kgc->t1.vec[i]);
        for (int j = 0; j < CLLS_N; j++)
            scaled.coeffs[j] = reduce32((int64_t)scaled.coeffs[j] << CLLS_D);
        c1t1_2d[i] = scaled;
    }

    poly inner[CLLS_K];
    veck_sub_arr(inner, Ada.vec, c1t1_2d);

    poly RA1p[CLLS_K];
    for (int i = 0; i < CLLS_K; i++)
        poly_use_hint(&RA1p[i], &pk->h1[i], &inner[i], 2 * CLLS_GAMMA2);

    poly c1check;
    clls_hash_H1(&c1check, &kgc->t1, id, idlen, RA1p);

    for (int j = 0; j < CLLS_N; j++)
        if (c1check.coeffs[j] != pk->c1.coeffs[j])
            return 0;
    return 1;
}

/* ---------------------------------------------------------------------
 * Algorithm 3: Set-Secret-Value (user, local -- never sent to KGC)
 * ------------------------------------------------------------------- */
void clls_set_secret_value(polyveck *x_a, uint8_t K1[SEEDBYTES],
                            uint8_t rho2[SEEDBYTES]) {
    randombytes(rho2, SEEDBYTES);
    randombytes(K1, SEEDBYTES);
    uint8_t seed[SEEDBYTES];
    randombytes(seed, SEEDBYTES);
    sample_eta_k(x_a, seed, SEEDBYTES);
}

/* ---------------------------------------------------------------------
 * Algorithm 4 + 5: Set-Private-Key / Set-Public-Key
 * ------------------------------------------------------------------- */
void clls_set_private_public_key(clls_user_keys *keys,
                                  const clls_kgc_state *kgc,
                                  const clls_partial_key *pkey,
                                  const polyveck *x_a,
                                  const uint8_t K1[SEEDBYTES],
                                  const uint8_t rho2[SEEDBYTES]) {
    memcpy(keys->K1, K1, SEEDBYTES);
    memcpy(keys->rho2, rho2, SEEDBYTES);
    keys->x_a = *x_a;

    /* (d_a1, d_a0) := Power2Round_q(d_a, b) -- see CLLS_B note above.
     * Only d_a0 (the low bits) is retained in the private key per the
     * paper's Algorithm 4; d_a1 (high bits) is discarded after the
     * split, matching Dilithium's own compression convention. */
    for (int i = 0; i < CLLS_L; i++) {
        int32_t two_b = 1 << CLLS_B;
        const poly *comp = &pkey->d_a.vec[i];
        poly lo;
        for (int j = 0; j < CLLS_N; j++) {
            int32_t v = comp->coeffs[j];
            int32_t rem = ((v % two_b) + two_b) % two_b;
            if (rem > two_b / 2) rem -= two_b;
            lo.coeffs[j] = rem;
        }
        keys->d_a0.vec[i] = lo;
    }

    /* w := A*d_a0 + x_a */
    polyveck w;
    polymat_mul_l(&w, &kgc->A, &keys->d_a0);
    polyveck_add(&w, &w, x_a);

    for (int i = 0; i < CLLS_K; i++)
        poly_power2round(&keys->w1[i], &keys->w0[i], &w.vec[i]);
}

/* ---------------------------------------------------------------------
 * Algorithm 6: Sign
 * (structurally near-identical to vanilla Dilithium Sign -- the
 * "core-equivalent" cost, per the project's CL-overhead isolation split)
 * ------------------------------------------------------------------- */
int clls_sign(clls_signature *sig, const clls_kgc_state *kgc,
              const clls_user_keys *keys,
              const uint8_t *id, size_t idlen,
              const uint8_t *msg, size_t msglen) {
    uint8_t mu[CRHBYTES];
    clls_hash_mu(mu, kgc->rho, msg, msglen);

    uint8_t seedbuf[2 * SEEDBYTES + CRHBYTES];
    memcpy(seedbuf, keys->K1, SEEDBYTES);
    memcpy(seedbuf + SEEDBYTES, keys->rho2, SEEDBYTES);
    memcpy(seedbuf + 2 * SEEDBYTES, mu, CRHBYTES);

    int attempt = 0;
    for (; attempt < MAX_REJECTIONS; attempt++) {
        uint8_t seed_try[2 * SEEDBYTES + CRHBYTES + 4];
        memcpy(seed_try, seedbuf, sizeof(seedbuf));
        seed_try[sizeof(seedbuf)+0] = (uint8_t)(attempt);
        seed_try[sizeof(seedbuf)+1] = (uint8_t)(attempt >> 8);
        seed_try[sizeof(seedbuf)+2] = (uint8_t)(attempt >> 16);
        seed_try[sizeof(seedbuf)+3] = (uint8_t)(attempt >> 24);

        polyvecl y;
        expand_mask(&y, seed_try, sizeof(seed_try));

        polyveck Y;
        polymat_mul_l(&Y, &kgc->A, &y);

        poly Y1[CLLS_K];
        for (int i = 0; i < CLLS_K; i++)
            poly_highbits(&Y1[i], &Y.vec[i], 2 * CLLS_GAMMA2);

        poly c2;
        clls_hash_H2(&c2, &kgc->t1, id, idlen, mu, Y1);

        /* z = c2*d_a0 + y */
        polyvecl c2da0;
        for (int i = 0; i < CLLS_L; i++)
            poly_mul(&c2da0.vec[i], &c2, &keys->d_a0.vec[i]);
        polyvecl z;
        polyvecl_add(&z, &c2da0, &y);

        /* (r1,r0) = Decompose(Y - c2*x_a, 2*gamma2) */
        poly c2xa[CLLS_K];
        veck_scale_by_poly(c2xa, keys->x_a.vec, &c2);
        poly Yminus[CLLS_K];
        veck_sub_arr(Yminus, Y.vec, c2xa);

        poly r1[CLLS_K], r0[CLLS_K];
        for (int i = 0; i < CLLS_K; i++)
            poly_decompose(&r1[i], &r0[i], &Yminus[i], 2 * CLLS_GAMMA2);

        int32_t z_norm = polyvecl_norm_inf(&z);
        int32_t r0_norm = veck_arr_norm_inf(r0);
        int r1_mismatch = 0;
        for (int i = 0; i < CLLS_K && !r1_mismatch; i++)
            for (int j = 0; j < CLLS_N; j++)
                if (r1[i].coeffs[j] != Y1[i].coeffs[j]) { r1_mismatch = 1; break; }

        if (z_norm >= CLLS_GAMMA1 - CLLS_BETA ||
            r0_norm >= CLLS_GAMMA2 - CLLS_BETA ||
            r1_mismatch) {
            continue;
        }

        /* h2 := MakeHint(-c2*w0, Y - c2*x_a + c2*w0, 2*gamma2) */
        poly c2w0[CLLS_K];
        veck_scale_by_poly(c2w0, keys->w0, &c2);
        poly neg_c2w0[CLLS_K];
        for (int i = 0; i < CLLS_K; i++) {
            poly zero; poly_zero(&zero);
            poly_sub(&neg_c2w0[i], &zero, &c2w0[i]);
        }
        poly rterm[CLLS_K];
        veck_add_arr(rterm, Yminus, c2w0);

        poly h2[CLLS_K];
        for (int i = 0; i < CLLS_K; i++)
            poly_make_hint(&h2[i], &neg_c2w0[i], &rterm[i], 2 * CLLS_GAMMA2);

        int32_t c2w0_norm = veck_arr_norm_inf(c2w0);
        int hint_count = 0;
        for (int i = 0; i < CLLS_K; i++) hint_count += poly_hint_popcount(&h2[i]);

        if (c2w0_norm >= CLLS_GAMMA2 || hint_count > CLLS_OMEGA) {
            continue;
        }

        sig->z = z;
        for (int i = 0; i < CLLS_K; i++) sig->h2[i] = h2[i];
        sig->c2 = c2;
        return attempt;
    }
    return -1;
}

/* ---------------------------------------------------------------------
 * Algorithm 7: Verify ("core-equivalent" cost, same as Sign)
 * ------------------------------------------------------------------- */
int clls_verify(const clls_signature *sig, const clls_kgc_state *kgc,
                 const poly w1[CLLS_K],
                 const uint8_t *id, size_t idlen,
                 const uint8_t *msg, size_t msglen) {
    uint8_t mu[CRHBYTES];
    clls_hash_mu(mu, kgc->rho, msg, msglen);

    polyveck Az;
    polymat_mul_l(&Az, &kgc->A, &sig->z);

    poly c2w1_2d[CLLS_K];
    for (int i = 0; i < CLLS_K; i++) {
        poly scaled;
        poly_mul(&scaled, &sig->c2, &w1[i]);
        for (int j = 0; j < CLLS_N; j++)
            scaled.coeffs[j] = reduce32((int64_t)scaled.coeffs[j] << CLLS_D);
        c2w1_2d[i] = scaled;
    }

    poly inner[CLLS_K];
    veck_sub_arr(inner, Az.vec, c2w1_2d);

    poly Y1p[CLLS_K];
    for (int i = 0; i < CLLS_K; i++)
        poly_use_hint(&Y1p[i], &sig->h2[i], &inner[i], 2 * CLLS_GAMMA2);

    poly c2check;
    clls_hash_H2(&c2check, &kgc->t1, id, idlen, mu, Y1p);

    int32_t z_norm = polyvecl_norm_inf(&sig->z);
    int hint_count = 0;
    for (int i = 0; i < CLLS_K; i++) hint_count += poly_hint_popcount(&sig->h2[i]);

    int challenge_match = 1;
    for (int j = 0; j < CLLS_N; j++)
        if (c2check.coeffs[j] != sig->c2.coeffs[j]) { challenge_match = 0; break; }

    if (z_norm < CLLS_GAMMA1 - CLLS_BETA && challenge_match &&
        hint_count <= CLLS_OMEGA)
        return 1;
    return 0;
}
