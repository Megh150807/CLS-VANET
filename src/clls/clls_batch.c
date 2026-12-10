/*
 * clls_batch.c -- see clls_batch.h. Optimization 5 (docs/M1-plan.md, M3).
 *
 * The only shared work in Verify is the matrix product A * z (Az in
 * clls_verify). Naively, verifying n signatures forward-transforms every
 * A[i][j] n times (K*L*n forward NTTs) and every z_j column L times per
 * row (K*L*n more). Batched:
 *
 *   - forward-NTT each A[i][j]  ->  K*L transforms, ONCE for the whole batch
 *   - forward-NTT each z_j[l]   ->  L transforms per signature
 *   - each output Az_j[i]       ->  1 inverse transform
 *
 * i.e. the per-signature transform count drops from ~3*K*L to L + K, and
 * the matrix transform is amortised across the batch. Everything after
 * Az (mu, c2*w1, UseHint, H2 recompute, the norm/hint-count checks) is
 * inherently per-signature and is done exactly as in clls_verify -- via
 * the shared clls_hash_mu / clls_hash_H2 (clls_hash.h) so there is no
 * possibility of the challenge recomputation drifting from the scalar
 * path.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "clls_batch.h"
#include "clls_hash.h"
#include "clls_ntt.h"
#include "clls_prof.h"

/* Per-signature verification tail, given the already-computed Az = A*z.
 * Mirrors clls_verify() from the point after polymat_mul_l(). */
static int verify_tail(const clls_signature *sig, const clls_kgc_state *kgc,
                       const poly w1[CLLS_K], const uint8_t *id, size_t idlen,
                       const uint8_t *msg, size_t msglen,
                       const polyveck *Az) {
    uint8_t mu[CRHBYTES];
    clls_hash_mu(mu, kgc->rho, msg, msglen);

    poly inner[CLLS_K];
    for (int i = 0; i < CLLS_K; i++) {
        poly scaled;
        poly_mul(&scaled, &sig->c2, &w1[i]);
        for (int j = 0; j < CLLS_N; j++)
            scaled.coeffs[j] = reduce32((int64_t)scaled.coeffs[j] << CLLS_D);
        for (int j = 0; j < CLLS_N; j++)
            inner[i].coeffs[j] = Az->vec[i].coeffs[j] - scaled.coeffs[j];
    }

    poly Y1p[CLLS_K];
    for (int i = 0; i < CLLS_K; i++)
        poly_use_hint(&Y1p[i], &sig->h2[i], &inner[i], 2 * CLLS_GAMMA2);

    poly c2check;
    clls_hash_H2(&c2check, &kgc->t1, id, idlen, mu, Y1p);

    int32_t z_norm = polyvecl_norm_inf(&sig->z);
    int hint_count = 0;
    for (int i = 0; i < CLLS_K; i++)
        hint_count += poly_hint_popcount(&sig->h2[i]);

    int challenge_match = 1;
    for (int j = 0; j < CLLS_N; j++)
        if (c2check.coeffs[j] != sig->c2.coeffs[j]) { challenge_match = 0; break; }

    return (z_norm < CLLS_GAMMA1 - CLLS_BETA && challenge_match &&
            hint_count <= CLLS_OMEGA) ? 1 : 0;
}

int clls_verify_batch(const clls_signature *sigs,
                      const clls_kgc_state *kgc,
                      const poly *const *w1s,
                      const uint8_t *const *ids, const size_t *idlens,
                      const uint8_t *const *msgs, const size_t *msglens,
                      size_t n, uint8_t *results) {
    if (n == 0) return 0;

    /* ---- shared once for the whole batch: forward-NTT every A[i][j] ---- */
    poly Ahat[CLLS_K][CLLS_L];
    for (int i = 0; i < CLLS_K; i++)
        for (int l = 0; l < CLLS_L; l++) {
            Ahat[i][l] = kgc->A.mat[i][l];
            clls_ntt(Ahat[i][l].coeffs);
        }

    int accepted = 0;
    for (size_t s = 0; s < n; s++) {
        /* forward-NTT this signature's z once; reused across all K rows */
        poly zhat[CLLS_L];
        for (int l = 0; l < CLLS_L; l++) {
            zhat[l] = sigs[s].z.vec[l];
            clls_ntt(zhat[l].coeffs);
        }

        /* Az[i] = invntt( sum_l Ahat[i][l] (.) zhat[l] ), Montgomery-descaled.
         * Same arithmetic contract as poly_mul_ntt: plain products via
         * reduce32, accumulate, one inverse transform, one descale pass.
         * invntt and montgomery_reduce are both linear mod Q, so summing
         * the L pointwise products before the single inverse transform is
         * identical to summing L separate poly_mul_ntt results (which is
         * what polymat_mul_l does in the scalar path). */
        polyveck Az;
        for (int i = 0; i < CLLS_K; i++) {
            int32_t acc[CLLS_N];
            for (int c = 0; c < CLLS_N; c++) acc[c] = 0;
            CLLS_PROF_BEGIN(CLLS_PROF_NTT_POINTWISE);
            for (int l = 0; l < CLLS_L; l++)
                for (int c = 0; c < CLLS_N; c++)
                    acc[c] = reduce32(acc[c] +
                             reduce32((int64_t)Ahat[i][l].coeffs[c] *
                                      zhat[l].coeffs[c]));
            CLLS_PROF_END(CLLS_PROF_NTT_POINTWISE);
            clls_invntt_tomont(acc);
            for (int c = 0; c < CLLS_N; c++)
                Az.vec[i].coeffs[c] =
                    reduce32(clls_montgomery_reduce((int64_t)acc[c]));
        }

        results[s] = (uint8_t)verify_tail(&sigs[s], kgc, w1s[s],
                                          ids[s], idlens[s],
                                          msgs[s], msglens[s], &Az);
        accepted += results[s];
    }

    return accepted;
}
