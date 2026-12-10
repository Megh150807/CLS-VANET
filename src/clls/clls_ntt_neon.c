/*
 * clls_ntt_neon.c -- see clls_ntt_neon.h. Namespaced C wrappers around the
 * lifted Cortex-A72 NEON kernels (src/clls/neon/clls_neon_*.S) plus the
 * schoolbook-contract poly_mul_ntt_neon.
 *
 * Only compiled when CLLS_ENABLE_NEON is defined (AArch64-only -- see
 * src/clls/CMakeLists.txt). On every other build this translation unit is
 * empty.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifdef CLLS_ENABLE_NEON

#include "clls_ntt_neon.h"

/* Q, Qprime, RmodQ*, FINAL_SCALE* -- lifted read-only, parameter-independent
 * (Q=8380417, omega=1753). */
#include "neon/clls_neon_ntt_params.h"

const int32_t clls_neon_constants[16] __attribute__((aligned(16))) = {
    Q, Qprime, RmodQ, RmodQ_hi,
    FINAL_SCALE, FINAL_SCALE_hi,
    FINAL_SCALE_F, FINAL_SCALE_F_hi
};

void clls_ntt_neon(int32_t a[CLLS_N]) {
    DILITHIUM_AARCH64__asm_ntt_SIMD_top(a, clls_neon_ct_table, clls_neon_constants);
    DILITHIUM_AARCH64__asm_ntt_SIMD_bot(a, clls_neon_ct_table, clls_neon_constants);
}

void clls_invntt_tomont_neon(int32_t a[CLLS_N]) {
    DILITHIUM_AARCH64__asm_intt_SIMD_bot(a, clls_neon_gs_table, clls_neon_constants);
    DILITHIUM_AARCH64__asm_intt_SIMD_top(a, clls_neon_gs_table, clls_neon_constants);
}

void clls_poly_pointwise_montgomery_neon(int32_t c[CLLS_N], const int32_t a[CLLS_N],
                                         const int32_t b[CLLS_N]) {
    DILITHIUM_AARCH64__asm_poly_pointwise_montgomery(c, a, b, clls_neon_constants);
}

/* Same pipeline as the portable poly_mul_ntt, but the NEON pointwise
 * kernel already does the Montgomery reduction, so invntt_tomont's folded
 * 2^32 factor cancels it -- no separate montgomery_reduce descale pass.
 * Final reduce32 centers into (-Q/2, Q/2] to match poly_mul_schoolbook. */
void poly_mul_ntt_neon(poly *c, const poly *a, const poly *b) {
    poly ta = *a, tb = *b;

    clls_ntt_neon(ta.coeffs);
    clls_ntt_neon(tb.coeffs);
    clls_poly_pointwise_montgomery_neon(c->coeffs, ta.coeffs, tb.coeffs);
    clls_invntt_tomont_neon(c->coeffs);

    for (int i = 0; i < CLLS_N; i++)
        c->coeffs[i] = reduce32(c->coeffs[i]);
}

#else

typedef int clls_ntt_neon_translation_unit_not_empty;

#endif /* CLLS_ENABLE_NEON */
