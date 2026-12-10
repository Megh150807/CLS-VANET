/*
 * clls_ntt_neon.h -- Optimization 1 on AArch64 (docs/M1-plan.md, M2.3):
 * NEON-vectorised NTT / inverse NTT / pointwise multiply.
 *
 * The kernels are hand-written Cortex-A72 assembly lifted read-only from
 * third_party/neon-ntt/dilithium3/ntt/ (the "Neon NTT" paper, Becker/
 * Hwang/Kannwischer/Yang/Yang, TCHES 2022:1 -- the exact target is a
 * Raspberry Pi 4). They depend only on Q=8380417 / N=256 / omega=1753,
 * identical across all 3 CLLS instances.
 *
 * External contract of poly_mul_ntt_neon is byte-identical to
 * poly_mul_schoolbook / the portable poly_mul_ntt -- verified on-device by
 * tests/unit/test_clls_ntt.cpp under -DCLLS_ENABLE_NEON.
 *
 * This header is only used when CLLS_ENABLE_NEON is defined (an AArch64-
 * only build option -- see src/clls/CMakeLists.txt).
 *
 * SPDX-License-Identifier: Apache-2.0 (this wrapper) / MIT (lifted kernels)
 */
#ifndef CLLS_NTT_NEON_H
#define CLLS_NTT_NEON_H

#include <stdint.h>
#include "poly.h"

/* --- raw asm kernels (clls_neon_ntt.S / clls_neon_intt.S / clls_neon_poly.S) --- */
extern void DILITHIUM_AARCH64__asm_ntt_SIMD_top(int32_t *des, const int32_t *table,
                                                const int32_t *constants);
extern void DILITHIUM_AARCH64__asm_ntt_SIMD_bot(int32_t *des, const int32_t *table,
                                                const int32_t *constants);
extern void DILITHIUM_AARCH64__asm_intt_SIMD_top(int32_t *des, const int32_t *table,
                                                 const int32_t *constants);
extern void DILITHIUM_AARCH64__asm_intt_SIMD_bot(int32_t *des, const int32_t *table,
                                                 const int32_t *constants);
extern void DILITHIUM_AARCH64__asm_poly_pointwise_montgomery(int32_t *des,
                                                             const int32_t *src1,
                                                             const int32_t *src2,
                                                             const int32_t *constants);

/* twiddle tables + Montgomery constants (clls_neon_tables.c) */
extern const int32_t clls_neon_ct_table[544];
extern const int32_t clls_neon_gs_table[544];
extern const int32_t clls_neon_constants[16];

/* --- namespaced C wrappers --- */

/* Forward NTT, in place; output in bit-reversed order (same convention as
 * the portable clls_ntt). */
void clls_ntt_neon(int32_t a[CLLS_N]);

/* Inverse NTT with the 2^32 Montgomery factor folded in; output centered
 * < Q in absolute value (same convention as portable clls_invntt_tomont). */
void clls_invntt_tomont_neon(int32_t a[CLLS_N]);

/* Coefficientwise c = montgomery_reduce(a * b), a and b in NTT domain. */
void clls_poly_pointwise_montgomery_neon(int32_t c[CLLS_N], const int32_t a[CLLS_N],
                                         const int32_t b[CLLS_N]);

/* c = a * b in R_q, centered -- drop-in for poly_mul_schoolbook. */
void poly_mul_ntt_neon(poly *c, const poly *a, const poly *b);

#endif /* CLLS_NTT_NEON_H */
