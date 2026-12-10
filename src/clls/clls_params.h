/*
 * clls_params.h -- CLLS parameter set (paper Section 6.1 / Table 3), for
 * the src/clls implementation of the scheme itself (Path A: own
 * primitives, adapted from clls-vanet.zip -- see docs/M1-plan.md).
 *
 * Select an instance with -DCLLS_INSTANCE={1,2,3} (src/clls/CMakeLists.txt
 * builds all three as separate object libraries). These are the SAME
 * lattice parameters as src/core/clls_params/clls_core_params.h -- checked
 * for drift by tests/unit/test_clls_params.cpp -- but src/clls does not
 * include or link against src/core; it is an independent implementation
 * of the same paper, per the project's Path A decision (docs/M0-progress.md
 * "Session 3").
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef CLLS_PARAMS_H
#define CLLS_PARAMS_H

#include <stddef.h>
#include <stdint.h>

#ifndef CLLS_INSTANCE
#error "define -DCLLS_INSTANCE={1,2,3}; see src/clls/CMakeLists.txt"
#endif

#define CLLS_N 256
#define CLLS_Q 8380417   /* 2^23 - 2^13 + 1 */

#define CLLS_D   14      /* CLLS: 14 (FIPS 204 stock Dilithium: 13) */
#define CLLS_TAU 60      /* B_60 challenge, all instances */

/* [CUSTOMIZE A1 -- resolved 2026-09-01] the paper writes
 * gamma1 = (q-1)/16 = 523776 but also claims to "strictly adhere to
 * Dilithium's parameter settings" -- every real Dilithium set uses a
 * power of two. Default: 2^19 (the Dilithium3/5 value). User: "keep power
 * of two, standard". -DCLLS_GAMMA1_VERBATIM restores the paper's literal
 * for an A/B build. */
#ifdef CLLS_GAMMA1_VERBATIM
#  define CLLS_GAMMA1 523776
#else
#  define CLLS_GAMMA1 (1 << 19)   /* 524288 */
#endif
#define CLLS_GAMMA2 261888        /* (q-1)/32, the Dilithium3/5 pairing */

/* CLLS paper Table 3, per instance */
#if CLLS_INSTANCE == 1
#  define CLLS_K 3
#  define CLLS_L 2
#  define CLLS_ETA 7
#  define CLLS_OMEGA 64
#elif CLLS_INSTANCE == 2
#  define CLLS_K 4
#  define CLLS_L 3
#  define CLLS_ETA 6
#  define CLLS_OMEGA 80
#elif CLLS_INSTANCE == 3
#  define CLLS_K 5
#  define CLLS_L 4
#  define CLLS_ETA 5
#  define CLLS_OMEGA 96
#else
#  error "CLLS_INSTANCE must be 1, 2 or 3"
#endif

/* [CUSTOMIZE A2 -- resolved 2026-09-01] BETA = TAU*ETA, the standard
 * Dilithium relation (beta is the worst-case ||c*s||_inf for a B_TAU
 * challenge c and an ETA-bounded secret s). The paper's Table 3 prints
 * smaller values (375/325/275 < TAU*ETA) with no derivation. User: "keep
 * anything that is STANDARD... follows dilithium". -DCLLS_BETA_VERBATIM
 * restores the paper's literal for an A/B build. */
#ifdef CLLS_BETA_VERBATIM
#  if CLLS_INSTANCE == 1
#    define CLLS_BETA 375
#  elif CLLS_INSTANCE == 2
#    define CLLS_BETA 325
#  elif CLLS_INSTANCE == 3
#    define CLLS_BETA 275
#  endif
#else
#  define CLLS_BETA (CLLS_TAU * CLLS_ETA)
#endif

/* Byte lengths for seeds / hashes, per the paper's algorithm spec */
#define SEEDBYTES   32   /* {0,1}^256 */
#define CRHBYTES    48   /* {0,1}^384 */
#define CTILDEBYTES 32   /* c-tilde seed used to derive challenge poly */

typedef int32_t poly_coeff_t;

#endif /* CLLS_PARAMS_H */
