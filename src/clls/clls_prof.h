/*
 * clls_prof.h -- Optimization-1 profiling checkpoint (docs/M1-plan.md, M2.4).
 *
 * The brief's caveat: before sinking effort into NEON NTT, measure whether
 * Keccak/SHAKE (sampling + hashing) has already overtaken the NTT as the
 * dominant cost in Sign/Verify -- if so, NEON Keccak (Optimization 2)
 * should be prioritised over further NTT work.
 *
 * This is a hierarchical, exclusive-time profiler: nested regions do not
 * double-count (entering a child pauses the parent's clock). It is fully
 * compiled out unless -DCLLS_PROFILE is set -- the production scheme
 * objects (src/clls/CMakeLists.txt) never define it; only the dedicated
 * clls_profbench_i{N} targets do. When disabled, CLLS_PROF_BEGIN/END
 * expand to nothing.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef CLLS_PROF_H
#define CLLS_PROF_H

#include <stdint.h>

/* Categories. SHAKE_* are pure Keccak-permutation-bound work; NTT_* are
 * the transform + pointwise multiply; DECOMPOSE is Power2Round/Decompose/
 * MakeHint/UseHint (the "rounding" arithmetic). Anything not wrapped falls
 * outside these buckets and shows up as the unattributed remainder.
 * (Passed around as plain int -- these functions cross translation-unit
 * boundaries and C enum/int conversions are noisy under -Wconversion.) */
enum clls_prof_cat {
    CLLS_PROF_SHAKE_UNIFORM = 0, /* poly_uniform_q  (ExpandA)            */
    CLLS_PROF_SHAKE_GAMMA1,       /* poly_uniform_gamma1 (ExpandMask)     */
    CLLS_PROF_SHAKE_ETA,          /* poly_uniform_eta (s1/s2/x_a)         */
    CLLS_PROF_SHAKE_BALL,         /* sample_in_ball (B_TAU challenge)     */
    CLLS_PROF_SHAKE_HASH,         /* mu / H1 / H2 absorb+squeeze          */
    CLLS_PROF_NTT_FWD,            /* clls_ntt (forward)                   */
    CLLS_PROF_NTT_INV,            /* clls_invntt_tomont (inverse)         */
    CLLS_PROF_NTT_POINTWISE,      /* NTT-domain pointwise multiply        */
    CLLS_PROF_DECOMPOSE,          /* poly_decompose and its wrappers      */
    CLLS_PROF_NCAT
};

#ifdef CLLS_PROFILE

void clls_prof_begin(int cat);
void clls_prof_end(int cat);
void clls_prof_reset(void);

/* Exclusive nanoseconds accumulated in `cat` since the last reset. */
uint64_t clls_prof_ns(int cat);
/* Number of clls_prof_begin(cat) calls since the last reset. */
uint64_t clls_prof_calls(int cat);

/* Human label for a category index (for table printing). */
const char *clls_prof_name(int cat);

#define CLLS_PROF_BEGIN(cat) clls_prof_begin(cat)
#define CLLS_PROF_END(cat)   clls_prof_end(cat)

#else /* !CLLS_PROFILE -- zero cost */

#define CLLS_PROF_BEGIN(cat) ((void)0)
#define CLLS_PROF_END(cat)   ((void)0)

#endif /* CLLS_PROFILE */

#endif /* CLLS_PROF_H */
