/*
 * CLLS parameter set — VERBATIM from Xu, Yu, Yue, Liu, "CLLS: Efficient
 * certificateless lattice-based signature in VANETs", Computer Networks 255
 * (2024) 110858, section 6.1 and Table 3.
 *
 * This header is *force-included* (gcc -include) ahead of the vendored
 * pq-crystals/dilithium reference sources. It defines the include guards
 * PARAMS_H and CONFIG_H first, so third_party/dilithium/ref/{params,config}.h
 * become no-ops and the vendored tree is never modified. It then supplies
 * every macro those two headers would have defined, but with CLLS's values.
 *
 * Do NOT include this file directly — include i1.h / i2.h / i3.h, which set
 * CLLS_INSTANCE and then pull this in.
 *
 * Divergences from FIPS 204 / stock Dilithium (see docs/M0-progress.md,
 * docs/CUSTOMIZE.md):
 *   - D      = 14        (FIPS 204: 13)
 *   - GAMMA1 = 2^19      [CUSTOMIZE A1 — resolved] the paper writes "(Q-1)/16 =
 *                        523776" but also claims to "strictly adhere to
 *                        Dilithium's parameter settings"; every real Dilithium
 *                        set uses a power of two, so we use the Dilithium3/5
 *                        value 2^19. -DCLLS_GAMMA1_VERBATIM restores 523776 for
 *                        an A/B build. GAMMA2 stays (Q-1)/32 (the Dilithium3/5
 *                        pairing); the paper's "gamma2 = gamma1/2" relation is
 *                        not kept — real Dilithium3/5 is not 2:1 either.
 *   - TAU    = 60        for every instance
 *   - ETA in {7,6,5}, OMEGA in {64,80,96}, (K,L) = (3,2)/(4,3)/(5,4)
 *   - BETA = TAU*ETA = {420,360,300}  [CUSTOMIZE A2 — resolved] the paper's
 *     Table 3 prints {375,325,275} (< TAU*ETA, no derivation); we use the
 *     standard Dilithium relation. -DCLLS_BETA_VERBATIM restores the printed
 *     values for A/B.
 */
#ifndef PARAMS_H
#define PARAMS_H

/* Neutralize the vendored config.h too (params.h would have included it). */
#ifndef CONFIG_H
#define CONFIG_H
#endif

#ifndef CLLS_INSTANCE
#error "include src/core/clls_params/i{1,2,3}.h, not clls_core_params.h directly"
#endif

/* -------------------------------------------------------------------------
 * Symbol namespace (was third_party/dilithium/ref/config.h)
 * Each instance gets a distinct prefix so the three cores link together.
 * ---------------------------------------------------------------------- */
#if CLLS_INSTANCE == 1
#  define CRYPTO_ALGNAME          "CLLS-Instance1"
#  define DILITHIUM_NAMESPACETOP  clls_i1
#  define DILITHIUM_NAMESPACE(s)  clls_i1_##s
#elif CLLS_INSTANCE == 2
#  define CRYPTO_ALGNAME          "CLLS-Instance2"
#  define DILITHIUM_NAMESPACETOP  clls_i2
#  define DILITHIUM_NAMESPACE(s)  clls_i2_##s
#elif CLLS_INSTANCE == 3
#  define CRYPTO_ALGNAME          "CLLS-Instance3"
#  define DILITHIUM_NAMESPACETOP  clls_i3
#  define DILITHIUM_NAMESPACE(s)  clls_i3_##s
#else
#  error "CLLS_INSTANCE must be 1, 2 or 3"
#endif

/* CLLS.Sign is implemented in src/clls (M3), not the vendored sign.c, so the
 * DILITHIUM_RANDOMIZED_SIGNING knob is intentionally not set here.
 * [CUSTOMIZE] deterministic vs hedged signing is a src/clls decision. */

/* -------------------------------------------------------------------------
 * Common constants (was ref/params.h) — CLLS paper section 6.1
 * ---------------------------------------------------------------------- */
#define SEEDBYTES      32
#define CRHBYTES       64
#define TRBYTES        64
#define RNDBYTES       32
#define N             256
#define Q         8380417      /* 2^23 - 2^13 + 1 */
#define D              14      /* CLLS: 14  (FIPS 204: 13) */
#define ROOT_OF_UNITY 1753

#define TAU            60      /* B_60 challenge, all instances */

#ifdef CLLS_GAMMA1_VERBATIM
#  define GAMMA1  523776       /* (Q-1)/16 — paper literal, A/B mode only */
#else
#  define GAMMA1  (1 << 19)    /* 524288 — standard Dilithium3/5 gamma1 [A1] */
#endif
#define GAMMA2     261888      /* (Q-1)/32 — standard Dilithium3/5 gamma2 */

/* -------------------------------------------------------------------------
 * Per-instance constants — CLLS paper Table 3
 * ---------------------------------------------------------------------- */
/* [CUSTOMIZE A2 — resolved 2026-09-01] BETA = TAU*ETA, the standard Dilithium
 * relation (BETA is the worst-case infinity norm of c*s, c a B_TAU challenge,
 * s bounded by ETA). The paper's Table 3 prints smaller values (375/325/275 <
 * TAU*ETA = 420/360/300) with no derivation; -DCLLS_BETA_VERBATIM restores them
 * for an A/B build. User: "keep anything that is STANDARD ... follows dilithium". */
#if CLLS_INSTANCE == 1
#  define K   3
#  define L   2
#  define ETA 7
#  define OMEGA 64
#  ifdef CLLS_BETA_VERBATIM
#    define BETA 375
#  else
#    define BETA (TAU * ETA)   /* 420 */
#  endif
#elif CLLS_INSTANCE == 2
#  define K   4
#  define L   3
#  define ETA 6
#  define OMEGA 80
#  ifdef CLLS_BETA_VERBATIM
#    define BETA 325
#  else
#    define BETA (TAU * ETA)   /* 360 */
#  endif
#elif CLLS_INSTANCE == 3
#  define K   5
#  define L   4
#  define ETA 5
#  define OMEGA 96
#  ifdef CLLS_BETA_VERBATIM
#    define BETA 275
#  else
#    define BETA (TAU * ETA)   /* 300 */
#  endif
#endif

/* -------------------------------------------------------------------------
 * CLLS-specific encodings
 * ---------------------------------------------------------------------- */
/* The challenge polynomial c2 is transmitted directly (not a Fiat-Shamir
 * seed as in Dilithium): 256 position bits + 60 sign bits + 4 pad = 40 bytes.
 * Packed by clls_challenge_pack/unpack in src/clls (M3). Here it only sizes
 * the seed argument of the vendored poly_challenge (which reads seed[0..31]). */
#define CTILDEBYTES 40

/* -------------------------------------------------------------------------
 * Derived packed sizes (bytes per polynomial), CLLS d=14
 * ---------------------------------------------------------------------- */
#define POLYT1_PACKEDBYTES  288   /* (23-D)=9 bit coeffs  -> 256*9/8  */
#define POLYT0_PACKEDBYTES  448   /*     D  =14 bit coeffs -> 256*14/8 */
#define POLYETA_PACKEDBYTES 128   /* 4 bit coeffs (eta<=7) -> 256*4/8  */
#define POLYZ_PACKEDBYTES   640   /* 20 bit coeffs (g1<2^20) -> 256*20/8 */
#define POLYW1_PACKEDBYTES  128   /* 4 bit coeffs (g2=(Q-1)/32) -> 256*4/8 */
#define POLYVECH_PACKEDBYTES (OMEGA + K)

/* poly.c defines POLY_UNIFORM_ETA_NBLOCKS only inside #if ETA==2 / #elif ETA==4.
 * CLLS eta in {5,6,7} matches neither, so poly.c would fail to compile. We
 * predefine it (STREAM256_BLOCKBYTES is expanded lazily at the use site, after
 * symmetric.h is included). Value = the ETA==4 form; it only sizes a buffer.
 * The functions poly_uniform_eta / polyeta_pack / polyeta_unpack are still
 * non-functional for CLLS params and are replaced in src/clls (M1). */
#ifndef POLY_UNIFORM_ETA_NBLOCKS
#define POLY_UNIFORM_ETA_NBLOCKS ((227 + STREAM256_BLOCKBYTES - 1)/STREAM256_BLOCKBYTES)
#endif

/* -------------------------------------------------------------------------
 * Sizing macros required only so vendored ref/packing.c compiles.
 * These are the Dilithium key/sig layouts with CLLS packed sizes; they are
 * NOT the CLLS key sizes (KGC key vs user key etc.). The CLLS layer computes
 * its own — see docs/algorithm-transcription.md and CLLS paper Table 2/3.
 * ---------------------------------------------------------------------- */
#define CRYPTO_PUBLICKEYBYTES (SEEDBYTES + K*POLYT1_PACKEDBYTES)
#define CRYPTO_SECRETKEYBYTES (2*SEEDBYTES + TRBYTES \
                               + L*POLYETA_PACKEDBYTES \
                               + K*POLYETA_PACKEDBYTES \
                               + K*POLYT0_PACKEDBYTES)
#define CRYPTO_BYTES (CTILDEBYTES + L*POLYZ_PACKEDBYTES + POLYVECH_PACKEDBYTES)

#endif /* PARAMS_H */
