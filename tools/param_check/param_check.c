/*
 * param_check — assert the compiled CLLS parameter macros match the paper
 * (Xu et al., Computer Networks 255 (2024) 110858, section 6.1 + Table 3).
 *
 * Built once per instance (param_check_i1/i2/i3) with the corresponding
 * -include src/core/clls_params/i<N>.h. Prints a report and returns non-zero
 * on any mismatch, so `ctest` / CI fail loudly if the transcription drifts.
 */
#include <stdint.h>
#include <stdio.h>

#ifndef CLLS_INSTANCE
#error "build with -DCLLS_INSTANCE=<1|2|3> and -include i<N>.h"
#endif

/* ---- compile-time checks (transcription must match, or the build breaks) ---- */
#if N != 256 || Q != 8380417 || D != 14 || TAU != 60 || GAMMA2 != 261888
#error "CLLS common constants do not match paper section 6.1"
#endif
/* [CUSTOMIZE A1] default GAMMA1 = 2^19 (Dilithium3/5); -DCLLS_GAMMA1_VERBATIM
 * restores the paper's literal (Q-1)/16 for an A/B build. */
#if defined(CLLS_GAMMA1_VERBATIM)
#  if GAMMA1 != 523776
#    error "CLLS_GAMMA1_VERBATIM build must have GAMMA1 = (Q-1)/16 = 523776"
#  endif
#elif GAMMA1 != (1 << 19)
#  error "default build must have GAMMA1 = 2^19; see docs/CUSTOMIZE.md A1"
#endif
#if POLYT1_PACKEDBYTES != 288 || POLYT0_PACKEDBYTES != 448 \
 || POLYETA_PACKEDBYTES != 128 || POLYZ_PACKEDBYTES != 640 \
 || POLYW1_PACKEDBYTES != 128
#error "CLLS derived packed sizes are wrong for d=14"
#endif

/* [CUSTOMIZE A2] EXP_BETA tracks the compiled BETA: TAU*ETA by default,
 * the paper's Table 3 value under -DCLLS_BETA_VERBATIM. */
#ifdef CLLS_BETA_VERBATIM
#  define EXP_BETA_I1 375
#  define EXP_BETA_I2 325
#  define EXP_BETA_I3 275
#else
#  define EXP_BETA_I1 (60 * 7)
#  define EXP_BETA_I2 (60 * 6)
#  define EXP_BETA_I3 (60 * 5)
#endif

#if CLLS_INSTANCE == 1
#  define EXP_K 3
#  define EXP_L 2
#  define EXP_ETA 7
#  define EXP_BETA EXP_BETA_I1
#  define EXP_OMEGA 64
#  define EXP_KGCPK 896
#  define EXP_USERPK 864
#  define EXP_SIG 1387
#  define EXP_KGCSK 2048
#elif CLLS_INSTANCE == 2
#  define EXP_K 4
#  define EXP_L 3
#  define EXP_ETA 6
#  define EXP_BETA EXP_BETA_I2
#  define EXP_OMEGA 80
#  define EXP_KGCPK 1184
#  define EXP_USERPK 1152
#  define EXP_SIG 2044
/* paper Table 3 prints 2624; its own text formula gives 2752 (treated as typo) */
#  define EXP_KGCSK 2752
#elif CLLS_INSTANCE == 3
#  define EXP_K 5
#  define EXP_L 4
#  define EXP_ETA 5
#  define EXP_BETA EXP_BETA_I3
#  define EXP_OMEGA 96
#  define EXP_KGCPK 1472
#  define EXP_USERPK 1440
#  define EXP_SIG 2701
#  define EXP_KGCSK 3456
#else
#error "CLLS_INSTANCE must be 1, 2 or 3"
#endif

static int check_eq(const char *name, long got, long want, int *fails) {
  const int ok = (got == want);
  printf("  %-28s %8ld   %s\n", name, got, ok ? "ok" : "MISMATCH");
  if (!ok) {
    printf("  %-28s %8ld   <- expected\n", "", want);
    ++*fails;
  }
  return ok;
}

int main(void) {
  int fails = 0;

  printf("CLLS Instance %d - compiled parameters vs paper\n", CLLS_INSTANCE);
  printf("common: N=%d Q=%d D=%d TAU=%d GAMMA1=%ld GAMMA2=%ld\n",
         N, Q, D, TAU, (long)GAMMA1, (long)GAMMA2);
  printf("note: BETA(%d) vs TAU*ETA(%d) - %s [A2]\n", BETA, TAU * ETA,
#ifdef CLLS_BETA_VERBATIM
         "paper Table 3 value (BETA < TAU*ETA, no derivation)");
#else
         "standard Dilithium relation BETA = TAU*ETA");
#endif
  printf("checks:\n");

  check_eq("K", K, EXP_K, &fails);
  check_eq("L", L, EXP_L, &fails);
  check_eq("ETA", ETA, EXP_ETA, &fails);
  check_eq("BETA", BETA, EXP_BETA, &fails);
  check_eq("OMEGA", OMEGA, EXP_OMEGA, &fails);

  /* CLLS Table 2/3 byte sizes, from the paper's own text formulas. */
  check_eq("KGC pk  (32 + 288k)", 32L + 288L * K, EXP_KGCPK, &fails);
  check_eq("user pk (288k)",      288L * K,        EXP_USERPK, &fails);
  check_eq("sig (640l + w + k + 40)", 640L * L + OMEGA + K + 40, EXP_SIG, &fails);
  check_eq("KGC sk  (64 + 576k + 128l)", 64L + 576L * K + 128L * L, EXP_KGCSK,
           &fails);

  printf("%s (%d mismatch%s)\n", fails ? "FAIL" : "PASS", fails,
         fails == 1 ? "" : "es");
  return fails ? 1 : 0;
}
