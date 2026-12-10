// Asserts src/clls/clls_params.h matches the CLLS paper (Table 3) ground
// truth -- the SAME ground truth tools/param_check/param_check.c checks
// src/core/clls_params against. Both being correct relative to the paper
// is how we know src/clls and src/core agree (docs/M1-plan.md M1.1); the
// two headers cannot be #included in one translation unit directly
// (colliding macro names: N, Q, D, TAU, K, L, ETA, SEEDBYTES, ...).
//
// SPDX-License-Identifier: Apache-2.0

#include <gtest/gtest.h>

extern "C" {
#include "clls_params.h"
}

TEST(ClllsParams, CommonConstants) {
    EXPECT_EQ(CLLS_N, 256);
    EXPECT_EQ(CLLS_Q, 8380417);
    EXPECT_EQ(CLLS_D, 14);
    EXPECT_EQ(CLLS_TAU, 60);
    EXPECT_EQ(CLLS_GAMMA2, 261888);
#ifdef CLLS_GAMMA1_VERBATIM
    EXPECT_EQ(CLLS_GAMMA1, 523776);
#else
    EXPECT_EQ(CLLS_GAMMA1, 524288); // 2^19 [A1]
#endif
    EXPECT_EQ(SEEDBYTES, 32);
}

TEST(ClllsParams, PerInstanceTable3) {
#if CLLS_INSTANCE == 1
    EXPECT_EQ(CLLS_K, 3);
    EXPECT_EQ(CLLS_L, 2);
    EXPECT_EQ(CLLS_ETA, 7);
    EXPECT_EQ(CLLS_OMEGA, 64);
#  ifdef CLLS_BETA_VERBATIM
    EXPECT_EQ(CLLS_BETA, 375);
#  else
    EXPECT_EQ(CLLS_BETA, 420); // TAU*ETA [A2]
#  endif
#elif CLLS_INSTANCE == 2
    EXPECT_EQ(CLLS_K, 4);
    EXPECT_EQ(CLLS_L, 3);
    EXPECT_EQ(CLLS_ETA, 6);
    EXPECT_EQ(CLLS_OMEGA, 80);
#  ifdef CLLS_BETA_VERBATIM
    EXPECT_EQ(CLLS_BETA, 325);
#  else
    EXPECT_EQ(CLLS_BETA, 360); // TAU*ETA [A2]
#  endif
#elif CLLS_INSTANCE == 3
    EXPECT_EQ(CLLS_K, 5);
    EXPECT_EQ(CLLS_L, 4);
    EXPECT_EQ(CLLS_ETA, 5);
    EXPECT_EQ(CLLS_OMEGA, 96);
#  ifdef CLLS_BETA_VERBATIM
    EXPECT_EQ(CLLS_BETA, 275);
#  else
    EXPECT_EQ(CLLS_BETA, 300); // TAU*ETA [A2]
#  endif
#endif
}

TEST(ClllsParams, BetaMarginBelowGamma) {
    // BETA must leave room in both rejection-sampling checks
    // (||z||_inf < gamma1-beta, ||r0||_inf < gamma2-beta), or every
    // Sign/Extract call would reject forever.
    EXPECT_LT(CLLS_BETA, CLLS_GAMMA1);
    EXPECT_LT(CLLS_BETA, CLLS_GAMMA2);
}
