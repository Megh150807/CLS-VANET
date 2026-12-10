// M2.2 correctness gate (docs/M1-plan.md): poly_mul_ntt must be
// coefficient-for-coefficient identical to poly_mul_schoolbook before
// -DCLLS_POLYMUL=ntt becomes the build default. Also checks the forward/
// inverse NTT round-trip in isolation. Deterministic (fixed RNG seed).
//
// SPDX-License-Identifier: Apache-2.0

#include <cstdint>
#include <random>
#include <gtest/gtest.h>

extern "C" {
#include "poly.h"
#include "clls_ntt.h"
#ifdef CLLS_ENABLE_NEON
#include "clls_ntt_neon.h"
#endif
}

namespace {

// Uniform coefficient in the centered range (-Q/2, Q/2], matching what
// reduce32() produces everywhere else in src/clls.
int32_t RandCoeff(std::mt19937_64 &rng) {
    return static_cast<int32_t>(rng() % CLLS_Q) - (CLLS_Q - 1) / 2;
}

void RandPoly(poly *p, std::mt19937_64 &rng) {
    for (int i = 0; i < CLLS_N; i++) p->coeffs[i] = RandCoeff(rng);
}

// A sparse ternary poly with exactly `nonzero` +-1 coefficients -- the
// shape of the B_TAU challenge c1/c2 that the scheme multiplies by
// secrets in Extract/Sign/Verify.
void RandSparseTernary(poly *p, int nonzero, std::mt19937_64 &rng) {
    for (int i = 0; i < CLLS_N; i++) p->coeffs[i] = 0;
    int placed = 0;
    while (placed < nonzero) {
        int idx = static_cast<int>(rng() % CLLS_N);
        if (p->coeffs[idx] != 0) continue;
        p->coeffs[idx] = (rng() & 1) ? 1 : -1;
        ++placed;
    }
}

// coeffs in [-eta, eta], the s1/s2/x_a secret shape.
void RandEta(poly *p, int eta, std::mt19937_64 &rng) {
    for (int i = 0; i < CLLS_N; i++)
        p->coeffs[i] = static_cast<int32_t>(rng() % (2u * eta + 1)) - eta;
}

::testing::AssertionResult PolyEq(const poly &got, const poly &want) {
    for (int i = 0; i < CLLS_N; i++) {
        if (got.coeffs[i] != want.coeffs[i]) {
            return ::testing::AssertionFailure()
                   << "coeff[" << i << "]: ntt=" << got.coeffs[i]
                   << " schoolbook=" << want.coeffs[i];
        }
    }
    return ::testing::AssertionSuccess();
}

} // namespace

TEST(ClllsNtt, ForwardInverseRoundTrip) {
    std::mt19937_64 rng(0xC11500 + CLLS_INSTANCE);
    for (int trial = 0; trial < 200; trial++) {
        poly x;
        RandPoly(&x, rng);

        poly y = x;
        clls_ntt(y.coeffs);
        clls_invntt_tomont(y.coeffs);
        for (int i = 0; i < CLLS_N; i++) {
            int32_t got = reduce32(clls_montgomery_reduce((int64_t)y.coeffs[i]));
            int32_t want = reduce32((int64_t)x.coeffs[i]);
            ASSERT_EQ(got, want) << "round-trip mismatch at coeff " << i
                                 << " (trial " << trial << ")";
        }
    }
}

TEST(ClllsNtt, MultiplicationMatchesSchoolbookRandom) {
    std::mt19937_64 rng(0xD1F1 + CLLS_INSTANCE);
    for (int trial = 0; trial < 2000; trial++) {
        poly a, b, c_ntt, c_sb;
        RandPoly(&a, rng);
        RandPoly(&b, rng);
        poly_mul_schoolbook(&c_sb, &a, &b);
        poly_mul_ntt(&c_ntt, &a, &b);
        ASSERT_TRUE(PolyEq(c_ntt, c_sb)) << "random trial " << trial;
    }
}

TEST(ClllsNtt, MultiplicationMatchesSchoolbookSchemeShapes) {
    std::mt19937_64 rng(0x5CE3 + CLLS_INSTANCE);
    for (int trial = 0; trial < 1000; trial++) {
        poly chal, sec, c_ntt, c_sb;
        RandSparseTernary(&chal, CLLS_TAU, rng); // B_TAU challenge
        RandEta(&sec, CLLS_ETA, rng);            // eta-bounded secret
        poly_mul_schoolbook(&c_sb, &chal, &sec);
        poly_mul_ntt(&c_ntt, &chal, &sec);
        ASSERT_TRUE(PolyEq(c_ntt, c_sb)) << "challenge*secret trial " << trial;

        // and the A[i][j] (full [0,Q)) * mask/secret shape
        poly aij, m;
        for (int i = 0; i < CLLS_N; i++)
            aij.coeffs[i] = reduce32((int64_t)(rng() % CLLS_Q));
        RandPoly(&m, rng);
        poly_mul_schoolbook(&c_sb, &aij, &m);
        poly_mul_ntt(&c_ntt, &aij, &m);
        ASSERT_TRUE(PolyEq(c_ntt, c_sb)) << "A*vec trial " << trial;
    }
}

TEST(ClllsNtt, HandlesZeroAndConstantOperands) {
    std::mt19937_64 rng(0x2E20 + CLLS_INSTANCE);
    poly a, zero, one, c_ntt, c_sb;
    RandPoly(&a, rng);
    for (int i = 0; i < CLLS_N; i++) { zero.coeffs[i] = 0; one.coeffs[i] = 0; }
    one.coeffs[0] = 1;

    poly_mul_schoolbook(&c_sb, &a, &zero);
    poly_mul_ntt(&c_ntt, &a, &zero);
    EXPECT_TRUE(PolyEq(c_ntt, c_sb));

    poly_mul_schoolbook(&c_sb, &a, &one);
    poly_mul_ntt(&c_ntt, &a, &one);
    EXPECT_TRUE(PolyEq(c_ntt, c_sb)); // a * 1 == a (mod centering)
}

#ifdef CLLS_ENABLE_NEON
// M2.3 on-device gate: the lifted Cortex-A72 NEON kernels must produce
// coefficient-identical results to both the schoolbook reference and the
// portable-C NTT. Runs only on an AArch64 build with -DCLLS_ENABLE_NEON
// (the arm64-neon / arm64-neon-native presets).

TEST(ClllsNttNeon, ForwardInverseRoundTrip) {
    std::mt19937_64 rng(0x9EA000 + CLLS_INSTANCE);
    for (int trial = 0; trial < 200; trial++) {
        poly x;
        RandPoly(&x, rng);
        poly y = x;
        clls_ntt_neon(y.coeffs);
        clls_invntt_tomont_neon(y.coeffs);
        // clls_invntt_tomont_neon leaves the result in the Montgomery domain
        // (scaled by 2^32 mod q), identical to the portable clls_invntt_tomont
        // contract above -- so descale with one montgomery_reduce before
        // comparing. (poly_mul_ntt_neon doesn't need this pass because its
        // pointwise_montgomery step already absorbs the factor.)
        for (int i = 0; i < CLLS_N; i++) {
            int32_t got = reduce32(clls_montgomery_reduce((int64_t)y.coeffs[i]));
            int32_t want = reduce32((int64_t)x.coeffs[i]);
            ASSERT_EQ(got, want) << "neon round-trip mismatch at " << i
                                 << " (trial " << trial << ")";
        }
    }
}

TEST(ClllsNttNeon, MultiplicationMatchesSchoolbook) {
    std::mt19937_64 rng(0x9EA001 + CLLS_INSTANCE);
    for (int trial = 0; trial < 2000; trial++) {
        poly a, b, c_sb, c_neon;
        RandPoly(&a, rng);
        RandPoly(&b, rng);
        poly_mul_schoolbook(&c_sb, &a, &b);
        poly_mul_ntt_neon(&c_neon, &a, &b);
        ASSERT_TRUE(PolyEq(c_neon, c_sb)) << "random trial " << trial;
    }
}

TEST(ClllsNttNeon, MultiplicationMatchesSchemeShapes) {
    std::mt19937_64 rng(0x9EA002 + CLLS_INSTANCE);
    for (int trial = 0; trial < 1000; trial++) {
        poly chal, sec, c_sb, c_neon;
        RandSparseTernary(&chal, CLLS_TAU, rng);
        RandEta(&sec, CLLS_ETA, rng);
        poly_mul_schoolbook(&c_sb, &chal, &sec);
        poly_mul_ntt_neon(&c_neon, &chal, &sec);
        ASSERT_TRUE(PolyEq(c_neon, c_sb)) << "challenge*secret trial " << trial;

        poly aij, m;
        for (int i = 0; i < CLLS_N; i++)
            aij.coeffs[i] = reduce32((int64_t)(rng() % CLLS_Q));
        RandPoly(&m, rng);
        poly_mul_schoolbook(&c_sb, &aij, &m);
        poly_mul_ntt_neon(&c_neon, &aij, &m);
        ASSERT_TRUE(PolyEq(c_neon, c_sb)) << "A*vec trial " << trial;
    }
}
#endif // CLLS_ENABLE_NEON
