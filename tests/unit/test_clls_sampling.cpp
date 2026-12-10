// Property tests for the SHAKE256-driven rejection samplers in
// src/clls/polyvec.c. Primary target: poly_uniform_gamma1 (ExpandMask),
// rewritten in the M2.4 follow-up to Dilithium's bit-packed 20-bit
// candidate layout -- the output distribution must be unchanged (uniform
// over [-(gamma1-1), gamma1-1]). sample_eta / sample_in_ball get light
// coverage here too since they had none. Deterministic (fixed seeds).
//
// SPDX-License-Identifier: Apache-2.0

#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <random>
#include <gtest/gtest.h>

extern "C" {
#include "poly.h"
#include "polyvec.h"
}

namespace {

// Fill a 32-byte seed from a PRNG (test inputs, not crypto).
void MakeSeed(uint8_t seed[SEEDBYTES], std::mt19937_64 &rng) {
    for (int i = 0; i < SEEDBYTES; i++) seed[i] = static_cast<uint8_t>(rng());
}

std::mt19937_64 Rng(uint64_t salt) {
    return std::mt19937_64(0x5A3D0000ULL + salt + CLLS_INSTANCE);
}

} // namespace

// --- ExpandMask / poly_uniform_gamma1 (the M2.4 fix) --------------------

TEST(ClllsSampling, ExpandMaskCoefficientsInRange) {
    auto rng = Rng(1);
    const int32_t lo = -(CLLS_GAMMA1 - 1);
    const int32_t hi = CLLS_GAMMA1 - 1;
    for (int trial = 0; trial < 300; trial++) {
        uint8_t seed[SEEDBYTES];
        MakeSeed(seed, rng);
        polyvecl y;
        expand_mask(&y, seed, SEEDBYTES);
        for (int i = 0; i < CLLS_L; i++)
            for (int j = 0; j < CLLS_N; j++) {
                int32_t c = y.vec[i].coeffs[j];
                ASSERT_GE(c, lo) << "trial " << trial << " poly " << i
                                 << " coeff " << j;
                ASSERT_LE(c, hi) << "trial " << trial << " poly " << i
                                 << " coeff " << j;
            }
    }
}

TEST(ClllsSampling, ExpandMaskUsesFullRange) {
    auto rng = Rng(2);
    int32_t seen_min = CLLS_GAMMA1, seen_max = -CLLS_GAMMA1;
    for (int trial = 0; trial < 400; trial++) {
        uint8_t seed[SEEDBYTES];
        MakeSeed(seed, rng);
        polyvecl y;
        expand_mask(&y, seed, SEEDBYTES);
        for (int i = 0; i < CLLS_L; i++)
            for (int j = 0; j < CLLS_N; j++) {
                int32_t c = y.vec[i].coeffs[j];
                if (c < seen_min) seen_min = c;
                if (c > seen_max) seen_max = c;
            }
    }
    // With >= 200k samples uniform over a ~2^20-wide range the extremes
    // should land within ~0.2% of the true bounds. A bit-packing bug that
    // dropped a bit would shrink the observed range by ~2x.
    const int32_t slack = CLLS_GAMMA1 / 512;
    EXPECT_LE(seen_min, -(CLLS_GAMMA1 - 1) + slack) << "min = " << seen_min;
    EXPECT_GE(seen_max, (CLLS_GAMMA1 - 1) - slack) << "max = " << seen_max;
}

TEST(ClllsSampling, ExpandMaskApproximatelyUniform) {
    auto rng = Rng(3);
    constexpr int kBuckets = 32;
    std::array<uint64_t, kBuckets> hist{};
    double sum = 0.0;
    uint64_t n = 0;
    const double width = 2.0 * CLLS_GAMMA1 - 1.0; // span of the symmetric range

    for (int trial = 0; trial < 300; trial++) {
        uint8_t seed[SEEDBYTES];
        MakeSeed(seed, rng);
        polyvecl y;
        expand_mask(&y, seed, SEEDBYTES);
        for (int i = 0; i < CLLS_L; i++)
            for (int j = 0; j < CLLS_N; j++) {
                int32_t c = y.vec[i].coeffs[j];
                sum += c;
                n++;
                int b = static_cast<int>((static_cast<double>(c) +
                                          (CLLS_GAMMA1 - 1)) /
                                         width * kBuckets);
                if (b < 0) b = 0;
                if (b >= kBuckets) b = kBuckets - 1;
                hist[static_cast<size_t>(b)]++;
            }
    }

    // mean of a symmetric uniform distribution is 0; std of the sample
    // mean is ~ (range/sqrt(12)) / sqrt(n).
    double mean = sum / static_cast<double>(n);
    double sigma_mean =
        (width / std::sqrt(12.0)) / std::sqrt(static_cast<double>(n));
    EXPECT_LT(std::fabs(mean), 5.0 * sigma_mean)
        << "mean=" << mean << " sigma_mean=" << sigma_mean << " n=" << n;

    double expected = static_cast<double>(n) / kBuckets;
    double chi2 = 0.0;
    for (uint64_t obs : hist) {
        double d = static_cast<double>(obs) - expected;
        chi2 += d * d / expected;
    }
    // df = 31; P(chi2 > 62) ~ 5e-4. Loose bound, no flakiness for a
    // correct sampler (which sits near 31).
    EXPECT_LT(chi2, 62.0) << "chi2=" << chi2 << " (df=31), n=" << n;
}

TEST(ClllsSampling, ExpandMaskDeterministicAndSeedSensitive) {
    auto rng = Rng(4);
    uint8_t seed[SEEDBYTES];
    MakeSeed(seed, rng);

    polyvecl a, b;
    expand_mask(&a, seed, SEEDBYTES);
    expand_mask(&b, seed, SEEDBYTES);
    EXPECT_EQ(0, std::memcmp(&a, &b, sizeof(a)))
        << "same seed must reproduce the same mask";

    seed[7] ^= 0x40;
    polyvecl c;
    expand_mask(&c, seed, SEEDBYTES);
    EXPECT_NE(0, std::memcmp(&a, &c, sizeof(a)))
        << "a one-bit seed change must change the mask";
}

TEST(ClllsSampling, ExpandMaskPolysAreNonceSeparated) {
    // The L polys in one ExpandMask output use nonce 0..L-1; they must not
    // collide.
    if (CLLS_L < 2) GTEST_SKIP() << "needs L >= 2";
    auto rng = Rng(5);
    uint8_t seed[SEEDBYTES];
    MakeSeed(seed, rng);
    polyvecl y;
    expand_mask(&y, seed, SEEDBYTES);
    for (int i = 0; i < CLLS_L; i++)
        for (int k = i + 1; k < CLLS_L; k++)
            EXPECT_NE(0, std::memcmp(&y.vec[i], &y.vec[k], sizeof(poly)))
                << "poly " << i << " and " << k << " are identical";
}

// --- light coverage for the other (previously untested) samplers --------

TEST(ClllsSampling, SampleEtaInRange) {
    auto rng = Rng(6);
    for (int trial = 0; trial < 100; trial++) {
        uint8_t seed[SEEDBYTES];
        MakeSeed(seed, rng);
        polyvecl sl;
        polyveck sk;
        sample_eta_l(&sl, seed, SEEDBYTES);
        sample_eta_k(&sk, seed, SEEDBYTES);
        for (int i = 0; i < CLLS_L; i++)
            for (int j = 0; j < CLLS_N; j++) {
                ASSERT_GE(sl.vec[i].coeffs[j], -CLLS_ETA);
                ASSERT_LE(sl.vec[i].coeffs[j], CLLS_ETA);
            }
        for (int i = 0; i < CLLS_K; i++)
            for (int j = 0; j < CLLS_N; j++) {
                ASSERT_GE(sk.vec[i].coeffs[j], -CLLS_ETA);
                ASSERT_LE(sk.vec[i].coeffs[j], CLLS_ETA);
            }
    }
}

TEST(ClllsSampling, SampleInBallHasExactlyTauSignedUnits) {
    auto rng = Rng(7);
    for (int trial = 0; trial < 100; trial++) {
        uint8_t seed[SEEDBYTES];
        MakeSeed(seed, rng);
        poly c;
        sample_in_ball(&c, seed, SEEDBYTES);
        int nonzero = 0;
        for (int j = 0; j < CLLS_N; j++) {
            int32_t v = c.coeffs[j];
            if (v == 0) continue;
            EXPECT_TRUE(v == 1 || v == -1) << "coeff " << j << " = " << v;
            nonzero++;
        }
        EXPECT_EQ(nonzero, CLLS_TAU) << "trial " << trial;
    }
}
