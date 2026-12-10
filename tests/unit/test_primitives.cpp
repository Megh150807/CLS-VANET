// M0 primitive tests for the CLLS core (vendored pq-crystals/dilithium
// arithmetic built with CLLS's parameter set).
//
// Scope: ONLY parameter-independent / CLLS-valid primitives — NTT, modular
// reduction, Power2Round/Decompose/MakeHint/UseHint (CLLS gamma2 == (Q-1)/32
// matches the reference's supported branch), SHAKE, and uniform sampling.
//
// Deliberately NOT tested here: polyz_pack/unpack, poly_uniform_gamma1,
// poly_uniform_eta, polyeta_pack/unpack. With CLLS params (gamma1 = (Q-1)/16
// not a power of two, eta in {5,6,7}) the vendored versions are stubbed;
// verbatim replacements land in src/clls in M1. See docs/CUSTOMIZE.md.

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <cstring>

#include "dilithium_ref.hpp"

namespace {

// --- deterministic test RNG (SplitMix64), fixed seed --------------------------
class SplitMix64 {
 public:
  explicit SplitMix64(std::uint64_t seed) : state_{seed} {}
  std::uint64_t next() {
    std::uint64_t z = (state_ += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
  }
  std::int32_t field_elem() {  // uniform in [0, q)
    return static_cast<std::int32_t>(next() % static_cast<std::uint64_t>(clls::q));
  }
 private:
  std::uint64_t state_;
};

void random_reduced_poly(poly* p, SplitMix64* rng) {
  for (int i = 0; i < clls::n; ++i) p->coeffs[i] = rng->field_elem();
}

// centered representative of x mod q, in (-q/2, q/2]
std::int64_t centered_mod_q(std::int64_t x) {
  std::int64_t r = x % clls::q;
  if (r < 0) r += clls::q;
  if (r > clls::q / 2) r -= clls::q;
  return r;
}

constexpr int kIters = 4000;

}  // namespace

// ---------------------------------------------------------------------------
// 1. Parameters are exactly CLLS paper Table 3 / section 6.1.
// ---------------------------------------------------------------------------
TEST(Params, CommonConstants) {
  EXPECT_EQ(clls::n, 256);
  EXPECT_EQ(clls::q, 8380417);
  EXPECT_EQ(clls::d, 14);            // CLLS, not FIPS 204's 13
  EXPECT_EQ(clls::tau, 60);
  EXPECT_EQ(clls::gamma2, 261888);   // (q-1)/32, Dilithium3/5 value
  if (clls::gamma1_is_pow2) {
    EXPECT_EQ(clls::gamma1, 524288);  // 2^19, standard Dilithium3/5 [A1 default]
  } else {
    EXPECT_EQ(clls::gamma1, 523776);  // (q-1)/16, paper literal (CLLS_GAMMA1_VERBATIM)
  }
}

TEST(Params, DerivedPackedSizes) {
  EXPECT_EQ(clls::polyt1_packedbytes, 288);
  EXPECT_EQ(clls::polyt0_packedbytes, 448);
  EXPECT_EQ(clls::polyeta_packedbytes, 128);
  EXPECT_EQ(clls::polyz_packedbytes, 640);
  EXPECT_EQ(clls::polyw1_packedbytes, 128);
  EXPECT_EQ(clls::ctildebytes, 40);
}

TEST(Params, PerInstanceTable3) {
  // beta [A2]: TAU*ETA (standard Dilithium) by default; paper Table 3 values
  // under -DCLLS_BETA_VERBATIM.
#ifdef CLLS_BETA_VERBATIM
  const int beta_i1 = 375, beta_i2 = 325, beta_i3 = 275;
#else
  const int beta_i1 = 420, beta_i2 = 360, beta_i3 = 300;
#endif
  (void)beta_i1; (void)beta_i2; (void)beta_i3;
#if CLLS_INSTANCE == 1
  EXPECT_EQ(clls::k, 3); EXPECT_EQ(clls::l, 2); EXPECT_EQ(clls::eta, 7);
  EXPECT_EQ(clls::beta, beta_i1); EXPECT_EQ(clls::omega, 64);
#elif CLLS_INSTANCE == 2
  EXPECT_EQ(clls::k, 4); EXPECT_EQ(clls::l, 3); EXPECT_EQ(clls::eta, 6);
  EXPECT_EQ(clls::beta, beta_i2); EXPECT_EQ(clls::omega, 80);
#elif CLLS_INSTANCE == 3
  EXPECT_EQ(clls::k, 5); EXPECT_EQ(clls::l, 4); EXPECT_EQ(clls::eta, 5);
  EXPECT_EQ(clls::beta, beta_i3); EXPECT_EQ(clls::omega, 96);
#endif
}

// CLLS paper Table 2/3 key/signature byte sizes (the paper's own text formulas).
TEST(Params, Table3KeyAndSigSizes) {
  const long kgc_pk  = 32 + 288L * clls::k;                         // rho + t1
  const long user_pk = 288L * clls::k;                              // w1
  const long sig     = 640L * clls::l + clls::omega + clls::k + 40;  // z + h2 + c2
  const long kgc_sk  = 64 + 576L * clls::k + 128L * clls::l;         // rho,K,s1,s2,t0
#if CLLS_INSTANCE == 1
  EXPECT_EQ(kgc_pk, 896);  EXPECT_EQ(user_pk, 864);
  EXPECT_EQ(sig, 1387);    EXPECT_EQ(kgc_sk, 2048);
#elif CLLS_INSTANCE == 2
  EXPECT_EQ(kgc_pk, 1184); EXPECT_EQ(user_pk, 1152);
  EXPECT_EQ(sig, 2044);
  // paper Table 3 prints 2624 for Instance-2 KGCsk; its own text formula
  // 64+576k+128l gives 2752 (treated as a paper typo; I1 and I3 match).
  EXPECT_EQ(kgc_sk, 2752);
#elif CLLS_INSTANCE == 3
  EXPECT_EQ(kgc_pk, 1472); EXPECT_EQ(user_pk, 1440);
  EXPECT_EQ(sig, 2701);    EXPECT_EQ(kgc_sk, 3456);
#endif
}

// ---------------------------------------------------------------------------
// 2. NTT round-trip (identity + magic constant from pq-crystals test_mul.c).
// ---------------------------------------------------------------------------
TEST(Ntt, ForwardInverseRoundTrip) {
  SplitMix64 rng{0xC0FFEEULL};
  for (int t = 0; t < kIters; ++t) {
    poly a{}, c{};
    random_reduced_poly(&a, &rng);
    c = a;
    poly_ntt(&c);
    for (int j = 0; j < clls::n; ++j)
      c.coeffs[j] = static_cast<std::int32_t>(
          (static_cast<std::int64_t>(c.coeffs[j]) * -114592) % clls::q);
    poly_invntt_tomont(&c);
    for (int j = 0; j < clls::n; ++j)
      ASSERT_EQ((c.coeffs[j] - a.coeffs[j]) % clls::q, 0) << "t=" << t << " j=" << j;
  }
}

// ---------------------------------------------------------------------------
// 3. NTT-based multiplication == schoolbook multiplication in Z_q[x]/(x^n+1).
// ---------------------------------------------------------------------------
namespace {
void naive_mul(poly* c, const poly* a, const poly* b) {
  std::array<std::int64_t, 2 * 256> r{};
  for (int i = 0; i < 256; ++i)
    for (int j = 0; j < 256; ++j)
      r[static_cast<std::size_t>(i + j)] =
          (r[static_cast<std::size_t>(i + j)] +
           static_cast<std::int64_t>(a->coeffs[i]) * b->coeffs[j]) % clls::q;
  for (int i = 256; i < 512; ++i)
    r[static_cast<std::size_t>(i - 256)] =
        (r[static_cast<std::size_t>(i - 256)] - r[static_cast<std::size_t>(i)]) % clls::q;
  for (int i = 0; i < 256; ++i)
    c->coeffs[i] = static_cast<std::int32_t>(r[static_cast<std::size_t>(i)]);
}
}  // namespace

TEST(Ntt, MultiplicationMatchesSchoolbook) {
  SplitMix64 rng{0x1234ABCDULL};
  for (int t = 0; t < 500; ++t) {
    poly a{}, b{}, ref{}, viantt{};
    random_reduced_poly(&a, &rng);
    random_reduced_poly(&b, &rng);
    naive_mul(&ref, &a, &b);
    poly_ntt(&a);
    poly_ntt(&b);
    poly_pointwise_montgomery(&viantt, &a, &b);
    poly_invntt_tomont(&viantt);
    for (int j = 0; j < clls::n; ++j)
      ASSERT_EQ((viantt.coeffs[j] - ref.coeffs[j]) % clls::q, 0)
          << "t=" << t << " j=" << j;
  }
}

// ---------------------------------------------------------------------------
// 4. Power2Round: a1*2^D + a0 == a (mod q), -2^{D-1} < a0 <= 2^{D-1}.
// ---------------------------------------------------------------------------
TEST(Rounding, Power2RoundIdentity) {
  SplitMix64 rng{0x5EEDULL};
  const std::int64_t half = std::int64_t{1} << (clls::d - 1);
  for (int t = 0; t < kIters; ++t) {
    const std::int32_t a = rng.field_elem();
    std::int32_t a0 = 0;
    const std::int32_t a1 = power2round(&a0, a);
    EXPECT_GT(a0, -half);
    EXPECT_LE(a0, half);
    EXPECT_EQ(centered_mod_q(static_cast<std::int64_t>(a1) * (half * 2) + a0 - a), 0);
  }
}

// ---------------------------------------------------------------------------
// 5. Decompose: a1*(2*gamma2) + a0 == a (mod q), a0 in the centered window.
// ---------------------------------------------------------------------------
TEST(Rounding, DecomposeIdentity) {
  SplitMix64 rng{0xD3C0DEULL};
  for (int t = 0; t < kIters; ++t) {
    const std::int32_t a = rng.field_elem();
    std::int32_t a0 = 0;
    const std::int32_t a1 = decompose(&a0, a);
    EXPECT_GE(a0, -clls::gamma2);
    EXPECT_LE(a0, clls::gamma2);
    EXPECT_EQ(
        centered_mod_q(static_cast<std::int64_t>(a1) * (2 * clls::gamma2) + a0 - a), 0);
  }
}

// ---------------------------------------------------------------------------
// 6. MakeHint/UseHint recover the original high bits (Dilithium rounding lemma).
//    base r, correction z with |z| <= gamma2:
//      hint = make_hint(LowBits(r) + z, HighBits(r));
//      use_hint(r + z, hint) == HighBits(r).
// ---------------------------------------------------------------------------
TEST(Rounding, MakeUseHintRecoversHighBits) {
  SplitMix64 rng{0x11B17ULL};
  for (int t = 0; t < kIters; ++t) {
    const std::int32_t r = rng.field_elem();
    const std::int32_t z = static_cast<std::int32_t>(
        rng.next() % static_cast<std::uint64_t>(2 * clls::gamma2 + 1)) -
        static_cast<std::int32_t>(clls::gamma2);

    std::int32_t r0 = 0;
    const std::int32_t r1 = decompose(&r0, r);

    const std::int32_t a0 = r0 + z;  // |a0| <= 2*gamma2 << q, no wrap
    const unsigned int hint = make_hint(a0, r1);

    const std::int32_t rz = static_cast<std::int32_t>(
        ((static_cast<std::int64_t>(r) + z) % clls::q + clls::q) % clls::q);
    const std::int32_t recovered = use_hint(rz, hint);

    ASSERT_EQ(recovered, r1) << "t=" << t << " r=" << r << " z=" << z
                             << " hint=" << hint;
  }
}

// ---------------------------------------------------------------------------
// 7. SHAKE known-answer vectors (FIPS 202, empty input).
// ---------------------------------------------------------------------------
TEST(Shake, Shake256EmptyInput) {
  static const std::uint8_t kExpect[32] = {
      0x46, 0xB9, 0xDD, 0x2B, 0x0B, 0xA8, 0x8D, 0x13,
      0x23, 0x3B, 0x3F, 0xEB, 0x74, 0x3E, 0xEB, 0x24,
      0x3F, 0xCD, 0x52, 0xEA, 0x62, 0xB8, 0x1B, 0x82,
      0xB5, 0x0C, 0x27, 0x64, 0x6E, 0xD5, 0x76, 0x2F};
  std::uint8_t out[32] = {0};
  shake256(out, sizeof(out), reinterpret_cast<const std::uint8_t*>(""), 0);
  EXPECT_EQ(std::memcmp(out, kExpect, sizeof(out)), 0);
}

TEST(Shake, Shake128EmptyInput) {
  static const std::uint8_t kExpect[32] = {
      0x7F, 0x9C, 0x2B, 0xA4, 0xE8, 0x8F, 0x82, 0x7D,
      0x61, 0x60, 0x45, 0x50, 0x76, 0x05, 0x85, 0x3E,
      0xD7, 0x3B, 0x80, 0x93, 0xF6, 0xEF, 0xBC, 0x88,
      0xEB, 0x1A, 0x6E, 0xAC, 0xFA, 0x66, 0xEF, 0x26};
  std::uint8_t out[32] = {0};
  shake128(out, sizeof(out), reinterpret_cast<const std::uint8_t*>(""), 0);
  EXPECT_EQ(std::memcmp(out, kExpect, sizeof(out)), 0);
}

// ---------------------------------------------------------------------------
// 8. ExpandA per-element (poly_uniform): deterministic and in range [0, q).
// ---------------------------------------------------------------------------
TEST(ExpandA, UniformDeterministicAndInRange) {
  std::array<std::uint8_t, 32> seed{};
  for (std::size_t i = 0; i < seed.size(); ++i)
    seed[i] = static_cast<std::uint8_t>(i * 7 + 1);

  poly a{}, a_again{}, b{};
  poly_uniform(&a, seed.data(), 0);
  poly_uniform(&a_again, seed.data(), 0);
  poly_uniform(&b, seed.data(), 1);

  EXPECT_EQ(std::memcmp(&a, &a_again, sizeof(poly)), 0);
  EXPECT_NE(std::memcmp(&a, &b, sizeof(poly)), 0);
  for (int j = 0; j < clls::n; ++j) {
    EXPECT_GE(a.coeffs[j], 0);
    EXPECT_LT(a.coeffs[j], clls::q);
  }
}
