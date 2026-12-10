// Round-trip correctness tests for the 7 CLLS algorithms (docs/M1-plan.md,
// M1.4). Every test reseeds the deterministic RNG stream first, so tests
// are independent of gtest's run order and reproducible across runs.
//
// SPDX-License-Identifier: Apache-2.0

#include <cstring>
#include <gtest/gtest.h>

extern "C" {
#include "clls.h"
#include "randombytes.h"
}

namespace {

// Deterministic per-test seed, distinct per CLLS_INSTANCE so the three
// instance binaries don't share an RNG stream by coincidence.
void SeedFor(const char *test_name) {
    uint8_t seed[32] = {0};
    size_t i = 0;
    for (const char *p = test_name; *p && i < sizeof(seed); ++p, ++i)
        seed[i] = static_cast<uint8_t>(*p);
    seed[31] = static_cast<uint8_t>(CLLS_INSTANCE);
    clls_randombytes_seed(seed);
}

struct Pipeline {
    clls_kgc_state kgc{};
    clls_partial_key pkey{};
    polyveck x_a{};
    uint8_t K1[SEEDBYTES] = {0};
    uint8_t rho2[SEEDBYTES] = {0};
    clls_user_keys keys{};
    clls_signature sig{};
    int extract_retries = -1;
    int sign_retries = -1;

    const uint8_t *id = reinterpret_cast<const uint8_t *>("OBU-vehicle-0001");
    size_t idlen = std::strlen("OBU-vehicle-0001");
    const uint8_t *msg = reinterpret_cast<const uint8_t *>("speed=62kmh;t=1725190000");
    size_t msglen = std::strlen("speed=62kmh;t=1725190000");
};

// Runs Setup..Sign; does not call Verify, so callers can mutate before
// checking. Returns the built pipeline.
Pipeline RunUpToSign() {
    Pipeline p;
    clls_setup(&p.kgc);
    p.extract_retries =
        clls_extract_partial_private_key(&p.pkey, &p.kgc, p.id, p.idlen);
    EXPECT_GE(p.extract_retries, 0) << "Extract exceeded MAX_REJECTIONS";
    EXPECT_TRUE(clls_verify_partial_key(&p.kgc, p.id, p.idlen, &p.pkey))
        << "partial key self-check should pass for an honestly-generated key";

    clls_set_secret_value(&p.x_a, p.K1, p.rho2);
    clls_set_private_public_key(&p.keys, &p.kgc, &p.pkey, &p.x_a, p.K1, p.rho2);

    p.sign_retries =
        clls_sign(&p.sig, &p.kgc, &p.keys, p.id, p.idlen, p.msg, p.msglen);
    EXPECT_GE(p.sign_retries, 0) << "Sign exceeded MAX_REJECTIONS";
    return p;
}

} // namespace

TEST(ClllsScheme, FullRoundTripAccepts) {
    SeedFor("FullRoundTripAccepts");
    Pipeline p = RunUpToSign();
    EXPECT_TRUE(
        clls_verify(&p.sig, &p.kgc, p.keys.w1, p.id, p.idlen, p.msg, p.msglen));
}

TEST(ClllsScheme, TamperedMessageRejected) {
    SeedFor("TamperedMessageRejected");
    Pipeline p = RunUpToSign();

    uint8_t tampered[64];
    ASSERT_LE(p.msglen, sizeof(tampered));
    std::memcpy(tampered, p.msg, p.msglen);
    tampered[0] ^= 0x01;

    EXPECT_FALSE(clls_verify(&p.sig, &p.kgc, p.keys.w1, p.id, p.idlen,
                              tampered, p.msglen));
}

TEST(ClllsScheme, WrongPublicKeyRejected) {
    SeedFor("WrongPublicKeyRejected");
    Pipeline p = RunUpToSign();

    poly bad_w1[CLLS_K];
    std::memcpy(bad_w1, p.keys.w1, sizeof(bad_w1));
    bad_w1[0].coeffs[0] += 1; // perturb a single coefficient of w1

    EXPECT_FALSE(
        clls_verify(&p.sig, &p.kgc, bad_w1, p.id, p.idlen, p.msg, p.msglen));
}

TEST(ClllsScheme, RejectionSamplingRetriesAreFinite) {
    SeedFor("RejectionSamplingRetriesAreFinite");
    Pipeline p = RunUpToSign();
    // RunUpToSign() already asserts extract_retries/sign_retries >= 0
    // (i.e. MAX_REJECTIONS was not hit). Re-assert explicitly here as the
    // named behavior under test.
    EXPECT_GE(p.extract_retries, 0);
    EXPECT_GE(p.sign_retries, 0);
}

TEST(ClllsScheme, DeterministicRngReproducesSignature) {
    uint8_t seed[32];
    for (int i = 0; i < 32; i++) seed[i] = static_cast<uint8_t>(i + 1);

    clls_randombytes_seed(seed);
    Pipeline a = RunUpToSign();

    clls_randombytes_seed(seed); // reset the stream to the same point
    Pipeline b = RunUpToSign();

    EXPECT_EQ(0, std::memcmp(&a.sig, &b.sig, sizeof(a.sig)))
        << "same seed must reproduce the same signature bit-for-bit";
    EXPECT_TRUE(
        clls_verify(&a.sig, &a.kgc, a.keys.w1, a.id, a.idlen, a.msg, a.msglen));
}
