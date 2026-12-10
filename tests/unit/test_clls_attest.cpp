// Tests for the KGC-signed (id, w1) attestation (src/clls/clls_attest.{h,c})
// that closes the gap ProVerif found in PK_ANNOUNCE: without it, any
// attacker could mint a self-consistent (id, w1) pair with zero KGC
// involvement and have it accepted. See docs/M5-packet-protocol.md and
// tools/proverif/README.md.
//
// SPDX-License-Identifier: Apache-2.0

#include <cstring>
#include <gtest/gtest.h>

extern "C" {
#include "clls.h"
#include "clls_attest.h"
#include "randombytes.h"
}

namespace {

void SeedFor(const char *test_name) {
    uint8_t seed[32] = {0};
    size_t i = 0;
    for (const char *p = test_name; *p && i < sizeof(seed); ++p, ++i)
        seed[i] = static_cast<uint8_t>(*p);
    seed[31] = static_cast<uint8_t>(CLLS_INSTANCE);
    clls_randombytes_seed(seed);
}

struct Vehicle {
    clls_partial_key pkey{};
    polyveck x_a{};
    uint8_t K1[SEEDBYTES] = {0};
    uint8_t rho2[SEEDBYTES] = {0};
    clls_user_keys keys{};
};

Vehicle Enroll(const clls_kgc_state &kgc, const uint8_t *id, size_t idlen) {
    Vehicle v;
    int er = clls_extract_partial_private_key(&v.pkey, &kgc, id, idlen);
    EXPECT_GE(er, 0);
    clls_set_secret_value(&v.x_a, v.K1, v.rho2);
    clls_set_private_public_key(&v.keys, &kgc, &v.pkey, &v.x_a, v.K1, v.rho2);
    return v;
}

const uint8_t kIdA[] = "OBU-0001";
const uint8_t kIdB[] = "OBU-0002";

} // namespace

TEST(ClllsAttest, BootstrapSucceeds) {
    SeedFor("BootstrapSucceeds");
    clls_kgc_state kgc{};
    clls_setup(&kgc);
    clls_user_keys attestor{};
    EXPECT_GE(clls_attestor_bootstrap(&attestor, &kgc), 0);
}

TEST(ClllsAttest, AttestAndVerifyRoundTripAccepts) {
    SeedFor("AttestAndVerifyRoundTripAccepts");
    clls_kgc_state kgc{};
    clls_setup(&kgc);
    clls_user_keys attestor{};
    ASSERT_GE(clls_attestor_bootstrap(&attestor, &kgc), 0);

    Vehicle v = Enroll(kgc, kIdA, sizeof(kIdA) - 1);

    clls_signature attestation{};
    ASSERT_GE(clls_kgc_attest(&attestation, &kgc, &attestor, kIdA,
                              (uint8_t)(sizeof(kIdA) - 1), v.keys.w1), 0);

    EXPECT_TRUE(clls_kgc_verify_attestation(&attestation, &kgc, attestor.w1, kIdA,
                                             (uint8_t)(sizeof(kIdA) - 1), v.keys.w1));
}

TEST(ClllsAttest, TamperedTargetW1Rejected) {
    SeedFor("TamperedTargetW1Rejected");
    clls_kgc_state kgc{};
    clls_setup(&kgc);
    clls_user_keys attestor{};
    ASSERT_GE(clls_attestor_bootstrap(&attestor, &kgc), 0);

    Vehicle v = Enroll(kgc, kIdA, sizeof(kIdA) - 1);
    clls_signature attestation{};
    ASSERT_GE(clls_kgc_attest(&attestation, &kgc, &attestor, kIdA,
                              (uint8_t)(sizeof(kIdA) - 1), v.keys.w1), 0);

    // Verify against a different vehicle's w1 -- the KGC never attested this.
    Vehicle other = Enroll(kgc, kIdB, sizeof(kIdB) - 1);
    EXPECT_FALSE(clls_kgc_verify_attestation(&attestation, &kgc, attestor.w1, kIdA,
                                              (uint8_t)(sizeof(kIdA) - 1), other.keys.w1));
}

TEST(ClllsAttest, WrongTargetIdRejected) {
    SeedFor("WrongTargetIdRejected");
    clls_kgc_state kgc{};
    clls_setup(&kgc);
    clls_user_keys attestor{};
    ASSERT_GE(clls_attestor_bootstrap(&attestor, &kgc), 0);

    Vehicle v = Enroll(kgc, kIdA, sizeof(kIdA) - 1);
    clls_signature attestation{};
    ASSERT_GE(clls_kgc_attest(&attestation, &kgc, &attestor, kIdA,
                              (uint8_t)(sizeof(kIdA) - 1), v.keys.w1), 0);

    // Same w1, but claiming a different id than what was actually attested.
    EXPECT_FALSE(clls_kgc_verify_attestation(&attestation, &kgc, attestor.w1, kIdB,
                                              (uint8_t)(sizeof(kIdB) - 1), v.keys.w1));
}

TEST(ClllsAttest, TamperedAttestationBytesRejected) {
    SeedFor("TamperedAttestationBytesRejected");
    clls_kgc_state kgc{};
    clls_setup(&kgc);
    clls_user_keys attestor{};
    ASSERT_GE(clls_attestor_bootstrap(&attestor, &kgc), 0);

    Vehicle v = Enroll(kgc, kIdA, sizeof(kIdA) - 1);
    clls_signature attestation{};
    ASSERT_GE(clls_kgc_attest(&attestation, &kgc, &attestor, kIdA,
                              (uint8_t)(sizeof(kIdA) - 1), v.keys.w1), 0);

    clls_signature tampered = attestation;
    tampered.c2.coeffs[0] ^= 1; // flip a bit in the challenge polynomial
    EXPECT_FALSE(clls_kgc_verify_attestation(&tampered, &kgc, attestor.w1, kIdA,
                                              (uint8_t)(sizeof(kIdA) - 1), v.keys.w1));
}

// The actual attack this closes: an attacker with NO attestation at all
// (a zeroed / made-up signature) must never be accepted, no matter what
// (id, w1) it claims.
TEST(ClllsAttest, ForgedAttestationWithNoRealSignatureRejected) {
    SeedFor("ForgedAttestationWithNoRealSignatureRejected");
    clls_kgc_state kgc{};
    clls_setup(&kgc);
    clls_user_keys attestor{};
    ASSERT_GE(clls_attestor_bootstrap(&attestor, &kgc), 0);

    // Attacker mints its own key pair via the ordinary Extract/SetKeys
    // pipeline (it CAN do this -- Extract itself doesn't require the
    // KGC to have vetted the requester's real-world identity, only the
    // paper's algorithm; the point is that the resulting w1 must not be
    // accepted as belonging to some OTHER id without a real attestation).
    Vehicle attacker = Enroll(kgc, kIdB, sizeof(kIdB) - 1);

    clls_signature bogus{};
    std::memset(&bogus, 0, sizeof(bogus));
    EXPECT_FALSE(clls_kgc_verify_attestation(&bogus, &kgc, attestor.w1, kIdB,
                                              (uint8_t)(sizeof(kIdB) - 1),
                                              attacker.keys.w1));
}
