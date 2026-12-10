// End-to-end test for the beacon wire protocol (src/clls/clls_beacon.{h,c}):
// KGC setup -> Extract -> Set-Keys -> encode a signed BEACON frame ->
// decode it -> verify it. This is the "signed packet over the wire"
// demonstration the packaging work was for -- no separate demo binary.
//
// SPDX-License-Identifier: Apache-2.0

#include <cstring>
#include <gtest/gtest.h>

extern "C" {
#include "clls.h"
#include "clls_beacon.h"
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
    clls_kgc_state kgc{};
    clls_partial_key pkey{};
    polyveck x_a{};
    uint8_t K1[SEEDBYTES] = {0};
    uint8_t rho2[SEEDBYTES] = {0};
    clls_user_keys keys{};

    const uint8_t *id = reinterpret_cast<const uint8_t *>("OBU-0001");
    uint8_t idlen = (uint8_t)std::strlen("OBU-0001");
};

Vehicle Enroll() {
    Vehicle v;
    clls_setup(&v.kgc);
    int er = clls_extract_partial_private_key(&v.pkey, &v.kgc, v.id, v.idlen);
    EXPECT_GE(er, 0);
    clls_set_secret_value(&v.x_a, v.K1, v.rho2);
    clls_set_private_public_key(&v.keys, &v.kgc, &v.pkey, &v.x_a, v.K1, v.rho2);
    return v;
}

const uint8_t kApp[] = "spd=62;pos=12.9716N,77.5946E";
const uint16_t kAppLen = (uint16_t)(sizeof(kApp) - 1);

} // namespace

TEST(ClllsBeacon, FullRoundTripAccepts) {
    SeedFor("FullRoundTripAccepts");
    Vehicle v = Enroll();

    uint8_t frame[CLLS_BEACON_FRAME_LEN(CLLS_ID_MAXLEN, CLLS_APP_MAXLEN)];
    size_t n = clls_beacon_encode(frame, sizeof(frame), /*key_epoch=*/7, v.id, v.idlen,
                                   /*seq=*/42, /*timestamp_ms=*/1725190000123ull,
                                   kApp, kAppLen, &v.kgc, &v.keys);
    ASSERT_EQ(n, (size_t)CLLS_BEACON_FRAME_LEN(v.idlen, kAppLen));

    clls_beacon_t b{};
    ASSERT_EQ(clls_beacon_decode(&b, frame, n), 0);
    EXPECT_EQ(b.key_epoch, 7);
    EXPECT_EQ(b.seq, 42u);
    EXPECT_EQ(b.timestamp_ms, 1725190000123ull);
    ASSERT_EQ(b.idlen, v.idlen);
    EXPECT_EQ(0, std::memcmp(b.id, v.id, v.idlen));
    ASSERT_EQ(b.app_len, kAppLen);
    EXPECT_EQ(0, std::memcmp(b.app, kApp, kAppLen));

    EXPECT_TRUE(clls_beacon_verify(&b, &v.kgc, v.keys.w1));
}

TEST(ClllsBeacon, TamperedAppPayloadRejected) {
    SeedFor("TamperedAppPayloadRejected");
    Vehicle v = Enroll();

    uint8_t frame[CLLS_BEACON_FRAME_LEN(CLLS_ID_MAXLEN, CLLS_APP_MAXLEN)];
    size_t n = clls_beacon_encode(frame, sizeof(frame), 1, v.id, v.idlen, 1,
                                   1000, kApp, kAppLen, &v.kgc, &v.keys);
    ASSERT_GT(n, 0u);

    // Flip a byte inside the app payload region (after the header, before
    // the signature) -- this changes the signed bytes without touching
    // the signature bytes, so decode succeeds but verify must fail.
    size_t app_off = 5u + v.idlen + 4u + 8u + 2u;
    frame[app_off] ^= 0x01;

    clls_beacon_t b{};
    ASSERT_EQ(clls_beacon_decode(&b, frame, n), 0);
    EXPECT_FALSE(clls_beacon_verify(&b, &v.kgc, v.keys.w1));
}

TEST(ClllsBeacon, WrongPublicKeyRejected) {
    SeedFor("WrongPublicKeyRejected");
    Vehicle v = Enroll();
    Vehicle other = Enroll(); // different key pair under the same KGC

    uint8_t frame[CLLS_BEACON_FRAME_LEN(CLLS_ID_MAXLEN, CLLS_APP_MAXLEN)];
    size_t n = clls_beacon_encode(frame, sizeof(frame), 1, v.id, v.idlen, 1,
                                   1000, kApp, kAppLen, &v.kgc, &v.keys);
    ASSERT_GT(n, 0u);

    clls_beacon_t b{};
    ASSERT_EQ(clls_beacon_decode(&b, frame, n), 0);
    EXPECT_FALSE(clls_beacon_verify(&b, &v.kgc, other.keys.w1));
}

// The premise the replay/freshness argument in clls_beacon.h rests on:
// clls_sign is deterministic in (key, msg), so two beacons with identical
// app payload but different seq must still produce different signatures
// (seq is inside the signed bytes) -- otherwise seq would be theater.
// The library does not track seq state itself (that is receiver policy,
// out of scope per the plan); this only proves the mechanism works.
TEST(ClllsBeacon, DifferentSeqProducesDifferentSignature) {
    SeedFor("DifferentSeqProducesDifferentSignature");
    Vehicle v = Enroll();

    uint8_t frame1[CLLS_BEACON_FRAME_LEN(CLLS_ID_MAXLEN, CLLS_APP_MAXLEN)];
    uint8_t frame2[CLLS_BEACON_FRAME_LEN(CLLS_ID_MAXLEN, CLLS_APP_MAXLEN)];
    size_t n1 = clls_beacon_encode(frame1, sizeof(frame1), 1, v.id, v.idlen,
                                    /*seq=*/1, 1000, kApp, kAppLen, &v.kgc, &v.keys);
    size_t n2 = clls_beacon_encode(frame2, sizeof(frame2), 1, v.id, v.idlen,
                                    /*seq=*/2, 1000, kApp, kAppLen, &v.kgc, &v.keys);
    ASSERT_EQ(n1, n2);

    const uint8_t *sig1 = frame1 + (n1 - CLLS_SIGBYTES);
    const uint8_t *sig2 = frame2 + (n2 - CLLS_SIGBYTES);
    EXPECT_NE(0, std::memcmp(sig1, sig2, CLLS_SIGBYTES));

    // Both must still independently verify -- different seq, both valid.
    clls_beacon_t b1{}, b2{};
    ASSERT_EQ(clls_beacon_decode(&b1, frame1, n1), 0);
    ASSERT_EQ(clls_beacon_decode(&b2, frame2, n2), 0);
    EXPECT_TRUE(clls_beacon_verify(&b1, &v.kgc, v.keys.w1));
    EXPECT_TRUE(clls_beacon_verify(&b2, &v.kgc, v.keys.w1));
}

TEST(ClllsBeacon, TruncatedFrameRejected) {
    SeedFor("TruncatedFrameRejected");
    Vehicle v = Enroll();

    uint8_t frame[CLLS_BEACON_FRAME_LEN(CLLS_ID_MAXLEN, CLLS_APP_MAXLEN)];
    size_t n = clls_beacon_encode(frame, sizeof(frame), 1, v.id, v.idlen, 1,
                                   1000, kApp, kAppLen, &v.kgc, &v.keys);
    ASSERT_GT(n, 0u);

    clls_beacon_t b{};
    EXPECT_EQ(clls_beacon_decode(&b, frame, n - 1), 1);
    EXPECT_EQ(clls_beacon_decode(&b, frame, 3), 1);
    EXPECT_EQ(clls_beacon_decode(&b, frame, 0), 1);
}

// Regression test for the out-of-bounds-read fix in clls_beacon_verify:
// a hand-built clls_beacon_t (bypassing clls_beacon_decode, which is the
// only thing that previously enforced this bound) with idlen beyond
// CLLS_ID_MAXLEN must be rejected, not read past the true 32-byte id[]
// field. idlen=253 with app_len=0 is the exact case that slips past
// build_beacon_prefix's own need<=cap check if clls_beacon_verify
// doesn't re-validate first (need = 5+253+14+0 = 272 <= cap = 307).
TEST(ClllsBeacon, VerifyRejectsOutOfRangeIdlenOnHandBuiltBeacon) {
    SeedFor("VerifyRejectsOutOfRangeIdlenOnHandBuiltBeacon");
    Vehicle v = Enroll();

    clls_beacon_t b{};
    b.key_epoch = 1;
    b.idlen = 253; // > CLLS_ID_MAXLEN (32); b.id[] only actually holds 32 bytes
    std::memset(b.id, 'A', sizeof(b.id));
    b.seq = 1;
    b.timestamp_ms = 1000;
    b.app_len = 0;
    // b.sig left zero-initialized -- verify must reject on the length
    // check alone, before ever touching the (irrelevant here) signature.
    EXPECT_FALSE(clls_beacon_verify(&b, &v.kgc, v.keys.w1));

    // Same idea for app_len.
    clls_beacon_t b2{};
    b2.key_epoch = 1;
    b2.idlen = (uint8_t)v.idlen;
    std::memcpy(b2.id, v.id, v.idlen);
    b2.seq = 1;
    b2.timestamp_ms = 1000;
    b2.app_len = 60000; // > CLLS_APP_MAXLEN (256); b2.app[] only holds 256 bytes
    EXPECT_FALSE(clls_beacon_verify(&b2, &v.kgc, v.keys.w1));
}

TEST(ClllsBeacon, EncodeRejectsTooSmallBuffer) {
    SeedFor("EncodeRejectsTooSmallBuffer");
    Vehicle v = Enroll();

    uint8_t tiny[4];
    size_t n = clls_beacon_encode(tiny, sizeof(tiny), 1, v.id, v.idlen, 1, 1000,
                                   kApp, kAppLen, &v.kgc, &v.keys);
    EXPECT_EQ(n, 0u);
}

TEST(ClllsBeacon, PkAnnounceRoundTripAndAttestationAccepts) {
    SeedFor("PkAnnounceRoundTripAndAttestationAccepts");
    Vehicle v = Enroll();

    clls_user_keys attestor{};
    ASSERT_GE(clls_attestor_bootstrap(&attestor, &v.kgc), 0);
    clls_signature attestation{};
    ASSERT_GE(clls_kgc_attest(&attestation, &v.kgc, &attestor, v.id, v.idlen, v.keys.w1), 0);

    uint8_t frame[CLLS_PK_ANNOUNCE_FRAME_LEN(CLLS_ID_MAXLEN)];
    size_t n = clls_pk_announce_encode(frame, sizeof(frame), 7, v.id, v.idlen, v.keys.w1,
                                        &attestation);
    ASSERT_EQ(n, (size_t)CLLS_PK_ANNOUNCE_FRAME_LEN(v.idlen));

    clls_pk_announce_t a{};
    ASSERT_EQ(clls_pk_announce_decode(&a, frame, n), 0);
    EXPECT_EQ(a.key_epoch, 7);
    ASSERT_EQ(a.idlen, v.idlen);
    EXPECT_EQ(0, std::memcmp(a.id, v.id, v.idlen));
    for (int i = 0; i < CLLS_K; i++)
        for (int j = 0; j < CLLS_N; j++)
            EXPECT_EQ(a.w1[i].coeffs[j], v.keys.w1[i].coeffs[j]);

    EXPECT_TRUE(clls_pk_announce_verify(&a, &v.kgc, attestor.w1));
}

// The actual vulnerability ProVerif found, reproduced and closed: an
// attacker with no KGC involvement mints its own (d_a0, x_a) pair,
// derives a self-consistent w1, and announces it under some id. Without
// a valid attestation, clls_pk_announce_verify must reject it.
TEST(ClllsBeacon, UnattestedAnnouncementRejected) {
    SeedFor("UnattestedAnnouncementRejected");
    Vehicle v = Enroll();          // the real KGC + its attestor
    Vehicle attacker = Enroll();   // attacker's own, unrelated key material

    clls_user_keys attestor{};
    ASSERT_GE(clls_attestor_bootstrap(&attestor, &v.kgc), 0);

    // Attacker announces its own w1 under a fresh id, with a bogus
    // (zeroed) attestation instead of a real one.
    clls_signature bogus{};
    uint8_t frame[CLLS_PK_ANNOUNCE_FRAME_LEN(CLLS_ID_MAXLEN)];
    size_t n = clls_pk_announce_encode(frame, sizeof(frame), 1,
                                        reinterpret_cast<const uint8_t *>("FAKE-0001"), 9,
                                        attacker.keys.w1, &bogus);
    ASSERT_GT(n, 0u);

    clls_pk_announce_t a{};
    // clls_unpack_sig may itself reject an all-zero signature (malformed
    // c2/hint); either way is an acceptable rejection of this frame.
    if (clls_pk_announce_decode(&a, frame, n) != 0) return;
    EXPECT_FALSE(clls_pk_announce_verify(&a, &v.kgc, attestor.w1));
}

TEST(ClllsBeacon, AttestationForWrongTargetRejected) {
    SeedFor("AttestationForWrongTargetRejected");
    Vehicle v = Enroll();
    Vehicle other = Enroll();

    clls_user_keys attestor{};
    ASSERT_GE(clls_attestor_bootstrap(&attestor, &v.kgc), 0);
    // Attest (v.id, v.keys.w1) honestly, then announce it paired with a
    // DIFFERENT w1 (other's) under the same id -- the attestation no
    // longer matches what's actually being claimed.
    clls_signature attestation{};
    ASSERT_GE(clls_kgc_attest(&attestation, &v.kgc, &attestor, v.id, v.idlen, v.keys.w1), 0);

    uint8_t frame[CLLS_PK_ANNOUNCE_FRAME_LEN(CLLS_ID_MAXLEN)];
    size_t n = clls_pk_announce_encode(frame, sizeof(frame), 1, v.id, v.idlen,
                                        other.keys.w1, &attestation);
    ASSERT_GT(n, 0u);

    clls_pk_announce_t a{};
    ASSERT_EQ(clls_pk_announce_decode(&a, frame, n), 0);
    EXPECT_FALSE(clls_pk_announce_verify(&a, &v.kgc, attestor.w1));
}

TEST(ClllsBeacon, AttestationFromWrongAttestorRejected) {
    SeedFor("AttestationFromWrongAttestorRejected");
    Vehicle v = Enroll();

    clls_user_keys real_attestor{}, other_attestor{};
    ASSERT_GE(clls_attestor_bootstrap(&real_attestor, &v.kgc), 0);
    ASSERT_GE(clls_attestor_bootstrap(&other_attestor, &v.kgc), 0);
    clls_signature attestation{};
    ASSERT_GE(clls_kgc_attest(&attestation, &v.kgc, &real_attestor, v.id, v.idlen,
                              v.keys.w1), 0);

    uint8_t frame[CLLS_PK_ANNOUNCE_FRAME_LEN(CLLS_ID_MAXLEN)];
    size_t n = clls_pk_announce_encode(frame, sizeof(frame), 1, v.id, v.idlen,
                                        v.keys.w1, &attestation);
    ASSERT_GT(n, 0u);
    clls_pk_announce_t a{};
    ASSERT_EQ(clls_pk_announce_decode(&a, frame, n), 0);

    // A receiver that (wrongly) checks against a different attestor
    // public key than the real one must reject.
    EXPECT_FALSE(clls_pk_announce_verify(&a, &v.kgc, other_attestor.w1));
}
