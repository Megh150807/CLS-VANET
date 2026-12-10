// Round-trip and malformed-input tests for the compact wire encoding
// (src/clls/clls_pack.{h,c}). Two things must hold: pack->unpack is
// bit-identical to the original in-memory object, and the sizes match
// the paper's own formulas as cross-checked by tools/param_check
// (EXP_SIG / EXP_USERPK / EXP_KGCPK).
//
// SPDX-License-Identifier: Apache-2.0

#include <cstring>
#include <gtest/gtest.h>

extern "C" {
#include "clls.h"
#include "clls_pack.h"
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

// Full Setup..Sign pipeline, same shape as test_clls_scheme.cpp, so the
// (z, h2, c2) exercised here are genuine scheme output, not synthetic.
struct Pipeline {
    clls_kgc_state kgc{};
    clls_partial_key pkey{};
    polyveck x_a{};
    uint8_t K1[SEEDBYTES] = {0};
    uint8_t rho2[SEEDBYTES] = {0};
    clls_user_keys keys{};
    clls_signature sig{};

    const uint8_t *id = reinterpret_cast<const uint8_t *>("OBU-vehicle-0001");
    size_t idlen = std::strlen("OBU-vehicle-0001");
    const uint8_t *msg = reinterpret_cast<const uint8_t *>("speed=62kmh;t=1725190000");
    size_t msglen = std::strlen("speed=62kmh;t=1725190000");
};

Pipeline RunUpToSign() {
    Pipeline p;
    clls_setup(&p.kgc);
    int er = clls_extract_partial_private_key(&p.pkey, &p.kgc, p.id, p.idlen);
    EXPECT_GE(er, 0);
    clls_set_secret_value(&p.x_a, p.K1, p.rho2);
    clls_set_private_public_key(&p.keys, &p.kgc, &p.pkey, &p.x_a, p.K1, p.rho2);
    int sr = clls_sign(&p.sig, &p.kgc, &p.keys, p.id, p.idlen, p.msg, p.msglen);
    EXPECT_GE(sr, 0);
    return p;
}

bool PolyEq(const poly &a, const poly &b) {
    for (int i = 0; i < CLLS_N; i++)
        if (a.coeffs[i] != b.coeffs[i]) return false;
    return true;
}

} // namespace

// The paper's own byte formulas (tools/param_check/param_check.c's
// EXP_SIG / EXP_USERPK / EXP_KGCPK) -- now backed by real packing code
// instead of just an arithmetic check.
TEST(ClllsPack, SizesMatchParamCheckExpectedValues) {
#if CLLS_INSTANCE == 1
    EXPECT_EQ(CLLS_SIGBYTES, 1387u);
    EXPECT_EQ(CLLS_USERPK_BYTES, 864u);
    EXPECT_EQ(CLLS_KGCPK_BYTES, 896u);
#elif CLLS_INSTANCE == 2
    EXPECT_EQ(CLLS_SIGBYTES, 2044u);
    EXPECT_EQ(CLLS_USERPK_BYTES, 1152u);
    EXPECT_EQ(CLLS_KGCPK_BYTES, 1184u);
#elif CLLS_INSTANCE == 3
    EXPECT_EQ(CLLS_SIGBYTES, 2701u);
    EXPECT_EQ(CLLS_USERPK_BYTES, 1440u);
    EXPECT_EQ(CLLS_KGCPK_BYTES, 1472u);
#endif
}

TEST(ClllsPack, SigRoundTripBitIdentical) {
    SeedFor("SigRoundTripBitIdentical");
    Pipeline p = RunUpToSign();

    uint8_t buf[CLLS_SIGBYTES];
    ASSERT_EQ(clls_pack_sig(buf, &p.sig), (size_t)CLLS_SIGBYTES);

    clls_signature got{};
    ASSERT_EQ(clls_unpack_sig(&got, buf), 0);

    EXPECT_TRUE(PolyEq(got.c2, p.sig.c2));
    for (int i = 0; i < CLLS_L; i++)
        EXPECT_TRUE(PolyEq(got.z.vec[i], p.sig.z.vec[i])) << "z[" << i << "]";
    for (int i = 0; i < CLLS_K; i++)
        EXPECT_TRUE(PolyEq(got.h2[i], p.sig.h2[i])) << "h2[" << i << "]";

    // The unpacked signature must still verify -- proves the round trip
    // didn't just happen to preserve equal-but-wrong data.
    EXPECT_TRUE(clls_verify(&got, &p.kgc, p.keys.w1, p.id, p.idlen, p.msg, p.msglen));
}

TEST(ClllsPack, UserPkRoundTripBitIdentical) {
    SeedFor("UserPkRoundTripBitIdentical");
    Pipeline p = RunUpToSign();

    uint8_t buf[CLLS_USERPK_BYTES];
    clls_pack_userpk(buf, p.keys.w1);
    poly got[CLLS_K];
    clls_unpack_userpk(got, buf);
    for (int i = 0; i < CLLS_K; i++)
        EXPECT_TRUE(PolyEq(got[i], p.keys.w1[i])) << "w1[" << i << "]";
}

TEST(ClllsPack, KgcPkRoundTripBitIdentical) {
    SeedFor("KgcPkRoundTripBitIdentical");
    Pipeline p = RunUpToSign();

    uint8_t buf[CLLS_KGCPK_BYTES];
    clls_pack_kgcpk(buf, p.kgc.rho, p.kgc.t1.vec);
    uint8_t rho[SEEDBYTES];
    poly t1[CLLS_K];
    clls_unpack_kgcpk(rho, t1, buf);
    EXPECT_EQ(0, std::memcmp(rho, p.kgc.rho, SEEDBYTES));
    for (int i = 0; i < CLLS_K; i++)
        EXPECT_TRUE(PolyEq(t1[i], p.kgc.t1.vec[i])) << "t1[" << i << "]";
}

// A bit-flipped signature must never verify -- either clls_unpack_sig
// rejects it outright (malformed), or it unpacks to something clls_verify
// rejects. Sweeps a handful of representative byte offsets across the
// three sections (c2 bitmap, z, hint) rather than every byte, to keep
// the test fast.
TEST(ClllsPack, TamperedSigNeverAccepted) {
    SeedFor("TamperedSigNeverAccepted");
    Pipeline p = RunUpToSign();

    uint8_t buf[CLLS_SIGBYTES];
    clls_pack_sig(buf, &p.sig);

    size_t offsets[] = {0, 16, 31, CLLS_C2_PACKEDBYTES, CLLS_C2_PACKEDBYTES + 5,
                         (size_t)CLLS_SIGBYTES - CLLS_HINT_PACKEDBYTES,
                         (size_t)CLLS_SIGBYTES - 1};
    for (size_t off : offsets) {
        uint8_t tampered[CLLS_SIGBYTES];
        std::memcpy(tampered, buf, sizeof(tampered));
        tampered[off] ^= 0x01;

        clls_signature got{};
        if (clls_unpack_sig(&got, tampered) != 0) continue; // rejected at unpack -- fine
        EXPECT_FALSE(clls_verify(&got, &p.kgc, p.keys.w1, p.id, p.idlen, p.msg, p.msglen))
            << "byte offset " << off << " flipped and still verified";
    }
}

TEST(ClllsPack, MalformedC2BitmapRejected) {
    SeedFor("MalformedC2BitmapRejected");
    Pipeline p = RunUpToSign();

    uint8_t buf[CLLS_SIGBYTES];
    clls_pack_sig(buf, &p.sig);
    // Force one extra bit in the position bitmap -- CLLS_TAU+1 nonzero
    // positions is structurally invalid regardless of which bit.
    buf[0] |= 0xFFu; // guaranteed to add at least one extra set bit somewhere in byte 0
    // (byte 0 already has some bits set from real data; OR-ing 0xFF sets
    // every bit in that byte, near-certainly changing the popcount)
    clls_signature got{};
    int rc = clls_unpack_sig(&got, buf);
    // Either rejected outright, or -- in the astronomically unlikely case
    // the popcount stayed exactly TAU -- it must still fail verification.
    if (rc == 0)
        EXPECT_FALSE(clls_verify(&got, &p.kgc, p.keys.w1, p.id, p.idlen, p.msg, p.msglen));
}
