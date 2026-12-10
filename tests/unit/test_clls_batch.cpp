// M3 (docs/M1-plan.md): RSU-side batch verification. clls_verify_batch must
// return, per entry, exactly what the scalar clls_verify would -- including
// n == 1 being bit-identical -- while sharing the A-matrix NTT across the
// whole batch. Deterministic (seeded RNG).
//
// SPDX-License-Identifier: Apache-2.0

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <gtest/gtest.h>

extern "C" {
#include "clls.h"
#include "clls_batch.h"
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

struct Entry {
    std::string id;
    std::string msg;
    clls_user_keys keys{};
    clls_signature sig{};
};

// One RSU-side batch: a shared system context (kgc) plus per-vehicle
// entries, and the parallel pointer arrays the C API consumes. The
// pointer arrays alias into `entries`, so the object must not be copied
// or moved once populated -- hence the deleted special members and the
// out-parameter form of Populate() below.
struct Batch {
    Batch() = default;
    Batch(const Batch &) = delete;
    Batch &operator=(const Batch &) = delete;

    clls_kgc_state kgc{};
    std::vector<Entry> entries;

    std::vector<clls_signature> sigs;
    std::vector<const poly *> w1s;
    std::vector<const uint8_t *> ids;
    std::vector<size_t> idlens;
    std::vector<const uint8_t *> msgs;
    std::vector<size_t> msglens;

    void bind() {
        size_t n = entries.size();
        sigs.resize(n);
        w1s.resize(n);
        ids.resize(n);
        idlens.resize(n);
        msgs.resize(n);
        msglens.resize(n);
        for (size_t j = 0; j < n; j++) {
            sigs[j] = entries[j].sig;
            w1s[j] = &entries[j].keys.w1[0];
            ids[j] = reinterpret_cast<const uint8_t *>(entries[j].id.data());
            idlens[j] = entries[j].id.size();
            msgs[j] = reinterpret_cast<const uint8_t *>(entries[j].msg.data());
            msglens[j] = entries[j].msg.size();
        }
    }

    int run_batch(std::vector<uint8_t> &results) {
        results.assign(entries.size(), 0xFF);
        return clls_verify_batch(sigs.data(), &kgc, w1s.data(), ids.data(),
                                 idlens.data(), msgs.data(), msglens.data(),
                                 entries.size(), results.data());
    }

    int scalar(size_t j) {
        return clls_verify(&sigs[j], &kgc, w1s[j], ids[j], idlens[j], msgs[j],
                           msglens[j]);
    }
};

void Populate(Batch &b, size_t n, const char *seedname) {
    SeedFor(seedname);
    clls_setup(&b.kgc);
    b.entries.reserve(n);
    for (size_t j = 0; j < n; j++) {
        Entry e;
        char idbuf[24];
        std::snprintf(idbuf, sizeof(idbuf), "OBU-veh-%04zu", j);
        e.id = idbuf;
        char mbuf[40];
        std::snprintf(mbuf, sizeof(mbuf), "spd=%02zu;pos=x;t=17251900%02zu", 40 + j, j);
        e.msg = mbuf;

        clls_partial_key pk;
        int r = clls_extract_partial_private_key(
            &pk, &b.kgc, reinterpret_cast<const uint8_t *>(e.id.data()),
            e.id.size());
        ASSERT_GE(r, 0) << "Extract hit MAX_REJECTIONS at j=" << j;

        polyveck x_a;
        uint8_t K1[SEEDBYTES], rho2[SEEDBYTES];
        clls_set_secret_value(&x_a, K1, rho2);
        clls_set_private_public_key(&e.keys, &b.kgc, &pk, &x_a, K1, rho2);

        int sr = clls_sign(&e.sig, &b.kgc, &e.keys,
                           reinterpret_cast<const uint8_t *>(e.id.data()),
                           e.id.size(),
                           reinterpret_cast<const uint8_t *>(e.msg.data()),
                           e.msg.size());
        ASSERT_GE(sr, 0) << "Sign hit MAX_REJECTIONS at j=" << j;
        b.entries.push_back(e);
    }
    b.bind();
}

} // namespace

TEST(ClllsBatch, Batch1IsBitIdenticalToScalar) {
    Batch b;
    Populate(b, 1, "Batch1IsBitIdenticalToScalar");
    ASSERT_FALSE(::testing::Test::HasFatalFailure());

    std::vector<uint8_t> results;
    int accepted = b.run_batch(results);
    EXPECT_EQ(accepted, 1);
    EXPECT_EQ(results[0], 1);
    EXPECT_EQ(static_cast<int>(results[0]), b.scalar(0));

    // and the reject path: flip one message byte
    std::string bad = b.entries[0].msg;
    bad[0] ^= 0x01;
    b.msgs[0] = reinterpret_cast<const uint8_t *>(bad.data());
    b.msglens[0] = bad.size();
    accepted = b.run_batch(results);
    EXPECT_EQ(accepted, 0);
    EXPECT_EQ(results[0], 0);
    EXPECT_EQ(static_cast<int>(results[0]), b.scalar(0));
}

TEST(ClllsBatch, AllValidAccepted) {
    Batch b;
    Populate(b, 6, "AllValidAccepted");
    ASSERT_FALSE(::testing::Test::HasFatalFailure());

    std::vector<uint8_t> results;
    int accepted = b.run_batch(results);
    EXPECT_EQ(accepted, 6);
    for (size_t j = 0; j < 6; j++)
        EXPECT_EQ(results[j], 1) << "entry " << j;
}

TEST(ClllsBatch, MixedBatchMatchesScalarLoopPerEntry) {
    Batch b;
    Populate(b, 12, "MixedBatchMatchesScalarLoopPerEntry");
    ASSERT_FALSE(::testing::Test::HasFatalFailure());

    // entry 3: tampered message
    std::string bad_msg = b.entries[3].msg;
    bad_msg[1] ^= 0x20;
    b.msgs[3] = reinterpret_cast<const uint8_t *>(bad_msg.data());
    b.msglens[3] = bad_msg.size();

    // entry 7: corrupted signature -- perturb the stored challenge c2, which
    // Verify compares directly against the recomputed challenge
    b.sigs[7].c2.coeffs[5] += 3;

    // entry 10: wrong public key -- hand it a different vehicle's w1
    b.w1s[10] = &b.entries[0].keys.w1[0];

    std::vector<uint8_t> results;
    int accepted = b.run_batch(results);

    int expected_accept = 0;
    for (size_t j = 0; j < 12; j++) {
        int want = b.scalar(j);
        EXPECT_EQ(static_cast<int>(results[j]), want)
            << "batch vs scalar disagree at entry " << j;
        expected_accept += want;
    }
    EXPECT_EQ(accepted, expected_accept);
    // sanity: the three tampered entries must be the rejected ones
    EXPECT_EQ(results[3], 0);
    EXPECT_EQ(results[7], 0);
    EXPECT_EQ(results[10], 0);
    EXPECT_EQ(expected_accept, 9);
}

TEST(ClllsBatch, EmptyBatchIsSafe) {
    clls_kgc_state kgc;
    SeedFor("EmptyBatchIsSafe");
    clls_setup(&kgc);
    uint8_t dummy = 0;
    int accepted = clls_verify_batch(nullptr, &kgc, nullptr, nullptr, nullptr,
                                     nullptr, nullptr, 0, &dummy);
    EXPECT_EQ(accepted, 0);
}
