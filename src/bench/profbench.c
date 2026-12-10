/*
 * profbench.c -- M2.4 profiling checkpoint (docs/M1-plan.md, M2.4).
 *
 * The optimization brief's caveat: an AVX-512 Dilithium study found that
 * once the NTT is vectorized, Keccak/SHAKE becomes the dominant cost --
 * so before investing in a NEON NTT (M2.3) we must measure whether SHAKE
 * (rejection sampling + Fiat-Shamir hashing) already outweighs the NTT in
 * CLLS Sign / Verify. If it does, NEON Keccak (Optimization 2) should be
 * prioritised.
 *
 * This harness compiles the src/clls sources with -DCLLS_PROFILE, which
 * activates the hierarchical exclusive-time profiler in clls_prof.c. The
 * production objects (clls_scheme_i{N}) never see that flag.
 *
 * Usage: ./clls_profbench_iN [sign/verify iters]   (default 300)
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "clls.h"
#include "clls_prof.h"
#include "randombytes.h"

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

/* SHAKE vs NTT category groupings. */
static const int SHAKE_CATS[] = {
    CLLS_PROF_SHAKE_UNIFORM, CLLS_PROF_SHAKE_GAMMA1, CLLS_PROF_SHAKE_ETA,
    CLLS_PROF_SHAKE_BALL, CLLS_PROF_SHAKE_HASH };
static const int NTT_CATS[] = {
    CLLS_PROF_NTT_FWD, CLLS_PROF_NTT_INV, CLLS_PROF_NTT_POINTWISE };
#define NELEMS(a) (sizeof(a) / sizeof((a)[0]))

static uint64_t sum_cats(const int *cats, size_t n) {
    uint64_t s = 0;
    for (size_t i = 0; i < n; i++) s += clls_prof_ns(cats[i]);
    return s;
}

/* Print the per-category breakdown for one operation. `runs` = how many
 * times the op ran between reset and now; `wall_ms` = measured wall time
 * of those runs (for the unattributed remainder). */
static void dump(const char *op, int runs, double wall_ms) {
    double wall_ns = wall_ms * 1e6;
    printf("\n--- %s  (avg over %d runs) ---\n", op, runs);
    printf("  %-34s %10s %10s %8s\n", "category", "us/op", "calls/op", "% wall");
    uint64_t attributed = 0;
    for (int c = 0; c < CLLS_PROF_NCAT; c++) {
        uint64_t ns = clls_prof_ns(c);
        uint64_t calls = clls_prof_calls(c);
        attributed += ns;
        if (ns == 0 && calls == 0) continue;
        printf("  %-34s %10.3f %10.2f %7.1f%%\n",
               clls_prof_name(c),
               (double)ns / runs / 1e3,
               (double)calls / runs,
               100.0 * (double)ns / wall_ns);
    }
    double rem_ns = wall_ns - (double)attributed;
    printf("  %-34s %10.3f %10s %7.1f%%\n", "(unattributed: add/sub/copy/norm)",
           rem_ns / runs / 1e3, "-", 100.0 * rem_ns / wall_ns);

    uint64_t shake = sum_cats(SHAKE_CATS, NELEMS(SHAKE_CATS));
    uint64_t ntt = sum_cats(NTT_CATS, NELEMS(NTT_CATS));
    uint64_t dec = clls_prof_ns(CLLS_PROF_DECOMPOSE);
    printf("  %-34s %10.3f %10s %7.1f%%\n", "== SHAKE (Keccak) total",
           (double)shake / runs / 1e3, "-", 100.0 * (double)shake / wall_ns);
    printf("  %-34s %10.3f %10s %7.1f%%\n", "== NTT total",
           (double)ntt / runs / 1e3, "-", 100.0 * (double)ntt / wall_ns);
    printf("  %-34s %10.3f %10s %7.1f%%\n", "== decompose/hint total",
           (double)dec / runs / 1e3, "-", 100.0 * (double)dec / wall_ns);
    if (ntt > 0)
        printf("  >> SHAKE / NTT ratio: %.2fx\n", (double)shake / (double)ntt);
}

int main(int argc, char **argv) {
    int M = (argc > 1) ? atoi(argv[1]) : 300;
    if (M < 10) M = 10;

    printf("CLLS-Instance%d  M2.4 profiling checkpoint  (NTT build, -DCLLS_PROFILE)\n",
           CLLS_INSTANCE);
    printf("Params: n=%d q=%d k=%d l=%d eta=%d omega=%d gamma1=%d\n",
           CLLS_N, CLLS_Q, CLLS_K, CLLS_L, CLLS_ETA, CLLS_OMEGA, CLLS_GAMMA1);
    printf("Note: exclusive (non-double-counted) wall time per category;\n"
           "      %% is of the measured wall time of that operation.\n");

    /* Deterministic stream so retry counts (hence absolute timings) are
     * reproducible run to run. */
    uint8_t seed[32];
    for (int i = 0; i < 32; i++) seed[i] = (uint8_t)(0xA0 + i + CLLS_INSTANCE);
    clls_randombytes_seed(seed);

    const uint8_t id[] = "OBU-vehicle-0001";
    size_t idlen = sizeof(id) - 1;
    uint8_t msg[48];
    memcpy(msg, "speed=62kmh;pos=12.9716N,77.5946E;t=000000000000", sizeof(msg));
    size_t msglen = sizeof(msg);

    /* ---- Setup ---- */
    int setup_runs = M / 4 + 1;
    clls_kgc_state kgc;
    clls_prof_reset();
    double t0 = now_ms();
    for (int i = 0; i < setup_runs; i++) clls_setup(&kgc);
    double wall = now_ms() - t0;
    dump("Setup (KGC keygen)", setup_runs, wall);

    /* ---- Extract-Partial-Private-Key ---- */
    int ex_runs = M / 4 + 1;
    clls_partial_key pkey;
    clls_prof_reset();
    t0 = now_ms();
    for (int i = 0; i < ex_runs; i++) {
        int r = clls_extract_partial_private_key(&pkey, &kgc, id, idlen);
        if (r < 0) { fprintf(stderr, "Extract hit MAX_REJECTIONS\n"); return 1; }
    }
    wall = now_ms() - t0;
    dump("Extract-Partial-Private-Key", ex_runs, wall);

    /* build a full key pair to sign/verify with */
    polyveck x_a;
    uint8_t K1[SEEDBYTES], rho2[SEEDBYTES];
    clls_set_secret_value(&x_a, K1, rho2);
    clls_user_keys keys;
    clls_set_private_public_key(&keys, &kgc, &pkey, &x_a, K1, rho2);

    /* ---- Sign ---- */
    clls_signature sig;
    clls_prof_reset();
    t0 = now_ms();
    for (int i = 0; i < M; i++) {
        /* vary the message so we exercise fresh rejection loops */
        for (int b = 0; b < 6; b++)
            msg[41 + b] = (uint8_t)('0' + ((i >> (4 * b)) & 0xF));
        int r = clls_sign(&sig, &kgc, &keys, id, idlen, msg, msglen);
        if (r < 0) { fprintf(stderr, "Sign hit MAX_REJECTIONS\n"); return 1; }
    }
    wall = now_ms() - t0;
    dump("Sign", M, wall);

    /* fix a message + valid signature for the verify loop */
    for (int b = 0; b < 6; b++) msg[41 + b] = '7';
    if (clls_sign(&sig, &kgc, &keys, id, idlen, msg, msglen) < 0) return 1;
    if (!clls_verify(&sig, &kgc, keys.w1, id, idlen, msg, msglen)) {
        fprintf(stderr, "internal: fresh signature failed to verify\n");
        return 1;
    }

    /* ---- Verify ---- */
    clls_prof_reset();
    t0 = now_ms();
    for (int i = 0; i < M; i++)
        (void)clls_verify(&sig, &kgc, keys.w1, id, idlen, msg, msglen);
    wall = now_ms() - t0;
    dump("Verify", M, wall);

    printf("\n=== M2.4 verdict ===\n");
    printf("See the 'SHAKE / NTT ratio' lines above for Sign and Verify.\n"
           "ratio >> 1  -> Keccak dominates: prioritise NEON Keccak (Opt 2)\n"
           "               ahead of further NTT work.\n"
           "ratio ~< 1  -> NTT still material: NEON NTT (M2.3) stays first.\n");
    return 0;
}
