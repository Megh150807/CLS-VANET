/*
 * bench.c -- correctness test + benchmarking harness.
 *
 * Implements two of the project's core deliverables:
 *
 *   (1) CL-overhead isolation: per clls.h's file header, Setup/Sign/
 *       Verify are structurally "core-equivalent" cost (same shape as
 *       vanilla Dilithium), while Extract-Partial-Private-Key and the
 *       Set-Secret-Value/Set-Private-Key/Set-Public-Key key-combination
 *       step are 100% CL-specific (no vanilla-Dilithium equivalent
 *       exists). We report both buckets separately.
 *
 *   (2) Full latency distribution, not just the mean: mean, median,
 *       p95, p99, and worst-case (max) -- every reviewed CLLS/NTRU-CLS/
 *       LB-CLAS/V-PISL paper reports means only, which understates
 *       real-time risk given Dilithium/CLLS's rejection-sampling-driven
 *       latency variance.
 *
 * Usage: ./clls_bench_iN [iters]        (iters = per-algorithm count, default 200)
 *        ./clls_bench_iN --batch [n]    (RSU batch-verify sweep, or single n)
 *        ./clls_bench_iN --soak [secs]  (sustained Sign+Verify load with SoC
 *                                        temperature / clock / throttle
 *                                        telemetry -- for the Raspberry Pi
 *                                        thermal characterisation, default 600s)
 *        ./clls_bench_iN --pack [iters] (M5: wire-packing / beacon-framing
 *                                        overhead -- pack/unpack + beacon
 *                                        encode/decode/verify, on top of
 *                                        the Sign/Verify cost above)
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "clls.h"
#include "clls_batch.h"
#include "clls_pack.h"
#include "clls_beacon.h"

#define DEFAULT_ITERS 200

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da > db) - (da < db);
}

typedef struct {
    const char *name;
    double *samples;
    int n;
} timing_series;

static void report(timing_series *s) {
    double *sorted = malloc(sizeof(double) * (size_t)s->n);
    memcpy(sorted, s->samples, sizeof(double) * (size_t)s->n);
    qsort(sorted, (size_t)s->n, sizeof(double), cmp_double);

    double sum = 0;
    for (int i = 0; i < s->n; i++) sum += sorted[i];
    double mean = sum / s->n;
    double median = sorted[s->n / 2];
    double p95 = sorted[(int)(0.95 * (s->n - 1))];
    double p99 = sorted[(int)(0.99 * (s->n - 1))];
    double worst = sorted[s->n - 1];
    double best = sorted[0];

    printf("%-32s mean=%8.4f ms  median=%8.4f  p95=%8.4f  p99=%8.4f  "
           "best=%8.4f  worst=%8.4f  (n=%d)\n",
           s->name, mean, median, p95, p99, best, worst, s->n);

    free(sorted);
}

/* ---------------------------------------------------------------------
 * M3 (docs/M1-plan.md): RSU-side batch verification. Compares a naive
 * loop of clls_verify against one clls_verify_batch call, across a sweep
 * of batch sizes (or a single --batch <n>). The batch path shares the
 * A-matrix forward NTT across the whole batch instead of redoing it per
 * signature -- see src/clls/clls_batch.c.
 * ------------------------------------------------------------------- */
static int batch_mode(size_t single_n) {
    const size_t sweep[] = { 1, 8, 32, 90, 180 };
    size_t list[8];
    size_t nlist;
    size_t MAXN;
    if (single_n > 0) {
        list[0] = single_n;
        nlist = 1;
        MAXN = single_n;
    } else {
        nlist = sizeof(sweep) / sizeof(sweep[0]);
        for (size_t i = 0; i < nlist; i++) list[i] = sweep[i];
        MAXN = sweep[nlist - 1];
    }

    printf("=== M3: RSU-side batch verification (Optimization 5) ===\n");
    printf("CLLS-Instance%d   (180 ~= max vehicles in DSRC range, per brief)\n\n",
           CLLS_INSTANCE);

    clls_kgc_state *kgc = malloc(sizeof *kgc);
    clls_setup(kgc);

    clls_signature *sigs = malloc(sizeof(*sigs) * MAXN);
    poly (*w1)[CLLS_K] = malloc(sizeof(*w1) * MAXN);
    char (*ids)[24] = malloc(24 * MAXN);
    char (*msgs)[40] = malloc(40 * MAXN);
    size_t *idlens = malloc(sizeof(size_t) * MAXN);
    size_t *msglens = malloc(sizeof(size_t) * MAXN);
    const poly **w1p = malloc(sizeof(*w1p) * MAXN);
    const uint8_t **idp = malloc(sizeof(*idp) * MAXN);
    const uint8_t **msgp = malloc(sizeof(*msgp) * MAXN);
    uint8_t *res = malloc(MAXN ? MAXN : 1);
    if (!kgc || !sigs || !w1 || !ids || !msgs || !idlens || !msglens ||
        !w1p || !idp || !msgp || !res) {
        fprintf(stderr, "batch_mode: out of memory\n");
        return 1;
    }

    fprintf(stderr, "building %zu vehicle key-pairs + signatures...\n", MAXN);
    for (size_t j = 0; j < MAXN; j++) {
        idlens[j] = (size_t)snprintf(ids[j], 24, "OBU-veh-%04zu", j);
        msglens[j] = (size_t)snprintf(msgs[j], 40, "spd=%02zu;t=17251900%05zu",
                                      40 + j % 40, j);
        clls_partial_key pk;
        if (clls_extract_partial_private_key(&pk, kgc, (const uint8_t *)ids[j],
                                             idlens[j]) < 0) {
            fprintf(stderr, "Extract hit MAX_REJECTIONS at j=%zu\n", j);
            return 1;
        }
        polyveck x_a;
        uint8_t K1[SEEDBYTES], rho2[SEEDBYTES];
        clls_set_secret_value(&x_a, K1, rho2);
        clls_user_keys keys;
        clls_set_private_public_key(&keys, kgc, &pk, &x_a, K1, rho2);
        memcpy(w1[j], keys.w1, sizeof(w1[j]));
        if (clls_sign(&sigs[j], kgc, &keys, (const uint8_t *)ids[j], idlens[j],
                      (const uint8_t *)msgs[j], msglens[j]) < 0) {
            fprintf(stderr, "Sign hit MAX_REJECTIONS at j=%zu\n", j);
            return 1;
        }
        w1p[j] = w1[j];
        idp[j] = (const uint8_t *)ids[j];
        msgp[j] = (const uint8_t *)msgs[j];
        if ((j + 1) % 30 == 0 || j + 1 == MAXN)
            fprintf(stderr, "  ...%zu/%zu\n", j + 1, MAXN);
    }

    int acc = clls_verify_batch(sigs, kgc, w1p, idp, idlens, msgp, msglens,
                                MAXN, res);
    printf("correctness: batch(%zu) accepted %d/%zu -- %s\n\n", MAXN, acc, MAXN,
           acc == (int)MAXN ? "OK" : "*** FAIL ***");

    printf("%-5s %13s %13s %9s %13s %13s\n", "n", "loop us/sig",
           "batch us/sig", "speedup", "loop sig/s", "batch sig/s");
    for (size_t k = 0; k < nlist; k++) {
        size_t n = list[k];
        if (n == 0 || n > MAXN) continue;
        int rounds = (int)(8000 / n);
        if (rounds < 60) rounds = 60;
        if (rounds > 400) rounds = 400;

        /* cross-check the batch result against the scalar loop for this n */
        int mism = 0;
        (void)clls_verify_batch(sigs, kgc, w1p, idp, idlens, msgp, msglens, n,
                                res);
        for (size_t j = 0; j < n; j++) {
            int s = clls_verify(&sigs[j], kgc, w1p[j], idp[j], idlens[j],
                                msgp[j], msglens[j]);
            if (s != res[j]) mism++;
        }

        /* interleave the two measurements so any thermal/turbo drift hits
         * both equally */
        double loop_ms = 0, batch_ms = 0;
        for (int r = 0; r < rounds; r++) {
            double t0 = now_ms();
            for (size_t j = 0; j < n; j++)
                (void)clls_verify(&sigs[j], kgc, w1p[j], idp[j], idlens[j],
                                  msgp[j], msglens[j]);
            loop_ms += now_ms() - t0;

            t0 = now_ms();
            (void)clls_verify_batch(sigs, kgc, w1p, idp, idlens, msgp, msglens,
                                    n, res);
            batch_ms += now_ms() - t0;
        }
        loop_ms /= rounds;
        batch_ms /= rounds;

        printf("%-5zu %13.3f %13.3f %8.2fx %13.0f %13.0f%s\n", n,
               loop_ms * 1000.0 / n, batch_ms * 1000.0 / n,
               loop_ms / batch_ms, (double)n / (loop_ms / 1000.0),
               (double)n / (batch_ms / 1000.0),
               mism ? "  *** MISMATCH ***" : "");
    }

    free(kgc); free(sigs); free(w1); free(ids); free(msgs); free(idlens);
    free(msglens); free(w1p); free(idp); free(msgp); free(res);
    return 0;
}

/* ---------------------------------------------------------------------------
 * --soak <seconds>: sustained recurring-op load (Sign + Verify) with periodic
 * SoC telemetry, for the Raspberry Pi thermal-throttle characterisation
 * (docs/M2.3-neon-prep.md on-device checklist step 5). Establishes one key
 * pair up front, then loops Sign+Verify for the whole duration and compares a
 * cold window (first samples) against a hot window (last samples) -- i.e.
 * "does the latency tail get worse once the SoC heats up and clocks down?".
 * ------------------------------------------------------------------------- */
static long read_long_file(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    long v = -1;
    if (fscanf(f, "%ld", &v) != 1) v = -1;
    fclose(f);
    return v;
}

/* Pi-only: throttled=0x0 is healthy. bit0 under-voltage now, bit1 ARM-freq
 * capped now, bit2 currently throttled; bits 16-19 = "has occurred since
 * boot". Returns (unsigned long)-1 if vcgencmd is unavailable. */
static unsigned long read_throttled(void) {
    FILE *p = popen("vcgencmd get_throttled 2>/dev/null", "r");
    if (!p) return (unsigned long)-1;
    unsigned long v = (unsigned long)-1;
    if (fscanf(p, "throttled=0x%lx", &v) != 1) v = (unsigned long)-1;
    pclose(p);
    return v;
}

static double pctl(const double *sorted, int n, double q) {
    if (n <= 0) return 0.0;
    int idx = (int)(q * (n - 1));
    if (idx < 0) idx = 0;
    if (idx >= n) idx = n - 1;
    return sorted[idx];
}

static void window_stats(const char *label, const double *v, int n) {
    double *s = malloc(sizeof(double) * (size_t)n);
    if (!s) return;
    memcpy(s, v, sizeof(double) * (size_t)n);
    qsort(s, (size_t)n, sizeof(double), cmp_double);
    double sum = 0;
    for (int i = 0; i < n; i++) sum += s[i];
    printf("  %-5s n=%7d  mean=%7.3f  median=%7.3f  p95=%7.3f  p99=%7.3f  "
           "worst=%8.3f ms\n",
           label, n, sum / n, pctl(s, n, 0.5), pctl(s, n, 0.95),
           pctl(s, n, 0.99), s[n - 1]);
    free(s);
}

static int soak_mode(int seconds) {
    printf("CLLS-Instance%d SOAK -- %d s sustained Sign+Verify\n",
           CLLS_INSTANCE, seconds);
    printf("Params: k=%d l=%d eta=%d beta=%d gamma1=%d\n\n",
           CLLS_K, CLLS_L, CLLS_ETA, CLLS_BETA, CLLS_GAMMA1);

    const uint8_t id[] = "OBU-vehicle-0001";
    size_t idlen = sizeof(id) - 1;
    /* clls_sign is deterministic in (key, message): signing one fixed message
     * repeatedly would do identical work every time and never exercise the
     * rejection-count tail. A real OBU signs a *different* beacon every
     * ~100 ms (position/speed/time all change), so we mutate the payload each
     * iteration -- this is what makes the soak's tail statistics meaningful. */
    uint8_t msg[64] = "beacon;seq=0000000000;spd=62;pos=12.9716N,77.5946E";
    size_t msglen = strlen((const char *)msg);

    /* one key establishment up front; the soak exercises only the recurring
     * per-message ops (Sign on the OBU, Verify on the RSU). */
    clls_kgc_state kgc;
    clls_setup(&kgc);
    clls_partial_key pkey;
    if (clls_extract_partial_private_key(&pkey, &kgc, id, idlen) < 0) {
        fprintf(stderr, "soak: extract exceeded MAX_REJECTIONS\n");
        return 1;
    }
    polyveck x_a;
    uint8_t K1[SEEDBYTES], rho2[SEEDBYTES];
    clls_set_secret_value(&x_a, K1, rho2);
    clls_user_keys keys;
    clls_set_private_public_key(&keys, &kgc, &pkey, &x_a, K1, rho2);

    size_t cap = 1u << 16, n = 0;
    double *sign_ms = malloc(sizeof(double) * cap);
    double *verify_ms = malloc(sizeof(double) * cap);
    int *sign_rej = malloc(sizeof(int) * cap);
    if (!sign_ms || !verify_ms || !sign_rej) {
        fprintf(stderr, "soak: out of memory\n");
        return 1;
    }

    const double t_start = now_ms();
    double next_report = t_start + 5000.0;
    unsigned long throttled_seen = 0;
    int correctness_failures = 0;

    printf("   t(s)     sigs   sign_med  sign_p99  sign_max    degC    MHz  throttled\n");

    for (;;) {
        const double nowc = now_ms();
        const double elapsed = nowc - t_start;
        if (elapsed >= (double)seconds * 1000.0) break;

        if (n == cap) {
            size_t ncap = cap * 2;
            double *a = realloc(sign_ms, sizeof(double) * ncap);
            double *b = realloc(verify_ms, sizeof(double) * ncap);
            int *c = realloc(sign_rej, sizeof(int) * ncap);
            if (!a || !b || !c) {
                fprintf(stderr, "soak: out of memory (grow)\n");
                return 1;
            }
            sign_ms = a; verify_ms = b; sign_rej = c; cap = ncap;
        }

        /* stamp a fresh 10-digit sequence number into msg[11..20] (no NUL) so
         * every signature is a distinct workload -- see note above. */
        unsigned long q = (unsigned long)n;
        for (int d = 9; d >= 0; d--) { msg[11 + d] = (uint8_t)('0' + q % 10); q /= 10; }

        clls_signature sig;
        double t0 = now_ms();
        int r = clls_sign(&sig, &kgc, &keys, id, idlen, msg, msglen);
        sign_ms[n] = now_ms() - t0;
        if (r < 0) {
            fprintf(stderr, "soak: sign exceeded MAX_REJECTIONS\n");
            return 1;
        }
        sign_rej[n] = r;

        t0 = now_ms();
        int ok = clls_verify(&sig, &kgc, keys.w1, id, idlen, msg, msglen);
        verify_ms[n] = now_ms() - t0;
        if (!ok) correctness_failures++;
        n++;

        if (nowc >= next_report) {
            int w = n < 512 ? (int)n : 512;
            double *tmp = malloc(sizeof(double) * (size_t)w);
            double med = 0, p99 = 0, mx = 0;
            if (tmp) {
                memcpy(tmp, sign_ms + n - (size_t)w, sizeof(double) * (size_t)w);
                qsort(tmp, (size_t)w, sizeof(double), cmp_double);
                med = pctl(tmp, w, 0.5);
                p99 = pctl(tmp, w, 0.99);
                mx = tmp[w - 1];
                free(tmp);
            }
            long temp_mC = read_long_file("/sys/class/thermal/thermal_zone0/temp");
            long khz =
                read_long_file("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq");
            unsigned long thr = read_throttled();
            if (thr != (unsigned long)-1) throttled_seen |= thr;

            printf("  %5.0f  %7zu   %8.3f  %8.3f  %8.3f  ",
                   elapsed / 1000.0, n, med, p99, mx);
            if (temp_mC >= 0) printf("%6.1f  ", (double)temp_mC / 1000.0);
            else              printf("   n/a  ");
            if (khz > 0) printf("%5ld  ", khz / 1000);
            else         printf("  n/a  ");
            if (thr != (unsigned long)-1) printf("0x%lx\n", thr);
            else                          printf("n/a\n");
            fflush(stdout);

            next_report += 5000.0;
        }
    }

    printf("\n=== SOAK summary (%zu signatures over %d s) ===\n", n, seconds);
    if (correctness_failures)
        printf("!! %d verify failures during soak -- numbers suspect\n",
               correctness_failures);

    int win = (n / 10 < 1) ? 1 : (int)(n / 10);
    printf("Sign latency, cold vs hot (first vs last %d signatures):\n", win);
    window_stats("cold", sign_ms, win);
    window_stats("hot", sign_ms + (n - (size_t)win), win);
    printf("Sign latency, whole run:\n");
    window_stats("all", sign_ms, (int)n);
    printf("Verify latency, whole run:\n");
    window_stats("all", verify_ms, (int)n);

    long rej_cold = 0, rej_hot = 0;
    for (int i = 0; i < win; i++) {
        rej_cold += sign_rej[i];
        rej_hot += sign_rej[n - (size_t)win + (size_t)i];
    }
    printf("Sign retries: cold avg=%.2f   hot avg=%.2f\n",
           (double)rej_cold / win, (double)rej_hot / win);

    int over10 = 0, over25 = 0;
    for (size_t i = 0; i < n; i++) {
        if (sign_ms[i] > 10.0) over10++;
        if (sign_ms[i] > 25.0) over25++;
    }
    printf("Sign > 10 ms: %d/%zu (%.2f%%)    > 25 ms: %d/%zu (%.2f%%)\n",
           over10, n, 100.0 * over10 / (double)n,
           over25, n, 100.0 * over25 / (double)n);
    printf("Throttle bits seen: 0x%lx  (0x0 healthy; bit2 throttled-now, "
           "bit18 throttled-since-boot)\n", throttled_seen);

    free(sign_ms);
    free(verify_ms);
    free(sign_rej);
    return correctness_failures ? 1 : 0;
}

/* ---------------------------------------------------------------------
 * M5 (docs/M5-packet-protocol.md): wire-packing / beacon-framing
 * overhead -- how much it costs to turn a signature into CLLS_SIGBYTES
 * on the wire and back, and to build/parse/verify a full BEACON frame,
 * on top of the Sign/Verify cost the default mode above already reports.
 * ------------------------------------------------------------------- */
static int pack_mode(int iters) {
    if (iters <= 0) iters = DEFAULT_ITERS;
    printf("=== M5: wire-packing / beacon-framing overhead ===\n");
    printf("CLLS-Instance%d, n=%d\n\n", CLLS_INSTANCE, iters);

    clls_kgc_state kgc;
    clls_setup(&kgc);
    const uint8_t id[] = "OBU-vehicle-0001";
    size_t idlen = sizeof(id) - 1;

    clls_partial_key pkey;
    if (clls_extract_partial_private_key(&pkey, &kgc, id, idlen) < 0) {
        fprintf(stderr, "pack_mode: extract failed\n");
        return 1;
    }
    polyveck xa;
    uint8_t K1[SEEDBYTES], rho2[SEEDBYTES];
    clls_set_secret_value(&xa, K1, rho2);
    clls_user_keys keys;
    clls_set_private_public_key(&keys, &kgc, &pkey, &xa, K1, rho2);

    clls_signature sig;
    if (clls_sign(&sig, &kgc, &keys, id, idlen, (const uint8_t *)"warmup", 6) < 0) {
        fprintf(stderr, "pack_mode: warmup sign failed\n");
        return 1;
    }

    double *sig_pack = malloc(sizeof(double) * (size_t)iters);
    double *sig_unpack = malloc(sizeof(double) * (size_t)iters);
    double *userpk_pack = malloc(sizeof(double) * (size_t)iters);
    double *userpk_unpack = malloc(sizeof(double) * (size_t)iters);
    double *kgcpk_pack = malloc(sizeof(double) * (size_t)iters);
    double *kgcpk_unpack = malloc(sizeof(double) * (size_t)iters);
    double *beacon_encode = malloc(sizeof(double) * (size_t)iters);
    double *beacon_decode = malloc(sizeof(double) * (size_t)iters);
    double *beacon_verify = malloc(sizeof(double) * (size_t)iters);
    if (!sig_pack || !sig_unpack || !userpk_pack || !userpk_unpack ||
        !kgcpk_pack || !kgcpk_unpack || !beacon_encode || !beacon_decode ||
        !beacon_verify) {
        fprintf(stderr, "pack_mode: out of memory\n");
        return 1;
    }

    uint8_t sigbuf[CLLS_SIGBYTES];
    uint8_t userpkbuf[CLLS_USERPK_BYTES];
    uint8_t kgcpkbuf[CLLS_KGCPK_BYTES];
    clls_signature sig_tmp;
    poly w1_tmp[CLLS_K];
    uint8_t rho_tmp[SEEDBYTES];
    poly t1_tmp[CLLS_K];
    uint8_t beaconbuf[CLLS_BEACON_FRAME_LEN(CLLS_ID_MAXLEN, CLLS_APP_MAXLEN)];
    /* Fresh seq stamped into a fixed-shape app payload each iteration --
     * same reason as --soak: clls_sign is deterministic in (key,msg), so
     * a fixed payload would never exercise fresh Sign work inside encode. */
    uint8_t app[64] = "beacon;seq=0000000000;spd=62;pos=12.9716N,77.5946E";
    uint16_t applen = (uint16_t)strlen((const char *)app);
    size_t framelen = 0;

    for (int i = 0; i < iters; i++) {
        double t0, t1;

        t0 = now_ms(); clls_pack_sig(sigbuf, &sig); t1 = now_ms();
        sig_pack[i] = t1 - t0;

        t0 = now_ms(); clls_unpack_sig(&sig_tmp, sigbuf); t1 = now_ms();
        sig_unpack[i] = t1 - t0;

        t0 = now_ms(); clls_pack_userpk(userpkbuf, keys.w1); t1 = now_ms();
        userpk_pack[i] = t1 - t0;

        t0 = now_ms(); clls_unpack_userpk(w1_tmp, userpkbuf); t1 = now_ms();
        userpk_unpack[i] = t1 - t0;

        t0 = now_ms(); clls_pack_kgcpk(kgcpkbuf, kgc.rho, kgc.t1.vec); t1 = now_ms();
        kgcpk_pack[i] = t1 - t0;

        t0 = now_ms(); clls_unpack_kgcpk(rho_tmp, t1_tmp, kgcpkbuf); t1 = now_ms();
        kgcpk_unpack[i] = t1 - t0;

        unsigned long q = (unsigned long)i;
        for (int d = 9; d >= 0; d--) {
            app[11 + d] = (uint8_t)('0' + q % 10);
            q /= 10;
        }

        t0 = now_ms();
        framelen = clls_beacon_encode(beaconbuf, sizeof(beaconbuf), 1, id,
                                       (uint8_t)idlen, (uint32_t)i,
                                       1700000000000ull + (uint64_t)i, app,
                                       applen, &kgc, &keys);
        t1 = now_ms();
        beacon_encode[i] = t1 - t0;
        if (framelen == 0) {
            fprintf(stderr, "pack_mode: beacon_encode failed\n");
            return 1;
        }

        clls_beacon_t b;
        t0 = now_ms();
        int drc = clls_beacon_decode(&b, beaconbuf, framelen);
        t1 = now_ms();
        beacon_decode[i] = t1 - t0;
        if (drc != 0) {
            fprintf(stderr, "pack_mode: beacon_decode failed\n");
            return 1;
        }

        t0 = now_ms();
        int ok = clls_beacon_verify(&b, &kgc, keys.w1);
        t1 = now_ms();
        beacon_verify[i] = t1 - t0;
        if (!ok) {
            fprintf(stderr, "pack_mode: beacon_verify failed\n");
            return 1;
        }
    }

    timing_series s;
    s.n = iters;
    s.samples = sig_pack;       s.name = "clls_pack_sig";                    report(&s);
    s.samples = sig_unpack;     s.name = "clls_unpack_sig";                  report(&s);
    s.samples = userpk_pack;    s.name = "clls_pack_userpk";                 report(&s);
    s.samples = userpk_unpack;  s.name = "clls_unpack_userpk";               report(&s);
    s.samples = kgcpk_pack;     s.name = "clls_pack_kgcpk";                  report(&s);
    s.samples = kgcpk_unpack;   s.name = "clls_unpack_kgcpk";                report(&s);
    s.samples = beacon_encode;  s.name = "clls_beacon_encode (incl. Sign)";  report(&s);
    s.samples = beacon_decode;  s.name = "clls_beacon_decode";               report(&s);
    s.samples = beacon_verify;  s.name = "clls_beacon_verify (incl. Verify)"; report(&s);

    printf("\nwire sizes: sig=%u B  userpk=%u B  kgcpk=%u B  beacon_frame=%zu B\n",
           (unsigned)CLLS_SIGBYTES, (unsigned)CLLS_USERPK_BYTES,
           (unsigned)CLLS_KGCPK_BYTES, framelen);

    free(sig_pack); free(sig_unpack); free(userpk_pack); free(userpk_unpack);
    free(kgcpk_pack); free(kgcpk_unpack); free(beacon_encode);
    free(beacon_decode); free(beacon_verify);
    return 0;
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--batch") == 0) {
            size_t single = (i + 1 < argc) ? (size_t)strtoul(argv[i + 1], NULL, 10)
                                           : 0;
            return batch_mode(single);
        }
        if (strcmp(argv[i], "--soak") == 0) {
            int secs = (i + 1 < argc) ? atoi(argv[i + 1]) : 600;
            if (secs <= 0) secs = 600;
            return soak_mode(secs);
        }
        if (strcmp(argv[i], "--pack") == 0) {
            int piters = (i + 1 < argc) ? atoi(argv[i + 1]) : DEFAULT_ITERS;
            return pack_mode(piters);
        }
    }

    int N = (argc > 1) ? atoi(argv[1]) : DEFAULT_ITERS;
    if (N <= 0) {
        fprintf(stderr, "iteration count must be a positive integer\n");
        return 2;
    }
    printf("CLLS-Instance%d benchmark -- %d iterations per algorithm\n",
           CLLS_INSTANCE, N);
    printf("Params: n=%d q=%d k=%d l=%d eta=%d beta=%d omega=%d "
           "gamma1=%d gamma2=%d\n\n",
           CLLS_N, CLLS_Q, CLLS_K, CLLS_L, CLLS_ETA, CLLS_BETA, CLLS_OMEGA,
           CLLS_GAMMA1, CLLS_GAMMA2);

    const uint8_t id[] = "OBU-vehicle-0001";
    size_t idlen = sizeof(id) - 1;
    const uint8_t msg[] = "speed=62kmh;pos=12.9716N,77.5946E;t=1725190000";
    size_t msglen = sizeof(msg) - 1;

    double *t_setup = malloc(sizeof(double) * (size_t)N);
    double *t_extract = malloc(sizeof(double) * (size_t)N);
    double *t_setkeys = malloc(sizeof(double) * (size_t)N);
    double *t_sign = malloc(sizeof(double) * (size_t)N);
    double *t_verify = malloc(sizeof(double) * (size_t)N);
    double *sorted = malloc(sizeof(double) * (size_t)N);
    if (!t_setup || !t_extract || !t_setkeys || !t_sign || !t_verify || !sorted) {
        fprintf(stderr, "out of memory for %d iterations\n", N);
        return 2;
    }

    int extract_retries_total = 0, sign_retries_total = 0;
    int extract_retries_max = 0, sign_retries_max = 0;
    int correctness_failures = 0;

    for (int i = 0; i < N; i++) {
        clls_kgc_state kgc;
        double t0 = now_ms();
        clls_setup(&kgc);
        t_setup[i] = now_ms() - t0;

        clls_partial_key pkey;
        t0 = now_ms();
        int retries = clls_extract_partial_private_key(&pkey, &kgc, id, idlen);
        t_extract[i] = now_ms() - t0;
        if (retries < 0) { fprintf(stderr, "Extract exceeded MAX_REJECTIONS\n"); exit(1); }
        extract_retries_total += retries;
        if (retries > extract_retries_max) extract_retries_max = retries;

        if (!clls_verify_partial_key(&kgc, id, idlen, &pkey)) {
            fprintf(stderr, "FAIL: partial key self-check rejected at i=%d\n", i);
            correctness_failures++;
        }

        polyveck x_a;
        uint8_t K1[SEEDBYTES], rho2[SEEDBYTES];
        clls_set_secret_value(&x_a, K1, rho2);

        clls_user_keys keys;
        t0 = now_ms();
        clls_set_private_public_key(&keys, &kgc, &pkey, &x_a, K1, rho2);
        t_setkeys[i] = now_ms() - t0;

        clls_signature sig;
        t0 = now_ms();
        int sretries = clls_sign(&sig, &kgc, &keys, id, idlen, msg, msglen);
        t_sign[i] = now_ms() - t0;
        if (sretries < 0) { fprintf(stderr, "Sign exceeded MAX_REJECTIONS\n"); exit(1); }
        sign_retries_total += sretries;
        if (sretries > sign_retries_max) sign_retries_max = sretries;

        t0 = now_ms();
        int ok = clls_verify(&sig, &kgc, keys.w1, id, idlen, msg, msglen);
        t_verify[i] = now_ms() - t0;
        if (!ok) {
            fprintf(stderr, "FAIL: valid signature rejected at i=%d\n", i);
            correctness_failures++;
        }

        /* negative test: tampered message must be rejected */
        uint8_t tampered[64];
        memcpy(tampered, msg, msglen);
        tampered[0] ^= 0x01;
        if (clls_verify(&sig, &kgc, keys.w1, id, idlen, tampered, msglen)) {
            fprintf(stderr, "FAIL: tampered message incorrectly accepted at i=%d\n", i);
            correctness_failures++;
        }

        if ((i + 1) % 20 == 0 || i == N - 1)
            fprintf(stderr, "  ...%d/%d\n", i + 1, N);
    }

    printf("\n=== Correctness ===\n");
    if (correctness_failures == 0)
        printf("PASS: all %d rounds verified correctly "
               "(valid sigs accepted, tampered messages rejected,\n"
               "partial-key self-checks passed).\n", N);
    else
        printf("FAIL: %d correctness failures out of %d rounds -- DO NOT "
               "trust benchmark numbers until fixed.\n", correctness_failures, N);

    printf("\n=== Per-algorithm latency (full distribution, not just mean) ===\n");
    timing_series s_setup = {"Setup (KGC keygen)", t_setup, N};
    timing_series s_extract = {"Extract-Partial-Private-Key (KGC)", t_extract, N};
    timing_series s_setkeys = {"Set-Private/Public-Key (user)", t_setkeys, N};
    timing_series s_sign = {"Sign", t_sign, N};
    timing_series s_verify = {"Verify", t_verify, N};
    report(&s_setup);
    report(&s_extract);
    report(&s_setkeys);
    report(&s_sign);
    report(&s_verify);

    printf("\n=== CL-overhead isolation ===\n");
    printf("(Setup/Sign/Verify are structurally 'core-equivalent' to vanilla\n"
           " Dilithium; Extract + Set-Private/Public-Key have NO vanilla-\n"
           " Dilithium equivalent -- this is the certificateless 'knob-lock'\n"
           " cost, isolated below.)\n\n");
    double sum_core = 0, sum_cl = 0;
    for (int i = 0; i < N; i++) {
        sum_core += t_setup[i] + t_sign[i] + t_verify[i];
        sum_cl += t_extract[i] + t_setkeys[i];
    }
    double total = sum_core + sum_cl;
    printf("Dilithium-core-equivalent total: %8.3f ms  (%.1f%% of total)\n",
           sum_core, 100.0 * sum_core / total);
    printf("CL-specific (knob-lock) total:   %8.3f ms  (%.1f%% of total)\n",
           sum_cl, 100.0 * sum_cl / total);

    printf("\n=== Rejection-sampling behavior ===\n");
    printf("Extract: avg retries=%.2f  max retries seen=%d\n",
           (double)extract_retries_total / N, extract_retries_max);
    printf("Sign:    avg retries=%.2f  max retries seen=%d\n",
           (double)sign_retries_total / N, sign_retries_max);

    printf("\n=== VANET real-time budget check (3GPP TS 22.186: 10-25ms) ===\n");
    /* signing is the recurring op */
    memcpy(sorted, t_sign, sizeof(double) * (size_t)N);
    qsort(sorted, (size_t)N, sizeof(double), cmp_double);
    int within10 = 0, within25 = 0;
    for (int i = 0; i < N; i++) {
        if (sorted[i] <= 10.0) within10++;
        if (sorted[i] <= 25.0) within25++;
    }
    printf("Signing runs within 10ms: %d/%d (%.1f%%)\n", within10, N, 100.0*within10/N);
    printf("Signing runs within 25ms: %d/%d (%.1f%%)\n", within25, N, 100.0*within25/N);

    free(sorted);
    free(t_setup); free(t_extract); free(t_setkeys); free(t_sign); free(t_verify);
    return correctness_failures ? 1 : 0;
}
