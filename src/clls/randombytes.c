/*
 * randombytes.c -- see randombytes.h.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>
#include "randombytes.h"
#include "fips202.h"

static int g_seeded = 0;
static keccak_state g_stream;

void clls_randombytes_seed(const uint8_t seed[32]) {
    shake256_init(&g_stream);
    shake256_absorb(&g_stream, seed, 32);
    shake256_finalize(&g_stream);
    g_seeded = 1;
}

void clls_randombytes_reset(void) {
    g_seeded = 0;
}

void randombytes(uint8_t *out, size_t len) {
    if (g_seeded) {
        shake256_squeeze(out, len, &g_stream);
        return;
    }

    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) {
        /* extremely unlikely on Linux/Pi; fail loudly rather than
         * silently degrade randomness quality */
        fprintf(stderr, "FATAL: cannot open /dev/urandom\n");
        exit(1);
    }
    size_t got = fread(out, 1, len, f);
    fclose(f);
    if (got != len) {
        fprintf(stderr, "FATAL: short read from /dev/urandom\n");
        exit(1);
    }
}
