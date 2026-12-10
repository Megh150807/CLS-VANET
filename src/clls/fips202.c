/*
 * fips202.c -- portable reference Keccak-f[1600] / SHAKE256.
 *
 * Standard sponge construction over the well-known Keccak-f[1600]
 * permutation (24 rounds, 5x5x64-bit state). This follows the canonical
 * public-domain reference algorithm structure (round constants, rotation
 * offsets, rho/pi/chi/iota steps) as specified in FIPS 202 / the original
 * Keccak team reference code. No external dependency required.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>
#include "fips202.h"

static const uint64_t KECCAK_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL,
    0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL,
    0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL,
    0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL,
    0x0000000080000001ULL, 0x8000000080008008ULL
};

static const unsigned int RHO[24] = {
     1,  3,  6, 10, 15, 21, 28, 36, 45, 55,  2, 14,
    27, 41, 56,  8, 25, 43, 62, 18, 39, 61, 20, 44
};

static const unsigned int PI[24] = {
    10,  7, 11, 17, 18,  3,  5, 16,  8, 21, 24,  4,
    15, 23, 19, 13, 12,  2, 20, 14, 22,  9,  6,  1
};

static inline uint64_t rotl64(uint64_t x, unsigned int n) {
    return (x << n) | (x >> (64U - n));
}

static void keccak_f1600(uint64_t s[25]) {
    unsigned int round, i;
    uint64_t bc[5], t;

    for (round = 0; round < 24; round++) {
        /* theta */
        for (i = 0; i < 5; i++)
            bc[i] = s[i] ^ s[i + 5] ^ s[i + 10] ^ s[i + 15] ^ s[i + 20];
        for (i = 0; i < 5; i++) {
            t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            s[i]      ^= t; s[i + 5]  ^= t; s[i + 10] ^= t;
            s[i + 15] ^= t; s[i + 20] ^= t;
        }

        /* rho + pi */
        t = s[1];
        for (i = 0; i < 24; i++) {
            unsigned int j = PI[i];
            uint64_t tmp = s[j];
            s[j] = rotl64(t, RHO[i]);
            t = tmp;
        }

        /* chi */
        for (unsigned int row = 0; row < 25; row += 5) {
            uint64_t a0 = s[row], a1 = s[row+1], a2 = s[row+2],
                     a3 = s[row+3], a4 = s[row+4];
            s[row]   = a0 ^ (~a1 & a2);
            s[row+1] = a1 ^ (~a2 & a3);
            s[row+2] = a2 ^ (~a3 & a4);
            s[row+3] = a3 ^ (~a4 & a0);
            s[row+4] = a4 ^ (~a0 & a1);
        }

        /* iota */
        s[0] ^= KECCAK_RC[round];
    }
}

void shake256_init(keccak_state *state) {
    memset(state->s, 0, sizeof(state->s));
    state->pos = 0;
}

void shake256_absorb(keccak_state *state, const uint8_t *in, size_t inlen) {
    size_t i;
    uint8_t *sb = (uint8_t *)state->s;

    while (inlen > 0) {
        size_t chunk = SHAKE256_RATE - state->pos;
        if (chunk > inlen) chunk = inlen;
        for (i = 0; i < chunk; i++)
            sb[state->pos + i] ^= in[i];
        state->pos += (unsigned int)chunk;
        in += chunk;
        inlen -= chunk;
        if (state->pos == SHAKE256_RATE) {
            keccak_f1600(state->s);
            state->pos = 0;
        }
    }
}

void shake256_finalize(keccak_state *state) {
    uint8_t *sb = (uint8_t *)state->s;
    sb[state->pos] ^= 0x1F;               /* SHAKE domain separation byte */
    sb[SHAKE256_RATE - 1] ^= 0x80;        /* pad10*1 final bit */
    keccak_f1600(state->s);
    state->pos = 0;
}

void shake256_squeeze(uint8_t *out, size_t outlen, keccak_state *state) {
    uint8_t *sb = (uint8_t *)state->s;
    while (outlen > 0) {
        size_t chunk = SHAKE256_RATE - state->pos;
        if (chunk > outlen) chunk = outlen;
        memcpy(out, sb + state->pos, chunk);
        state->pos += (unsigned int)chunk;
        out += chunk;
        outlen -= chunk;
        if (outlen > 0 && state->pos == SHAKE256_RATE) {
            keccak_f1600(state->s);
            state->pos = 0;
        }
    }
}

void shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen) {
    keccak_state state;
    shake256_init(&state);
    shake256_absorb(&state, in, inlen);
    shake256_finalize(&state);
    shake256_squeeze(out, outlen, &state);
}
