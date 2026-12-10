/*
 * fips202.h
 *
 * Minimal SHAKE256 (Keccak-based extendable-output function) API, per
 * FIPS 202. This is our portable-C baseline for the hash function CLLS
 * uses throughout (ExpandA, ExpandMask, CRH, H1, H2 are all built on
 * SHAKE256, per the paper's Section 5.1).
 *
 * This is intentionally the *unoptimized* reference implementation.
 * NEON-vectorized Keccak (parallel-lane permutation) is a separate,
 * later optimization target (see project brief, Optimization 2) --
 * profiling determines whether it's worth doing before committing to it.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef FIPS202_H
#define FIPS202_H

#include <stddef.h>
#include <stdint.h>

#define SHAKE256_RATE 136

typedef struct {
    uint64_t s[25];
    unsigned int pos;
} keccak_state;

void shake256_init(keccak_state *state);
void shake256_absorb(keccak_state *state, const uint8_t *in, size_t inlen);
void shake256_finalize(keccak_state *state);
void shake256_squeeze(uint8_t *out, size_t outlen, keccak_state *state);

/* One-shot convenience wrapper: out = SHAKE256(in, inlen), outlen bytes */
void shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);

#endif /* FIPS202_H */
