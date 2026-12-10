/*
 * randombytes.h -- system randomness for CLLS Setup/Extract/Sign, plus a
 * deterministic seeded mode for reproducible tests (docs/M1-plan.md M1.2).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef CLLS_RANDOMBYTES_H
#define CLLS_RANDOMBYTES_H
#include <stddef.h>
#include <stdint.h>

/* Fills out[0..len) with randomness. Draws from the deterministic SHAKE256
 * stream set up by clls_randombytes_seed() if one is active; otherwise
 * reads /dev/urandom (the bench default). */
void randombytes(uint8_t *out, size_t len);

/* Switches randombytes() to a deterministic mode: all subsequent calls
 * squeeze from SHAKE256(seed). For reproducible tests only -- never used
 * by src/bench (which always wants fresh system randomness). Call again
 * with a new seed to reset the stream (e.g. once per test case). */
void clls_randombytes_seed(const uint8_t seed[32]);

/* Reverts to the /dev/urandom default (undoes clls_randombytes_seed). */
void clls_randombytes_reset(void);

#endif
