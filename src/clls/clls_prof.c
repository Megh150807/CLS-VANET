/*
 * clls_prof.c -- see clls_prof.h.
 *
 * Only compiled meaningfully when CLLS_PROFILE is defined (the
 * clls_profbench_i{N} targets). The whole translation unit is empty
 * otherwise, so it is harmless to keep in _CLLS_SCHEME_SOURCES.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#define _POSIX_C_SOURCE 200809L

#include "clls_prof.h"

#ifdef CLLS_PROFILE

#include <time.h>

/* Single-threaded: the accumulators below are module-global state, shared
 * with no synchronisation. That is fine -- the only consumer is
 * src/bench/profbench.c, a single-threaded diagnostic harness. Never link
 * this (i.e. never define CLLS_PROFILE) into anything concurrent. */

#define CLLS_PROF_STACK_MAX 32

static uint64_t g_ns[CLLS_PROF_NCAT];
static uint64_t g_calls[CLLS_PROF_NCAT];

struct frame {
    int cat;
    uint64_t start;   /* when this frame (re)started running */
};
static struct frame g_stack[CLLS_PROF_STACK_MAX];
static int g_top = -1;   /* index of the currently-running frame, -1 = idle */

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

void clls_prof_begin(int cat) {
    if (cat < 0 || cat >= CLLS_PROF_NCAT) return;
    uint64_t t = now_ns();
    if (g_top >= 0) {
        /* charge the parent for the slice that just ended */
        struct frame *p = &g_stack[g_top];
        g_ns[p->cat] += t - p->start;
    }
    if (g_top + 1 < CLLS_PROF_STACK_MAX) {
        g_stack[++g_top] = (struct frame){ cat, t };
    }
    g_calls[cat]++;
}

void clls_prof_end(int cat) {
    if (cat < 0 || cat >= CLLS_PROF_NCAT) return;
    if (g_top < 0) return;
    uint64_t t = now_ns();
    struct frame *f = &g_stack[g_top];
    g_ns[f->cat] += t - f->start;
    g_top--;
    if (g_top >= 0) {
        /* resume the parent's clock from now */
        g_stack[g_top].start = t;
    }
}

void clls_prof_reset(void) {
    for (int i = 0; i < CLLS_PROF_NCAT; i++) { g_ns[i] = 0; g_calls[i] = 0; }
    g_top = -1;
}

uint64_t clls_prof_ns(int cat) {
    return (cat >= 0 && cat < CLLS_PROF_NCAT) ? g_ns[cat] : 0;
}

uint64_t clls_prof_calls(int cat) {
    return (cat >= 0 && cat < CLLS_PROF_NCAT) ? g_calls[cat] : 0;
}

const char *clls_prof_name(int cat) {
    switch (cat) {
    case CLLS_PROF_SHAKE_UNIFORM:   return "SHAKE  ExpandA (uniform_q)";
    case CLLS_PROF_SHAKE_GAMMA1:    return "SHAKE  ExpandMask (uniform_gamma1)";
    case CLLS_PROF_SHAKE_ETA:       return "SHAKE  sample_eta";
    case CLLS_PROF_SHAKE_BALL:      return "SHAKE  sample_in_ball";
    case CLLS_PROF_SHAKE_HASH:      return "SHAKE  hashing (mu/H1/H2)";
    case CLLS_PROF_NTT_FWD:         return "NTT    forward";
    case CLLS_PROF_NTT_INV:         return "NTT    inverse";
    case CLLS_PROF_NTT_POINTWISE:   return "NTT    pointwise multiply";
    case CLLS_PROF_DECOMPOSE:       return "arith  decompose/hint";
    default:                        return "?";
    }
}

#else

/* Keep the translation unit non-empty for pedantic toolchains. */
typedef int clls_prof_translation_unit_not_empty;

#endif /* CLLS_PROFILE */
