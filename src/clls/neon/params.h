/*
 * params.h -- shim for the lifted neon-ntt kernels.
 *
 * clls_neon_poly.S does `#include "params.h"` and references exactly one
 * symbol from it: L (the polyvec length, used only in the
 * polyvecl_pointwise_acc_montgomery kernel). src/clls/CMakeLists.txt
 * passes -DL=<CLLS_L> on the ASM compile line, once per instance object
 * library, so nothing needs to be defined here -- this file exists only
 * so the #include resolves.
 *
 * The forward/inverse NTT kernels (clls_neon_ntt.S / clls_neon_intt.S)
 * are parameter-independent and do not include this file.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef CLLS_NEON_PARAMS_SHIM_H
#define CLLS_NEON_PARAMS_SHIM_H

#ifndef L
#error "src/clls/CMakeLists.txt must pass -DL=<CLLS_L> when assembling clls_neon_poly.S"
#endif

#endif /* CLLS_NEON_PARAMS_SHIM_H */
