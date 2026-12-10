// Bridge the vendored pq-crystals/dilithium reference C core into C++.
//
// The including translation unit must define CLLS_INSTANCE (1|2|3), e.g. via
// -DCLLS_INSTANCE=2 (the test / bench CMake targets do this). This header then
// pulls in the CLLS parameter set and the vendored headers, exposes the
// parameter *values* as constexpr in `namespace clls`, and finally #undefs the
// short, collision-prone macros (N, Q, D, K, L, ...) so they do not poison the
// rest of the C++ TU (gtest uses `template <size_t N>` etc.).
//
// Function-like macros (ntt, power2round, decompose, make_hint, use_hint, ...)
// are intentionally left defined: they expand to the instance-namespaced
// symbols (clls_i{N}_...) provided by exactly one clls_core_i{N} OBJECT lib.
// SHAKE/Keccak come from the shared clls_fips202 object.

#ifndef CLLS_CORE_DILITHIUM_REF_HPP
#define CLLS_CORE_DILITHIUM_REF_HPP

#ifndef CLLS_INSTANCE
#error "define CLLS_INSTANCE (1, 2 or 3) for this translation unit"
#endif

#if defined(__GNUC__)
#  pragma GCC diagnostic push
#  pragma GCC diagnostic ignored "-Wold-style-cast"
#  pragma GCC diagnostic ignored "-Wconversion"
#  pragma GCC diagnostic ignored "-Wsign-conversion"
#  pragma GCC diagnostic ignored "-Wzero-as-null-pointer-constant"
#  pragma GCC diagnostic ignored "-Wuseless-cast"
#endif

extern "C" {
#include "clls_params/clls_core_params.h"
#include "reduce.h"
#include "ntt.h"
#include "poly.h"
#include "polyvec.h"
#include "rounding.h"
#include "fips202.h"
#include "symmetric.h"
}

#if defined(__GNUC__)
#  pragma GCC diagnostic pop
#endif

namespace clls {

inline constexpr int  instance            = CLLS_INSTANCE;
inline constexpr int  n                    = N;
inline constexpr int  q                    = Q;
inline constexpr int  d                    = D;
inline constexpr int  k                    = K;
inline constexpr int  l                    = L;
inline constexpr int  eta                  = ETA;
inline constexpr int  tau                  = TAU;
inline constexpr int  beta                 = BETA;
inline constexpr int  omega                = OMEGA;
inline constexpr long gamma1               = GAMMA1;
inline constexpr long gamma2               = GAMMA2;
inline constexpr int  seedbytes            = SEEDBYTES;
inline constexpr int  polyt1_packedbytes   = POLYT1_PACKEDBYTES;
inline constexpr int  polyt0_packedbytes   = POLYT0_PACKEDBYTES;
inline constexpr int  polyeta_packedbytes  = POLYETA_PACKEDBYTES;
inline constexpr int  polyz_packedbytes    = POLYZ_PACKEDBYTES;
inline constexpr int  polyw1_packedbytes   = POLYW1_PACKEDBYTES;
inline constexpr int  ctildebytes          = CTILDEBYTES;

#ifdef CLLS_GAMMA1_VERBATIM
inline constexpr bool gamma1_is_pow2       = false;  // paper literal (Q-1)/16
#else
inline constexpr bool gamma1_is_pow2       = true;   // 2^19, the default [A1]
#endif

}  // namespace clls

// Retire the value macros; keep the function-like ones.
#undef N
#undef Q
#undef D
#undef K
#undef L
#undef ETA
#undef TAU
#undef BETA
#undef OMEGA
#undef GAMMA1
#undef GAMMA2
#undef CTILDEBYTES
#undef POLYT1_PACKEDBYTES
#undef POLYT0_PACKEDBYTES
#undef POLYETA_PACKEDBYTES
#undef POLYZ_PACKEDBYTES
#undef POLYW1_PACKEDBYTES

#endif  // CLLS_CORE_DILITHIUM_REF_HPP
