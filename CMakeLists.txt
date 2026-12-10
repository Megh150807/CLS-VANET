cmake_minimum_required(VERSION 3.20)

project(clls_vanet
  VERSION 0.0.1
  DESCRIPTION "CLLS certificateless lattice signature on an unmodified Dilithium core, with NEON optimization and CL-overhead profiling"
  LANGUAGES C CXX)

# ---------------------------------------------------------------------------
# Standards. New code is C++20 (GCC >= 12); vendored crypto is C11.
# ---------------------------------------------------------------------------
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# ---------------------------------------------------------------------------
# Options  [CUSTOMIZE] — see docs/CUSTOMIZE.md
# ---------------------------------------------------------------------------
option(CLLS_BUILD_TESTS      "Build unit tests (GoogleTest)"                 ON)
option(CLLS_ENABLE_AVX2      "Build the x86-64 AVX2 core (secondary target)" OFF)
option(CLLS_ENABLE_NEON      "Build the AArch64 NEON core (primary target)"  OFF)
option(CLLS_GAMMA1_VERBATIM  "Use the paper's literal gamma1=(q-1)/16 instead of the default 2^19 (A/B only)" OFF)
option(CLLS_BETA_VERBATIM    "Use the paper's Table 3 beta (375/325/275) instead of the default tau*eta (A/B only)" OFF)
option(CLLS_ENABLE_ASAN      "AddressSanitizer for src/ and tests"           OFF)
option(CLLS_ENABLE_UBSAN     "UndefinedBehaviorSanitizer for src/ and tests" OFF)
option(CLLS_ENABLE_COVERAGE  "gcov/llvm-cov coverage flags on tests"         OFF)
option(CLLS_BUILD_BENCH      "Build the clls_bench_i{1,2,3} CL-overhead/latency harnesses" ON)
# CLLS_POLYMUL: which poly_mul the src/clls scheme uses. Default is "ntt"
# as of M2.2 -- tests/unit/test_clls_ntt.cpp proves poly_mul_ntt is
# coefficient-identical to poly_mul_schoolbook (random + scheme-shape +
# round-trip, all 3 instances). Set -DCLLS_POLYMUL=schoolbook to rebuild
# the pre-Optimization-1 baseline (docs/M1-report.md). See docs/M1-plan.md.
set(CLLS_POLYMUL "ntt" CACHE STRING "poly_mul implementation for src/clls: schoolbook|ntt")
set_property(CACHE CLLS_POLYMUL PROPERTY STRINGS schoolbook ntt)

# ---------------------------------------------------------------------------
# Guardrails
# ---------------------------------------------------------------------------
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 12)
  message(FATAL_ERROR "GCC >= 12 required for C++20 (found ${CMAKE_CXX_COMPILER_VERSION}). See docs/architecture.md.")
endif()

set(CLLS_THIRD_PARTY "${CMAKE_CURRENT_SOURCE_DIR}/third_party")
if(NOT EXISTS "${CLLS_THIRD_PARTY}/dilithium/ref/params.h")
  message(FATAL_ERROR "Vendored pq-crystals/dilithium missing. Run: git submodule update --init --recursive")
endif()

include(cmake/warnings.cmake)
include(cmake/sanitizers.cmake)
include(cmake/dilithium_core.cmake)

# ---------------------------------------------------------------------------
# The three CLLS core instances (vendored Dilithium arithmetic, CLLS params).
#   clls_core_i1 / clls_core_i2 / clls_core_i3  (OBJECT libraries)
# Deviation stubs for gamma1/eta live here as empty functions; see
# docs/M0-progress.md and docs/CUSTOMIZE.md. Replaced by src/clls in M1.
# ---------------------------------------------------------------------------
clls_add_dilithium_core(clls_core_i1 1)
clls_add_dilithium_core(clls_core_i2 2)
clls_add_dilithium_core(clls_core_i3 3)

# Public headers describing the extern "C" surface of each core instance.
add_library(clls_core_api INTERFACE)
target_include_directories(clls_core_api INTERFACE "${CMAKE_CURRENT_SOURCE_DIR}/src")

# ---------------------------------------------------------------------------
# The CLLS scheme itself (Path A: own primitives, adapted from
# clls-vanet.zip -- docs/M1-plan.md). Independent of clls_core_i{1,2,3} above.
#   clls_scheme_i1 / clls_scheme_i2 / clls_scheme_i3  (OBJECT libraries)
# ---------------------------------------------------------------------------
add_subdirectory(src/clls)

if(CLLS_BUILD_BENCH)
  add_subdirectory(src/bench)
endif()

if(CLLS_BUILD_TESTS)
  enable_testing()
endif()

# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------
add_subdirectory(tools/param_check)

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
if(CLLS_BUILD_TESTS)
  add_subdirectory(tests)
endif()

# ---------------------------------------------------------------------------
message(STATUS "clls_vanet configured:")
message(STATUS "  build type      : ${CMAKE_BUILD_TYPE}")
message(STATUS "  C++ compiler    : ${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION}")
message(STATUS "  target arch     : ${CMAKE_SYSTEM_PROCESSOR}")
message(STATUS "  AVX2 core       : ${CLLS_ENABLE_AVX2}")
message(STATUS "  NEON core       : ${CLLS_ENABLE_NEON}")
message(STATUS "  gamma1          : ${CLLS_GAMMA1_VERBATIM} (OFF = 2^19 standard/default, ON = paper literal (q-1)/16)")
message(STATUS "  beta            : ${CLLS_BETA_VERBATIM} (OFF = tau*eta standard/default, ON = paper Table 3)")
message(STATUS "  polymul         : ${CLLS_POLYMUL} (src/clls poly_mul: ntt default since M2.2; schoolbook = pre-Opt-1 baseline)")
message(STATUS "  bench           : ${CLLS_BUILD_BENCH}")
message(STATUS "  tests           : ${CLLS_BUILD_TESTS}")
