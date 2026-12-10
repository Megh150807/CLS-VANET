# CLLS scheme (Path A): the 7 algorithms + their own primitives, adapted
# from clls-vanet.zip (docs/M1-plan.md, M1). One OBJECT library per
# instance -- clls_params.h is instance-selected via -DCLLS_INSTANCE, so a
# single translation unit set cannot host more than one (mirrors the
# tests/ and clls_core_i{N} convention).
#
# This is OUR code (not third_party/), so it is held to -Wall -Wextra
# -Werror, unlike the vendored core (clls_vendored_quiet).

set(_CLLS_SCHEME_SOURCES
  fips202.c
  poly.c
  clls_ntt.c
  polyvec.c
  clls.c
  clls_batch.c
  clls_pack.c
  clls_attest.c
  clls_beacon.c
  clls_prof.c
  randombytes.c)

# ---------------------------------------------------------------------------
# M2.3: NEON NTT (docs/M1-plan.md). AArch64 only. When CLLS_ENABLE_NEON is
# set on a non-AArch64 host it is ignored with a warning so x86 builds keep
# working (the Pi / cloud ARM box is where this path is actually exercised).
# ---------------------------------------------------------------------------
set(_CLLS_NEON_ACTIVE OFF)
if(CLLS_ENABLE_NEON)
  if(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64|ARM64")
    set(_CLLS_NEON_ACTIVE ON)
    enable_language(ASM)
  else()
    message(WARNING
      "CLLS_ENABLE_NEON is ON but target is '${CMAKE_SYSTEM_PROCESSOR}', not "
      "AArch64 -- the NEON NTT kernels are hand-written aarch64 assembly and "
      "will be skipped. Build the arm64-neon / arm64-neon-native preset on "
      "real ARM hardware.")
  endif()
endif()

# lifted read-only from third_party/neon-ntt/dilithium3/ntt/ -- see
# src/clls/clls_ntt_neon.h. Tables (.c) are parameter-independent; the .S
# kernels are too, except clls_neon_poly.S which needs -DL=<CLLS_L>.
set(_CLLS_NEON_C_SOURCES   clls_ntt_neon.c neon/clls_neon_tables.c)
set(_CLLS_NEON_ASM_SOURCES neon/clls_neon_ntt.S neon/clls_neon_intt.S
                           neon/clls_neon_poly.S)

foreach(N IN ITEMS 1 2 3)
  set(_tgt clls_scheme_i${N})

  # per-instance polyvec length, for the neon polyvecl kernel
  if(N EQUAL 1)
    set(_l 2)
  elseif(N EQUAL 2)
    set(_l 3)
  else()
    set(_l 4)
  endif()

  set(_srcs ${_CLLS_SCHEME_SOURCES})
  if(_CLLS_NEON_ACTIVE)
    list(APPEND _srcs ${_CLLS_NEON_C_SOURCES} ${_CLLS_NEON_ASM_SOURCES})
  endif()

  add_library(${_tgt} OBJECT ${_srcs})
  set_target_properties(${_tgt} PROPERTIES
    C_STANDARD 11
    POSITION_INDEPENDENT_CODE ON)
  target_include_directories(${_tgt} PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
  target_compile_definitions(${_tgt} PUBLIC CLLS_INSTANCE=${N})
  target_compile_options(${_tgt} PRIVATE
    $<$<COMPILE_LANGUAGE:C>:-Wall>
    $<$<COMPILE_LANGUAGE:C>:-Wextra>
    $<$<COMPILE_LANGUAGE:C>:-Werror>)
  if(CLLS_GAMMA1_VERBATIM)
    target_compile_definitions(${_tgt} PUBLIC CLLS_GAMMA1_VERBATIM=1)
  endif()
  if(CLLS_BETA_VERBATIM)
    target_compile_definitions(${_tgt} PUBLIC CLLS_BETA_VERBATIM=1)
  endif()
  if(CLLS_POLYMUL STREQUAL "ntt")
    target_compile_definitions(${_tgt} PUBLIC CLLS_POLYMUL_NTT=1)
  endif()

  if(_CLLS_NEON_ACTIVE)
    target_compile_definitions(${_tgt} PUBLIC CLLS_ENABLE_NEON=1)
    # clls_neon_poly.S #include "params.h" -> only needs L; scope it to ASM
    # so the C sources (which use CLLS_L) are untouched.
    target_compile_definitions(${_tgt} PRIVATE $<$<COMPILE_LANGUAGE:ASM>:L=${_l}>)
    target_include_directories(${_tgt} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/neon")
  endif()
endforeach()
