# Vendored pq-crystals/dilithium reference arithmetic, built with CLLS's
# parameter set. Two pieces:
#
#   clls_fips202            SHAKE / Keccak. Parameter-independent, and its
#                           namespace (pqcrystals_dilithium_fips202_ref_*) is
#                           NOT per-instance, so it is compiled exactly once and
#                           shared by all three cores.
#   clls_core_i{1,2,3}      ntt/reduce/rounding/poly/polyvec/packing/symmetric-shake,
#                           compiled once per instance with
#                             -include src/core/clls_params/i<instance>.h
#                           force-injected before the vendored headers. That
#                           shim sets PARAMS_H / CONFIG_H first so
#                           third_party/dilithium/ref/{params,config}.h become
#                           no-ops; the vendored tree is never edited. Each
#                           instance's symbols are namespaced clls_i<instance>_*.
#
# sign.c and randombytes.c are deliberately excluded: CLLS supplies its own
# Sign/Verify (src/clls, M3) and tests link a deterministic RNG.
#
# KNOWN / EXPECTED / TRACKED: with CLLS eta in {5,6,7} the vendored poly.c
# functions
#   poly_uniform_eta, polyeta_pack, polyeta_unpack
# compile to empty bodies (their #if ETA==2 / #elif ETA==4 arms miss).
# M0 does not exercise them. M1 replaces them with verbatim clls_* code in
# src/clls. See docs/M0-progress.md and docs/CUSTOMIZE.md.
#
# gamma1 = 2^19 by default [CUSTOMIZE A1], so polyz_pack / polyz_unpack /
# poly_uniform_gamma1 use the vendored #elif GAMMA1==(1<<19) arms and ARE
# functional. -DCLLS_GAMMA1_VERBATIM (paper's (q-1)/16) turns those three back
# into stubs — that A/B build needs the M1 clls_* replacements too.

set(_CLLS_REF_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/dilithium/ref")

# --- shared, parameter-independent SHAKE/Keccak ---------------------------
add_library(clls_fips202 OBJECT "${_CLLS_REF_DIR}/fips202.c")
set_target_properties(clls_fips202 PROPERTIES C_STANDARD 11 POSITION_INDEPENDENT_CODE ON)
target_include_directories(clls_fips202 PUBLIC "${_CLLS_REF_DIR}")
target_link_libraries(clls_fips202 PRIVATE clls_vendored_quiet)

set(_CLLS_CORE_SOURCES
  "${_CLLS_REF_DIR}/ntt.c"
  "${_CLLS_REF_DIR}/reduce.c"
  "${_CLLS_REF_DIR}/rounding.c"
  "${_CLLS_REF_DIR}/poly.c"
  "${_CLLS_REF_DIR}/polyvec.c"
  "${_CLLS_REF_DIR}/packing.c"
  "${_CLLS_REF_DIR}/symmetric-shake.c")

# clls_add_dilithium_core(<target> <instance:1|2|3>)
function(clls_add_dilithium_core TARGET INSTANCE)
  if(NOT INSTANCE MATCHES "^[123]$")
    message(FATAL_ERROR "clls_add_dilithium_core: instance must be 1, 2 or 3 (got '${INSTANCE}')")
  endif()

  set(_shim "${CMAKE_CURRENT_SOURCE_DIR}/src/core/clls_params/i${INSTANCE}.h")
  if(NOT EXISTS "${_shim}")
    message(FATAL_ERROR "missing CLLS param shim: ${_shim}")
  endif()

  add_library(${TARGET} OBJECT ${_CLLS_CORE_SOURCES})
  set_target_properties(${TARGET} PROPERTIES
    C_STANDARD 11
    POSITION_INDEPENDENT_CODE ON)

  # Vendored headers must resolve into third_party/; the shim wins only via -include.
  target_include_directories(${TARGET} PUBLIC "${_CLLS_REF_DIR}")
  target_compile_options(${TARGET} PRIVATE "SHELL:-include ${_shim}")

  if(CLLS_GAMMA1_VERBATIM)
    target_compile_definitions(${TARGET} PRIVATE CLLS_GAMMA1_VERBATIM=1)
  endif()
  if(CLLS_BETA_VERBATIM)
    target_compile_definitions(${TARGET} PRIVATE CLLS_BETA_VERBATIM=1)
  endif()

  target_link_libraries(${TARGET} PRIVATE clls_vendored_quiet)

  # Record the shim so consumers (tests, tools) can re-use the same -include.
  set_property(TARGET ${TARGET} PROPERTY CLLS_PARAM_SHIM "${_shim}")
  set_property(TARGET ${TARGET} PROPERTY CLLS_INSTANCE "${INSTANCE}")
endfunction()
