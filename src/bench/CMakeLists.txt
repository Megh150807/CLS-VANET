# CL-overhead / latency-distribution benchmark harness (docs/M1-plan.md M1.3,
# M1.5 acceptance). One executable per CLLS instance.

foreach(N IN ITEMS 1 2 3)
  set(_tgt clls_bench_i${N})
  add_executable(${_tgt} bench.c)
  set_target_properties(${_tgt} PROPERTIES C_STANDARD 11)
  target_sources(${_tgt} PRIVATE $<TARGET_OBJECTS:clls_scheme_i${N}>)
  target_include_directories(${_tgt} PRIVATE "${CMAKE_SOURCE_DIR}/src/clls")
  # $<TARGET_OBJECTS:...> pulls in the compiled objects but NOT the object
  # library's usage requirements (CMake does not propagate PUBLIC
  # include-dirs/compile-defs through this generator expression) -- so
  # bench.c's own translation unit needs these repeated here, matching
  # clls_scheme_i${N}'s own compile definitions (src/clls/CMakeLists.txt).
  target_compile_definitions(${_tgt} PRIVATE CLLS_INSTANCE=${N})
  if(CLLS_GAMMA1_VERBATIM)
    target_compile_definitions(${_tgt} PRIVATE CLLS_GAMMA1_VERBATIM=1)
  endif()
  if(CLLS_BETA_VERBATIM)
    target_compile_definitions(${_tgt} PRIVATE CLLS_BETA_VERBATIM=1)
  endif()
  if(CLLS_POLYMUL STREQUAL "ntt")
    target_compile_definitions(${_tgt} PRIVATE CLLS_POLYMUL_NTT=1)
  endif()
  target_compile_options(${_tgt} PRIVATE -Wall -Wextra -Werror -O3)
endforeach()

# ---------------------------------------------------------------------------
# M2.4 profiling checkpoint (docs/M1-plan.md, M2.4): clls_profbench_i{N}.
# Compiles the src/clls sources DIRECTLY (not $<TARGET_OBJECTS>) so the
# -DCLLS_PROFILE instrumentation flag is confined to these targets and
# never touches the production scheme objects. Always NTT (the M2.2
# default) -- the checkpoint is about the post-Optimization-1 picture.
# ---------------------------------------------------------------------------
set(_CLLS_DIR "${CMAKE_SOURCE_DIR}/src/clls")
set(_CLLS_PROF_SOURCES
  "${_CLLS_DIR}/fips202.c"
  "${_CLLS_DIR}/poly.c"
  "${_CLLS_DIR}/clls_ntt.c"
  "${_CLLS_DIR}/polyvec.c"
  "${_CLLS_DIR}/clls.c"
  "${_CLLS_DIR}/clls_batch.c"
  "${_CLLS_DIR}/clls_prof.c"
  "${_CLLS_DIR}/randombytes.c")

foreach(N IN ITEMS 1 2 3)
  set(_tgt clls_profbench_i${N})
  add_executable(${_tgt} profbench.c ${_CLLS_PROF_SOURCES})
  set_target_properties(${_tgt} PROPERTIES C_STANDARD 11)
  target_include_directories(${_tgt} PRIVATE "${_CLLS_DIR}")
  target_compile_definitions(${_tgt} PRIVATE
    CLLS_INSTANCE=${N}
    CLLS_POLYMUL_NTT=1
    CLLS_PROFILE=1)
  if(CLLS_GAMMA1_VERBATIM)
    target_compile_definitions(${_tgt} PRIVATE CLLS_GAMMA1_VERBATIM=1)
  endif()
  if(CLLS_BETA_VERBATIM)
    target_compile_definitions(${_tgt} PRIVATE CLLS_BETA_VERBATIM=1)
  endif()
  target_compile_options(${_tgt} PRIVATE -Wall -Wextra -Werror -O3)
endforeach()
