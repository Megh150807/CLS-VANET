# Unit tests. GoogleTest via FetchContent (pinned). For offline builds set
#   -DFETCHCONTENT_SOURCE_DIR_GOOGLETEST=/path/to/googletest
include(FetchContent)
set(FETCHCONTENT_QUIET OFF)

# Offline builds (the Raspberry Pi bench box has no internet): if a googletest
# checkout has been vendored into third_party/, use it directly instead of
# cloning from github. Populate it with either
#   git clone --branch v1.17.0 --depth 1 \
#       https://github.com/google/googletest third_party/googletest
# or an rsync of an existing build's _deps/googletest-src/.
if(NOT DEFINED FETCHCONTENT_SOURCE_DIR_GOOGLETEST
   AND EXISTS "${CMAKE_SOURCE_DIR}/third_party/googletest/CMakeLists.txt")
  set(FETCHCONTENT_SOURCE_DIR_GOOGLETEST
      "${CMAKE_SOURCE_DIR}/third_party/googletest"
      CACHE PATH "vendored googletest for offline builds")
  message(STATUS
    "googletest: using vendored ${CMAKE_SOURCE_DIR}/third_party/googletest")
endif()

# v1.17.0: 1.15.x fails to compile on GCC 16 (ElemFromList template breakage).
FetchContent_Declare(googletest
  GIT_REPOSITORY https://github.com/google/googletest.git
  GIT_TAG v1.17.0
  GIT_SHALLOW TRUE)
set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(googletest)
include(GoogleTest)

set(_REF_DIR "${CMAKE_SOURCE_DIR}/third_party/dilithium/ref")

# One test executable per CLLS instance: the vendored headers are macro-namespaced
# per instance, so a single binary cannot host more than one. CTest runs all three.
foreach(N IN ITEMS 1 2 3)
  set(_tgt test_primitives_i${N})
  add_executable(${_tgt}
    unit/test_primitives.cpp)
  target_sources(${_tgt} PRIVATE
    $<TARGET_OBJECTS:clls_core_i${N}>
    $<TARGET_OBJECTS:clls_fips202>)
  target_include_directories(${_tgt} PRIVATE
    "${CMAKE_SOURCE_DIR}/src/core"
    "${_REF_DIR}")
  # No -include here: dilithium_ref.hpp pulls the param set in, exposes it as
  # constexpr, then #undefs the short macros. CLLS_INSTANCE drives which set.
  target_compile_definitions(${_tgt} PRIVATE CLLS_INSTANCE=${N})
  target_link_libraries(${_tgt} PRIVATE
    GTest::gtest GTest::gtest_main
    clls_warnings clls_sanitizers clls_coverage)
  if(CLLS_GAMMA1_VERBATIM)
    target_compile_definitions(${_tgt} PRIVATE CLLS_GAMMA1_VERBATIM=1)
  endif()
  if(CLLS_BETA_VERBATIM)
    target_compile_definitions(${_tgt} PRIVATE CLLS_BETA_VERBATIM=1)
  endif()
  gtest_discover_tests(${_tgt}
    TEST_PREFIX "i${N}."
    PROPERTIES LABELS "unit;primitives;i${N}")
endforeach()

# ---------------------------------------------------------------------------
# src/clls tests (Path A scheme, docs/M1-plan.md M1.4): params-vs-paper
# consistency, and the 7-algorithm round-trip / negative tests. One binary
# per instance, same reason as above (CLLS_INSTANCE-selected clls_params.h).
# ---------------------------------------------------------------------------
foreach(N IN ITEMS 1 2 3)
  set(_tgt test_clls_params_i${N})
  add_executable(${_tgt} unit/test_clls_params.cpp)
  target_sources(${_tgt} PRIVATE $<TARGET_OBJECTS:clls_scheme_i${N}>)
  target_include_directories(${_tgt} PRIVATE "${CMAKE_SOURCE_DIR}/src/clls")
  target_compile_definitions(${_tgt} PRIVATE CLLS_INSTANCE=${N})
  if(CLLS_GAMMA1_VERBATIM)
    target_compile_definitions(${_tgt} PRIVATE CLLS_GAMMA1_VERBATIM=1)
  endif()
  if(CLLS_BETA_VERBATIM)
    target_compile_definitions(${_tgt} PRIVATE CLLS_BETA_VERBATIM=1)
  endif()
  target_link_libraries(${_tgt} PRIVATE GTest::gtest GTest::gtest_main)
  gtest_discover_tests(${_tgt}
    TEST_PREFIX "clls.i${N}."
    PROPERTIES LABELS "unit;clls;params;i${N}")
endforeach()

foreach(N IN ITEMS 1 2 3)
  set(_tgt test_clls_sampling_i${N})
  add_executable(${_tgt} unit/test_clls_sampling.cpp)
  target_sources(${_tgt} PRIVATE $<TARGET_OBJECTS:clls_scheme_i${N}>)
  target_include_directories(${_tgt} PRIVATE "${CMAKE_SOURCE_DIR}/src/clls")
  target_compile_definitions(${_tgt} PRIVATE CLLS_INSTANCE=${N})
  if(CLLS_GAMMA1_VERBATIM)
    target_compile_definitions(${_tgt} PRIVATE CLLS_GAMMA1_VERBATIM=1)
  endif()
  if(CLLS_BETA_VERBATIM)
    target_compile_definitions(${_tgt} PRIVATE CLLS_BETA_VERBATIM=1)
  endif()
  target_link_libraries(${_tgt} PRIVATE GTest::gtest GTest::gtest_main)
  gtest_discover_tests(${_tgt}
    TEST_PREFIX "clls.i${N}."
    PROPERTIES LABELS "unit;clls;sampling;i${N}"
    DISCOVERY_TIMEOUT 60)
endforeach()

foreach(N IN ITEMS 1 2 3)
  set(_tgt test_clls_ntt_i${N})
  add_executable(${_tgt} unit/test_clls_ntt.cpp)
  target_sources(${_tgt} PRIVATE $<TARGET_OBJECTS:clls_scheme_i${N}>)
  target_include_directories(${_tgt} PRIVATE "${CMAKE_SOURCE_DIR}/src/clls")
  target_compile_definitions(${_tgt} PRIVATE CLLS_INSTANCE=${N})
  # The differential test calls poly_mul_ntt AND poly_mul_schoolbook by
  # name directly (both always compiled), so it does not depend on
  # CLLS_POLYMUL -- it is the gate that decides whether NTT may become the
  # default, and must run identically regardless of the current default.
  if(CLLS_GAMMA1_VERBATIM)
    target_compile_definitions(${_tgt} PRIVATE CLLS_GAMMA1_VERBATIM=1)
  endif()
  if(CLLS_BETA_VERBATIM)
    target_compile_definitions(${_tgt} PRIVATE CLLS_BETA_VERBATIM=1)
  endif()
  # M2.3: on an AArch64 NEON build the ntt objects carry poly_mul_ntt_neon;
  # the test TU needs the macro to compile the ClllsNttNeon gate block.
  if(CLLS_ENABLE_NEON AND CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64|ARM64")
    target_compile_definitions(${_tgt} PRIVATE CLLS_ENABLE_NEON=1)
  endif()
  target_link_libraries(${_tgt} PRIVATE GTest::gtest GTest::gtest_main)
  gtest_discover_tests(${_tgt}
    TEST_PREFIX "clls.i${N}."
    PROPERTIES LABELS "unit;clls;ntt;i${N}"
    DISCOVERY_TIMEOUT 60)
endforeach()

foreach(N IN ITEMS 1 2 3)
  set(_tgt test_clls_batch_i${N})
  add_executable(${_tgt} unit/test_clls_batch.cpp)
  target_sources(${_tgt} PRIVATE $<TARGET_OBJECTS:clls_scheme_i${N}>)
  target_include_directories(${_tgt} PRIVATE "${CMAKE_SOURCE_DIR}/src/clls")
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
  target_link_libraries(${_tgt} PRIVATE GTest::gtest GTest::gtest_main)
  gtest_discover_tests(${_tgt}
    TEST_PREFIX "clls.i${N}."
    PROPERTIES LABELS "unit;clls;batch;i${N}"
    DISCOVERY_TIMEOUT 60)
endforeach()

foreach(N IN ITEMS 1 2 3)
  set(_tgt test_clls_pack_i${N})
  add_executable(${_tgt} unit/test_clls_pack.cpp)
  target_sources(${_tgt} PRIVATE $<TARGET_OBJECTS:clls_scheme_i${N}>)
  target_include_directories(${_tgt} PRIVATE "${CMAKE_SOURCE_DIR}/src/clls")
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
  target_link_libraries(${_tgt} PRIVATE GTest::gtest GTest::gtest_main)
  gtest_discover_tests(${_tgt}
    TEST_PREFIX "clls.i${N}."
    PROPERTIES LABELS "unit;clls;pack;i${N}"
    DISCOVERY_TIMEOUT 60)
endforeach()

foreach(N IN ITEMS 1 2 3)
  set(_tgt test_clls_attest_i${N})
  add_executable(${_tgt} unit/test_clls_attest.cpp)
  target_sources(${_tgt} PRIVATE $<TARGET_OBJECTS:clls_scheme_i${N}>)
  target_include_directories(${_tgt} PRIVATE "${CMAKE_SOURCE_DIR}/src/clls")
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
  target_link_libraries(${_tgt} PRIVATE GTest::gtest GTest::gtest_main)
  gtest_discover_tests(${_tgt}
    TEST_PREFIX "clls.i${N}."
    PROPERTIES LABELS "unit;clls;attest;i${N}"
    DISCOVERY_TIMEOUT 60)
endforeach()

foreach(N IN ITEMS 1 2 3)
  set(_tgt test_clls_beacon_i${N})
  add_executable(${_tgt} unit/test_clls_beacon.cpp)
  target_sources(${_tgt} PRIVATE $<TARGET_OBJECTS:clls_scheme_i${N}>)
  target_include_directories(${_tgt} PRIVATE "${CMAKE_SOURCE_DIR}/src/clls")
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
  target_link_libraries(${_tgt} PRIVATE GTest::gtest GTest::gtest_main)
  gtest_discover_tests(${_tgt}
    TEST_PREFIX "clls.i${N}."
    PROPERTIES LABELS "unit;clls;beacon;i${N}"
    DISCOVERY_TIMEOUT 60)
endforeach()

foreach(N IN ITEMS 1 2 3)
  set(_tgt test_clls_scheme_i${N})
  add_executable(${_tgt} unit/test_clls_scheme.cpp)
  target_sources(${_tgt} PRIVATE $<TARGET_OBJECTS:clls_scheme_i${N}>)
  target_include_directories(${_tgt} PRIVATE "${CMAKE_SOURCE_DIR}/src/clls")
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
  target_link_libraries(${_tgt} PRIVATE GTest::gtest GTest::gtest_main)
  gtest_discover_tests(${_tgt}
    TEST_PREFIX "clls.i${N}."
    PROPERTIES LABELS "unit;clls;scheme;i${N}"
    DISCOVERY_TIMEOUT 60)
endforeach()

# ---------------------------------------------------------------------------
# Smoke tests for the two non-GoogleTest harnesses (docs/M1-plan.md M2.4/M3):
# they exercise build paths the unit tests don't -- the -DCLLS_PROFILE
# instrumented compile (clls_profbench) and bench.c's --batch mode -- so a
# runtime regression there is caught in CI. Tiny iteration counts.
# ---------------------------------------------------------------------------
foreach(N IN ITEMS 1 2 3)
  if(TARGET clls_profbench_i${N})
    add_test(NAME clls.i${N}.smoke.profbench
             COMMAND clls_profbench_i${N} 15)
    set_tests_properties(clls.i${N}.smoke.profbench
             PROPERTIES LABELS "smoke;clls;profile;i${N}")
  endif()
  if(TARGET clls_bench_i${N})
    add_test(NAME clls.i${N}.smoke.batchbench
             COMMAND clls_bench_i${N} --batch 4)
    set_tests_properties(clls.i${N}.smoke.batchbench
             PROPERTIES LABELS "smoke;clls;batch;i${N}")
  endif()
endforeach()
