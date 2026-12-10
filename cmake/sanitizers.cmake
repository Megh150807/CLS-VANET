# Sanitizer / coverage interface libraries. Applied to src/ and tests/ targets
# only (never to third_party/ or the KAT oracle). Toggled by top-level options.

add_library(clls_sanitizers INTERFACE)

if(CLLS_ENABLE_ASAN)
  target_compile_options(clls_sanitizers INTERFACE -fsanitize=address -fno-omit-frame-pointer)
  target_link_options(clls_sanitizers INTERFACE -fsanitize=address)
endif()

if(CLLS_ENABLE_UBSAN)
  target_compile_options(clls_sanitizers INTERFACE -fsanitize=undefined -fno-omit-frame-pointer)
  target_link_options(clls_sanitizers INTERFACE -fsanitize=undefined)
endif()

add_library(clls_coverage INTERFACE)
if(CLLS_ENABLE_COVERAGE)
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU")
    target_compile_options(clls_coverage INTERFACE --coverage)
    target_link_options(clls_coverage INTERFACE --coverage)
  elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    target_compile_options(clls_coverage INTERFACE -fprofile-instr-generate -fcoverage-mapping)
    target_link_options(clls_coverage INTERFACE -fprofile-instr-generate)
  endif()
endif()
