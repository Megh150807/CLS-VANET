# CMake toolchain for cross-building to AArch64 from an x86-64 host.
#
# [CUSTOMIZE] This file exists so the arm64-* presets are well-defined. On the
# dev machine there is NO cross-compiler and NO qemu (by user instruction), so
# these presets are NOT built locally. Use one of:
#
#   A) Native build on the cloud ARM box (recommended): copy the repo there and
#      configure with the arm64-c / arm64-neon presets directly — this toolchain
#      file is then ignored (host == target).
#   B) CI: GitHub-hosted `ubuntu-24.04-arm` runners build natively (no qemu).
#   C) If a cross-toolchain is later installed here, point CLLS_AARCH64_TRIPLE
#      at it and use these presets to cross-compile (run/bench still on real ARM).

set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR aarch64)

if(NOT DEFINED CLLS_AARCH64_TRIPLE)
  set(CLLS_AARCH64_TRIPLE aarch64-linux-gnu)
endif()

find_program(_CLLS_AARCH64_CC  ${CLLS_AARCH64_TRIPLE}-gcc)
find_program(_CLLS_AARCH64_CXX ${CLLS_AARCH64_TRIPLE}-g++)

if(_CLLS_AARCH64_CC AND _CLLS_AARCH64_CXX)
  set(CMAKE_C_COMPILER   "${_CLLS_AARCH64_CC}")
  set(CMAKE_CXX_COMPILER "${_CLLS_AARCH64_CXX}")
else()
  message(WARNING
    "toolchain-aarch64.cmake: ${CLLS_AARCH64_TRIPLE}-gcc/g++ not found. "
    "Build the arm64-* presets natively on an AArch64 machine instead "
    "(see docs/CUSTOMIZE.md, 'ARM test machine').")
endif()

set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
