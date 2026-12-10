# Warning policy.
#   clls_warnings        : strict, for our own C++/C in src/ and tests/  (-Werror)
#   clls_vendored_quiet  : permissive, for third_party/ (we do not modify it)

add_library(clls_warnings INTERFACE)
target_compile_options(clls_warnings INTERFACE
  $<$<COMPILE_LANGUAGE:CXX>:
    -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion
    -Wcast-qual -Wold-style-cast -Wnon-virtual-dtor -Woverloaded-virtual
    -Wdouble-promotion -Wformat=2 -Wimplicit-fallthrough -Werror>
  $<$<COMPILE_LANGUAGE:C>:
    -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion
    -Wcast-qual -Wdouble-promotion -Wformat=2 -Wimplicit-fallthrough -Werror>)

add_library(clls_vendored_quiet INTERFACE)
target_compile_options(clls_vendored_quiet INTERFACE
  # third_party/dilithium/ref compiled with CLLS params emits expected warnings
  # (empty gamma1/eta stub functions — see docs/M0-progress.md). We silence them
  # rather than patch vendored code.
  -w -O3 -fomit-frame-pointer)
