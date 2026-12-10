#!/usr/bin/env bash
#
# KAT oracle — prove that OUR build of the *unmodified* pq-crystals/dilithium
# reference primitives (NTT, Keccak, sampling, rounding, packing) is bit-exact.
#
# It does NOT touch the CLLS parameter set. It copies the pinned submodule's
# ref/ tree to a scratch dir, builds it exactly as upstream does (modes 2/3/5),
# regenerates the deterministic test vectors, and checks them against the
# checksums shipped in the submodule (third_party/dilithium/SHA256SUMS:
#   <sha256>  tvecs2 / tvecs3 / tvecs5).
#
# Exit 0 = our toolchain reproduces the reference exactly.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
dil="$repo/third_party/dilithium"
work="$here/work"

if [[ ! -f "$dil/SHA256SUMS" ]]; then
  echo "ERROR: $dil/SHA256SUMS missing — run: git submodule update --init" >&2
  exit 2
fi

echo ">> preparing scratch copy of the unmodified reference tree"
rm -rf "$work"
mkdir -p "$work"
cp -r "$dil/ref" "$work/ref"
cp "$dil/SHA256SUMS" "$work/SHA256SUMS"

echo ">> building reference test-vector generators (modes 2/3/5), CC=${CC:-cc}"
make -C "$work/ref" -j"$(nproc 2>/dev/null || echo 2)" \
  test/test_vectors2 test/test_vectors3 test/test_vectors5 >/dev/null

echo ">> regenerating deterministic test vectors"
cd "$work"
for a in 2 3 5; do
  "./ref/test/test_vectors$a" > "tvecs$a"
done

echo ">> checking against upstream SHA256SUMS"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum -c SHA256SUMS
else
  shasum -a 256 -c SHA256SUMS
fi

echo
echo "KAT oracle: PASS — the unmodified reference primitives reproduce upstream vectors."
