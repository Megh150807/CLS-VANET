# CLLS-on-Dilithium VANET optimization

Optimized C/C++ implementation of the **CLLS** certificateless lattice signature
scheme (Xu, Yu, Yue, Liu — *Computer Networks* 255 (2024) 110858), built on an
**unmodified** pq-crystals/dilithium arithmetic core, with:

1. ARM **NEON** SIMD optimization of the NTT / polynomial arithmetic (primary
   target; x86 AVX2 secondary), and
2. **CL-overhead isolation profiling** — separately timing the vanilla-Dilithium
   work vs. the certificateless wrapper — benchmarked against the 3GPP TS 22.186
   10–25 ms real-time authentication budget.

See `docs/architecture.md` for the full plan, `docs/M0-progress.md` for current
status, and **`docs/CUSTOMIZE.md` for open decisions**.

## Layout

| Path | What |
|---|---|
| `third_party/dilithium` | pq-crystals/dilithium, pinned submodule, **never edited** |
| `third_party/neon-ntt`  | Cortex-A72-tuned NEON kernels, pinned submodule (wired in M5) |
| `src/core/clls_params/` | CLLS parameter set (paper §6.1 + Table 3), force-included ahead of the vendored core |
| `src/core/dilithium_ref.hpp` | C++ bridge to the vendored core (`namespace clls` constexpr params) |
| `src/clls/` | the 7 CLLS algorithms (M1–M3) |
| `src/bench/` | timing / distribution / CL-overhead harness (M4) |
| `tests/` | GoogleTest unit tests |
| `tools/param_check/` | asserts compiled params == paper |
| `tools/kat_oracle/` | proves the unmodified reference builds bit-exactly |
| `tools/vanet_model/` | analytical VANET channel-overhead model (M4) |
| `tools/proverif/` | formal (Dolev-Yao) protocol models of the beacon protocol (M6) |
| `scripts/arm-bench.sh` | one-shot on-device Pi/ARM build+validate+benchmark run |
| `formal/scyther/` | protocol model (parallel workstream) |

## Prerequisites (Linux)

```sh
sudo apt update
sudo apt install -y build-essential cmake ninja-build git python3 python3-pip
```

Requires GCC ≥ 12 (C++20), CMake ≥ 3.23, Ninja. GoogleTest is fetched
automatically by CMake (`FetchContent`) — no separate install needed unless
you're offline (see `tests/CMakeLists.txt`'s header comment for the vendoring
workaround).

## Running everything

Every command below is exact — copy-paste as written from the repo root. `N`
in a preset name selects the target; `i{1,2,3}` in a binary/test name selects
the CLLS instance (i1/i2/i3, the paper's three parameter sets).

### 1. Clone + submodules

```sh
git clone <this-repo-url> CL-research
cd CL-research
git submodule update --init --recursive
```

### 2. Configure + build

```sh
cmake --preset x86-c
cmake --build --preset x86-c -j"$(nproc)"
```

Presets (`--preset <name>` on both `cmake` and `cmake --build`):

| preset | what |
|---|---|
| `x86-c` | x86-64 portable C (primary local target) |
| `x86-avx2` | x86-64 with AVX2 kernels |
| `x86-c-asan` | x86-64 portable C + ASan/UBSan (debug) |
| `arm64-c` | AArch64 portable C, **native** build on an AArch64 box (no qemu) |
| `arm64-neon` | AArch64 NEON kernels, `-march=armv8-a` |
| `arm64-neon-native` | AArch64 NEON, `-mcpu=native` — run this ON the Pi/ARM box |

Every preset's build tree lands at `build/<preset-name>/` (e.g. `build/x86-c/`).

### 3. Unit tests

```sh
ctest --preset x86-c --output-on-failure
```

Run one CLLS instance only, or one test suite only:

```sh
ctest --preset x86-c -R '\.i2\.'                 # instance i2 across every suite
ctest --preset x86-c -R 'test_clls_beacon'        # one suite, all instances
ctest --preset x86-c -R 'test_clls_attest_i1'     # one suite, one instance
```

Run a single test binary directly (GoogleTest filters work as usual):

```sh
./build/x86-c/tests/test_clls_beacon_i1
./build/x86-c/tests/test_clls_beacon_i1 --gtest_filter='*AttestationForWrongTargetRejected*'
./build/x86-c/tests/test_clls_attest_i2 --gtest_list_tests
```

All test suites, per instance: `test_primitives`, `test_clls_params`,
`test_clls_sampling`, `test_clls_ntt`, `test_clls_batch`, `test_clls_pack`,
`test_clls_attest`, `test_clls_beacon`, `test_clls_scheme`.

### 4. KAT oracle (proves the vendored reference core is bit-exact)

```sh
bash tools/kat_oracle/run_oracle.sh
```

Needs `git submodule update --init` done first (checks for
`third_party/dilithium/SHA256SUMS`) and a working `make`/`cc`. Exit 0 = pass.

### 5. Parameter check (compiled params vs. the paper)

Runs as CTest cases (`param_check.i{1,2,3}`), already covered by step 3's
`ctest`. To run standalone:

```sh
./build/x86-c/tools/param_check/param_check_i1
./build/x86-c/tools/param_check/param_check_i2
./build/x86-c/tools/param_check/param_check_i3
```

### 6. Benchmarks (`clls_bench_i{1,2,3}`)

Built by step 2 at `build/<preset>/src/bench/clls_bench_i{1,2,3}`. Four modes:

```sh
# default: fixed-iteration latency distribution (median/p95/p99/max)
./build/x86-c/src/bench/clls_bench_i1 2000       # 2000 iters/algorithm (default 200)

# RSU batch-verify sweep (M3)
./build/x86-c/src/bench/clls_bench_i1 --batch          # sweep of sizes
./build/x86-c/src/bench/clls_bench_i1 --batch 64        # single batch size

# sustained soak load with SoC thermal telemetry (M2.3 tail statistics)
./build/x86-c/src/bench/clls_bench_i1 --soak 600         # seconds (default 600)

# M5 wire-packing / beacon-framing overhead
./build/x86-c/src/bench/clls_bench_i1 --pack 2000         # iters (default 200)
```

Repeat for `clls_bench_i2` / `clls_bench_i3`.

### 7. CL-overhead profiling (`clls_profbench_i{1,2,3}`)

Separately times the vanilla-Dilithium work vs. the certificateless wrapper
(M2.4). Built with `-DCLLS_PROFILE`, always NTT polymul:

```sh
./build/x86-c/src/bench/clls_profbench_i1 300     # sign/verify iters, default 300
./build/x86-c/src/bench/clls_profbench_i2 300
./build/x86-c/src/bench/clls_profbench_i3 300
```

### 8. Full on-device ARM run (Raspberry Pi / cloud AArch64 box)

One script: builds both a NEON and a portable-C tree, runs the M2.3
correctness gate, then runs bench + batch + soak per instance on both trees,
into a fresh timestamped `results/arm-<UTC-timestamp>/` directory. Must be
run natively on `aarch64` (no qemu):

```sh
./scripts/arm-bench.sh                 # defaults: 600s soak, 2000 iters
./scripts/arm-bench.sh 900 5000         # soak_secs=900, iters=5000
```

Needs `cmake`, `ctest`, `gcc` on `PATH`; CPU-governor pinning to
`performance` is attempted but is best-effort (skipped without sudo).

### 9. VANET channel-overhead model (M4, pure Python — no build needed)

```sh
python3 tools/vanet_model/vanet_overhead.py
python3 tools/vanet_model/vanet_overhead.py --trials 500000 --outdir results/vanet --rsu-cores 8
```

`--trials` (default 200000), `--outdir` (default `results/vanet`),
`--rsu-cores` (default 4). Writes CSVs + SVGs + `summary.md` into `--outdir`.

### 10. ProVerif formal protocol verification (M6)

Install (from source — the `opam install proverif` route currently fails on
recent OCaml due to an unrelated GTK-viewer dependency; this builds just the
CLI solver, which is all these models need):

```sh
sudo apt install -y ocaml-nox opam m4 build-essential
curl -LO https://bblanche.gitlabpages.inria.fr/proverif/proverif2.05.tar.gz
tar xf proverif2.05.tar.gz
cd proverif2.05 && ./build && cd ..
export PATH="$PWD/proverif2.05:$PATH"     # or: sudo cp proverif2.05/proverif /usr/local/bin/
```

Run the two protocol models:

```sh
proverif tools/proverif/clls_beacon.pv
proverif tools/proverif/clls_beacon_naive_pkannounce.pv
```

Read the `Query ... is TRUE/FALSE` lines at the end of the output (an attack
trace prints under a `FALSE` result). See `docs/M6-proverif-verification.md`
for what each query means and `tools/proverif/README.md` for the full
methodology and results.

## Status

**M0 complete** — scaffold, vendored core wired with CLLS's verbatim parameters,
KAT oracle green, primitive tests green. M1 (CLLS parameter-specific arithmetic)
is next.

## License

Apache License 2.0 — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
Chosen to match the license `pq-crystals/dilithium` offers and for its explicit
patent grant. Vendored dependencies under `third_party/` keep their own
(permissive: CC0 / Apache-2.0 / MIT) licenses; see `NOTICE`.
