# M5 report: wire packet + beacon protocol

_2026-09-16. Machine: dev box, Fedora x86-64, GCC 16.2.1. Closes the gap
`polyvec.h` flagged from the start: "Not the compact bit-packed wire format
from the paper's storage analysis -- that's a separate serialization
concern." The M4 network model (`docs/M4-network-overhead.md`) assumed
the paper's byte sizes; this milestone is the code that actually produces
them._

## What was built

| file | role |
|---|---|
| `src/clls/clls_pack.{h,c}` | compact bit-packing for the signature, user public key, and KGC public key |
| `src/clls/clls_beacon.{h,c}` | the two-frame VANET wire protocol built on top of it |
| `tests/unit/test_clls_pack.cpp` | round-trip + malformed-input tests |
| `tests/unit/test_clls_beacon.cpp` | full KGC-setup -> encode -> decode -> verify demonstration |

`third_party/` and the existing `clls.c`/`clls.h`/`clls_params.h` public
API are untouched -- this wraps `clls_sign`/`clls_verify`, it doesn't
change them.

## 1. Compact bit-packing

The paper's own byte formulas (`tools/param_check/param_check.c`,
transcribed from the paper's text) are now backed by real code instead of
just an arithmetic check:

| object | formula | i1 | i2 | i3 |
|---|---|--:|--:|--:|
| signature | `40 + 640*L + (OMEGA+K)` | 1387 B | 2044 B | 2701 B |
| user public key (`w1`) | `288*K` | 864 B | 1152 B | 1440 B |
| KGC public key (`rho`,`t1`) | `32 + 288*K` | 896 B | 1184 B | 1472 B |

Verified at runtime (`ClllsPack.SizesMatchParamCheckExpectedValues`,
all 3 instances) and by round-trip: pack -> unpack reproduces the
original polynomial coefficients bit-for-bit, and the unpacked signature
still passes `clls_verify` (`ClllsPack.SigRoundTripBitIdentical`).

**Technique**, not new cryptography: Dilithium's own little-endian
bit-packing convention (`polyz_pack`/`polyt1_pack` in
`third_party/dilithium/ref/poly.c`), re-derived for CLLS's own bit widths
via one small generic bit-packer (`pack_bits`/`unpack_bits` in
`clls_pack.c`) rather than hand-unrolled per-width shift constants:

- **`z`** (the signature response, `L` polys): 20 bits/coefficient. CLLS's
  `GAMMA1 <= 2^19` for both the default and `-DCLLS_GAMMA1_VERBATIM`
  builds, so `2*GAMMA1-1` always fits 20 bits -- one packing width, no
  per-build branch (unlike Dilithium's own 2^17-vs-2^19 split). This is
  the same layout `poly_uniform_gamma1` already reuses (`polyvec.c`,
  M2.4b).
- **`h2`** (the hint, `K` polys, 0/1-valued): ported verbatim from
  Dilithium's `pack_sig`/`unpack_sig` -- a position list of nonzero
  coefficient indices per poly plus one boundary byte per poly, `OMEGA+K`
  bytes total.
- **`c2`** (the challenge polynomial): CLLS has no Dilithium equivalent to
  port here -- Dilithium only ever transmits a 32-byte hash *seed* for its
  challenge; CLLS's Sign/Verify (Algorithms 6/7) transmit the actual
  `B_TAU` polynomial. New encoding, sized to the paper's own byte budget
  (`docs/algorithm-transcription.md`, section 7.1: 256 position bits + 60
  sign bits + 4 pad = 320 bits = 40 B): a 32-byte bitmap of which of the
  256 coefficients are nonzero, plus an 8-byte sign bitmap (one bit per
  set position, ascending index). Self-checking: `clls_unpack_sig` rejects
  any byte pattern that doesn't decode to exactly `CLLS_TAU` (60) signed
  coefficients.
- **`w1` / KGC `t1`**: Dilithium's `polyt1_pack` technique, re-derived for
  CLLS's own `D=14` (9-bit coefficients -- `poly_power2round` leaves `r1`
  in `[0, (Q-1)>>14]`, max 511 -- vs Dilithium's own `D` giving 10 bits).

## 2. The beacon protocol

Two frame types, matching what M4 modeled (a signed safety message, and a
separate "announce the public key once per epoch" message for the
"PK cached" mode) -- nothing speculative added beyond that.

### Common header (all frames, big-endian multi-byte fields)

```
byte    0        1        2  3        4        5 ..
       version   type     key_epoch   id_len   id[id_len]
```

### `BEACON` (type=1)

```
... header ... | seq(4) | timestamp_ms(8) | app_len(2) | app[app_len] | sig[CLLS_SIGBYTES]
```

Frame length: `5 + id_len + 4 + 8 + 2 + app_len + CLLS_SIGBYTES`
(`CLLS_BEACON_FRAME_LEN` macro). For a typical 8-byte pseudonym ID and
M4's 100-byte app payload assumption this reproduces the exact frame
sizes M4 modeled (1539/2196/2853 B with the public key cached, once the
KGC/user public keys are announced separately -- section 2 of
`docs/M4-network-overhead.md`).

**What gets signed**: everything in the frame *before* the signature
field -- version, type, key_epoch, id, seq, timestamp_ms, app. This is
the byte string passed as `clls_sign`'s `msg` argument directly (no
separate re-encoding step: `clls_beacon_encode` writes the header+payload
into the output buffer, signs over those bytes in place, then appends the
packed signature).

**Why `seq`/`timestamp_ms` live inside the signed bytes, not alongside
them**: `clls_sign` is deterministic in `(key, msg)` -- discovered this
project via `src/bench/bench.c`'s `--soak` mode, which has to mutate its
beacon payload every iteration for exactly this reason (a fixed message
would repeat identical work forever and never exercise the rejection
tail). Binding a monotonic counter and timestamp into the signed content
is what makes every beacon's signature unique and gives a receiver
something to check: reject non-increasing `seq` per `id` (replay), reject
`timestamp_ms` outside a freshness window (staleness). Verified
mechanically by `ClllsBeacon.DifferentSeqProducesDifferentSignature`:
identical `id`/app payload, different `seq`, bit-different signatures,
both independently valid.

`clls_beacon_decode` parses a frame's fields (and unpacks the embedded
signature) without checking it -- deliberately separate from
`clls_beacon_verify`, the same split RSU batch verification uses
(`clls_batch.c`, M3): parse cheaply, verify only what you need to.

### `PK_ANNOUNCE` (type=2)

```
... header ... | userpk[CLLS_USERPK_BYTES]
```

Carries **only** the sender's `userpk` (`w1`) -- never the KGC's public
key. This is a deliberate trust-model decision, not an oversight:

- **UPDATE, after actually running the ProVerif models (`tools/proverif/`,
  2026-09-17): the claim below was wrong, and pinning does not fix it.**
  Original claim was "`w1` is safe to announce unauthenticated -- a fake
  `w1` for a real `id` just makes that `id`'s beacons fail closed." True
  as far as it goes, but it misses the actual attack: **an attacker does
  not need anyone's real `id` at all.** It generates its own keypair (no
  KGC involved), announces `PK_ANNOUNCE(id, its own key)` for *any* `id`
  string -- including one nobody has ever used -- and that announcement
  gets accepted (pinned, in the recommended policy) as fact, because
  **nothing checks that an announced `w1` was ever derived from a real
  KGC-issued partial key.** It then signs whatever beacon content it
  wants under its own key and `clls_beacon_verify` accepts it. TOFU
  pinning (`id -> w1` on first sight) does not touch this -- the
  attacker's fraudulent announcement often *is* the first sighting. Both
  the pinned model and the naive-overwrite companion model failed
  identically in ProVerif: `tools/proverif/clls_beacon.out`,
  `clls_beacon_naive_pkannounce.out`.

  **Why this is possible**: `clls_verify`'s challenge hash
  (`clls_hash_H2(kgc->t1, id, mu, Y1)`, `clls.c`) binds in the KGC's own
  public key and the claimed `id`, but never `w1` itself -- `w1` only
  enters the verification equation algebraically. So *any* self-chosen
  `(d_a0, x_a)` produces a `w1` that signs and verifies exactly as well
  as a genuinely KGC-issued one. This is **not** a break of CLLS's own
  EUF-CMA security (an attacker still can't forge a signature under
  someone *else's* already-established key) -- it's a missing binding
  one layer up, the exact gap a certificate closes in classical PKI, and
  the reason a certificateless scheme still needs *something* playing
  that role.

  **FIXED (`src/clls/clls_attest.h`/`.c`).** `PK_ANNOUNCE` as originally
  designed (a bare, self-asserted `(id, w1)` pair) cannot be trusted at
  all, pinned or not -- there is no safe caching policy for accepting an
  unauthenticated identity claim. The binding has to come from the KGC,
  not from the network. Built: a **KGC-signed attestation** over
  `(id, w1)`, issued once at enrollment and carried in `PK_ANNOUNCE`
  from then on (`clls_beacon.h`'s `clls_pk_announce_t`/`_encode`/
  `_decode`/`_verify`). No new cryptographic primitive was needed: the
  KGC's own `(rho, t1)`/`(s1, s2)` is already a plain Dilithium-style key
  pair (`clls_setup` builds it exactly the way vanilla Dilithium KeyGen
  does), so the KGC just registers itself as one more CLLS "vehicle"
  under a reserved id (`CLLS_ATTESTOR_ID`) and signs with the existing,
  already-tested `clls_sign`/`clls_verify` pipeline. This is, honestly, a
  certificate -- CLLS avoids a *user*-to-user certificate chain, not an
  anchor-to-user one -- and it does not weaken no-escrow: the KGC learns
  `w1` (public anyway) but never `x_a`, so attesting it grants no
  signing power over the vehicle's actual beacon key.

  **Verified, not just built**: `tests/unit/test_clls_attest.cpp` +
  the extended `test_clls_beacon.cpp` (189/189 on the Pi, including the
  exact attack reproduced and rejected -- `UnattestedAnnouncementRejected`,
  `ForgedAttestationWithNoRealSignatureRejected`). The ProVerif models
  were updated to require the attestation and re-run for real: the core
  authentication query (`BeaconAccepted ==> BeaconSigned`) is now
  **TRUE** in both the pinned and the naive-overwrite variant --
  confirming pinning was never what closed this, the attestation is (see
  `tools/proverif/README.md` for the full reading, including the one
  inconclusive sub-query and why it's a documented ProVerif limitation,
  not a residual attack). Raw output: `results/proverif/beacon_attested.out`,
  `beacon_naive_attested.out`.
- **The KGC's public key (`rho`, `t1`) is the actual trust anchor.** It
  feeds both `mu` and the challenge hash (`clls_hash_H2`) for *every*
  signer under that KGC (`clls_verify` reads `kgc->rho`/`kgc->A`/`kgc->t1`
  directly -- confirmed by reading `clls.c`; it never touches the KGC's
  secret fields, which is exactly why a receiver only ever needs the
  public trio `(rho, t1, w1)` plus `id`/`msg`/`sig`). Accepting a
  substituted one in-flight would let an attacker stand up an entire fake
  trust domain that every subsequently-cached vehicle PK verifies
  against.

So the KGC public key is treated the way a root CA certificate is in
classical PKI: **pre-provisioned at enrollment, out of this protocol's
scope**, not sent per-epoch. `clls_pack_kgcpk`/`clls_unpack_kgcpk`
(`clls_pack.h`) still exist for that one-time provisioning step (and for
testing) -- there is no `clls_beacon.h` frame type for it, by design.

## 3. Correctness

`tests/unit/test_clls_pack.cpp` (6 tests) + `tests/unit/test_clls_beacon.cpp`
(7 tests), x3 instances = **39 new tests**. First verified with a manual
gcc/g++ build on x86 (`cmake`/`ninja` were unavailable there), then
**confirmed for real under `ctest` on the Raspberry Pi 4B** (NEON build,
aarch64, `6.12.75-rt16-v8+`) once it was back on the network --
**162/162 pass** (123 pre-existing + the 39 new ones), 0 regressions.
Full log: `results/arm-pack-20260916T200441Z/` (env) and the Pi's own
`build/arm-neon` ctest run.

Covered: pack/unpack round-trip is bit-identical for `z`/`h2`/`c2`/`w1`/
`(rho,t1)`; sizes match `param_check`'s `EXP_SIG`/`EXP_USERPK`/`EXP_KGCPK`
for all 3 instances; a bit-flipped signature is never accepted (either
`clls_unpack_sig` rejects it outright, or `clls_verify` does); a
malformed `c2` bitmap (wrong popcount) is rejected; full beacon round
trip (enroll -> encode -> decode -> verify) accepts; a tampered app
payload / wrong public key / truncated frame is rejected; encode refuses
an undersized output buffer; `PK_ANNOUNCE` round-trips `w1` exactly.

## 4. Wire-packing / beacon-framing overhead (Pi 4B, real hardware)

Per the project's standing rule -- ARM = real hardware only for anything
latency-shaped, x86 numbers are never load-bearing -- `src/bench/bench.c`
gained a `--pack [iters]` mode (2000 iterations/instance here) and was
run on the same Pi 4B @ 1.8 GHz NEON build the rest of this project's
latency tables come from (`results/arm-pack-20260916T200441Z/`):

| operation (median) | i1 | i2 | i3 |
|---|--:|--:|--:|
| `clls_pack_sig` | 6.7 us | 8.7 us | 10.8 us |
| `clls_unpack_sig` | 5.0 us | 6.1 us | 8.2 us |
| `clls_pack_userpk` / `unpack` | 3.4 / 3.3 us | 4.5 / 4.3 us | 5.7 / 5.4 us |
| `clls_pack_kgcpk` / `unpack` | 3.4 / 3.3 us | 4.5 / 4.3 us | 5.6 / 5.4 us |
| `clls_beacon_decode` (parse only) | 5.3 us | 6.7 us | 8.2 us |
| `clls_beacon_encode` (incl. the actual Sign) | 0.98 ms | 1.75 ms | 2.80 ms |
| `clls_beacon_verify` (incl. the actual Verify) | 0.196 ms | 0.280 ms | 0.377 ms |

**The packet layer itself is free.** Pack/unpack/decode cost single-digit
microseconds -- bit-shuffling and `memcpy`, nothing more -- three to four
orders of magnitude below the signature operations they wrap. `encode`'s
and `verify`'s numbers are indistinguishable (within measurement noise)
from the bare Sign/Verify medians already reported in
`docs/optimizations-results-and-theory.md` section 6.2 (0.97/1.74/2.79 ms
and 0.19/0.28/0.38 ms) -- confirming the framing work adds no measurable
overhead of its own. This was a real gap before this run: the milestone
had only been correctness-tested (x86, then Pi ctest above), never timed
anywhere.

## Out of scope (unchanged from the plan)

No transport code (no sockets/UDP/802.11p -- no real radio in this
project), no key-rotation/epoch-management service, no additional frame
types, no compression (`docs/optimizations-results-and-theory.md` section
7.5 already established that's a dead end for this signature shape).

## Cross-references

- `docs/M4-network-overhead.md` -- the frame-size assumptions this
  milestone makes real.
- `docs/optimizations-results-and-theory.md` -- the theory/results
  synthesis this extends.
- `docs/algorithm-transcription.md` section 7.1 -- the paper's `c2`
  byte-budget this milestone implements.
- `tools/proverif/` -- ProVerif protocol-logic models of this beacon
  protocol (and an abstraction of KGC issuance upstream of it), including
  the identity-hijack finding that shaped the `PK_ANNOUNCE` pinning
  policy above.
