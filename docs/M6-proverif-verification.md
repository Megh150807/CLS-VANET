# M6 — Formal protocol verification with ProVerif

## Goal

`src/clls/clls_beacon.{h,c}` (M5) implements a two-frame VANET protocol
(`BEACON`, `PK_ANNOUNCE`) on top of CLLS Sign/Verify. Unit tests prove the
*implementation* matches its own spec — they cannot prove the *protocol
design* has no logic holes, because a test only checks against the
implementer's own mental model of what should happen. Formal protocol
verification checks the design itself, symbolically, against an
adversary that controls the network.

We used **ProVerif** (Blanchet et al., INRIA) — a Dolev-Yao / symbolic
protocol verifier — to check the beacon protocol's authentication
property, and it found a real vulnerability that 189 passing unit tests
had missed.

## What ProVerif does and doesn't check

ProVerif treats `sign`/`checksign` as a **perfect black-box primitive**:
no attacker can forge a signature without the private key, by
definition (the standard Dolev-Yao abstraction). It does **not** touch
CLLS's actual cryptographic hardness — that rests on a reduction to
Module-LWE/Module-SIS, argued in the paper's own security proof, which
is a different kind of argument that symbolic tools don't verify.

What ProVerif *does* find is **protocol-logic bugs sitting on top of
that assumption**: identity confusion, missing bindings, replay — the
class of bug that has broken real deployments of otherwise-sound
primitives (e.g. classical PKI's entire reason for existing).

## Methodology

1. **Model the protocol symbolically** (`.pv` files in `tools/proverif/`):
   processes for `KGC`, `Vehicle`, and `Verifier`, communicating over
   `net` (public, attacker-controlled) and `secureCh` (private,
   registration-time channel). Events (`BeaconSigned`, `BeaconAccepted`,
   ...) mark points in each process's execution; `query` statements ask
   ProVerif to prove or disprove correspondences between them.
2. **Install ProVerif for real and run it** — not hand-trace the model.
   This distinction mattered: an earlier hand-predicted result in this
   project was wrong (see "Errors faced" below), and the actual tool run
   found a different, more basic attack than the one that had been
   predicted.
3. **Read the tool's own attack trace / diagnostic output**, not just
   the `true`/`false` verdict — ProVerif explains *why* a query failed,
   and that explanation is what separates a real attack from a
   documented tool-precision limitation (see the injective-query
   discussion below).
4. **Re-run after each fix** to confirm the property flips from `false`
   to `true`, rather than asserting the fix works.

### What's modeled vs. what's real code

| piece | fidelity |
|---|---|
| `BEACON`/`PK_ANNOUNCE` frame semantics (what's signed, what's cached, replay via `seq`) | direct model of `clls_beacon.c`'s actual decode-then-verify split |
| Extract-Partial-Private-Key (KGC issuance, Algorithm 2) | **abstracted**, not code-level — `src/clls` has no wire frame for it; modeled as one KDF-shaped step (`deriveShare`) |
| The signature itself | idealized black box (`sign`/`checksign`) — not CLLS's lattice arithmetic |
| The certificateless key combination (`combine`) | opaque/one-way constructor standing in for `w = A*d_a0 + x_a` |
| The attestor's signing key (round 2) | modeled as an **independent fresh key**, not literally derived from the KGC's shared secret the way `clls_attest.c`'s `clls_attestor_bootstrap` actually does it — a reasonable simplification, not a proven equivalence |

## Round 1 — the finding: PK_ANNOUNCE has no identity binding

**Result: all 3 queries `FALSE` in both `clls_beacon.pv` (TOFU pinning)
and `clls_beacon_naive_pkannounce.pv` (overwrite-on-sighting).**

The attack ProVerif found:

```
1. Attacker generates its own keypair -- no KGC involved at all.
2. Attacker sends PK_ANNOUNCE(id = <anything>, its own key) on the open network.
3. No cached entry for that id yet -> gets accepted/pinned to the attacker's key.
4. Attacker signs whatever beacon content it wants under its own key.
5. clls_beacon_verify checks against the (attacker's own) cached key -> succeeds.
6. BeaconAccepted fires, with no preceding BeaconSigned by any honest vehicle.
```

Root cause, confirmed by re-reading `clls.c`: `clls_verify`'s challenge
hash `H2(kgc->t1, id, mu, Y1)` binds in the KGC's own public key and the
claimed `id`, but **never `w1`**. Any self-chosen `(d_a0, x_a)` produces
a `w1` that signs and verifies exactly as well as a genuinely
KGC-issued one. TOFU pinning only stops a *second* announcement from
displacing a *first* one — it does nothing about the first, fraudulent
one, which is the attack that actually matters here.

**This is not a break of CLLS's own signature security** (EUF-CMA — you
still can't forge under someone *else's* already-established key). It's
a missing binding at the protocol layer, the exact gap a certificate
closes in classical PKI.

**A hand-predicted result before this run was wrong**, worth recording
precisely: the prediction was that the *pinned* model would prove
secure, having only considered an attacker *overwriting* an
already-claimed id. ProVerif found a strictly more basic attack that
pinning does nothing about, identical in both models — pinning never
even came into play. This is the concrete argument, from this project's
own history, for running formal tools rather than trusting a hand trace
of one.

## The fix: KGC-signed `(id, w1)` attestation

`src/clls/clls_attest.{h,c}` — no new cryptographic primitive. The
KGC's own `(rho,t1)/(s1,s2)` is already, structurally, a plain Dilithium
keypair (built by `clls_setup` exactly like vanilla Dilithium KeyGen).
The KGC registers itself as one more CLLS "vehicle" under a reserved id
(`CLLS_ATTESTOR_ID`) and signs `(target_id, target_w1)` with the
existing, already-tested `clls_sign`/`clls_verify` — no protocol
redesign, no escrow: the KGC learns `w1` (public anyway) but never
`x_a`/`d_a0`, so attesting grants no impersonation power.
`PK_ANNOUNCE` now carries this attestation and a receiver must verify it
before trusting the announced key.

## Round 2 — re-verification: the core property is now TRUE

**Both `.pv` models re-run with the attestation requirement added.**

```
Query not event(BeaconAccepted(...))                              cannot be proved.
Query event(BeaconAccepted(...)) ==> event(BeaconSigned(...))      is TRUE.
Query inj-event(BeaconAccepted(...)) ==> inj-event(BeaconSigned(...))  cannot be proved.
```

Reading each line precisely:

- **Query 1** ("`BeaconAccepted` never fires") *should* fail to prove —
  that would mean the happy path is broken too. Expected, not a finding.
- **Query 2 is the load-bearing property, and it is `TRUE`**: no beacon
  is ever accepted unless an honest vehicle really signed that exact
  content. This is the property that was `FALSE` before the attestation
  existed. **The identity-minting attack is closed**, confirmed by the
  tool, not just asserted.
- **Query 3** (injective, no-replay-of-identical-content) is
  "cannot be proved" — and ProVerif's own log explains why:
  `Could not find a trace corresponding to this derivation`. That is
  the tool explicitly saying it found an abstract, symbolic possibility
  but **could not construct an actual attack trace realizing it** — a
  documented ProVerif limitation when unbounded replication (`!Vehicle`)
  combines with its table abstraction, not a real vulnerability (each
  session sends genuinely fresh `seq`/`timestamp_ms`/`app` nonces, so
  two sessions producing identical accepted content isn't actually
  possible; the Horn-clause over-approximation just can't rule it out
  symbolically). **Reported as inconclusive, not as pass or fail.**

The naive-overwrite model produced an **identical** result to the
pinned one — confirming that pinning was never what closed the attack;
the attestation requirement is. An attacker still cannot produce a
*valid* attestation for a victim's `id` paired with its own key, because
the attestation exchange only happens between the real KGC and the real
vehicle over the private `secureCh`, so there's nothing for an overwrite
policy to be tricked into overwriting *with*.

## What this result should and shouldn't be taken to mean

Accurate framing: **a formal protocol model was built, run through
ProVerif (twice, on real hardware), a real vulnerability was found and
fixed, and the fix was re-confirmed by the same tool** — the core
authentication property is proven, not merely tested.

Explicit residual gaps, not rounded off:

- **Query 3 (injective/no-replay) is inconclusive, not proven** — likely
  a tool limitation (explained above), but "likely" is not "proven."
- **KGC issuance (Extract) is modeled abstractly**, not at the wire
  level — no frame for it exists in `src/clls` yet.
- **The attestor's key is modeled as independent**, not literally
  derived via the real `combine`/Extract mechanism `clls_attest.c` uses.
- **Only one formal tool was used** — no second-tool cross-check (e.g.
  Tamarin, which has better native support for stateful/replay
  properties, exactly where the injective query is inconclusive).
- **Freshness/timestamp windows aren't modeled at all** — only
  exact-duplicate-sequence replay is.
- **No dedicated adversarial review of the wider crypto core**
  (`clls.c`, NEON assembly) — extensively correctness-tested, not
  security-audited.