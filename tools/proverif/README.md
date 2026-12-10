# ProVerif models of the CLLS beacon protocol

Formal (symbolic/Dolev-Yao) protocol-logic models of what
`src/clls/clls_beacon.{h,c}` implements, plus an abstraction of KGC
issuance (Algorithm 2) upstream of it. See each `.pv` file's header
comment for the full scope note; the short version:

**These models check protocol wiring, not CLLS's cryptography.**
ProVerif treats `sign`/`verify` as a perfect black-box primitive — no
attacker can forge a signature without the key, by definition. That's
the standard Dolev-Yao abstraction, and it's the right one here: CLLS's
actual unforgeability rests on a reduction to Module-LWE/Module-SIS
hardness (the paper's proof), which is a different kind of argument
formal protocol checkers don't touch. What these models *do* find is
protocol-logic bugs sitting on top of that assumption — identity
confusion, missing bindings, replay — exactly the class of bug that has
broken real deployments of otherwise-sound primitives.

## Files — actual results (ProVerif 2.05, run on the Pi 4B)

**Two rounds, both real tool runs, not hand-predictions:**

| round | file | result |
|---|---|---|
| 1 (2026-09-17, pre-fix) | `clls_beacon.pv` (pinned) | **all 3 queries FALSE** — attack found |
| 1 (2026-09-17, pre-fix) | `clls_beacon_naive_pkannounce.pv` (overwrite) | **all 3 queries FALSE** — attack found |
| 2 (2026-09-17, post-fix: `clls_attest.h` added) | `clls_beacon.pv` (pinned) | **core query TRUE**; reachability holds (expected); injective query inconclusive (tool limitation, not an attack -- see below) |
| 2 (2026-09-17, post-fix) | `clls_beacon_naive_pkannounce.pv` (overwrite) | **identical to pinned** -- attestation makes the caching policy irrelevant to this attack |

Raw output, round 1: `results/proverif/clls_beacon.out`,
`clls_beacon_naive_pkannounce.out`. Round 2 (with the attestation):
`results/proverif/beacon_attested.out`, `beacon_naive_attested.out`.

### Reading round 2's three query results precisely

```
Query not event(BeaconAccepted(...))                        cannot be proved.
Query event(BeaconAccepted(...)) ==> event(BeaconSigned(...))       is TRUE.
Query inj-event(BeaconAccepted(...)) ==> inj-event(BeaconSigned(...)) cannot be proved.
```

- **Query 1** ("`BeaconAccepted` never fires") *should* fail to prove --
  that would mean nothing ever gets accepted, including legitimate
  beacons. "Cannot be proved" here means the happy path still works:
  good, expected, not a finding.
- **Query 2 is the load-bearing property, and it is TRUE**: no beacon is
  ever accepted unless an honest vehicle really signed that exact
  content. This is the property that was FALSE before the attestation
  existed. **The identity-minting attack is closed.**
- **Query 3** (the *injective*, no-replay-of-identical-content version)
  is "cannot be proved" -- ProVerif's own log says why:
  `Could not find a trace corresponding to this derivation.` That is
  ProVerif explicitly telling you it found an abstract, symbolic
  possibility but **could not construct an actual attack trace
  realizing it** -- a documented ProVerif limitation when unbounded
  replication (`!Vehicle`) combines with its table abstraction, not a
  real vulnerability. (Each vehicle session sends `new seqB` / `new tsB`
  / `new app` -- genuinely fresh nonces -- so two sessions producing
  identical accepted content is not actually possible; ProVerif's
  Horn-clause over-approximation just can't rule it out symbolically.)
  Report it as inconclusive, not as a passed or failed security claim.

### The caching-policy question this run actually answers

`clls_beacon_naive_pkannounce.pv` (overwrite-on-every-sighting) produces
**the identical result** to the pinned model once attestation is
required. That confirms the reasoning from round 1's writeup: pinning
was never what closed this attack -- the attestation is. An attacker
still cannot produce a *valid* attestation for `idHonest` paired with
its own key, because the attestation exchange only happens between the
real KGC and the real vehicle over the private `secureCh` (modelling
`clls_attest.h`'s registration-time exchange) -- so there is nothing for
the overwrite policy to be tricked into overwriting *with*. Pinning is
still reasonable defense-in-depth for other scenarios (e.g. detecting a
legitimate re-attestation being replayed out of order) -- just not load-
bearing for the attack this file set out to test.

**The hand-predicted result in the previous version of this README was
wrong**, and it's worth saying exactly how. I predicted the *pinned*
model would prove secure, because I was only checking for the attack I'd
already thought of: an attacker overwriting an *already-claimed* id's
cached key. ProVerif found a strictly worse, more basic attack that
pinning does nothing about, in **both** files identically -- pinning
never even comes into play.

## The actual attack

```
1. Attacker generates its own keypair (sk_a, pk(sk_a)) -- no KGC involved at all.
2. Attacker sends PK_ANNOUNCE(id = <anything>, pk(sk_a)) on the open network.
3. pkCache has no entry for that id yet (nobody's claimed it) -> gets pinned to the attacker's key.
4. Attacker signs whatever beacon content it wants under sk_a.
5. clls_beacon_verify checks the signature against the (attacker's own) cached key -> succeeds.
6. BeaconAccepted fires, with no preceding BeaconSigned by any honest vehicle.
```

No forgery of anyone's real signature happens. No overwrite of an
existing binding happens. The attacker simply **mints a brand-new
"vehicle identity" out of thin air and self-certifies it** -- because
nothing in `clls_beacon_verify` (or `clls_verify` underneath it) ever
checks that the announced `w1` traces back to a real KGC-issued partial
key. Re-reading `clls.c`'s verify equation confirms why: the challenge
hash `clls_hash_H2(kgc->t1, id, mu, Y1)` binds in the KGC's *own* public
key and the claimed `id`, but never `w1` itself. `w1` only enters the
algebra of the signature-verification equation -- so *any* self-chosen
`(d_a0, x_a)` pair produces a `w1` that signs and verifies exactly as
well as a genuinely KGC-issued one. Pinning only stops a *second* PK_ANNOUNCE
from displacing a *first* one; it was never going to stop the first one
from being fraudulent, because nothing checks the first one either.

**This is not a break of CLLS's signature security** (EUF-CMA: you still
can't forge a signature under someone *else's* already-established key
without their secret). It's a missing binding at the protocol layer,
exactly the gap a certificate closes in classical PKI -- and the reason
certificateless schemes still need *something* to play that role at
enrollment. See `docs/M5-packet-protocol.md` for the corrected trust-model
discussion and what actually closes this.

## Install

ProVerif is not in Fedora's standard repos. Two supported routes
(see https://bblanche.gitlabpages.inria.fr/proverif/):

```sh
# via opam (OCaml package manager) -- usually the least friction
sudo dnf install opam
opam init && eval $(opam env)
opam install proverif

# or from source
curl -LO https://bblanche.gitlabpages.inria.fr/proverif/proverif2.05.tar.gz
tar xf proverif2.05.tar.gz && cd proverif2.05
./build   # needs ocaml + ocamlfind
```

## Run

```sh
proverif clls_beacon.pv
proverif clls_beacon_naive_pkannounce.pv
```

Read the `RESULT` lines at the end of the output — `true` for a proven
property, or an attack trace (a concrete sequence of attacker actions)
if `false`.

## What's modeled vs. what's real code

| piece | fidelity |
|---|---|
| BEACON / PK_ANNOUNCE frame semantics (what's signed, what's cached, replay via seq) | direct model of `clls_beacon.c`'s actual decode-then-verify split and the signed-prefix argument in `docs/M5-packet-protocol.md` |
| Extract-Partial-Private-Key (KGC issuance) | **abstracted**, not code-level — `src/clls` has no wire frame for Algorithm 2 (out of scope for M5, see its "out of scope" section). Modeled as one KDF-shaped step (`deriveShare`) over a channel whose secrecy is the variable under test |
| The signature itself | idealized black box (`sign`/`checksign` with the standard ProVerif reduc idiom) — not CLLS's actual lattice arithmetic |
| The certificateless key combination (`combine`) | opaque/one-way constructor standing in for `w = A*d_a0 + x_a` — captures "can't recover either input from the combined key" without modeling lattice addition |

## The finding this produced

Working through `clls_beacon.pv` surfaced a real gap in the trust-model
argument `docs/M5-packet-protocol.md` originally made. That doc said
(paraphrased) "PK_ANNOUNCE doesn't need authentication — a forged `w1`
just makes that id's beacons fail closed." True as far as it goes, but
incomplete: it only considered an attacker substituting a fake key
*for a victim's own future beacons to fail* (a DoS on the victim). It
missed the flip side — an attacker announcing **its own** key under the
victim's id, then signing its own fabricated beacons under that key. If
the verifier's cache just accepts the latest PK_ANNOUNCE it sees, that
is a clean identity hijack, and it costs the attacker nothing
cryptographic (`clls_beacon_naive_pkannounce.pv` traces exactly this).

**Update: pinning alone does not fix this** (it stops a *later* hijack,
not the initial fraudulent announcement, which is the attack that
actually matters here) — see "Files — actual results" above for round 2:
the real fix is `src/clls/clls_attest.h`'s KGC-signed `(id, w1)`
attestation, now built and required by both `.pv` models, with the
authentication query confirmed TRUE by an actual ProVerif run.
