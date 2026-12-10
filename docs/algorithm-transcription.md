# CLLS algorithms 1–7 — working transcription

Source: Xu, Yu, Yue, Liu, "CLLS: Efficient certificateless lattice-based
signature in VANETs", Computer Networks 255 (2024) 110858, §5–6
(`docs/reference/Optimization.pdf`, pages 5–8).

**Status: DRAFT from a first reading. Lines marked `!!` are OCR-ambiguous in the
source and MUST be verified against a clean copy of the PDF before the
corresponding code is written (M2/M3). This file is the single source of truth
for `src/clls`; update it, then the code.**

Notation matches the paper: `A in R_q^{k×l}`, `s1 in S_eta^l`, `s2 in S_eta^k`,
`(x1,x0) = Power2Round(x, .)`, `HighBits/LowBits/MakeHint/UseHint` at modulus
`2*gamma2`. Parameters: see `src/core/clls_params/clls_core_params.h`.

---

## Algorithm 1 — CLLS.Setup   (run by KGC / TA)

```
01  rho ← {0,1}^256
02  K   ← {0,1}^256
03  (s1, s2) ← S_eta^l × S_eta^k
04  A := ExpandA(rho)                        # k×l, NTT domain
05  t := A*s1 + s2
06  (t1, t0) := Power2Round(t, d)            # d = 14
07  pk := (rho, t1)
    sk := (rho, K, s1, s2, t0)
08  H1 : Z_q^k × {0,1}^* × {0,1}^* → B_60    # challenge hash for Extract
09  H2 : Z_q^k × {0,1}^* × {0,1}^* → B_60    # challenge hash for Sign/Verify
```
Near-identical to Dilithium KeyGen; only `d=14` and the H1/H2 definitions are new.

---

## Algorithm 2 — CLLS.Extract-Partial-Private-Key   (KGC <-> user round-trip)

```
10  user submits identity ID
11  KGC: rho1 ← {0,1}^256
12  r_a in S_{gamma1-1}^l := ExpandMask(K || rho1)
13  R_A := A*r_a
14  (R_A1, R_A0) := Decompose(R_A, 2*gamma2)
15  c1 in B_60 := H1(t1 || ID || R_A1)
16  d_a := c1*s1 + r_a                       # partial private key (length l)
17  if ||d_a||inf >= gamma1 - beta
       or ||LowBits(R_A - c1*s2, 2*gamma2)||inf >= gamma2 - beta
       or HighBits(R_A - c1*s2, 2*gamma2) != R_A1 :
         goto 12                             # KGC-side rejection, fresh rho1
18  else:
19  !! h1 := MakeHint( -c1*t0 , R_A - c1*s2 + c1*t0 , 2*gamma2 )
        # operands transcribed by analogy with Dilithium Sign; VERIFY against PDF
20  if ||c1*t0||inf >= gamma2  or  (#1s in h1) > omega :
         goto 12
21  KGC sends (d_a, h1, c1) to the user over a secure channel
--- user side ---
22  R'_A1 := UseHint(h1, A*d_a - c1*(t1 * 2^d), 2*gamma2)
23  if c1 != H1(t1 || ID || R'_A1) :
         user rejects, re-requests from KGC (goto 11)
    output: (d_a, h1, c1)
```
The substantive new protocol logic (KGC rejection loop + independent user
re-verification + network round-trip). The paper's line numbering here is
inconsistent (a second "20:"/"21:" appears); the flow above follows Fig. 3.

---

## Algorithm 3 — CLLS.Set-Secret-Value   (user, local; x_a never transmitted)

```
01  rho2 ← {0,1}^256
02  K1   ← {0,1}^256
03  x_a  ← S_eta^k
    output: x_a          # (rho2, K1 also retained for Sign)
```

---

## Algorithm 4 — CLLS.Set-Private-Key   (user, local)

```
04  (d_a1, d_a0) := Power2Round(d_a, b)      # !! b = ceil(log2 eta) = 3  (confirm b vs b+1)
05  w := A*d_a0 + x_a
06  (w1, w0) := Power2Round(w, d)            # d = 14
07  sk_a := (K1, rho2, d_a0, x_a, w0)
```

---

## Algorithm 5 — CLLS.Set-Public-Key   (user, local)

```
08  pk_a := w1
```

---

## Algorithm 6 — CLLS.Sign   (signer; input M, ID, sk_a)

```
09  !! mu := CRH( rho2 || M )                # which seed prefixes M? rho1/rho2/K1 — VERIFY
10  y in S_{gamma1-1}^l := ExpandMask(K1 || rho2 || mu)
11  Y := A*y
12  Y1 := HighBits(Y, 2*gamma2)
13  !! c2 in B_60 := H2( t1 || ID || mu || Y1 )   # t1 vs w1 here — VERIFY
14  z := c2*d_a0 + y
15  (r1, r0) := Decompose(Y - c2*x_a, 2*gamma2)
16  if ||z||inf >= gamma1 - beta  or  ||r0||inf >= gamma2 - beta  or  r1 != Y1 :
         goto 9                              # rejection sampling
17  else h2 := MakeHint( -c2*w0 , Y - c2*x_a + c2*w0 , 2*gamma2 )
18  if ||c2*w0||inf >= gamma2  or  (#1s in h2) > omega :
         goto 9
    output: sigma := (z, h2, c2)
```
Structurally Dilithium Sign, operating on `(d_a0, x_a)` instead of `(s1, s2)`,
with `ID` bound into the challenge. `c2` (the challenge polynomial) is
transmitted directly, packed into `CTILDEBYTES = 40` bytes (256 position bits +
60 sign bits + 4 pad, §7.1) — NOT the Dilithium c-tilde seed mechanism. Needs a
`clls_challenge_pack/unpack` in `src/clls` (M3).

---

## Algorithm 7 — CLLS.Verify   (input sigma = (z,h2,c2), M, pk_a = w1, ID)

```
01  A := ExpandA(rho)
02  mu := CRH( rho || M )                    # !! verify seed matches Alg 6 line 09
03  Y'1 := UseHint(h2, A*z - c2*(w1 * 2^d), 2*gamma2)
04  if ||z||inf < gamma1 - beta
       and c2 = H2( t1 || ID || mu || Y'1 )
       and (#1s in h2) <= omega :
         output 1
05  else output 0
```

---

## Ambiguities to resolve before coding (checklist)

- [ ] Alg 2 L19 — exact `MakeHint` operands for `h1`.
- [ ] Alg 4 L04 — Power2Round radix `b = ceil(log2 eta)` (=3) or `ceil(log2 eta)+1`?
- [ ] Alg 6 L09 / Alg 7 L02 — which seed (`rho1`/`rho2`/`K1`/`rho`) prefixes `M`
      in `CRH`, and do signer and verifier use the same one?
- [ ] Alg 6 L13 / Alg 7 L04 — challenge hash input: `t1` or `w1`? full field order?
- [ ] Alg 7 — does Verify need `(rho, t1)` from the KGC public key in addition to
      `pk_a = w1`? (L01 uses `rho`, L03 uses `w1`, L04 uses `t1`.) If so the
      verifier input is `(pk_a, KGC pk, ID)`, not just `(pk_a, ID)`.
- [ ] `B_60` encoding for transmission (challenge pack/unpack, 40 bytes).
- [ ] Whether `d_a` / `d_a0` are stored/used in NTT domain.
