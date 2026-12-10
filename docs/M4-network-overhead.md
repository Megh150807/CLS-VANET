# M4 report: VANET network overhead of CLLS-signed beacons

_2026-09-08. Analytical channel + queue model. Model:
`tools/vanet_model/vanet_overhead.py`. Raw output:
`results/vanet/` (`summary.md`, `channel_load.csv`, `e2e_latency.csv`,
`verify_queue.csv`, `cbr_vs_density.svg`, `deadline_vs_density.svg`).
For the cross-milestone synthesis (theory + both optimizations + all
results in one narrative) see `docs/optimizations-results-and-theory.md`.
The frame sizes assumed below are now real, packed bytes -- see
`docs/M5-packet-protocol.md` for the wire format that produces them._

## Why

`docs/M3-report.md` established that with the NEON NTT, CLLS **signing and
verifying** are real-time on a Raspberry Pi 4 (i1/i2 fully in the 10-25 ms
budget, i3 at 99.95 %). That is the compute cost in isolation. This report
adds the **wireless channel**: a signed safety beacon is a broadcast frame
that must win channel access, occupy airtime, and be verified against a
queue of everyone else's beacons. The question is whether CLLS is still
real-time *on the air*, and how many vehicles a DSRC channel can carry.

## Method

Mean-field analytical model, not discrete-event simulation. Inputs:

| input | source |
|---|---|
| CLLS signature / public-key sizes | `tools/param_check` (paper Table 3) |
| CLLS sign / verify latency distribution | measured, `results/arm-20260908T133412Z/` (Pi 4B, NEON), modelled as compound-geometric `T = T_fixed + tau*k`, `k ~ Geom(1/E[k])` -- validated: predicts 71 of 150 k i3 sigs > 25 ms, measured 75 |
| PHY / MAC | IEEE 802.11p 10 MHz OFDM, IEEE 1609.4 AC_VI EDCA |
| PDR vs channel-busy ratio | linear fit to Bansal & Kenney / ETSI TR 101 613 field+sim curves |
| verification queue | M/G/1 (Pollaczek-Khinchine), service time = measured verify |

Beacon rate 10 Hz, app payload 100 B, `--trials 300000` Monte Carlo.
**The channel-capacity numbers (airtime, CBR) are exact; PDR and the
near-edge behaviour are first-order** -- the ns-3 / Veins follow-up is where
those get real PHY and mobility.

## 1. Per-beacon size and airtime (6 Mbps broadcast)

| scheme | signature | pubkey | frame, PK cached | frame, PK every beacon | airtime (cached) | airtime (every) |
|---|--:|--:|--:|--:|--:|--:|
| CLLS i1 | 1387 B | 864 B | 1539 B | 2403 B | **2.10 ms** | 3.25 ms |
| CLLS i2 | 2044 B | 1152 B | 2196 B | 3348 B | **2.98 ms** | 4.51 ms |
| CLLS i3 | 2701 B | 1440 B | 2853 B | 4293 B | **3.85 ms** | 5.77 ms |
| ECDSA + 1609.2 | 72 B | 125 B | 224 B | 349 B | **0.34 ms** | 0.51 ms |

A CLLS beacon occupies **6-11x the airtime** of a conventional ECDSA-1609
one. That ratio, not the CPU time, is the VANET cost of this scheme.

## 2. Channel capacity -- max vehicles before saturation (CBR = 0.6)

| scheme | PK cached, 6 Mbps | PK cached, 12 Mbps | PK every, 6 Mbps | PK every, 12 Mbps |
|---|--:|--:|--:|--:|
| CLLS i1 | **27** | 52 | 18 | 34 |
| CLLS i2 | **19** | 37 | 13 | 25 |
| CLLS i3 | **15** | 29 | 10 | 20 |
| ECDSA + 1609.2 | **144** | 228 | 102 | 170 |

The DSRC brief assumes up to **180 vehicles** in range. At 6 Mbps with the
public key cached, CLLS supports **15-27** before the channel is 60 % busy;
ECDSA supports ~144. Even at 12 Mbps and with PK caching, CLLS tops out
around 30-52. **CLLS cannot carry a dense-traffic VANET on a single
10 MHz channel.**

## 3. End-to-end beacon authentication, below saturation

OBU signs -> EDCA access -> airtime -> neighbour's verification queue ->
verify. `P(<=25 ms)` = fraction meeting the 3GPP TS 22.186 safety budget.
(PK cached, 6 Mbps.)

| scheme | N | CBR | PDR | e2e p50 | e2e p99 | P(<=10 ms) | P(<=25 ms) |
|---|--:|--:|--:|--:|--:|--:|--:|
| CLLS i1 | 10 | 0.22 | 0.84 | 3.4 ms | 7.6 ms | 0.999 | **1.000** |
| CLLS i1 | 30 | 0.65 | 0.61 | 3.6 ms | 7.8 ms | 0.999 | **1.000** |
| CLLS i1 | 60 | 1.00 | -- | _saturated_ | -- | 0 | **0** |
| CLLS i2 | 10 | 0.30 | 0.79 | 5.2 ms | 13.5 ms | 0.949 | **1.000** |
| CLLS i2 | 30 | 0.91 | 0.47 | 6.4 ms | 14.7 ms | 0.905 | **1.000** |
| CLLS i3 | 10 | 0.39 | 0.75 | 6.8 ms | 19.9 ms | 0.811 | **0.998** |
| CLLS i3 | 30 | 1.00 | -- | _saturated_ | -- | 0 | **0** |
| ECDSA | 120 | 0.50 | 0.69 | 7.3 ms | 7.3 ms | 1.000 | **1.000** |

Where the channel isn't saturated, **every CLLS instance meets the 25 ms
budget** (i3 at 99.8 %). The failure mode is binary: fine below the density
ceiling, total loss above it. The 10 ms floor is missed by i2 (~5-10 %) and
i3 (~19 %) even at low density, driven by the rejection-sampling tail of
Sign, not the channel.

## 4. Verification queue

Never the CLLS bottleneck. A single Pi core clears >2,600 verifies/s
(i3 NEON, 0.38 ms each); the busiest feasible in-range arrival rate
(N=180 at 10 Hz) is 1,800/s and is shared across 4 cores. `rho < 0.01`
in every non-saturated CLLS case.

**ECDSA is different**: its verify is ~1.1 ms on the Pi (~3-6x CLLS
verify -- lattice verification is genuinely cheap, no big-integer modmul).
An OBU verifying ~180 neighbours' ECDSA beacons needs ~2,000 verifies/s and
a single core saturates. So ECDSA wins on channel capacity but its
per-beacon verification cost becomes the OBU-side limit at high density,
where CLLS verification still has headroom.

## 5. Limitations

- Mean-field, not discrete-event. No mobility, no fading traces, no
  capture effect, no DCC rate adaptation.
- PDR is a linear CBR fit from the literature; real curves bend.
- ECDSA sign/verify are order-of-magnitude (OpenSSL on A72), not measured
  in this project.
- Single 10 MHz channel. Real C-ITS has a control + service channel split
  (1609.4) and C-V2X has different multiplexing.

**Follow-up (the ns-3 tier):** ns-3 WAVE + SUMO, trace-driven CLLS delays
from the Pi distributions, real serialized frame sizes, to refine PDR and
add mobility. The analytical model here is the sanity check for it.

## 6. Reducing signature bytes on the channel (open design space)

The ceiling in sections 2-3 is set by signature size, so the obvious
question is whether the signature can be made smaller. **Generic
compression does not help.** Rejection sampling is designed to make the
`z` vector -- ~92 % of a CLLS signature -- uniform over its interval and
statistically independent of the key (that is the zero-knowledge
property). Uniform data has no redundancy: gzip / zstd / brotli on a
signature recover 1-3 %, and published attempts at Dilithium-signature
compression land in the same range for this reason. `c-tilde` (32 B) and
the hint `h` (67-101 B) are already information-theoretically minimal.

The levers that do exist, in increasing order of cost:

| lever | effect (i2 frame) | mechanism | cost / risk |
|---|--:|---|---|
| **Public-key caching** -- broadcast userPK + KGCpk once per epoch, beacons carry a short key-id | 3348 -> **2196 B** (-34 %) | already the "PK cached" assumption in sections 1-3 | receivers must have the key cached; cold-join needs a pull or a wait |
| **gamma1 = 2^19 -> 2^17** (`CLLS_GAMMA1_VERBATIM` is already a build switch) | ~2196 -> ~2000 B | 2 fewer bits per `z` coefficient | ~2-3x more Sign rejection retries -> worse tail (M2.4) |
| **eta reduced** (`CLLS_ETA_REDUCED`, proposed) -> smaller beta -> narrower valid-`z` band | ~2196 -> ~2050 B | shorter `z` packing | needs an MLWE / MSIS margin re-derivation and a security review |
| **Amortized signing** -- sign every N-th beacon, TESLA-style MAC chain on the beacons between | ~200 B average | one signature covers N frames | delayed authentication, loose time sync, key-disclosure schedule: a protocol redesign |
| **Second radio channel** -- 1609.4 already splits control / service; put signed beacons on the SCH | ~doubles capacity | orthogonal spectrum | needs a channel-switching / DCC policy |

Not on the table without leaving CLLS: a Falcon-class signature (~650 B)
is a different scheme (NTRU lattice, Gaussian sampling, hard to make
constant-time). CLLS at 1387 B (i1) is already near the Dilithium-family
minimum for its security level -- the "2x smaller than prior lattice CLS"
is that optimization already spent.

**For the follow-up:** PK caching is free and already assumed. The two
parameter retunes are a bounded ~10-15 % each and worth one
characterization run (size vs. rejection-tail trade-off). Amortized
signing is the only lever that changes the order of magnitude, and it is
a separate research question -- delayed authentication has its own safety
analysis in the V2X literature.

## Takeaways

1. **The bottleneck is signature size on the channel, not compute.** NEON
   solved the compute side; a 1.4-2.7 KB signature is 6-11x an ECDSA-1609
   beacon's airtime.
2. **CLLS is real-time on the air only at low vehicle density** -- ~15-27
   vehicles per 10 MHz channel (PK cached, 6 Mbps), versus ~144 for ECDSA
   and the 180 the DSRC range implies. This is the general PQC-in-VANET
   penalty; CLLS's "2x smaller signature than prior lattice CLS" does not
   escape it.
3. **Cache the public key.** Sending it once per epoch instead of every
   beacon cuts the i2/i3 frame by a third to a half and raises the density
   ceiling by ~40 %.
4. **Below saturation, the scheme meets the 25 ms budget** on the modelled
   channel; the residual sub-10 ms misses come from Sign's rejection tail
   (`docs/M2-report.md` M2.4), which a parameter retune (`CLLS_ETA_REDUCED`,
   proposed) would shrink.
5. **CLLS verification is cheap** -- 3-6x faster than ECDSA on the Pi -- so
   the RSU / OBU verify queue is never the CLLS limit, unlike ECDSA at high
   density.
6. **Compression is a dead end; PK caching plus a parameter retune are the
   realistic byte levers** (section 6). The signature is uniform by
   construction and near-incompressible. Only amortized signing (sign
   every N-th beacon, MAC chain between) changes the order of magnitude,
   at the cost of delayed authentication -- a separate research question.
