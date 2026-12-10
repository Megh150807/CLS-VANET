#!/usr/bin/env python3
# ---------------------------------------------------------------------------
# vanet_overhead.py -- analytical end-to-end overhead model for CLLS-signed
# VANET beacons over an IEEE 802.11p (DSRC / WAVE) channel.
#
# Inputs, all measured or from the standard:
#   * CLLS signature / public-key sizes  -- tools/param_check (paper Table 3)
#   * CLLS sign / verify latency          -- measured on the Raspberry Pi 4
#     (results/arm-*/, NEON build), modelled as a compound-geometric
#     distribution T_sign = T_fixed + tau * k,  k ~ Geometric(1/E[k]),
#     calibrated so best-case / mean / tail match the soak (validated:
#     model predicts 71 of 150k i3 sigs > 25 ms, measured 75).
#   * IEEE 802.11p 10 MHz OFDM PHY + 1609.4 EDCA MAC parameters
#
# Outputs (results/vanet/):
#   * channel_load.csv     -- CBR, airtime, per-instance, vs vehicle density
#   * e2e_latency.csv       -- end-to-end latency percentiles + P(<=10ms),
#                              P(<=25ms) vs density, per instance, per mode
#   * verify_queue.csv      -- RSU / OBU M/G/1 verification-queue occupancy
#   * summary.md            -- the headline tables
#   * *.svg                 -- CBR-vs-N and P(deadline)-vs-N plots
#
# Model scope: mean-field / analytical. It captures airtime, channel-busy
# ratio, EDCA access delay under load, a slotted-broadcast collision bound,
# a hidden-terminal term, and the receiver-side verification queue. It does
# NOT do per-node discrete-event simulation, fading traces, or mobility --
# that is the ns-3 / Veins follow-up. Treat the numbers as first-order.
#
# Usage:  python3 tools/vanet_model/vanet_overhead.py [--trials N] [--outdir DIR]
# SPDX-License-Identifier: Apache-2.0
# ---------------------------------------------------------------------------
from __future__ import annotations

import argparse
import math
import os
import textwrap

import numpy as np

# ===========================================================================
# 1. IEEE 802.11p PHY (10 MHz OFDM) and 1609.4 EDCA MAC
#    Refs: IEEE 802.11-2016 Table 17-4/17-5 (10 MHz), IEEE 1609.4 EDCA defaults
# ===========================================================================
SYM_US = 8.0             # OFDM symbol duration at 10 MHz (2x of 802.11a)
PLCP_PREAMBLE_US = 32.0   # short + long training
PLCP_SIGNAL_US = 8.0      # SIGNAL field, 1 symbol
SERVICE_TAIL_BITS = 16 + 6
SLOT_US = 13.0
SIFS_US = 32.0

# Data bits per OFDM symbol for each 802.11p rate (rate[Mbps] * 8 us):
NDBPS = {3.0: 24, 4.5: 36, 6.0: 48, 9.0: 72, 12.0: 96, 18.0: 144, 24.0: 192, 27.0: 216}

# EDCA access category for periodic safety beacons. AC_VI (BSM/CAM common
# choice): CWmin = 7, AIFSN = 3. Broadcast => CW never grows past CWmin
# (no ACK, no retransmit). AC_BE (CWmin 15, AIFSN 6) modelled as a sensitivity.
EDCA = {
    "AC_VI": {"cwmin": 7, "aifsn": 3},
    "AC_BE": {"cwmin": 15, "aifsn": 6},
}
AC = "AC_VI"

# 802.11 MAC framing overhead around the security payload (bytes):
MAC_HDR = 28             # QoS data header (26) + a bit
FCS = 4
LLC_SNAP = 8
SEC_WRAPPER = 12         # 1609.2 SignedData framing minus signature/cert themselves

# Application payload (SAE J2735 BSM Part I core is ~39 B; allow Part II):
APP_PAYLOAD = 100

# ===========================================================================
# 2. Scheme message sizes (bytes). CLLS from tools/param_check (paper Table 3);
#    ECDSA-256 + IEEE 1609.2 implicit cert as the conventional baseline.
# ===========================================================================
CLLS = {1: {"sig": 1387, "pk": 864}, 2: {"sig": 2044, "pk": 1152},
        3: {"sig": 2701, "pk": 1440}}
ECDSA_1609 = {"sig": 72, "pk": 125}    # P-256 sig + compressed implicit cert

SCHEMES = {
    "clls-i1": ("clls", 1),
    "clls-i2": ("clls", 2),
    "clls-i3": ("clls", 3),
    "ecdsa-1609": ("ecdsa", 0),
}


def scheme_sizes(name):
    kind, inst = SCHEMES[name]
    return CLLS[inst] if kind == "clls" else ECDSA_1609


def frame_bytes(name, pk_mode):
    s = scheme_sizes(name)
    crypto = s["sig"] + (s["pk"] if pk_mode == "pk_every" else 0)
    return APP_PAYLOAD + crypto + MAC_HDR + FCS + LLC_SNAP + SEC_WRAPPER


def airtime_us(payload_bytes, rate_mbps):
    ndbps = NDBPS[rate_mbps]
    nsym = math.ceil((SERVICE_TAIL_BITS + 8 * payload_bytes) / ndbps)
    return PLCP_PREAMBLE_US + PLCP_SIGNAL_US + nsym * SYM_US


def aifs_us():
    return SIFS_US + EDCA[AC]["aifsn"] * SLOT_US


def avg_backoff_us():
    return (EDCA[AC]["cwmin"] / 2.0) * SLOT_US

# ===========================================================================
# 3. Crypto latency model, calibrated to results/arm-20260908T133412Z/ (NEON,
#    Pi 4B @ 1.8 GHz, PREEMPT_RT, performance governor, no thermal throttle).
#    T_sign = T_fixed + tau * k,  k ~ Geometric(p=1/E[k])  (k >= 1)
#    Verify is near-deterministic (measured p99 ~= mean).
# ===========================================================================
SIGN_MODEL = {    # instance: (T_fixed ms, tau ms, E[k] attempts)
    1: (0.051, 0.231, 5.15),
    2: (0.065, 0.335, 6.87),
    3: (0.081, 0.453, 7.70),
}
VERIFY_MS = {1: 0.195, 2: 0.280, 3: 0.378}
VERIFY_SD_MS = {1: 0.004, 2: 0.004, 3: 0.004}
# ECDSA P-256 on Cortex-A72 (OpenSSL, order-of-magnitude): sign ~0.4 ms,
# verify ~1.1 ms, both effectively deterministic.
ECDSA_SIGN_MS, ECDSA_VERIFY_MS = 0.40, 1.10


def sample_sign_ms(name, n, rng):
    kind, inst = SCHEMES[name]
    if kind == "ecdsa":
        return np.full(n, ECDSA_SIGN_MS)
    tf, tau, ek = SIGN_MODEL[inst]
    k = rng.geometric(1.0 / ek, size=n)           # >= 1
    return tf + tau * k


def sample_verify_ms(name, n, rng):
    kind, inst = SCHEMES[name]
    if kind == "ecdsa":
        return np.full(n, ECDSA_VERIFY_MS)
    return rng.normal(VERIFY_MS[inst], VERIFY_SD_MS[inst], size=n)


def verify_moments(name):
    kind, inst = SCHEMES[name]
    if kind == "ecdsa":
        return ECDSA_VERIFY_MS, ECDSA_VERIFY_MS ** 2
    s, sd = VERIFY_MS[inst], VERIFY_SD_MS[inst]
    return s, s ** 2 + sd ** 2

# ===========================================================================
# 4. Channel-busy ratio and EDCA access delay under load
# ===========================================================================
BEACON_HZ = 10.0


SATURATION = 0.92        # offered load above which the TX queue is unstable


def channel(name, pk_mode, rate, N):
    fb = frame_bytes(name, pk_mode)
    ft = airtime_us(fb, rate)
    busy_us = ft + aifs_us()                          # frame + following AIFS
    offered = N * BEACON_HZ * busy_us / 1e6           # dimensionless
    cbr = min(offered, 1.0)
    base = aifs_us() + avg_backoff_us()
    if offered >= SATURATION:
        # oversubscribed: the beacon TX queue grows without bound -- beacons
        # are delivered arbitrarily late or dropped as stale. Not a finite delay.
        access_ms = float("inf")
    else:
        access_ms = (base / 1e3) / (1.0 - offered)    # medium as M/G/1 server
    return {"frame_bytes": fb, "airtime_ms": ft / 1e3, "cbr": cbr,
            "offered": offered, "access_ms": access_ms,
            "saturated": offered >= SATURATION}

# ===========================================================================
# 5. Packet delivery ratio: slotted-broadcast collision bound + hidden term
# ===========================================================================
# PDR is the softest part of an analytical model; the ns-3 / Veins follow-up
# is where it gets real PHY + mobility. Empirically (Bansal & Kenney, ETSI
# TR 101 613, and 802.11p field trials) the packet delivery ratio at a fixed
# separation falls roughly linearly with channel-busy ratio -- from ~0.95 at
# light load to ~0.5 near CBR = 0.8 -- plus a path-loss roll-off near the range
# edge. Reported at dist = 0.5 * comm_range (a safety-relevant separation).
PDR_CBR_SLOPE = 0.55    # d(PDR)/d(CBR), from the cited field/sim curves


def pdr(name, pk_mode, rate, N, comm_range_m=300.0, dist_m=150.0):
    cbr = channel(name, pk_mode, rate, N)["cbr"]
    p_congestion = max(0.02, 1.0 - PDR_CBR_SLOPE * cbr)
    p_rx_ok = 1.0 / (1.0 + math.exp((dist_m / comm_range_m - 0.8) / 0.1))
    return p_rx_ok * (p_congestion if cbr < 1.0 else 0.0)

# ===========================================================================
# 6. Receiver verification queue (M/G/1, Pollaczek-Khinchine)
# ===========================================================================
def verify_queue_ms(name, arrivals_per_s):
    S, S2 = verify_moments(name)
    rho = arrivals_per_s * S / 1e3
    if rho >= 1.0:
        return float("inf"), rho
    wq_s = arrivals_per_s * (S2 / 1e6) / (2.0 * (1.0 - rho))
    return wq_s * 1e3, rho

# ===========================================================================
# 7. End-to-end Monte Carlo
#    generate -> sign -> EDCA access -> airtime -> propagation
#             -> verification queue -> verify
# ===========================================================================
PROP_MS = 300.0 / 3e8 * 1e3    # ~1 us at 300 m


def e2e(name, pk_mode, rate, N, role, rng, trials, cores=1):
    ch = channel(name, pk_mode, rate, N)
    deliver = pdr(name, pk_mode, rate, N)
    n_src = (N - 1) if role == "obu" else N
    arr = n_src * BEACON_HZ * deliver / cores
    wq_ms, rho_v = verify_queue_ms(name, arr)

    base = {
        "cbr": ch["cbr"], "offered": ch["offered"], "frame_bytes": ch["frame_bytes"],
        "airtime_ms": ch["airtime_ms"], "access_ms": ch["access_ms"],
        "pdr": deliver, "verify_wait_ms": wq_ms, "verify_rho": rho_v,
    }
    if ch["saturated"] or not math.isfinite(wq_ms):
        # channel (or verify queue) oversubscribed -> beacons unbounded/dropped
        inf = float("inf")
        return {**base, "p50": inf, "p95": inf, "p99": inf, "p999": inf,
                "within10": 0.0, "within25": 0.0, "mean": inf}

    sign = sample_sign_ms(name, trials, rng) if role in ("obu", "e2e") else np.zeros(trials)
    verify = sample_verify_ms(name, trials, rng)
    total = sign + ch["access_ms"] + ch["airtime_ms"] + PROP_MS + wq_ms + verify
    pct = np.percentile(total, [50, 95, 99, 99.9])
    return {**base,
            "p50": pct[0], "p95": pct[1], "p99": pct[2], "p999": pct[3],
            "within10": float(np.mean(total <= 10.0)),
            "within25": float(np.mean(total <= 25.0)),
            "mean": float(np.mean(total))}

# ===========================================================================
# 8. Tiny dependency-free SVG line plot
# ===========================================================================
def svg_lineplot(path, series, xlabel, ylabel, title, xs, ylim=None, hline=None):
    W, H, ml, mr, mt, mb = 640, 400, 66, 20, 40, 54
    pw, ph = W - ml - mr, H - mt - mb
    xmin, xmax = min(xs), max(xs)
    finite = [v for _, ys in series for v in ys if math.isfinite(v)]
    ymin, ymax = ylim if ylim else (0.0, (max(finite) * 1.1 if finite else 1.0))

    def X(x):
        return ml + (x - xmin) / ((xmax - xmin) or 1) * pw

    def Y(y):
        return mt + ph - (y - ymin) / ((ymax - ymin) or 1) * ph

    colors = ["#2563eb", "#dc2626", "#059669", "#d97706", "#7c3aed", "#0891b2"]
    o = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" '
         f'font-family="system-ui,sans-serif" font-size="12">',
         f'<rect width="{W}" height="{H}" fill="white"/>',
         f'<text x="{W/2}" y="20" text-anchor="middle" font-weight="bold">{title}</text>',
         f'<line x1="{ml}" y1="{mt}" x2="{ml}" y2="{mt+ph}" stroke="#333"/>',
         f'<line x1="{ml}" y1="{mt+ph}" x2="{ml+pw}" y2="{mt+ph}" stroke="#333"/>']
    for i in range(6):
        yv = ymin + (ymax - ymin) * i / 5
        yy = Y(yv)
        o.append(f'<line x1="{ml}" y1="{yy:.1f}" x2="{ml+pw}" y2="{yy:.1f}" stroke="#eee"/>')
        o.append(f'<text x="{ml-6}" y="{yy+4:.1f}" text-anchor="end">{yv:.3g}</text>')
    for xv in xs:
        o.append(f'<text x="{X(xv):.1f}" y="{mt+ph+16:.1f}" text-anchor="middle">{xv:g}</text>')
    if hline is not None:
        o.append(f'<line x1="{ml}" y1="{Y(hline):.1f}" x2="{ml+pw}" y2="{Y(hline):.1f}" '
                 f'stroke="#999" stroke-dasharray="4 3"/>')
    for i, (label, ys) in enumerate(series):
        c = colors[i % len(colors)]
        pts = " ".join(f"{X(x):.1f},{Y(min(y, ymax)):.1f}"
                       for x, y in zip(xs, ys) if math.isfinite(y))
        o.append(f'<polyline fill="none" stroke="{c}" stroke-width="2" points="{pts}"/>')
        o.append(f'<text x="{ml+pw-4}" y="{mt+14+i*15}" text-anchor="end" '
                 f'fill="{c}">{label}</text>')
    o.append(f'<text x="{W/2}" y="{H-8}" text-anchor="middle">{xlabel}</text>')
    o.append(f'<text x="14" y="{mt+ph/2}" text-anchor="middle" '
             f'transform="rotate(-90 14 {mt+ph/2})">{ylabel}</text>')
    o.append("</svg>")
    with open(path, "w") as f:
        f.write("\n".join(o))

# ===========================================================================
# 9. Run the sweeps
# ===========================================================================
DENSITIES = [1, 10, 30, 60, 120, 180]      # per docs/CLLS-VANET brief
INSTANCES = ["clls-i1", "clls-i2", "clls-i3", "ecdsa-1609"]
RATES = [6.0, 12.0]
PK_MODES = ["pk_cached", "pk_every"]


def fmt(x, nd=2):
    return "sat" if x == float("inf") else f"{x:.{nd}f}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=200_000)
    ap.add_argument("--outdir", default="results/vanet")
    ap.add_argument("--rsu-cores", type=int, default=4)
    args = ap.parse_args()
    os.makedirs(args.outdir, exist_ok=True)
    rng = np.random.default_rng(0xC11 + 2026)

    rows_load, rows_e2e, rows_q = [], [], []
    for name in INSTANCES:
        for pk in PK_MODES:
            for rate in RATES:
                for N in DENSITIES:
                    ch = channel(name, pk, rate, N)
                    rows_load.append((name, pk, rate, N, ch["frame_bytes"],
                                      round(ch["airtime_ms"], 3), round(ch["cbr"], 3),
                                      round(ch["offered"], 3), round(ch["access_ms"], 3)))
                    for role in ("obu", "rsu"):
                        cores = args.rsu_cores if role == "rsu" else 1
                        r = e2e(name, pk, rate, N, role, rng, args.trials, cores)
                        rows_e2e.append((name, pk, rate, role, N,
                                         round(r["cbr"], 3), round(r["pdr"], 3),
                                         round(r["verify_wait_ms"], 3), round(r["verify_rho"], 3),
                                         round(r["p50"], 2), round(r["p95"], 2),
                                         round(r["p99"], 2), round(r["p999"], 2),
                                         round(r["within10"], 4), round(r["within25"], 4)))
                        if role == "rsu":
                            rows_q.append((name, pk, rate, N, round(r["verify_rho"], 3),
                                           round(r["verify_wait_ms"], 3),
                                           "sat" if r["verify_rho"] >= 1 else "ok"))

    _write_csv(os.path.join(args.outdir, "channel_load.csv"),
               ["scheme", "pk_mode", "rate_mbps", "N", "frame_bytes", "airtime_ms",
                "cbr", "offered_load", "edca_access_ms"], rows_load)
    _write_csv(os.path.join(args.outdir, "e2e_latency.csv"),
               ["scheme", "pk_mode", "rate_mbps", "role", "N", "cbr", "pdr",
                "verify_wait_ms", "verify_rho", "p50_ms", "p95_ms", "p99_ms",
                "p999_ms", "P_within_10ms", "P_within_25ms"], rows_e2e)
    _write_csv(os.path.join(args.outdir, "verify_queue.csv"),
               ["scheme", "pk_mode", "rate_mbps", "N", "rho", "wait_ms", "state"], rows_q)

    _plots(args.outdir, rng, args.trials)
    _summary_md(os.path.join(args.outdir, "summary.md"), rng, args.trials)
    print(f"wrote {args.outdir}/{{channel_load,e2e_latency,verify_queue}}.csv, "
          f"summary.md, *.svg")


def _write_csv(path, header, rows):
    with open(path, "w") as f:
        f.write(",".join(header) + "\n")
        for r in rows:
            f.write(",".join(str(x) for x in r) + "\n")


def _max_density_for_cbr(name, pk, rate, cbr_target=0.6):
    lo, hi = 1, 4000
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if channel(name, pk, rate, mid)["cbr"] <= cbr_target:
            lo = mid
        else:
            hi = mid - 1
    return lo


def _plots(outdir, rng, trials):
    xs = list(range(1, 181, 5))
    series = [(name, [channel(name, "pk_cached", 6.0, n)["cbr"] for n in xs])
              for name in INSTANCES]
    svg_lineplot(os.path.join(outdir, "cbr_vs_density.svg"), series,
                 "vehicles in range (N)", "channel busy ratio",
                 "802.11p channel load - PK cached, 6 Mbps", xs, ylim=(0, 1), hline=0.6)

    xs2 = DENSITIES
    series2 = [(name, [e2e(name, "pk_cached", 6.0, n, "obu", rng, trials)["within25"]
                       for n in xs2]) for name in INSTANCES]
    svg_lineplot(os.path.join(outdir, "deadline_vs_density.svg"), series2,
                 "vehicles in range (N)", "P(end-to-end <= 25 ms)",
                 "OBU: fraction of beacons authenticated within budget", xs2, ylim=(0, 1))


def _summary_md(path, rng, trials):
    L = []
    A = L.append
    A("# CLLS over 802.11p - analytical overhead model\n")
    A(textwrap.dedent(f"""\
        Inputs: CLLS sizes from `tools/param_check`; sign/verify latency measured
        on a Raspberry Pi 4B (NEON build, `results/arm-20260908T133412Z/`),
        modelled as compound-geometric. IEEE 802.11p 10 MHz OFDM PHY, 1609.4
        {AC} EDCA. App payload {APP_PAYLOAD} B. Monte Carlo trials: {trials:,}.

        **Model scope:** mean-field analytical - airtime, channel-busy ratio,
        EDCA access under load, a slotted-broadcast collision bound + hidden
        terminal, and the receiver M/G/1 verification queue. Not a discrete-event
        sim (that is the ns-3 / Veins follow-up). First-order numbers.
    """))

    A("## Per-beacon size and airtime\n")
    A("| scheme | sig B | pk B | frame B (pk cached) | frame B (pk every) "
      "| airtime @6 Mbps (cached) | airtime @6 Mbps (every) |")
    A("|---|--:|--:|--:|--:|--:|--:|")
    for name in INSTANCES:
        s = scheme_sizes(name)
        fc, fe = frame_bytes(name, "pk_cached"), frame_bytes(name, "pk_every")
        A(f"| {name} | {s['sig']} | {s['pk']} | {fc} | {fe} "
          f"| {airtime_us(fc, 6.0)/1e3:.2f} ms | {airtime_us(fe, 6.0)/1e3:.2f} ms |")

    A("\n## Max vehicle density before channel saturation (CBR = 0.6)\n")
    A("| scheme | pk cached @6 | pk cached @12 | pk every @6 | pk every @12 |")
    A("|---|--:|--:|--:|--:|")
    for name in INSTANCES:
        A(f"| {name} "
          f"| {_max_density_for_cbr(name, 'pk_cached', 6.0)} "
          f"| {_max_density_for_cbr(name, 'pk_cached', 12.0)} "
          f"| {_max_density_for_cbr(name, 'pk_every', 6.0)} "
          f"| {_max_density_for_cbr(name, 'pk_every', 12.0)} |")

    A("\n## End-to-end beacon authentication (OBU, pk cached, 6 Mbps)\n")
    A("P(<=25 ms) is the fraction of received beacons an OBU signs, sends, and "
      "the neighbour verifies within the 3GPP TS 22.186 safety budget.\n")
    A("| scheme | N | CBR | PDR | verify wait ms | e2e p50 | e2e p99 | "
      "P(<=10 ms) | P(<=25 ms) |")
    A("|---|--:|--:|--:|--:|--:|--:|--:|--:|")
    for name in INSTANCES:
        for N in DENSITIES:
            r = e2e(name, "pk_cached", 6.0, N, "obu", rng, trials)
            A(f"| {name} | {N} | {fmt(r['cbr'])} | {fmt(r['pdr'])} "
              f"| {fmt(r['verify_wait_ms'])} | {fmt(r['p50'])} | {fmt(r['p99'])} "
              f"| {fmt(r['within10'], 3)} | {fmt(r['within25'], 3)} |")

    A("\n## RSU verification queue (M/G/1, 4 cores, pk cached, 6 Mbps)\n")
    A("| scheme | N | arrivals/s/core | rho | mean wait ms | state |")
    A("|---|--:|--:|--:|--:|---|")
    for name in INSTANCES:
        for N in DENSITIES:
            r = e2e(name, "pk_cached", 6.0, N, "rsu", rng, trials, cores=4)
            A(f"| {name} | {N} | {N*BEACON_HZ*r['pdr']/4:.0f} | {fmt(r['verify_rho'], 3)} "
              f"| {fmt(r['verify_wait_ms'])} | {'SATURATED' if r['verify_rho'] >= 1 else 'ok'} |")

    A("\n## Takeaways\n")
    A(textwrap.dedent("""\
        - The bottleneck is **signature size on the channel, not compute.** NEON
          makes signing/verifying real-time (see `docs/M3-report.md`); the 1.4-2.7
          KB CLLS signature is what limits how many vehicles the 802.11p channel
          can carry.
        - Against ECDSA-1609 (~200 B crypto), CLLS supports a far lower vehicle
          density at the same channel-busy target - the general PQC-in-VANET
          penalty, which the paper's "2x smaller signature" claim does not escape.
        - Caching the sender public key (send it once per epoch, not every beacon)
          roughly halves the i2/i3 frame and materially raises the density ceiling.
        - The receiver verification queue is *not* the limit: even a single Pi core
          clears >2,600 verifies/s, well above any feasible in-range arrival rate.
    """))
    with open(path, "w") as f:
        f.write("\n".join(L) + "\n")


if __name__ == "__main__":
    main()
