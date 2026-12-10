/*
 * clls_pack.h -- compact bit-packed wire encoding for the objects a CLLS
 * signature/beacon actually needs on the air: the signature (z, h2, c2),
 * the user's public key (w1), and the KGC's public key (rho, t1).
 *
 * This is the piece `polyvec.h` flagged as not yet built:
 *   "Not the compact bit-packed wire format from the paper's storage
 *    analysis -- that's a separate serialization concern..."
 *
 * Sizes match the paper's own formulas, cross-checked at build time by
 * tools/param_check (EXP_SIG / EXP_USERPK / EXP_KGCPK) and at runtime by
 * tests/unit/test_clls_pack.cpp:
 *   sig    = 40 (c2) + 640*L (z) + (OMEGA+K) (hint)
 *   userpk = 288*K   (w1, same t1-style radix as the KGC's t1)
 *   kgcpk  = 32 (rho) + 288*K (t1)
 *
 * Packing technique is Dilithium's: little-endian bit-packing of fixed-
 * width coefficients (the same convention as polyz_pack/polyt1_pack in
 * third_party/dilithium/ref/poly.c, and the one poly_uniform_gamma1
 * already reuses -- see polyvec.c). CLLS's own bit widths differ from
 * Dilithium's (9-bit t1 for D=14 vs Dilithium's 10-bit for D=13; c2 has
 * no Dilithium equivalent at all -- CLLS transmits the actual B_TAU
 * polynomial, not a hash seed), so clls_pack.c ports the *technique* via
 * a small generic bit-packer rather than copying per-width shift
 * constants. third_party/ itself is not touched.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef CLLS_PACK_H
#define CLLS_PACK_H

#include "clls.h"
#include "clls_params.h"

/* z: CLLS_GAMMA1 <= 2^19 for both the default and -DCLLS_GAMMA1_VERBATIM
 * builds, so 2*GAMMA1-1 always fits 20 bits -- one packing width, no
 * per-build branch (unlike Dilithium's own 2^17-vs-2^19 split). */
#define CLLS_POLYZ_PACKEDBYTES 640u /* 256 coeffs * 20 bits / 8 */

/* c2: the actual B_TAU (tau=60) challenge polynomial, position-bitmap +
 * sign-bits -- CLLS has no Dilithium-style hash-seed challenge, so this
 * has no upstream equivalent to port (docs/algorithm-transcription.md,
 * paper section 7.1: 256 position bits + 60 sign bits + 4 pad = 320 bits). */
#define CLLS_C2_PACKEDBYTES 40u /* 32 (256-bit bitmap) + 8 (60 sign bits, padded) */

/* hint h2: Dilithium's pack_sig hint section, ported verbatim (position
 * list of nonzero coefficient indices per poly + one boundary byte/poly). */
#define CLLS_HINT_PACKEDBYTES (CLLS_OMEGA + CLLS_K)

#define CLLS_SIGBYTES \
    (CLLS_C2_PACKEDBYTES + CLLS_L * CLLS_POLYZ_PACKEDBYTES + CLLS_HINT_PACKEDBYTES)

/* t1 / w1: D=14 gives 9-bit coefficients (vs Dilithium's own D -> 10-bit);
 * same little-endian bit-packing idea, re-derived for the different width. */
#define CLLS_POLYT1_PACKEDBYTES 288u /* 256 coeffs * 9 bits / 8 */

#define CLLS_USERPK_BYTES (CLLS_K * CLLS_POLYT1_PACKEDBYTES)
#define CLLS_KGCPK_BYTES  (SEEDBYTES + CLLS_K * CLLS_POLYT1_PACKEDBYTES)

/* Pack/unpack a full signature (c2 || z || h2, in that order -- same
 * ordering Dilithium's pack_sig uses for its own (c,z,h)).
 * clls_unpack_sig returns 0 on success, 1 if the bytes cannot represent a
 * well-formed signature (wrong hint boundary bytes, c2 without exactly
 * CLLS_TAU signed coefficients, ...) -- mirrors Dilithium's unpack_sig
 * contract. A malformed-but-parseable signature is still caught by
 * clls_verify's challenge/norm checks; this catches the rest. */
size_t clls_pack_sig(uint8_t out[CLLS_SIGBYTES], const clls_signature *sig);
int clls_unpack_sig(clls_signature *sig, const uint8_t in[CLLS_SIGBYTES]);

/* User public key (w1, K polys). */
void clls_pack_userpk(uint8_t out[CLLS_USERPK_BYTES], const poly w1[CLLS_K]);
void clls_unpack_userpk(poly w1[CLLS_K], const uint8_t in[CLLS_USERPK_BYTES]);

/* KGC public key (rho || t1, K polys). Provisioning only -- see
 * docs/M5-packet-protocol.md on why this is not sent per-epoch over the
 * beacon protocol itself. */
void clls_pack_kgcpk(uint8_t out[CLLS_KGCPK_BYTES], const uint8_t rho[SEEDBYTES],
                      const poly t1[CLLS_K]);
void clls_unpack_kgcpk(uint8_t rho[SEEDBYTES], poly t1[CLLS_K],
                        const uint8_t in[CLLS_KGCPK_BYTES]);

#endif /* CLLS_PACK_H */
