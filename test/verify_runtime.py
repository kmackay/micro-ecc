#!/usr/bin/env python3
"""Runtime functional verification across all available host and embedded targets.

Auto-detects installed compilers, DFPs, and QEMU binaries, builds any required
bundled simulators on demand into a temp cache directory, and runs functional
ECDH / KeyGen / ECDSA / compression / VLI tests (plus the upstream C tests on
host) across optimization levels and compile-time options.
"""
import argparse
import concurrent.futures
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import toolchains as tc_mod
from toolchains import (
    ALL5, ALL6, ALL8, HARNESS_DIR, REPO_ROOT, TEST_DIR, XC16_LOCK, XCDSC_LOCK,
    cdefs, print_target_status, select_targets,
)

HOST_TARGETS = ["x64_gcc", "x64_clang", "x64_gxx", "gen_w1", "gen_w2", "gen_w4"]
EMB_TARGETS = [
    "arm_m4", "arm_m3", "arm_m0", "arm32_qemu", "avr",
    "msp430_mpy32", "msp430_mpy32_large", "msp430_mpy16", "msp430_sw",
    "pic18", "pic24", "dspic33a", "mips", "rv32", "rv64",
]
ALL_TARGETS = HOST_TARGETS + EMB_TARGETS

UPSTREAM_C_TESTS = [
    "public_key_test_vectors.c",
    "ecdsa_test_vectors.c",
    "test_ecdh.c",
    "test_ecdsa.c",
    "test_rfc6979.c",
    "test_compute.c",
    "test_compress.c",
    "test_recovery.c",
    "test_x25519.c",
    "test_ed25519.c",
]

# Compact, word-aligned functional test body that fits even 8 KB RAM targets (AVR/PIC18).
# Tests all enabled curves: make_key, compute_public_key, valid_public_key, shared_secret
# (both sides + known P-256 vector when LE=0), sign, verify (valid + tampered hash rejected),
# compress/decompress, and public VLI API when uECC_ENABLE_VLI_API=1.
TEST_BODY = r"""
static uint32_t g_prng = 0x13579BDFUL;
static int det_rng(uint8_t *d, unsigned s) {
    while (s--) {
        g_prng ^= g_prng << 13;
        g_prng ^= g_prng >> 17;
        g_prng ^= g_prng << 5;
        *d++ = (uint8_t)g_prng;
    }
    return 1;
}

static int mem_eq(const uint8_t *a, const uint8_t *b, unsigned n) {
    unsigned i;
    for (i = 0; i < n; ++i) if (a[i] != b[i]) return 0;
    return 1;
}

#if uECC_HAS_WEIERSTRASS
/* Word-aligned static buffers so uECC_VLI_NATIVE_LITTLE_ENDIAN=1 works on strict-alignment targets */
static uECC_word_t b_priv1[uECC_MAX_WORDS], b_priv2[uECC_MAX_WORDS];
static uECC_word_t b_pub1[uECC_MAX_WORDS * 2], b_pub2[uECC_MAX_WORDS * 2], b_pub_chk[uECC_MAX_WORDS * 2];
static uECC_word_t b_sec1[uECC_MAX_WORDS], b_sec2[uECC_MAX_WORDS];
static uECC_word_t b_sig[uECC_MAX_WORDS * 2], b_hash[uECC_MAX_WORDS];
#if uECC_SUPPORT_COMPRESSED_POINT
static uint8_t b_comp[uECC_MAX_WORDS * uECC_WORD_SIZE + 1];
#endif

#if uECC_SUPPORTS_secp256r1 && !uECC_VLI_NATIVE_LITTLE_ENDIAN
static const uint8_t P256_PRIV1[32] = {0xc9,0xaf,0xa9,0xd8,0x45,0xba,0x75,0x16,0x6b,0x5c,0x21,0x57,0x67,0xb1,0xd6,0x93,0x4e,0x50,0xc3,0xdb,0x36,0xe8,0x9b,0x12,0x7b,0x8a,0x62,0x2b,0x12,0x0f,0x67,0x21};
static const uint8_t P256_PUB2[64]  = {0x1c,0xcb,0xe9,0x1c,0x07,0x5f,0xc7,0xf4,0xf0,0x33,0xbf,0xa2,0x48,0xdb,0x8f,0xcc,0xd3,0x56,0x5d,0xe9,0x4b,0xbf,0xb1,0x2f,0x3c,0x59,0xff,0x46,0xc2,0x71,0xbf,0x83,0xce,0x40,0x14,0xc6,0x88,0x11,0xf9,0xa2,0x1a,0x1f,0xdb,0x2c,0x0e,0x61,0x13,0xe0,0x6d,0xb7,0xca,0x93,0xb7,0x40,0x4e,0x78,0xdc,0x7c,0xcd,0x5c,0xa8,0x9a,0x4c,0xa9};
static const uint8_t P256_SEXP[32]  = {0x87,0x4c,0xc8,0x8b,0xaf,0x56,0x77,0x2e,0xba,0x61,0xb4,0xcc,0xb2,0x40,0xed,0x93,0xd9,0x6f,0x23,0x45,0xb3,0x46,0xd0,0xe7,0xf9,0xd5,0x8a,0x3a,0x55,0x55,0x35,0xd0};
#endif
#if uECC_SUPPORTS_secp384r1 && !uECC_VLI_NATIVE_LITTLE_ENDIAN
static const uint8_t P384_PRIV1[48] = {0x6b,0x9d,0x3d,0xad,0x2e,0x1b,0x8c,0x1c,0x05,0xb1,0x98,0x75,0xb6,0x65,0x9f,0x4d,0xe2,0x3c,0x3b,0x66,0x7b,0xf2,0x97,0xba,0x9a,0xa4,0x77,0x40,0x78,0x71,0x37,0xd8,0x96,0xd5,0x72,0x4e,0x4c,0x70,0xa8,0x25,0xf8,0x72,0xc9,0xea,0x60,0xd2,0xed,0xf5};
static const uint8_t P384_PUB2[96]  = {0xcf,0xb6,0xbd,0x53,0xde,0x2c,0x21,0x87,0x16,0x67,0x31,0x79,0xe3,0xab,0x55,0x96,0x01,0x63,0x87,0x3e,0x2a,0x40,0xbf,0xdc,0x2a,0x90,0x73,0x87,0xc7,0x79,0xb5,0xee,0xdd,0xab,0x36,0xb8,0xb8,0x68,0x1e,0x90,0x25,0xf7,0x54,0xc9,0x56,0x71,0xc0,0xb8,0x1b,0xc8,0x59,0x57,0x0e,0xe8,0x9c,0x4a,0x6e,0xfa,0x71,0x0e,0x71,0x31,0x7b,0xac,0x8d,0xe7,0xa2,0x16,0xdd,0x9d,0x23,0xc7,0x3b,0xe7,0xc2,0xd2,0xa6,0x4a,0xda,0x22,0x6c,0xad,0xaa,0x09,0x11,0x43,0x4c,0x33,0xac,0x36,0x9b,0x01,0x2a,0x22,0x3f,0x65};
static const uint8_t P384_SEXP[48]  = {0x4a,0xd5,0x2f,0x04,0xc0,0x5d,0xeb,0xd7,0x7f,0xf8,0x1c,0xf8,0xe3,0x11,0x89,0xc3,0x70,0xf2,0xd9,0x63,0x0f,0x9e,0xc4,0x69,0xec,0x61,0x47,0xdb,0x8a,0x41,0x41,0x75,0xc9,0x68,0x84,0xce,0x97,0x60,0xf6,0xa8,0x70,0xfb,0xb3,0x39,0x83,0x9d,0x22,0x45};
#endif
#if uECC_SUPPORTS_brainpoolP256r1 && !uECC_VLI_NATIVE_LITTLE_ENDIAN
static const uint8_t BP256_PRIV1[32] = {0x81,0xdb,0x1e,0xe1,0x00,0x15,0x0f,0xf2,0xea,0x33,0x8d,0x70,0x82,0x71,0xbe,0x38,0x30,0x0c,0xb5,0x42,0x41,0xd7,0x99,0x50,0xf7,0x7b,0x06,0x30,0x39,0x80,0x4f,0x1d};
static const uint8_t BP256_PUB2[64]  = {0x8d,0x2d,0x68,0x8c,0x6c,0xf9,0x3e,0x11,0x60,0xad,0x04,0xcc,0x44,0x29,0x11,0x7d,0xc2,0xc4,0x18,0x25,0xe1,0xe9,0xfc,0xa0,0xad,0xdd,0x34,0xe6,0xf1,0xb3,0x9f,0x7b,0x99,0x0c,0x57,0x52,0x08,0x12,0xbe,0x51,0x26,0x41,0xe4,0x70,0x34,0x83,0x21,0x06,0xbc,0x7d,0x3e,0x8d,0xd0,0xe4,0xc7,0xf1,0x13,0x6d,0x70,0x06,0x54,0x7c,0xec,0x6a};
static const uint8_t BP256_SEXP[32]  = {0x89,0xaf,0xc3,0x9d,0x41,0xd3,0xb3,0x27,0x81,0x4b,0x80,0x94,0x0b,0x04,0x25,0x90,0xf9,0x65,0x56,0xec,0x91,0xe6,0xae,0x79,0x39,0xbc,0xe3,0x1f,0x3a,0x18,0xbf,0x2b};
#endif
#if uECC_SUPPORTS_brainpoolP384r1 && !uECC_VLI_NATIVE_LITTLE_ENDIAN
static const uint8_t BP384_PRIV1[48] = {0x1e,0x20,0xf5,0xe0,0x48,0xa5,0x88,0x6f,0x1f,0x15,0x7c,0x74,0xe9,0x1b,0xde,0x2b,0x98,0xc8,0xb5,0x2d,0x58,0xe5,0x00,0x3d,0x57,0x05,0x3f,0xc4,0xb0,0xbd,0x65,0xd6,0xf1,0x5e,0xb5,0xd1,0xee,0x16,0x10,0xdf,0x87,0x07,0x95,0x14,0x36,0x27,0xd0,0x42};
static const uint8_t BP384_PUB2[96]  = {0x4d,0x44,0x32,0x6f,0x26,0x9a,0x59,0x7a,0x5b,0x58,0xbb,0xa5,0x65,0xda,0x55,0x56,0xed,0x7f,0xd9,0xa8,0xa9,0xeb,0x76,0xc2,0x5f,0x46,0xdb,0x69,0xd1,0x9d,0xc8,0xce,0x6a,0xd1,0x8e,0x40,0x4b,0x15,0x73,0x8b,0x20,0x86,0xdf,0x37,0xe7,0x1d,0x1e,0xb4,0x62,0xd6,0x92,0x13,0x6d,0xe5,0x6c,0xbe,0x93,0xbf,0x5f,0xa3,0x18,0x8e,0xf5,0x8b,0xc8,0xa3,0xa0,0xec,0x6c,0x1e,0x15,0x1a,0x21,0x03,0x8a,0x42,0xe9,0x18,0x53,0x29,0xb5,0xb2,0x75,0x90,0x3d,0x19,0x2f,0x8d,0x4e,0x1f,0x32,0xfe,0x9c,0xc7,0x8c,0x48};
static const uint8_t BP384_SEXP[48]  = {0x0b,0xd9,0xd3,0xa7,0xea,0x0b,0x3d,0x51,0x9d,0x09,0xd8,0xe4,0x8d,0x07,0x85,0xfb,0x74,0x4a,0x6b,0x35,0x5e,0x63,0x04,0xbc,0x51,0xc2,0x29,0xfb,0xbc,0xe2,0x39,0xbb,0xad,0xf6,0x40,0x37,0x15,0xc3,0x5d,0x4f,0xb2,0xa5,0x44,0x4f,0x57,0x5d,0x4f,0x42};
#endif

static int test_one_curve(uECC_Curve c, int curve_id) {
    uint8_t *priv1 = (uint8_t *)b_priv1;
    uint8_t *priv2 = (uint8_t *)b_priv2;
    uint8_t *pub1  = (uint8_t *)b_pub1;
    uint8_t *pub2  = (uint8_t *)b_pub2;
    uint8_t *pubc  = (uint8_t *)b_pub_chk;
    uint8_t *sec1  = (uint8_t *)b_sec1;
    uint8_t *sec2  = (uint8_t *)b_sec2;
    uint8_t *sig   = (uint8_t *)b_sig;
    uint8_t *hash  = (uint8_t *)b_hash;
    unsigned pub_sz = (unsigned)uECC_curve_public_key_size(c);
    unsigned sec_sz = pub_sz / 2;
    unsigned i;
    (void)curve_id;

    for (i = 0; i < sizeof(b_hash); ++i) hash[i] = (uint8_t)(0xA5u ^ i);

    if (!uECC_make_key(pub1, priv1, c)) return 0;
    if (!uECC_make_key(pub2, priv2, c)) return 0;
    if (!uECC_valid_public_key(pub1, c)) return 0;
    /* Flipping bit 1 of y's LSB byte guarantees y' != y and y' != p - y (odd p). */
    {
#if uECC_VLI_NATIVE_LITTLE_ENDIAN
        unsigned y_lsb_idx = sec_sz;
#else
        unsigned y_lsb_idx = pub_sz - 1;
#endif
        pub1[y_lsb_idx] ^= 0x02;
        if (uECC_valid_public_key(pub1, c)) return 0;
        pub1[y_lsb_idx] ^= 0x02;
    }
    if (!uECC_compute_public_key(priv1, pubc, c)) return 0;
    if (!mem_eq(pub1, pubc, pub_sz)) return 0;

    if (!uECC_shared_secret(pub2, priv1, sec1, c)) return 0;
    if (!uECC_shared_secret(pub1, priv2, sec2, c)) return 0;
    if (!mem_eq(sec1, sec2, sec_sz)) return 0;
    /* Invalid public key must fail shared_secret and wipe secret. */
    {
        for (i = 0; i < pub_sz; ++i) pubc[i] = 0;
        for (i = 0; i < sec_sz; ++i) sec2[i] = 0xA5;
        if (uECC_shared_secret(pubc, priv1, sec2, c)) return 0;
        for (i = 0; i < sec_sz; ++i) if (sec2[i] != 0) return 0;
    }

#if uECC_SUPPORTS_secp256r1 && !uECC_VLI_NATIVE_LITTLE_ENDIAN
    if (curve_id == 1) {
        for (i = 0; i < 32; ++i) priv2[i] = P256_PRIV1[i];
        for (i = 0; i < 64; ++i) pub2[i] = P256_PUB2[i];
        if (!uECC_shared_secret(pub2, priv2, sec1, c)) return 0;
        if (!mem_eq(sec1, P256_SEXP, 32)) return 0;
    }
#endif
#if uECC_SUPPORTS_secp384r1 && !uECC_VLI_NATIVE_LITTLE_ENDIAN
    if (curve_id == 2) {
        for (i = 0; i < 48; ++i) priv2[i] = P384_PRIV1[i];
        for (i = 0; i < 96; ++i) pub2[i] = P384_PUB2[i];
        if (!uECC_shared_secret(pub2, priv2, sec1, c)) return 0;
        if (!mem_eq(sec1, P384_SEXP, 48)) return 0;
    }
#endif
#if uECC_SUPPORTS_brainpoolP256r1 && !uECC_VLI_NATIVE_LITTLE_ENDIAN
    if (curve_id == 3) {
        for (i = 0; i < 32; ++i) priv2[i] = BP256_PRIV1[i];
        for (i = 0; i < 64; ++i) pub2[i] = BP256_PUB2[i];
        if (!uECC_shared_secret(pub2, priv2, sec1, c)) return 0;
        if (!mem_eq(sec1, BP256_SEXP, 32)) return 0;
    }
#endif
#if uECC_SUPPORTS_brainpoolP384r1 && !uECC_VLI_NATIVE_LITTLE_ENDIAN
    if (curve_id == 4) {
        for (i = 0; i < 48; ++i) priv2[i] = BP384_PRIV1[i];
        for (i = 0; i < 96; ++i) pub2[i] = BP384_PUB2[i];
        if (!uECC_shared_secret(pub2, priv2, sec1, c)) return 0;
        if (!mem_eq(sec1, BP384_SEXP, 48)) return 0;
    }
#endif

#if uECC_SUPPORTS_ECDSA
    {
#if uECC_SUPPORT_RECOVER_PUBKEY
        uint8_t recid = 0xFF;
        if (!uECC_sign_recoverable(priv1, hash, sec_sz, sig, &recid, c)) return 0;
        if (recid > 3) return 0;
#else
        if (!uECC_sign(priv1, hash, sec_sz, sig, c)) return 0;
#endif
        if (!uECC_verify(pub1, hash, sec_sz, sig, c)) return 0;
        for (i = 0; i < pub_sz; ++i) pubc[i] = 0;
        if (uECC_verify(pubc, hash, sec_sz, sig, c)) return 0;
        hash[0] ^= 0x01;
        if (uECC_verify(pub1, hash, sec_sz, sig, c)) return 0;
        hash[0] ^= 0x01;
#if uECC_SUPPORT_RECOVER_PUBKEY
        if (!uECC_recover_public_key(hash, sec_sz, sig, recid, pubc, c)) return 0;
        if (!mem_eq(pub1, pubc, pub_sz)) return 0;
        if (uECC_recover_public_key(hash, sec_sz, sig, 4, pubc, c)) return 0;
#endif
#if uECC_SUPPORT_NORMALIZE_SIGNATURE
#if uECC_SUPPORT_RECOVER_PUBKEY
        if (!uECC_normalize_signature(sig, &recid, c)) return 0;
#else
        if (!uECC_normalize_signature(sig, 0, c)) return 0;
#endif
        if (!uECC_verify(pub1, hash, sec_sz, sig, c)) return 0;
#if uECC_SUPPORT_RECOVER_PUBKEY
        if (!uECC_recover_public_key(hash, sec_sz, sig, recid, pubc, c)) return 0;
        if (!mem_eq(pub1, pubc, pub_sz)) return 0;
#endif
#endif
    }

    /* Degenerate verify regression test: private key d = 1 (Q = G). */
    {
        uECC_Curve cur = uECC_LOAD_CURVE(c);
        unsigned priv_sz = (unsigned)uECC_curve_private_key_size(c);
        for (i = 0; i < sizeof(b_priv2); ++i) priv2[i] = 0;
#if uECC_VLI_NATIVE_LITTLE_ENDIAN
        priv2[0] = 1;
#else
        priv2[priv_sz - 1] = 1;
#endif
        vli_toBytes(pub2, cur->num_bytes, cur->G);
        vli_toBytes(pub2 + cur->num_bytes, cur->num_bytes, cur->G + cur->num_words);
        if (!uECC_sign(priv2, hash, sec_sz, sig, c)) return 0;
        if (!uECC_verify(pub2, hash, sec_sz, sig, c)) return 0;
    }
#else
    (void)sig;
#endif /* uECC_SUPPORTS_ECDSA */

#if uECC_SUPPORT_COMPRESSED_POINT
    uECC_compress(pub1, b_comp, c);
    if (!uECC_decompress(b_comp, pubc, c)) return 0;
    if (!mem_eq(pub1, pubc, pub_sz)) return 0;
    b_comp[0] = 0x04;
    if (uECC_decompress(b_comp, pubc, c)) return 0;
    for (i = 0; i < pub_sz; ++i) if (pubc[i] != 0) return 0;
#endif

#if uECC_ENABLE_VLI_API
    {
        wordcount_t nw = (wordcount_t)uECC_curve_num_words(c);
        const uECC_word_t *p = uECC_curve_p(c);
        uECC_vli_clear(b_sec1, nw);
        b_sec1[0] = 7;
        uECC_vli_modInv(b_sec2, b_sec1, p, nw);
        uECC_vli_modMult_fast(b_hash, b_sec1, b_sec2, c);
        if (b_hash[0] != 1) return 0;
        for (i = 1; i < (unsigned)nw; ++i) if (b_hash[i] != 0) return 0;
        uECC_vli_modSquare_fast(b_sec2, b_sec1, c);
        uECC_vli_modMult_fast(b_hash, b_sec1, b_sec1, c);
        if (!uECC_vli_equal(b_sec2, b_hash, nw)) return 0;
        if (!uECC_valid_point(uECC_curve_G(c), c)) return 0;
        {
            wordcount_t nnw = (wordcount_t)uECC_curve_num_n_words(c);
            const uECC_word_t *G = uECC_curve_G(c);
            uECC_point_add(b_pub1, G, G, c);
            uECC_vli_clear(b_priv1, nnw);
            b_priv1[0] = 2;
            uECC_point_mult(b_pub2, G, b_priv1, c);
            if (!uECC_vli_equal(b_pub1, b_pub2, (wordcount_t)(2 * nw))) return 0;
            uECC_point_add(b_pub_chk, b_pub1, G, c);
            b_priv1[0] = 3;
            uECC_point_mult(b_pub2, G, b_priv1, c);
            if (!uECC_vli_equal(b_pub_chk, b_pub2, (wordcount_t)(2 * nw))) return 0;
            uECC_vli_set(b_pub2, G, nw);
            uECC_vli_sub(b_pub2 + nw, p, G + nw, nw);
            uECC_point_add(b_pub1, G, b_pub2, c);
            if (!uECC_vli_isZero(b_pub1, (wordcount_t)(2 * nw))) return 0;
            uECC_point_add(b_pub2, b_pub1, G, c);
            if (!uECC_vli_equal(b_pub2, G, (wordcount_t)(2 * nw))) return 0;
        }
        /* H8 regression: branchless uECC_vli_isZero / uECC_vli_equal / uECC_vli_cmp edge cases. */
        {
            uECC_word_t all_ff = (uECC_word_t)(~(uECC_word_t)0u);
            uECC_word_t msb = (uECC_word_t)1u << (uECC_WORD_BITS - 1);
            uECC_vli_clear(b_sec1, nw);
            uECC_vli_clear(b_sec2, nw);
            if (!uECC_vli_isZero(b_sec1, nw)) return 0;
            if (!uECC_vli_equal(b_sec1, b_sec2, nw)) return 0;
            if (uECC_vli_cmp(b_sec1, b_sec2, nw) != 0) return 0;
            b_sec1[0] = 1u;
            if (uECC_vli_isZero(b_sec1, nw)) return 0;
            if (uECC_vli_equal(b_sec1, b_sec2, nw)) return 0;
            if (uECC_vli_cmp(b_sec1, b_sec2, nw) != 1) return 0;
            if (uECC_vli_cmp(b_sec2, b_sec1, nw) != -1) return 0;
            b_sec1[0] = 0u;
            b_sec1[nw - 1] = msb;
            if (uECC_vli_isZero(b_sec1, nw)) return 0;
            if (uECC_vli_equal(b_sec1, b_sec2, nw)) return 0;
            if (uECC_vli_cmp(b_sec1, b_sec2, nw) != 1) return 0;
            if (uECC_vli_cmp(b_sec2, b_sec1, nw) != -1) return 0;
            b_sec2[nw - 1] = msb;
            if (!uECC_vli_equal(b_sec1, b_sec2, nw)) return 0;
            if (uECC_vli_cmp(b_sec1, b_sec2, nw) != 0) return 0;
            /* Higher word wins even when lower word differs in opposite direction. */
            if (nw >= 2) {
                uECC_vli_clear(b_sec1, nw);
                uECC_vli_clear(b_sec2, nw);
                b_sec1[1] = 1u;
                b_sec2[0] = all_ff;
                if (uECC_vli_cmp(b_sec1, b_sec2, nw) != 1) return 0;
                if (uECC_vli_cmp(b_sec2, b_sec1, nw) != -1) return 0;
            }
            for (i = 0; i < (unsigned)nw; ++i) { b_sec1[i] = all_ff; b_sec2[i] = all_ff; }
            if (uECC_vli_isZero(b_sec1, nw)) return 0;
            if (!uECC_vli_equal(b_sec1, b_sec2, nw)) return 0;
            if (uECC_vli_cmp(b_sec1, b_sec2, nw) != 0) return 0;
            b_sec2[0] = (uECC_word_t)(all_ff - 1u);
            if (uECC_vli_equal(b_sec1, b_sec2, nw)) return 0;
            if (uECC_vli_cmp(b_sec1, b_sec2, nw) != 1) return 0;
            if (uECC_vli_cmp(b_sec2, b_sec1, nw) != -1) return 0;
        }
        /* H1 regression: uECC_vli_mmod_fast(p) must return 0 (not p), and carry=1 with
           folded sum >= p must reduce cleanly on secp160r1 and secp256k1. */
        {
            uECC_vli_clear(b_pub1, (wordcount_t)(2 * nw));
            uECC_vli_set(b_pub1, p, nw);
            uECC_vli_mmod_fast(b_sec2, b_pub1, c);
            if (!uECC_vli_isZero(b_sec2, nw)) return 0;
        }
        /* uECC_vli_mmod() with leading-zero words in mod (PR #182: word_shift > nw):
           test both bit_shift > 0 (with inter-word carry) and bit_shift == 0. */
        {
            uECC_vli_clear(b_sec1, nw);
            b_sec1[0] = 3;
            b_sec1[1] = 1; /* mod = 2^W + 3 -> word_shift = 2*nw - 2 > nw, bit_shift = W - 1 */
            uECC_vli_clear(b_pub1, (wordcount_t)(2 * nw));
            b_pub1[0] = 22;
            b_pub1[1] = 5; /* 5*(2^W + 3) + 7 = 5*2^W + 22 */
            uECC_vli_mmod(b_sec2, b_pub1, b_sec1, nw);
            if (b_sec2[0] != 7) return 0;
            for (i = 1; i < (unsigned)nw; ++i) if (b_sec2[i] != 0) return 0;

            uECC_vli_clear(b_sec1, nw);
            b_sec1[0] = (uECC_word_t)1u << (uECC_WORD_BITS - 1); /* word_shift = 2*nw - 1, bit_shift = 0 */
            uECC_vli_clear(b_pub1, (wordcount_t)(2 * nw));
            b_pub1[0] = 0x55u;
            b_pub1[nw] = 0x33u; /* mod divides 2^(nw*W), so remainder is 0x55 */
            uECC_vli_mmod(b_sec2, b_pub1, b_sec1, nw);
            if (b_sec2[0] != 0x55u) return 0;
            for (i = 1; i < (unsigned)nw; ++i) if (b_sec2[i] != 0) return 0;
        }
        /* H11 regression: public uECC_VLI_API bounds, non-curve sizes (1, 2, 3),
           num_words <= 0 (-128, -1, 0), and num_words == uECC_MAX_WORDS + 1 with canaries.
           Reuses static buffers b_pub1 / b_pub2 / b_pub_chk to add zero stack on 8/16-bit MCUs. */
        {
            static const wordcount_t bad_nw[3] = {0, -1, -128};
            uECC_word_t can = (uECC_word_t)(~(uECC_word_t)0u) ^ (uECC_word_t)0x5Au;
            wordcount_t k, sz;
            if (uECC_vli_testBit(p, -1) != 0) return 0;
            for (k = 0; k < 3; ++k) {
                wordcount_t bn = bad_nw[k];
                b_pub1[0] = can; b_pub1[1] = can; b_pub1[2] = can; b_pub1[3] = can;
                b_pub2[0] = can; b_pub2[1] = 0x11u; b_pub2[2] = can;
                b_pub_chk[0] = can; b_pub_chk[1] = 0x22u; b_pub_chk[2] = can;
                uECC_vli_clear(&b_pub1[1], bn);
                if (uECC_vli_isZero(&b_pub2[1], bn) != 1) return 0;
                if (uECC_vli_numBits(&b_pub2[1], bn) != 0) return 0;
                uECC_vli_set(&b_pub1[1], &b_pub2[1], bn);
                if (uECC_vli_equal(&b_pub2[1], &b_pub_chk[1], bn) != 1) return 0;
                if (uECC_vli_cmp(&b_pub2[1], &b_pub_chk[1], bn) != 0) return 0;
                uECC_vli_rshift1(&b_pub1[1], bn);
                if (uECC_vli_add(&b_pub1[1], &b_pub2[1], &b_pub_chk[1], bn) != 0) return 0;
                if (uECC_vli_sub(&b_pub1[1], &b_pub2[1], &b_pub_chk[1], bn) != 0) return 0;
                uECC_vli_mult(&b_pub1[1], &b_pub2[1], &b_pub_chk[1], bn);
                uECC_vli_square(&b_pub1[1], &b_pub2[1], bn);
                uECC_vli_modAdd(&b_pub1[1], &b_pub2[1], &b_pub_chk[1], p, bn);
                uECC_vli_modSub(&b_pub1[1], &b_pub2[1], &b_pub_chk[1], p, bn);
                uECC_vli_mmod(&b_pub1[1], &b_pub1[1], p, bn);
                uECC_vli_modMult(&b_pub1[1], &b_pub2[1], &b_pub_chk[1], p, bn);
                uECC_vli_modSquare(&b_pub1[1], &b_pub2[1], p, bn);
                uECC_vli_modInv(&b_pub1[1], &b_pub2[1], p, bn);
                if (uECC_generate_random_int(&b_pub1[1], p, bn) != 0) return 0;
                if (b_pub1[0] != can || b_pub1[1] != can || b_pub1[2] != can || b_pub1[3] != can) return 0;
            }
            /* Non-curve small sizes 1, 2, 3 (clamped to uECC_MAX_WORDS). */
            for (sz = 1; sz <= 3 && sz <= uECC_MAX_WORDS; ++sz) {
                for (i = 0; i < (unsigned)(sz + 2); ++i) {
                    b_pub1[i] = can; b_pub2[i] = can; b_pub_chk[i] = can;
                }
                for (i = 0; i < (unsigned)sz; ++i) {
                    b_pub2[1 + i] = (uECC_word_t)(0x10u + i);
                    b_pub_chk[1 + i] = (uECC_word_t)(0x05u + i);
                }
                if (uECC_vli_add(&b_pub1[1], &b_pub2[1], &b_pub_chk[1], sz) != 0) return 0;
                if (b_pub1[0] != can || b_pub1[1 + sz] != can || b_pub1[1] != 0x15u) return 0;
                if (uECC_vli_sub(&b_pub1[1], &b_pub1[1], &b_pub_chk[1], sz) != 0) return 0;
                if (!uECC_vli_equal(&b_pub1[1], &b_pub2[1], sz)) return 0;
                uECC_vli_rshift1(&b_pub1[1], sz);
                if (b_pub1[1] != ((sz > 1) ? ((uECC_word_t)0x08u | ((uECC_word_t)1u << (uECC_WORD_BITS - 1))) : (uECC_word_t)0x08u)) return 0;
                /* mult & square for sz (when 2*sz + 2 words fit in b_pub1) */
                if (2 * sz + 2 <= 2 * uECC_MAX_WORDS) {
                    for (i = 0; i < (unsigned)(2 * sz + 2); ++i) b_pub1[i] = can;
                    uECC_vli_clear(&b_pub2[1], sz);
                    uECC_vli_clear(&b_pub_chk[1], sz);
                    b_pub2[1] = 13u; b_pub_chk[1] = 17u;
                    uECC_vli_mult(&b_pub1[1], &b_pub2[1], &b_pub_chk[1], sz);
                    if (b_pub1[0] != can || b_pub1[1 + 2 * sz] != can || b_pub1[1] != 221u) return 0;
                    uECC_vli_square(&b_pub1[1], &b_pub2[1], sz);
                    if (b_pub1[0] != can || b_pub1[1 + 2 * sz] != can || b_pub1[1] != 169u) return 0;
                }
                /* modAdd / modSub / modInv with odd mod = 251 (valid for all word sizes) */
                uECC_vli_clear(&b_pub_chk[1], sz); b_pub_chk[1] = 251u;
                uECC_vli_clear(&b_pub2[1], sz); b_pub2[1] = 200u;
                b_pub1[0] = can; b_pub1[1 + sz] = can;
                uECC_vli_modAdd(&b_pub1[1], &b_pub2[1], &b_pub2[1], &b_pub_chk[1], sz);
                if (b_pub1[0] != can || b_pub1[1 + sz] != can || b_pub1[1] != 149u) return 0;
                uECC_vli_modSub(&b_pub1[1], &b_pub1[1], &b_pub2[1], &b_pub_chk[1], sz);
                if (b_pub1[0] != can || b_pub1[1 + sz] != can || b_pub1[1] != 200u) return 0;
                b_pub2[1] = 7u;
                uECC_vli_modInv(&b_pub1[1], &b_pub2[1], &b_pub_chk[1], sz);
                if (b_pub1[0] != can || b_pub1[1 + sz] != can || b_pub1[1] != 36u) return 0;
                /* even mod -> clears to 0 without hanging */
                b_pub_chk[1] = 250u;
                uECC_vli_modInv(&b_pub1[1], &b_pub2[1], &b_pub_chk[1], sz);
                if (!uECC_vli_isZero(&b_pub1[1], sz)) return 0;
            }
            /* Over-max num_words == uECC_MAX_WORDS + 1 (fits inside b_pub1[2 * uECC_MAX_WORDS] when uECC_MAX_WORDS >= 3):
               add/sub/rshift1/cmp work accurately; fixed-scratch modAdd/modSub/mmod/modInv/random_int no-op safely. */
            if (uECC_MAX_WORDS + 3 <= 2 * uECC_MAX_WORDS) {
                wordcount_t ov = (wordcount_t)(uECC_MAX_WORDS + 1);
                for (i = 0; i < (unsigned)(ov + 2); ++i) {
                    b_pub1[i] = can; b_pub2[i] = can; b_pub_chk[i] = can;
                }
                for (i = 0; i < (unsigned)ov; ++i) {
                    b_pub2[1 + i] = (uECC_word_t)(0x20u + i);
                    b_pub_chk[1 + i] = (uECC_word_t)(0x10u + i);
                }
                if (uECC_vli_add(&b_pub1[1], &b_pub2[1], &b_pub_chk[1], ov) != 0) return 0;
                if (b_pub1[0] != can || b_pub1[1 + ov] != can || b_pub1[1] != 0x30u) return 0;
                if (uECC_vli_sub(&b_pub1[1], &b_pub1[1], &b_pub_chk[1], ov) != 0) return 0;
                if (uECC_vli_cmp(&b_pub1[1], &b_pub2[1], ov) != 0) return 0;
                if (uECC_vli_cmp(&b_pub2[1], &b_pub_chk[1], ov) != 1) return 0;
                uECC_vli_rshift1(&b_pub1[1], ov);
                if (b_pub1[0] != can || b_pub1[1 + ov] != can) return 0;
                for (i = 0; i < (unsigned)(ov + 2); ++i) b_pub1[i] = can;
                uECC_vli_modAdd(&b_pub1[1], &b_pub2[1], &b_pub_chk[1], &b_pub2[1], ov);
                uECC_vli_modSub(&b_pub1[1], &b_pub2[1], &b_pub_chk[1], &b_pub2[1], ov);
                uECC_vli_modMult(&b_pub1[1], &b_pub2[1], &b_pub_chk[1], &b_pub2[1], ov);
                uECC_vli_modSquare(&b_pub1[1], &b_pub2[1], &b_pub2[1], ov);
                uECC_vli_modInv(&b_pub1[1], &b_pub2[1], &b_pub2[1], ov);
                if (uECC_generate_random_int(&b_pub1[1], &b_pub2[1], ov) != 0) return 0;
                for (i = 0; i < (unsigned)(ov + 2); ++i) if (b_pub1[i] != can) return 0;
            }
            /* H12 regression: left == right aliasing in uECC_vli_mult (catches RISC-V vli_mult_loop
               [pa]/[rt] overlap and MSP430 SW mul16 diagonal [lo]/[a] overlap) and self-aliasing add/sub. */
            {
                uECC_word_t hi_pat = (uECC_word_t)(~(uECC_word_t)0u) ^ (uECC_word_t)0x3Cu;
                for (i = 0; i < (unsigned)nw; ++i) {
                    b_sec1[i] = (uECC_word_t)(hi_pat - (uECC_word_t)i * 7u);
                }
                uECC_vli_mult(b_pub1, b_sec1, b_sec1, nw);
                uECC_vli_square(b_pub2, b_sec1, nw);
                if (!uECC_vli_equal(b_pub1, b_pub2, (wordcount_t)(2 * nw))) return 0;
                if (5 <= uECC_MAX_WORDS && 10 <= 2 * uECC_MAX_WORDS) {
                    uECC_vli_mult(b_pub1, b_sec1, b_sec1, 5);
                    uECC_vli_square(b_pub2, b_sec1, 5);
                    if (!uECC_vli_equal(b_pub1, b_pub2, 10)) return 0;
                }
                uECC_vli_set(b_sec2, b_sec1, nw);
                if (uECC_vli_add(b_sec2, b_sec2, b_sec2, nw) !=
                    uECC_vli_add(b_pub1, b_sec1, b_sec1, nw)) return 0;
                if (!uECC_vli_equal(b_sec2, b_pub1, nw)) return 0;
                if (uECC_vli_sub(b_sec2, b_sec2, b_sec2, nw) != 0) return 0;
                if (!uECC_vli_isZero(b_sec2, nw)) return 0;
            }
            /* Leading-zero-word top in uECC_generate_random_int (no shift-count UB). */
            uECC_vli_clear(b_sec1, nw);
            if (uECC_generate_random_int(b_sec2, b_sec1, nw) != 0) return 0;
            b_sec1[0] = 1u;
            if (uECC_generate_random_int(b_sec2, b_sec1, nw) != 0) return 0;
            b_sec1[0] = 2u;
            if (!uECC_generate_random_int(b_sec2, b_sec1, nw) || b_sec2[0] != 1u) return 0;
            for (i = 1; i < (unsigned)nw; ++i) if (b_sec2[i] != 0) return 0;
        }
    }
#endif
    return 1;
}
#endif /* uECC_HAS_WEIERSTRASS */

#if uECC_SUPPORTS_x25519
static int test_x25519(void) {
    static const uint8_t K1[32] = {0xa5,0x46,0xe3,0x6b,0xf0,0x52,0x7c,0x9d,0x3b,0x16,0x15,0x4b,0x82,0x46,0x5e,0xdd,0x62,0x14,0x4c,0x0a,0xc1,0xfc,0x5a,0x18,0x50,0x6a,0x22,0x44,0xba,0x44,0x9a,0xc4};
    static const uint8_t U1[32] = {0xe6,0xdb,0x68,0x67,0x58,0x30,0x30,0xdb,0x35,0x94,0xc1,0xa4,0x24,0xb1,0x5f,0x7c,0x72,0x66,0x24,0xec,0x26,0xb3,0x35,0x3b,0x10,0xa9,0x03,0xa6,0xd0,0xab,0x1c,0x4c};
    static const uint8_t E1[32] = {0xc3,0xda,0x55,0x37,0x9d,0xe9,0xc6,0x90,0x8e,0x94,0xea,0x4d,0xf2,0x8d,0x08,0x4f,0x32,0xec,0xcf,0x03,0x49,0x1c,0x71,0xf7,0x54,0xb4,0x07,0x55,0x77,0xa2,0x85,0x52};
    static const uint8_t AP[32] = {0x77,0x07,0x6d,0x0a,0x73,0x18,0xa5,0x7d,0x3c,0x16,0xc1,0x72,0x51,0xb2,0x66,0x45,0xdf,0x4c,0x2f,0x87,0xeb,0xc0,0x99,0x2a,0xb1,0x77,0xfb,0xa5,0x1d,0xb9,0x2c,0x2a};
    static const uint8_t AQ[32] = {0x85,0x20,0xf0,0x09,0x89,0x30,0xa7,0x54,0x74,0x8b,0x7d,0xdc,0xb4,0x3e,0xf7,0x5a,0x0d,0xbf,0x3a,0x0d,0x26,0x38,0x1a,0xf4,0xeb,0xa4,0xa9,0x8e,0xaa,0x9b,0x4e,0x6a};
    static const uint8_t BP[32] = {0x5d,0xab,0x08,0x7e,0x62,0x4a,0x8a,0x4b,0x79,0xe1,0x7f,0x8b,0x83,0x80,0x0e,0xe6,0x6f,0x3b,0xb1,0x29,0x26,0x18,0xb6,0xfd,0x1c,0x2f,0x8b,0x27,0xff,0x88,0xe0,0xeb};
    static const uint8_t DH[32] = {0x4a,0x5d,0x9d,0x5b,0xa4,0xce,0x2d,0xe1,0x72,0x8e,0x3b,0xf4,0x80,0x35,0x0f,0x25,0xe0,0x7e,0x21,0xc9,0x47,0xd1,0x9e,0x33,0x76,0xf0,0x9b,0x3c,0x1e,0x16,0x17,0x42};
    static const uint8_t LO[32] = {0xe0,0xeb,0x7a,0x7c,0x3b,0x41,0xb8,0xae,0x16,0x56,0xe3,0xfa,0xf1,0x9f,0xc4,0x6a,0xda,0x09,0x8d,0xeb,0x9c,0x32,0xb1,0xfd,0x86,0x62,0x05,0x16,0x5f,0x49,0xb8,0x00};
    static const uint8_t Z0[32] = {0};
    uint8_t p1[32], p2[32], q1[32], q2[32], s1[32], s2[32];
    if (!uECC_x25519_shared_secret(U1, K1, s1) || !mem_eq(s1, E1, 32)) return 0;
    uECC_x25519_public_key(AP, q1);
    if (!mem_eq(q1, AQ, 32)) return 0;
    uECC_x25519_public_key(BP, q2);
    if (!uECC_x25519_shared_secret(q2, AP, s1) || !mem_eq(s1, DH, 32)) return 0;
    if (!uECC_x25519_shared_secret(q1, BP, s2) || !mem_eq(s2, DH, 32)) return 0;
    if (uECC_x25519_shared_secret(LO, AP, s1) != 0 || !mem_eq(s1, Z0, 32)) return 0;
    if (!uECC_x25519_make_key(q1, p1) || !uECC_x25519_make_key(q2, p2)) return 0;
    if (!uECC_x25519_shared_secret(q2, p1, s1) || !uECC_x25519_shared_secret(q1, p2, s2)) return 0;
    if (!mem_eq(s1, s2, 32)) return 0;
    return 1;
}
#endif


#if uECC_SUPPORTS_ed25519
static int test_ed25519(void) {
    /* RFC 8032 Section 7.1 Test 3 (2-byte message 0xaf82) */
    static const uint8_t ED_SK3[32] = {0xc5,0xaa,0x8d,0xf4,0x3f,0x9f,0x83,0x7b,0xed,0xb7,0x44,0x2f,0x31,0xdc,0xb7,0xb1,0x66,0xd3,0x85,0x35,0x07,0x6f,0x09,0x4b,0x85,0xce,0x3a,0x2e,0x0b,0x44,0x58,0xf7};
    static const uint8_t ED_PK3[32] = {0xfc,0x51,0xcd,0x8e,0x62,0x18,0xa1,0xa3,0x8d,0xa4,0x7e,0xd0,0x02,0x30,0xf0,0x58,0x08,0x16,0xed,0x13,0xba,0x33,0x03,0xac,0x5d,0xeb,0x91,0x15,0x48,0x90,0x80,0x25};
    static const uint8_t ED_MSG3[2] = {0xaf, 0x82};
    static const uint8_t ED_SIG3[64] = {0x62,0x91,0xd6,0x57,0xde,0xec,0x24,0x02,0x48,0x27,0xe6,0x9c,0x3a,0xbe,0x01,0xa3,0x0c,0xe5,0x48,0xa2,0x84,0x74,0x3a,0x44,0x5e,0x36,0x80,0xd7,0xdb,0x5a,0xc3,0xac,0x18,0xff,0x9b,0x53,0x8d,0x16,0xf2,0x90,0xae,0x67,0xf7,0x60,0x98,0x4d,0xc6,0x59,0x4a,0x7c,0x15,0xe9,0x71,0x6e,0xd2,0x8d,0xc0,0x27,0xbe,0xce,0xea,0x1e,0xc4,0x0a};
    static const uint8_t BAD_PK[32] = {0x01,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x80};
    static const uint8_t T0_PK[32] = {0x01,0};
    static const uint8_t T8_PK[32] = {0xc7,0x17,0x6a,0x70,0x3d,0x4d,0xd8,0x4f,0xba,0x3c,0x0b,0x76,0x0d,0x10,0x67,0x0f,0x2a,0x20,0x53,0xfa,0x2c,0x39,0xcc,0xc6,0x4e,0xc7,0xfd,0x77,0x92,0xac,0x03,0x7a};
    static const uint8_t ZERO_R_PK[32] = {0xd7,0x5a,0x98,0x01,0x82,0xb1,0x0a,0xb7,0xd5,0x4b,0xfe,0xd3,0xc9,0x64,0x07,0x3a,0x0e,0xe1,0x72,0xf3,0xda,0xa6,0x23,0x25,0xaf,0x02,0x1a,0x68,0xf7,0x07,0x51,0x1a};
    static const uint8_t ZERO_R_SIG[64] = {0x01,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x73,0x77,0xde,0xc6,0x5c,0x4e,0xb7,0x35,0xda,0x83,0xe0,0xcf,0x4b,0x45,0x4b,0xf8,0x58,0x6b,0x23,0xfd,0x57,0x50,0xc7,0xc0,0xfa,0xf9,0xfa,0x37,0xdc,0xde,0x37,0x0b};
    static const uint8_t ZERO_R_MSG[5] = {'z','e','r','o','R'};
    uint8_t sk[32], pk[32], sig[64], sig2[64];
    unsigned i;
    uECC_ed25519_public_key(ED_SK3, pk);
    if (!mem_eq(pk, ED_PK3, 32)) return 0;
    if (!uECC_ed25519_valid_public_key(pk) || uECC_ed25519_valid_public_key(BAD_PK) ||
        uECC_ed25519_valid_public_key(T0_PK) || uECC_ed25519_valid_public_key(T8_PK)) return 0;
    /* Reject small-order A forgery (R=T8, S=0, msg=0x0a) and small-order R=O forgery */
    for (i = 0; i < 32u; ++i) { sig[i] = T8_PK[i]; sig[32u + i] = 0; }
    sk[0] = 0x0au;
    if (uECC_ed25519_verify(T8_PK, sk, 1, sig)) return 0;
    if (uECC_ed25519_verify(ZERO_R_PK, ZERO_R_MSG, 5, ZERO_R_SIG)) return 0;
    uECC_ed25519_sign(ED_SK3, ED_MSG3, 2, sig);
    if (!mem_eq(sig, ED_SIG3, 64)) return 0;
    uECC_ed25519_sign_with_public_key(ED_SK3, pk, ED_MSG3, 2, sig2);
    if (!mem_eq(sig2, ED_SIG3, 64)) return 0;
    if (!uECC_ed25519_verify(pk, ED_MSG3, 2, sig)) return 0;
    sig[0] ^= 1u;
    if (uECC_ed25519_verify(pk, ED_MSG3, 2, sig)) return 0;
    if (!uECC_ed25519_make_key(pk, sk)) return 0;
    uECC_ed25519_sign(sk, pk, 32, sig);
    if (!uECC_ed25519_verify(pk, pk, 32, sig)) return 0;
#if uECC_SUPPORT_ED25519_CONTEXT
    {
        static const uint8_t CTX[3] = {'f', 'o', 'o'};
        uECC_ed25519ctx_sign(sk, ED_MSG3, 2, CTX, 3, sig);
        uECC_ed25519ctx_sign_with_public_key(sk, pk, ED_MSG3, 2, CTX, 3, sig2);
        if (!mem_eq(sig, sig2, 64)) return 0;
        if (!uECC_ed25519ctx_verify(pk, ED_MSG3, 2, CTX, 3, sig)) return 0;
        if (uECC_ed25519_verify(pk, ED_MSG3, 2, sig)) return 0;
        uECC_ed25519ph_sign(sk, ED_SIG3, CTX, 3, sig);
        uECC_ed25519ph_sign_with_public_key(sk, pk, ED_SIG3, CTX, 3, sig2);
        if (!mem_eq(sig, sig2, 64)) return 0;
        if (!uECC_ed25519ph_verify(pk, ED_SIG3, CTX, 3, sig)) return 0;
    }
#endif
#if uECC_SUPPORTS_x25519
    {
        static const uint8_t ED_XED_PK3[32] = {0xcb,0xb2,0x2f,0xc9,0xf7,0x90,0xbd,0x3e,0xba,0x9b,0x84,0x68,0x0c,0x15,0x7c,0xa4,0x95,0x0a,0x98,0x94,0x36,0x26,0x01,0x70,0x1f,0x89,0xc3,0xc4,0xd9,0xfd,0xa2,0x3a};
        static const uint8_t MIX_PK[32] = {0xf1,0xad,0x32,0x71,0x9d,0xe7,0x5e,0x5c,0x72,0x5b,0x81,0x2f,0xfd,0xcf,0x0f,0xa7,0xf7,0xe9,0x12,0xec,0x45,0xcc,0xfc,0x53,0xa2,0x14,0x6e,0xea,0xb7,0x6f,0x7f,0xda};
        uint8_t xsk[32], xpk[32], xpk2[32];
        if (!uECC_ed25519_public_key_to_x25519(ED_PK3, xpk) || !mem_eq(xpk, ED_XED_PK3, 32)) return 0;
        if (uECC_ed25519_public_key_to_x25519(T0_PK, xpk) || uECC_ed25519_public_key_to_x25519(MIX_PK, xpk)) return 0;
        uECC_ed25519_private_key_to_x25519(sk, xsk);
        if (!uECC_ed25519_public_key_to_x25519(pk, xpk)) return 0;
        uECC_x25519_public_key(xsk, xpk2);
        if (!mem_eq(xpk, xpk2, 32)) return 0;
    }
#endif
    return 1;
}
#endif

#if uECC_SUPPORTS_SHA256
static uECC_SHA256_HashContext g_sha256_ctx;
static int test_sha256_adapter(void) {
    static const uint8_t ABC[3] = { 'a', 'b', 'c' };
    static const uint8_t EXP[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    uint8_t dig[32];
    uECC_SHA256_HashContext_init(&g_sha256_ctx);
    g_sha256_ctx.uECC.update_hash(&g_sha256_ctx.uECC, ABC, 3);
    g_sha256_ctx.uECC.finish_hash(&g_sha256_ctx.uECC, dig);
    if (!mem_eq(dig, EXP, 32)) return 0;
#if uECC_SUPPORTS_ECDSA && uECC_SUPPORTS_secp256r1 && !uECC_VLI_NATIVE_LITTLE_ENDIAN && uECC_RFC6979_CONFORMANT
    {
        static const uint8_t SAMPLE[6] = { 's', 'a', 'm', 'p', 'l', 'e' };
        static const uint8_t EXP_SIG[64] = {
            0xef,0xd4,0x8b,0x2a,0xac,0xb6,0xa8,0xfd,0x11,0x40,0xdd,0x9c,0xd4,0x5e,0x81,0xd6,
            0x9d,0x2c,0x87,0x7b,0x56,0xaa,0xf9,0x91,0xc3,0x4d,0x0e,0xa8,0x4e,0xaf,0x37,0x16,
            0xf7,0xcb,0x1c,0x94,0x2d,0x65,0x7c,0x41,0xd4,0x36,0xc7,0xa1,0xb6,0xe2,0x9f,0x65,
            0xf3,0xe9,0x00,0xdb,0xb9,0xaf,0xf4,0x06,0x4d,0xc4,0xab,0x2f,0x84,0x3a,0xcd,0xa8
        };
        uint8_t *sig = (uint8_t *)b_sig;
        uint8_t *pub = (uint8_t *)b_pub1;
        g_sha256_ctx.uECC.init_hash(&g_sha256_ctx.uECC);
        g_sha256_ctx.uECC.update_hash(&g_sha256_ctx.uECC, SAMPLE, 6);
        g_sha256_ctx.uECC.finish_hash(&g_sha256_ctx.uECC, dig);
        if (!uECC_sign_deterministic(P256_PRIV1, dig, 32, &g_sha256_ctx.uECC, sig, uECC_secp256r1())) return 0;
        if (!mem_eq(sig, EXP_SIG, 64)) return 0;
        if (!uECC_compute_public_key(P256_PRIV1, pub, uECC_secp256r1())) return 0;
        if (!uECC_sign_sha256(P256_PRIV1, SAMPLE, 6, sig, uECC_secp256r1())) return 0;
        if (!mem_eq(sig, EXP_SIG, 64)) return 0;
        if (!uECC_verify_sha256(pub, SAMPLE, 6, sig, uECC_secp256r1())) return 0;
        if (uECC_verify_sha256(pub, ABC, 3, sig, uECC_secp256r1())) return 0;
        if (!uECC_sign_sha256(P256_PRIV1, (const uint8_t *)0, 0, sig, uECC_secp256r1())) return 0;
        if (!uECC_verify_sha256(pub, (const uint8_t *)0, 0, sig, uECC_secp256r1())) return 0;
#if uECC_SUPPORT_RECOVER_PUBKEY
        {
            uint8_t recid = 0xFF;
            uint8_t *pubc = (uint8_t *)b_pub_chk;
            if (!uECC_sign_recoverable_sha256(P256_PRIV1, SAMPLE, 6, sig, &recid, uECC_secp256r1())) return 0;
            if (recid > 3 || !mem_eq(sig, EXP_SIG, 64)) return 0;
            if (!uECC_recover_public_key_sha256(SAMPLE, 6, sig, recid, pubc, uECC_secp256r1())) return 0;
            if (!mem_eq(pub, pubc, 64)) return 0;
            if (uECC_recover_public_key_sha256(SAMPLE, 6, sig, 4, pubc, uECC_secp256r1())) return 0;
        }
#endif
    }
#endif
    return 1;
}
#endif

#if uECC_SUPPORTS_SHA512
static uECC_SHA512_HashContext g_sha512_ctx;
static int test_sha512_adapter(void) {
    static const uint8_t ABC[3] = { 'a', 'b', 'c' };
    static const uint8_t EXP[64] = {
        0xdd,0xaf,0x35,0xa1,0x93,0x61,0x7a,0xba,0xcc,0x41,0x73,0x49,0xae,0x20,0x41,0x31,
        0x12,0xe6,0xfa,0x4e,0x89,0xa9,0x7e,0xa2,0x0a,0x9e,0xee,0xe6,0x4b,0x55,0xd3,0x9a,
        0x21,0x92,0x99,0x2a,0x27,0x4f,0xc1,0xa8,0x36,0xba,0x3c,0x23,0xa3,0xfe,0xeb,0xbd,
        0x45,0x4d,0x44,0x23,0x64,0x3c,0xe8,0x0e,0x2a,0x9a,0xc9,0x4f,0xa5,0x4c,0xa4,0x9f
    };
    uint8_t dig[64];
    uECC_SHA512_HashContext_init(&g_sha512_ctx);
    g_sha512_ctx.uECC.update_hash(&g_sha512_ctx.uECC, ABC, 3);
    g_sha512_ctx.uECC.finish_hash(&g_sha512_ctx.uECC, dig);
    if (!mem_eq(dig, EXP, 64)) return 0;
#if uECC_SUPPORTS_ECDSA && uECC_SUPPORTS_secp256r1 && !uECC_VLI_NATIVE_LITTLE_ENDIAN && uECC_RFC6979_CONFORMANT
    {
        static const uint8_t SAMPLE[6] = { 's', 'a', 'm', 'p', 'l', 'e' };
        static const uint8_t EXP_SIG[64] = {
            0x84,0x96,0xa6,0x0b,0x5e,0x9b,0x47,0xc8,0x25,0x48,0x88,0x27,0xe0,0x49,0x5b,0x0e,
            0x3f,0xa1,0x09,0xec,0x45,0x68,0xfd,0x3f,0x8d,0x10,0x97,0x67,0x8e,0xb9,0x7f,0x00,
            0x23,0x62,0xab,0x1a,0xdb,0xe2,0xb8,0xad,0xf9,0xcb,0x9e,0xda,0xb7,0x40,0xea,0x60,
            0x49,0xc0,0x28,0x11,0x4f,0x24,0x60,0xf9,0x65,0x54,0xf6,0x1f,0xae,0x33,0x02,0xfe
        };
        uint8_t *sig = (uint8_t *)b_sig;
        uint8_t *pub = (uint8_t *)b_pub1;
        g_sha512_ctx.uECC.init_hash(&g_sha512_ctx.uECC);
        g_sha512_ctx.uECC.update_hash(&g_sha512_ctx.uECC, SAMPLE, 6);
        g_sha512_ctx.uECC.finish_hash(&g_sha512_ctx.uECC, dig);
        if (!uECC_sign_deterministic(P256_PRIV1, dig, 64, &g_sha512_ctx.uECC, sig, uECC_secp256r1())) return 0;
        if (!mem_eq(sig, EXP_SIG, 64)) return 0;
        if (!uECC_compute_public_key(P256_PRIV1, pub, uECC_secp256r1())) return 0;
        if (!uECC_sign_sha512(P256_PRIV1, SAMPLE, 6, sig, uECC_secp256r1())) return 0;
        if (!mem_eq(sig, EXP_SIG, 64)) return 0;
        if (!uECC_verify_sha512(pub, SAMPLE, 6, sig, uECC_secp256r1())) return 0;
        if (uECC_verify_sha512(pub, ABC, 3, sig, uECC_secp256r1())) return 0;
        if (!uECC_sign_sha512(P256_PRIV1, (const uint8_t *)0, 0, sig, uECC_secp256r1())) return 0;
        if (!uECC_verify_sha512(pub, (const uint8_t *)0, 0, sig, uECC_secp256r1())) return 0;
#if uECC_SUPPORT_RECOVER_PUBKEY
        {
            uint8_t recid = 0xFF;
            uint8_t *pubc = (uint8_t *)b_pub_chk;
            if (!uECC_sign_recoverable_sha512(P256_PRIV1, SAMPLE, 6, sig, &recid, uECC_secp256r1())) return 0;
            if (recid > 3 || !mem_eq(sig, EXP_SIG, 64)) return 0;
            if (!uECC_recover_public_key_sha512(SAMPLE, 6, sig, recid, pubc, uECC_secp256r1())) return 0;
            if (!mem_eq(pub, pubc, 64)) return 0;
            if (uECC_recover_public_key_sha512(SAMPLE, 6, sig, 4, pubc, uECC_secp256r1())) return 0;
        }
#endif
    }
#endif
    return 1;
}
#endif

static int run_all_tests(void) {
    int ok = 1;
    uECC_set_rng(det_rng);
#if uECC_SUPPORTS_secp160r1
    if (!test_one_curve(uECC_secp160r1(), 0)) ok = 0;
#endif
#if uECC_SUPPORTS_secp192r1
    if (!test_one_curve(uECC_secp192r1(), 0)) ok = 0;
#endif
#if uECC_SUPPORTS_secp224r1
    if (!test_one_curve(uECC_secp224r1(), 0)) ok = 0;
#endif
#if uECC_SUPPORTS_secp256r1
    if (!test_one_curve(uECC_secp256r1(), 1)) ok = 0;
#endif
#if uECC_SUPPORTS_secp256k1
    if (!test_one_curve(uECC_secp256k1(), 0)) ok = 0;
#endif
#if uECC_SUPPORTS_secp384r1
    if (!test_one_curve(uECC_secp384r1(), 2)) ok = 0;
#endif
#if uECC_SUPPORTS_brainpoolP256r1
    if (!test_one_curve(uECC_brainpoolP256r1(), 3)) ok = 0;
#endif
#if uECC_SUPPORTS_brainpoolP384r1
    if (!test_one_curve(uECC_brainpoolP384r1(), 4)) ok = 0;
#endif
#if uECC_SUPPORTS_x25519
    if (!test_x25519()) ok = 0;
#endif
#if uECC_SUPPORTS_ed25519
    if (!test_ed25519()) ok = 0;
#endif
#if uECC_SUPPORTS_SHA256
    if (!test_sha256_adapter()) ok = 0;
#endif
#if uECC_SUPPORTS_SHA512
    if (!test_sha512_adapter()) ok = 0;
#endif
    return ok;
}
"""

HOST_TPL = '#include <stdint.h>\n#include <stdio.h>\n#include "uECC.c"\n' + TEST_BODY + r"""
int main(void) {
    int ok = run_all_tests();
    printf("OK=%d\n", ok);
    return ok ? 0 : 1;
}
"""

ARM_RT_TPL = r"""
#include <stdint.h>
#include <stddef.h>
#include "uECC.c"
__attribute__((optimize("no-tree-loop-distribute-patterns")))
void *memset(void *s, int c, size_t n) { uint8_t *p = s; while (n--) *p++ = (uint8_t)c; return s; }
__attribute__((optimize("no-tree-loop-distribute-patterns")))
void *memcpy(void *d, const void *s, size_t n) { uint8_t *a = d; const uint8_t *b = s; while (n--) *a++ = *b++; return d; }
static void semi_puts(const char *s) { __asm__ volatile("movs r0, #4\n\tmov r1, %0\n\tbkpt 0xab" : : "l"(s) : "r0", "r1", "memory"); }
static void semi_exit(int c) { uint32_t a = c ? 1u : 0x20026u; __asm__ volatile("movs r0, #0x18\n\tmov r1, %0\n\tbkpt 0xab" : : "l"(a) : "r0", "r1", "memory"); for (;;); }
""" + TEST_BODY + r"""
extern uint32_t __etext, __data_start__, __data_end__, __bss_start__, __bss_end__, __StackTop;
void Reset_Handler(void) {
    uint32_t *s=&__etext, *d=&__data_start__; while (d<&__data_end__) *d++=*s++;
    d=&__bss_start__; while (d<&__bss_end__) *d++=0;
    int ok = run_all_tests();
    semi_puts(ok ? "OK=1\n" : "OK=0\n");
    semi_exit(ok ? 0 : 1);
}
__attribute__((section(".isr_vector"), used)) const void *vt[16] = { &__StackTop, Reset_Handler };
"""

AVR_RT_TPL = r"""
#ifdef uECC_TEST_AVR_HIGH_FLASH
__asm__(".section .text,\"ax\",@progbits\n\t.space 0x20000\n\t.previous\n");
#endif
#include <stdint.h>
#ifdef uECC_TEST_AVR_NOMUL
#include <avr/pgmspace.h>
#undef __AVR_HAVE_MUL__
#endif
#include "uECC.c"
#ifndef UDR0
#define UDR0 (*(volatile uint8_t *)0x00C6)
#endif
#define EXIT(x) (*(volatile uint8_t *)0x00FF = (x))
static void ps(const char *s) { while (*s) UDR0 = *s++; }
""" + TEST_BODY + r"""
int main(void) {
    int ok = run_all_tests();
    ps(ok ? "OK=1\n" : "OK=0\n");
    EXIT(ok ? 0 : 1);
    return 0;
}
"""

MSP_RT_TPL = r"""
#include <stdint.h>
#include "uECC.c"
#define PUTC(c) (*(volatile uint8_t *)0x01F2 = (c))
#define EXIT(x) (*(volatile uint8_t *)0x01FF = (x))
static void ps(const char *s) { while (*s) PUTC(*s++); }
""" + TEST_BODY + r"""
int main(void) {
    int ok = run_all_tests();
    ps(ok ? "OK=1\n" : "OK=0\n");
    EXIT(ok ? 0 : 1);
    return 0;
}
"""

PIC18_RT_TPL = r"""
#include <xc.h>
#include <stdint.h>
#pragma config WDTE = OFF
#include "uECC.c"
volatile uint8_t result, expected;
void __attribute__((noinline)) done(void) { for (;;) {} }
""" + TEST_BODY + r"""
int main(void) {
    expected = 1;
    result = (uint8_t)run_all_tests();
    done();
    return 0;
}
"""

PIC24_RT_TPL = r"""
#include <xc.h>
#include <stdint.h>
#pragma config FWDTEN = OFF
#include "uECC.c"
volatile uint16_t result, expected;
void __attribute__((noinline)) done(void) { for (;;) {} }
""" + TEST_BODY + r"""
int main(void) {
    expected = 1;
    result = (uint16_t)run_all_tests();
    done();
    return 0;
}
"""

PIC33A_RT_TPL = r"""
#include <xc.h>
#include <stdint.h>
#include "uECC.c"
volatile uint32_t result, expected;
void __attribute__((noinline)) done(void) { for (;;) {} }
""" + TEST_BODY + r"""
int main(void) {
    expected = 1;
    result = (uint32_t)run_all_tests();
    done();
    return 0;
}
"""

MIPS_RT_TPL = r"""
#include <stdint.h>
#include "uECC.c"
static void qwrite(const char *s, unsigned n) {
    register long v0 __asm__("$2") = 4004;
    register long a0 __asm__("$4") = 1;
    register long a1 __asm__("$5") = (long)s;
    register long a2 __asm__("$6") = (long)n;
    __asm__ volatile("syscall" : "+r"(v0) : "r"(a0), "r"(a1), "r"(a2) : "$7", "memory");
}
static void qexit(int code) {
    register long v0 __asm__("$2") = 4001;
    register long a0 __asm__("$4") = code;
    __asm__ volatile("syscall" : "+r"(v0) : "r"(a0));
    for (;;);
}
""" + TEST_BODY + r"""
int main(void) {
    int ok = run_all_tests();
    qwrite(ok ? "OK=1\n" : "OK=0\n", 5);
    qexit(ok ? 0 : 1);
    return 0;
}
"""


def run_job(tc, tools, tag, arch, extra, curves, td):
    d = os.path.join(td, tag)
    os.makedirs(d, exist_ok=True)
    cf = cdefs(curves) + extra
    try:
        if arch in ("x64_gcc", "x64_clang", "x64_gxx", "gen_w1", "gen_w2", "gen_w4"):
            c = os.path.join(d, "t.c")
            exe = os.path.join(d, "t")
            with open(c, "w") as f:
                f.write(HOST_TPL)
            if arch == "x64_gcc":
                cmd = [tc.gcc, "-O2", "-std=gnu99", "-I", REPO_ROOT, *cf, c, "-o", exe]
            elif arch == "x64_clang":
                cmd = [tc.clang, "-O2", "-std=gnu99", "-I", REPO_ROOT, *cf, c, "-o", exe]
            elif arch == "x64_gxx":
                cmd = [tc.cxx, "-x", "c++", "-O2", "-I", REPO_ROOT, *cf, c, "-o", exe]
            elif arch == "gen_w1":
                cmd = [tc.host_cc, "-O2", "-std=gnu99", "-DuECC_PLATFORM=0", "-DuECC_WORD_SIZE=1", "-I", REPO_ROOT, *cf, c, "-o", exe]
            elif arch == "gen_w2":
                cmd = [tc.host_cc, "-O2", "-std=gnu99", "-DuECC_PLATFORM=0", "-DuECC_WORD_SIZE=2", "-I", REPO_ROOT, *cf, c, "-o", exe]
            else:
                cmd = [tc.host_cc, "-O2", "-std=gnu99", "-DuECC_PLATFORM=0", "-DuECC_WORD_SIZE=4", "-I", REPO_ROOT, *cf, c, "-o", exe]
            r = subprocess.run(cmd, capture_output=True, text=True)
            if r.returncode != 0:
                return tag, f"BUILD FAIL: {r.stderr[:300]}"
            ro = subprocess.run([exe], capture_output=True, text=True, timeout=60)
            if ro.returncode != 0 or "OK=1" not in ro.stdout:
                return tag, f"RUN FAIL rc={ro.returncode} out={ro.stdout} err={ro.stderr}"
            return tag, None

        if arch == "arm32_qemu":
            c = os.path.join(d, "t.c")
            exe = os.path.join(d, "t")
            with open(c, "w") as f:
                f.write(HOST_TPL)
            cmd = [tc.arm_linux_cc, "-O2", "-static", "-marm", "-march=armv7-a", "-I", REPO_ROOT, *cf, c, "-o", exe]
            r = subprocess.run(cmd, capture_output=True, text=True)
            if r.returncode != 0:
                return tag, f"BUILD FAIL: {r.stderr[:300]}"
            ro = subprocess.run([tc.qemu_arm, exe], capture_output=True, text=True, timeout=120)
            if ro.returncode != 0 or "OK=1" not in ro.stdout:
                return tag, f"RUN FAIL rc={ro.returncode} out={ro.stdout} err={ro.stderr}"
            return tag, None

        if arch in ("arm_m4", "arm_m3", "arm_m0"):
            cpu, mach = {
                "arm_m4": ("cortex-m4", "mps2-an386"),
                "arm_m3": ("cortex-m3", "mps2-an385"),
                "arm_m0": ("cortex-m0plus", "mps2-an385"),
            }[arch]
            c = os.path.join(d, "t.c")
            elf = os.path.join(d, "t.elf")
            with open(c, "w") as f:
                f.write(ARM_RT_TPL)
            r = subprocess.run(
                [tc.arm_gcc, f"-mcpu={cpu}", "-mthumb", "-Os", "-I", REPO_ROOT, *cf,
                 "-nostdlib", "-nostartfiles", "-ffreestanding",
                 "-T", os.path.join(HARNESS_DIR, "mps2.ld"), c, "-o", elf, "-lgcc"],
                capture_output=True, text=True,
            )
            if r.returncode != 0:
                return tag, f"BUILD FAIL: {r.stderr[:300]}"
            ro = subprocess.run(
                [tc.qemu_system_arm, "-M", mach, "-nographic",
                 "-semihosting-config", "enable=on,target=native", "-kernel", elf],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=180,
            )
            if ro.returncode != 0 or "OK=1" not in (ro.stdout + ro.stderr):
                return tag, f"RUN FAIL rc={ro.returncode} out={(ro.stdout + ro.stderr)[:300]}"
            return tag, None

        if arch == "avr":
            env = tc.avr_env()
            c = os.path.join(d, "t.c")
            elf = os.path.join(d, "t.elf")
            bn = os.path.join(d, "t.bin")
            with open(c, "w") as f:
                f.write(AVR_RT_TPL)
            r = subprocess.run(
                [tc.avr_gcc, "-mmcu=atmega2560", "-Os", "-std=gnu99", "-I", REPO_ROOT, *cf, c, "-o", elf],
                env=env, capture_output=True, text=True,
            )
            if r.returncode != 0:
                return tag, f"BUILD FAIL: {r.stderr[:300]}"
            subprocess.check_call([tc.avr_objcopy, "-O", "binary", elf, bn], env=env)
            ro = subprocess.run([tools["avr_full_sim"], bn, "40000000000"], capture_output=True, text=True, timeout=300)
            if ro.returncode != 0 or "OK=1" not in ro.stdout:
                return tag, f"RUN FAIL rc={ro.returncode} out={ro.stdout[:300]} err={ro.stderr[:200]}"
            return tag, None

        if arch in ("msp430_mpy32", "msp430_mpy32_large", "msp430_mpy16", "msp430_sw"):
            c = os.path.join(d, "t.c")
            elf = os.path.join(d, "t.elf")
            with open(c, "w") as f:
                f.write(MSP_RT_TPL)
            if arch == "msp430_mpy32":
                fl = ["-mmcu=msp430f5529", "-mhwmult=f5series"]
                sim = [tools["msp430sim"], "-r", "-X2", "--mpy=32", "--mpy-base=0x4C0", "--mpy-check", elf, "40000000000"]
            elif arch == "msp430_mpy32_large":
                fl = ["-mmcu=msp430f5529", "-mlarge", "-mhwmult=f5series"]
                sim = [tools["msp430sim"], "-r", "-X2", "--mpy=32", "--mpy-base=0x4C0", "--mpy-check", elf, "40000000000"]
            elif arch == "msp430_mpy16":
                fl = ["-mmcu=msp430f2618", "-mhwmult=16bit"]
                sim = [tools["msp430sim"], "-r", "-X1", "--mpy=16", "--mpy-base=0x130", elf, "40000000000"]
            else:
                fl = ["-mmcu=msp430f5529", "-mhwmult=none", "-DuECC_MSP430_HWMULT=0"]
                sim = [tools["msp430sim"], "-r", "-X2", "--mpy=none", elf, "40000000000"]
            r = subprocess.run(
                [tc.msp_gcc, *fl, f"-I{tc.msp_inc}", f"-L{tc.msp_inc}", "-Os", "-std=gnu99",
                 "-I", REPO_ROOT, *cf, c, "-o", elf],
                capture_output=True, text=True,
            )
            if r.returncode != 0:
                return tag, f"BUILD FAIL: {r.stderr[:300]}"
            ro = subprocess.run(sim, capture_output=True, text=True, timeout=300)
            if ro.returncode != 0 or "OK=1" not in ro.stdout:
                return tag, f"RUN FAIL rc={ro.returncode} out={ro.stdout[:300]} err={ro.stderr[:200]}"
            return tag, None

        if arch == "pic18":
            c = os.path.join(d, "t.c")
            elf = os.path.join(d, "t.elf")
            with open(c, "w") as f:
                f.write(PIC18_RT_TPL)
            r = subprocess.run(
                [tc.xc8, "-mcpu=PIC18F57Q84", f"-mdfp={tc.dfp_pic18}", "-O2", "-I", REPO_ROOT, *cf, c, "-o", elf],
                cwd=d, capture_output=True, text=True,
            )
            if r.returncode != 0:
                return tag, f"BUILD FAIL: {(r.stderr + r.stdout)[:350]}"
            ro = subprocess.run(
                [tools["pic18sim"], "-d", "PIC18F57Q84", "-l", "50000000000", "--done", "_done", elf],
                capture_output=True, text=True, timeout=360,
            )
            if ro.returncode != 0 or "result=1 expected=1" not in ro.stdout:
                return tag, f"RUN FAIL rc={ro.returncode} out={ro.stdout[:300]} err={ro.stderr[:200]}"
            return tag, None

        if arch == "pic24":
            c = os.path.join(d, "t.c")
            elf = os.path.join(d, "t.elf")
            with open(c, "w") as f:
                f.write(PIC24_RT_TPL)
            with XC16_LOCK:
                r = subprocess.run(
                    [tc.xc16, "-mcpu=24FJ1024GB610", *tc.pic24_dfp_flags(),
                     f"-Wl,--script={tc.pic24_gld},--heap=0", "-O2", "-std=gnu99",
                     "-I", REPO_ROOT, *cf, c, "-o", elf],
                    capture_output=True, text=True,
                )
            if r.returncode != 0:
                return tag, f"BUILD FAIL: {r.stderr[:300]}"
            ro = subprocess.run(
                [tools["pic24sim"], "-d", "PIC24FJ1024GB610", "--done", "_done", elf],
                capture_output=True, text=True, timeout=300,
            )
            if ro.returncode != 0 or "result=1 expected=1" not in ro.stdout:
                return tag, f"RUN FAIL rc={ro.returncode} out={ro.stdout[:300]} err={ro.stderr[:200]}"
            return tag, None

        if arch == "dspic33a":
            c = os.path.join(d, "t.c")
            elf = os.path.join(d, "t.elf")
            with open(c, "w") as f:
                f.write(PIC33A_RT_TPL)
            with XCDSC_LOCK:
                r = subprocess.run(
                    [tc.xcdsc, "-mcpu=33AK128MC106", f"-mdfp={tc.dfp_33a}",
                     f"-Wl,--script={tc.pic33a_gld},--heap=0", "-O2", "-std=gnu99",
                     "-I", REPO_ROOT, *cf, c, "-o", elf],
                    capture_output=True, text=True,
                )
            if r.returncode != 0:
                return tag, f"BUILD FAIL: {r.stderr[:300]}"
            ro = subprocess.run(
                [tools["pic33asim"], "-d", "dsPIC33AK128MC106", "--done", "_done", elf],
                capture_output=True, text=True, timeout=240,
            )
            if ro.returncode != 0 or "result=1 expected=1" not in ro.stdout:
                return tag, f"RUN FAIL rc={ro.returncode} out={ro.stdout[:300]} err={ro.stderr[:200]}"
            return tag, None

        if arch == "mips":
            c = os.path.join(d, "t.c")
            elf = os.path.join(d, "t.elf")
            with open(c, "w") as f:
                f.write(MIPS_RT_TPL)
            r = subprocess.run(
                [tc.xc32, "-mprocessor=32MX795F512L", f"-mdfp={tc.dfp_m32mx}", "-O2", "-std=gnu99",
                 "-I", REPO_ROOT, *cf, "-nostartfiles",
                 "-T", os.path.join(HARNESS_DIR, "pic32_qemu.ld"),
                 os.path.join(HARNESS_DIR, "pic32_crt0.S"), c, "-o", elf],
                capture_output=True, text=True,
            )
            if r.returncode != 0:
                return tag, f"BUILD FAIL: {r.stderr[:300]}"
            ro = subprocess.run([tc.qemu_mipsel, "-cpu", "4KEc", elf], capture_output=True, text=True, timeout=180)
            if ro.returncode != 0 or "OK=1" not in ro.stdout:
                return tag, f"RUN FAIL rc={ro.returncode} out={ro.stdout[:300]} err={ro.stderr[:200]}"
            return tag, None

        if arch in ("rv32", "rv64"):
            c = os.path.join(d, "t.c")
            elf = os.path.join(d, "t.elf")
            with open(c, "w") as f:
                f.write(HOST_TPL)
            mflags = ["-march=rv32imac", "-mabi=ilp32"] if arch == "rv32" else ["-march=rv64imac", "-mabi=lp64"]
            qemu = tc.qemu_riscv32 if arch == "rv32" else tc.qemu_riscv64
            r = subprocess.run(
                [tc.riscv_gcc, *mflags, "-Os", "-std=gnu99", "-I", REPO_ROOT, *cf, c, "-o", elf],
                capture_output=True, text=True,
            )
            if r.returncode != 0:
                return tag, f"BUILD FAIL: {r.stderr[:300]}"
            ro = subprocess.run([qemu, elf], capture_output=True, text=True, timeout=180)
            if ro.returncode != 0 or "OK=1" not in ro.stdout:
                return tag, f"RUN FAIL rc={ro.returncode} out={ro.stdout[:300]} err={ro.stderr[:200]}"
            return tag, None

        raise ValueError(arch)
    except Exception as e:
        return tag, f"EXCEPTION: {e}"


def detect_host_sanitizers(tc):
    """Return ASan+UBSan compiler flags if supported by tc.host_cc, else ()."""
    if not tc.host_cc:
        return ()
    san_flags = ("-fsanitize=address,undefined", "-fno-sanitize-recover=all")
    with tempfile.TemporaryDirectory(prefix="uecc_san_") as td:
        src = os.path.join(td, "s.c")
        exe = os.path.join(td, "s")
        with open(src, "w") as f:
            f.write("int main(void) { return 0; }\n")
        r = subprocess.run([tc.host_cc, "-O1", "-g", *san_flags, src, "-o", exe],
                           capture_output=True, text=True)
        if r.returncode != 0:
            return ()
        r2 = subprocess.run([exe], capture_output=True, text=True, timeout=30)
        return san_flags if r2.returncode == 0 else ()


STANDALONE_INCLUDE_TESTS = {"test_sign_r_mod_n.c"}


def run_upstream_test(tc, test_file, level, td, extra=(), suffix=""):
    tag = f"upstream_{os.path.splitext(test_file)[0]}_L{level}{suffix}"
    exe = os.path.join(td, tag)
    srcs = [os.path.join(TEST_DIR, test_file)]
    if test_file not in STANDALONE_INCLUDE_TESTS:
        srcs.insert(0, os.path.join(REPO_ROOT, "uECC.c"))
    cmd = [
        tc.host_cc, "-O2", "-std=gnu99", "-I", REPO_ROOT,
        f"-DuECC_OPTIMIZATION_LEVEL={level}", *extra,
        *srcs,
        "-o", exe,
    ]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        return tag, f"BUILD FAIL: {r.stderr[:300]}"
    ro = subprocess.run([exe], capture_output=True, text=True, timeout=120)
    out_l = ro.stdout.lower()
    if ro.returncode != 0 or any(bad in out_l for bad in ("failed", "not identical", "incorrect", "unexpected")):
        return tag, f"RUN FAIL rc={ro.returncode} out={ro.stdout[:300]} err={ro.stderr[:200]}"
    return tag, None


def build_jobs(avail, quick=False):
    avail_set = set(avail)
    jobs = []

    def add(tag, arch, extra, curves=ALL5):
        if arch in avail_set:
            jobs.append((tag, arch, extra, curves))

    if quick:
        for a in avail:
            add(f"rt_{a}_p256_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2"], ("secp256r1",))
            add(f"rt_{a}_p256_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6"], ("secp256r1",))
            add(f"rt_{a}_mc5_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2"], ALL5)
            add(f"rt_{a}_k1_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6"], ("secp256k1",))
            add(f"rt_{a}_p384_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2"], ("secp384r1",))
            add(f"rt_{a}_p384_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1"], ("secp384r1",))
            add(f"rt_{a}_bp256_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2"], ("brainpoolP256r1",))
            add(f"rt_{a}_bp256_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1"], ("brainpoolP256r1",))
            add(f"rt_{a}_bp384_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2"], ("brainpoolP384r1",))
            add(f"rt_{a}_bp384_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1"], ("brainpoolP384r1",))
            add(f"rt_{a}_ct1_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1"], ("secp256r1",))
            add(f"rt_{a}_le1_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1"], ("secp256r1",))
            add(f"rt_{a}_glv_vm2", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SECP256K1_GLV=1", "-DuECC_VERIFY_METHOD=2"], ("secp256k1",))
            add(f"rt_{a}_rec_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SUPPORT_RECOVER_PUBKEY=1", "-DuECC_SUPPORT_NORMALIZE_SIGNATURE=1"], ("secp256r1", "secp256k1"))
            add(f"rt_{a}_x25519_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORTS_x25519=1"], ())
            add(f"rt_{a}_x25519_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SUPPORTS_x25519=1", "-DuECC_CONSTANT_TIME=1"], ())
            add(f"rt_{a}_p256x25519_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORTS_x25519=1"], ("secp256r1",))
            add(f"rt_{a}_ed25519_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORTS_ed25519=1"], ())
            add(f"rt_{a}_ed25519_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SUPPORTS_ed25519=1", "-DuECC_CONSTANT_TIME=1"], ())
            add(f"rt_{a}_ed_x25519_L4", a, ["-DuECC_OPTIMIZATION_LEVEL=4", "-DuECC_SUPPORTS_x25519=1", "-DuECC_SUPPORTS_ed25519=1", "-DuECC_SUPPORT_ED25519_CONTEXT=1"], ())
            add(f"rt_{a}_ecdsa0_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SUPPORTS_ECDSA=0"], ("secp256r1",))
            add(f"rt_{a}_sha_vli_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORTS_SHA256=1", "-DuECC_SUPPORTS_SHA512=1", "-DuECC_SUPPORT_RECOVER_PUBKEY=1", "-DuECC_ENABLE_VLI_API=1"], ("secp256r1",))
        return jobs

    # Part A: Host & generic C runtime matrix
    for a in HOST_TARGETS:
        for L in range(7):
            if L == 0 and a in ("gen_w1", "gen_w2"):
                add(f"rt_{a}_p256_L0", a, ["-DuECC_OPTIMIZATION_LEVEL=0"], ("secp256r1",))
            else:
                add(f"rt_{a}_mc5_L{L}", a, [f"-DuECC_OPTIMIZATION_LEVEL={L}"], ALL5)
        add(f"rt_{a}_le1_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1"], ALL5)
        add(f"rt_{a}_le1_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1", "-DuECC_ENABLE_VLI_API=1"], ALL5)
        add(f"rt_{a}_le1_mont0", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1", "-DuECC_P256_MONTGOMERY=0"], ("secp256r1",))
        add(f"rt_{a}_ct1_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1"], ALL5)
        add(f"rt_{a}_p384_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2"], ("secp384r1",))
        add(f"rt_{a}_p384_ct1_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1", "-DuECC_ENABLE_VLI_API=1"], ("secp384r1",))
        add(f"rt_{a}_p384_le1_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1"], ("secp384r1",))
        add(f"rt_{a}_mc6_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6"], ALL6)
        add(f"rt_{a}_bp256_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2"], ("brainpoolP256r1",))
        add(f"rt_{a}_bp256_ct1_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1", "-DuECC_ENABLE_VLI_API=1"], ("brainpoolP256r1",))
        add(f"rt_{a}_bp256_le1_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1"], ("brainpoolP256r1",))
        add(f"rt_{a}_bp384_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2"], ("brainpoolP384r1",))
        add(f"rt_{a}_bp384_ct1_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1", "-DuECC_ENABLE_VLI_API=1"], ("brainpoolP384r1",))
        add(f"rt_{a}_bp384_le1_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1"], ("brainpoolP384r1",))
        add(f"rt_{a}_mc8_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6"], ALL8)
        add(f"rt_{a}_rec_mc8_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORT_RECOVER_PUBKEY=1", "-DuECC_SUPPORT_NORMALIZE_SIGNATURE=1"], ALL8)
        add(f"rt_{a}_rec_mc8_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SUPPORT_RECOVER_PUBKEY=1", "-DuECC_SUPPORT_NORMALIZE_SIGNATURE=1"], ALL8)
        add(f"rt_{a}_rec_le1_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1", "-DuECC_SUPPORT_RECOVER_PUBKEY=1", "-DuECC_SUPPORT_NORMALIZE_SIGNATURE=1"], ALL8)
        add(f"rt_{a}_rec_comp0_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORT_COMPRESSED_POINT=0", "-DuECC_SUPPORT_RECOVER_PUBKEY=1", "-DuECC_SUPPORT_NORMALIZE_SIGNATURE=1"], ALL5)
        add(f"rt_{a}_x25519_L0", a, ["-DuECC_OPTIMIZATION_LEVEL=0", "-DuECC_SUPPORTS_x25519=1"], ())
        add(f"rt_{a}_x25519_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORTS_x25519=1"], ())
        add(f"rt_{a}_x25519_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SUPPORTS_x25519=1", "-DuECC_CONSTANT_TIME=1"], ())
        add(f"rt_{a}_x25519_le1_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORTS_x25519=1", "-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1"], ())
        add(f"rt_{a}_ed25519_L0", a, ["-DuECC_OPTIMIZATION_LEVEL=0", "-DuECC_SUPPORTS_ed25519=1"], ())
        add(f"rt_{a}_ed25519_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORTS_ed25519=1"], ())
        add(f"rt_{a}_ed25519_L4", a, ["-DuECC_OPTIMIZATION_LEVEL=4", "-DuECC_SUPPORTS_ed25519=1", "-DuECC_SUPPORT_ED25519_CONTEXT=1"], ())
        add(f"rt_{a}_ed25519_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SUPPORTS_ed25519=1", "-DuECC_CONSTANT_TIME=1"], ())
        add(f"rt_{a}_ed_x25519_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SUPPORTS_x25519=1", "-DuECC_SUPPORTS_ed25519=1", "-DuECC_SUPPORT_ED25519_CONTEXT=1"], ())
        add(f"rt_{a}_comp0_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORT_COMPRESSED_POINT=0"], ALL5)
        add(f"rt_{a}_ecdsa0_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SUPPORTS_ECDSA=0"], ALL8)
        add(f"rt_{a}_sha_vli_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORTS_SHA256=1", "-DuECC_SUPPORTS_SHA512=1", "-DuECC_SUPPORT_RECOVER_PUBKEY=1", "-DuECC_ENABLE_VLI_API=1"], ("secp256r1",))
        add(f"rt_{a}_glv_vm1_k1", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SECP256K1_GLV=1", "-DuECC_VERIFY_METHOD=1"], ("secp256k1",))
        add(f"rt_{a}_glv_vm2_mc5", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SECP256K1_GLV=1", "-DuECC_VERIFY_METHOD=2"], ALL5)
        add(f"rt_{a}_glv_le1_k1", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SECP256K1_GLV=1", "-DuECC_VERIFY_METHOD=2", "-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1"], ("secp256k1",))

    # Full pairwise option coverage on host
    pair_host = "x64_gcc" if "x64_gcc" in avail_set else ("x64_clang" if "x64_clang" in avail_set else None)
    if pair_host:
        for m in (0, 1):
            for sq in (0, 1):
                add(f"rt_host_m{m}_sq{sq}", pair_host, ["-DuECC_OPTIMIZATION_LEVEL=2", f"-DuECC_P256_MONTGOMERY={m}", f"-DuECC_SQUARE_FUNC={sq}"], ALL5)
        for g in (0, 1, 2):
            add(f"rt_host_gcd{g}", pair_host, ["-DuECC_OPTIMIZATION_LEVEL=2", f"-DuECC_SAFEGCD={g}"], ALL5)
        for c in (0, 1, 2):
            for mw in (0, 3, 4):
                add(f"rt_host_c{c}_mw{mw}", pair_host, ["-DuECC_OPTIMIZATION_LEVEL=2", f"-DuECC_FIXED_BASE_COMB={c}", f"-DuECC_MULT_WINDOW={mw}"], ALL5)
        for vm in (0, 1, 2, 3):
            for glv in (0, 1):
                add(f"rt_host_vm{vm}_glv{glv}", pair_host, ["-DuECC_OPTIMIZATION_LEVEL=2", f"-DuECC_VERIFY_METHOD={vm}", f"-DuECC_SECP256K1_GLV={glv}"], ALL5)
        add("rt_host_sink", pair_host, [
            "-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1", "-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1",
            "-DuECC_SUPPORT_COMPRESSED_POINT=0", "-DuECC_ENABLE_VLI_API=1", "-DuECC_SECP256K1_GLV=1", "-DuECC_VERIFY_METHOD=2",
        ], ALL5)
        for L in range(7):
            add(f"rt_host_bp_L{L}", pair_host, [f"-DuECC_OPTIMIZATION_LEVEL={L}"], ("brainpoolP256r1", "brainpoolP384r1"))
        add("rt_host_bp_noint128_L6", pair_host, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DSUPPORTS_INT128=0"], ALL8)
        add("rt_host_reconly_L2", pair_host, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORT_RECOVER_PUBKEY=1"], ALL8)
        add("rt_host_normonly_L2", pair_host, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORT_NORMALIZE_SIGNATURE=1"], ALL8)
        for vm in (0, 1, 2, 3):
            for glv in (0, 1):
                add(f"rt_host_rec_vm{vm}_glv{glv}", pair_host, ["-DuECC_OPTIMIZATION_LEVEL=2", f"-DuECC_VERIFY_METHOD={vm}", f"-DuECC_SECP256K1_GLV={glv}", "-DuECC_SUPPORT_RECOVER_PUBKEY=1", "-DuECC_SUPPORT_NORMALIZE_SIGNATURE=1"], ALL8)

    for g in (0, 1, 2):
        add(f"rt_w1_gcd{g}", "gen_w1", ["-DuECC_OPTIMIZATION_LEVEL=2", f"-DuECC_SAFEGCD={g}"], ("secp256r1",))
        add(f"rt_w2_gcd{g}", "gen_w2", ["-DuECC_OPTIMIZATION_LEVEL=2", f"-DuECC_SAFEGCD={g}"], ("secp256r1",))

    # Part B: Embedded / cross-architecture simulators & QEMU
    emb_main = [a for a in EMB_TARGETS if a != "msp430_mpy32_large"]
    for a in emb_main:
        no_gcd1 = a in ("avr", "pic18")
        for L in (1, 2, 3, 4, 5, 6):
            add(f"rt_{a}_p256_L{L}", a, [f"-DuECC_OPTIMIZATION_LEVEL={L}"], ("secp256r1",))
        add(f"rt_{a}_mc5_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2"], ALL5)
        add(f"rt_{a}_mc5_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6"], ALL5)
        add(f"rt_{a}_p384_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2"], ("secp384r1",))
        add(f"rt_{a}_p384_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6"], ("secp384r1",))
        add(f"rt_{a}_p384_ct1_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_CONSTANT_TIME=1"], ("secp384r1",))
        add(f"rt_{a}_p384_le1_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1"], ("secp384r1",))
        add(f"rt_{a}_p256p384_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6"], ("secp256r1", "secp384r1"))
        add(f"rt_{a}_mc6_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2"], ALL6)
        add(f"rt_{a}_bp256_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2"], ("brainpoolP256r1",))
        add(f"rt_{a}_bp256_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6"], ("brainpoolP256r1",))
        add(f"rt_{a}_bp256_ct1_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_CONSTANT_TIME=1"], ("brainpoolP256r1",))
        add(f"rt_{a}_bp256_le1_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1"], ("brainpoolP256r1",))
        add(f"rt_{a}_bp256_vli_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_ENABLE_VLI_API=1"], ("brainpoolP256r1",))
        add(f"rt_{a}_bp384_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2"], ("brainpoolP384r1",))
        add(f"rt_{a}_bp384_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6"], ("brainpoolP384r1",))
        add(f"rt_{a}_bp384_ct1_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_CONSTANT_TIME=1"], ("brainpoolP384r1",))
        add(f"rt_{a}_bp384_le1_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1"], ("brainpoolP384r1",))
        add(f"rt_{a}_p256bp256_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6"], ("secp256r1", "brainpoolP256r1"))
        add(f"rt_{a}_bp256bp384_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2"], ("brainpoolP256r1", "brainpoolP384r1"))
        add(f"rt_{a}_mc8_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2"], ALL8)
        add(f"rt_{a}_rec_mc5_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORT_RECOVER_PUBKEY=1", "-DuECC_SUPPORT_NORMALIZE_SIGNATURE=1"], ALL5)
        add(f"rt_{a}_rec_p256k1_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SUPPORT_RECOVER_PUBKEY=1", "-DuECC_SUPPORT_NORMALIZE_SIGNATURE=1"], ("secp256r1", "secp256k1"))
        add(f"rt_{a}_rec_bp_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORT_RECOVER_PUBKEY=1", "-DuECC_SUPPORT_NORMALIZE_SIGNATURE=1"], ("brainpoolP256r1", "brainpoolP384r1"))
        add(f"rt_{a}_rec_le1_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1", "-DuECC_SUPPORT_RECOVER_PUBKEY=1", "-DuECC_SUPPORT_NORMALIZE_SIGNATURE=1"], ("secp256r1", "secp256k1"))
        add(f"rt_{a}_x25519_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORTS_x25519=1"], ())
        add(f"rt_{a}_x25519_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SUPPORTS_x25519=1", "-DuECC_CONSTANT_TIME=1"], ())
        add(f"rt_{a}_p256x25519_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORTS_x25519=1"], ("secp256r1",))
        add(f"rt_{a}_ed25519_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORTS_ed25519=1"], ())
        add(f"rt_{a}_ed25519_L4", a, ["-DuECC_OPTIMIZATION_LEVEL=4", "-DuECC_SUPPORTS_ed25519=1"], ())
        add(f"rt_{a}_ed25519_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SUPPORTS_ed25519=1", "-DuECC_CONSTANT_TIME=1"], ())
        add(f"rt_{a}_ed_x25519_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SUPPORTS_x25519=1", "-DuECC_SUPPORTS_ed25519=1", "-DuECC_SUPPORT_ED25519_CONTEXT=1"], ())
        add(f"rt_{a}_ct1_L1", a, ["-DuECC_OPTIMIZATION_LEVEL=1", "-DuECC_CONSTANT_TIME=1"], ("secp256r1",))
        add(f"rt_{a}_ct1_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1"], ("secp256r1",))
        add(f"rt_{a}_le1_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1"], ("secp256r1",))
        add(f"rt_{a}_le1_mont0_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1", "-DuECC_P256_MONTGOMERY=0"], ("secp256r1",))
        add(f"rt_{a}_le1_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1"], ALL5)
        add(f"rt_{a}_comp0_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORT_COMPRESSED_POINT=0"], ("secp256r1",))
        add(f"rt_{a}_vli_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_ENABLE_VLI_API=1"], ALL5)
        add(f"rt_{a}_vli_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_ENABLE_VLI_API=1"], ("secp256r1",))
        add(f"rt_{a}_vli_mc5_ct1_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1", "-DuECC_ENABLE_VLI_API=1"], ("secp160r1", "secp256r1") if a.startswith("msp430") else ALL5)
        add(f"rt_{a}_ecdsa0_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SUPPORTS_ECDSA=0"], ("secp256r1",))
        add(f"rt_{a}_sha_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORTS_SHA256=1", "-DuECC_SUPPORTS_SHA512=1", "-DuECC_SUPPORT_RECOVER_PUBKEY=1"], ("secp256r1",))
        add(f"rt_{a}_glv_vm1", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SECP256K1_GLV=1", "-DuECC_VERIFY_METHOD=1"], ("secp256k1",))
        add(f"rt_{a}_glv_vm2_le1", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SECP256K1_GLV=1", "-DuECC_VERIFY_METHOD=2", "-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1"], ("secp256k1",))
        add(f"rt_{a}_mont0_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_P256_MONTGOMERY=0"], ("secp256r1",))
        add(f"rt_{a}_sq1_L1", a, ["-DuECC_OPTIMIZATION_LEVEL=1", "-DuECC_SQUARE_FUNC=1"], ("secp256r1",))
        add(f"rt_{a}_gcd2_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SAFEGCD=2"], ("secp256r1",))
        if not no_gcd1:
            add(f"rt_{a}_gcd1_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SAFEGCD=1"], ("secp256r1",))
        add(f"rt_{a}_c1_mw3_vm2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_FIXED_BASE_COMB=1", "-DuECC_MULT_WINDOW=3", "-DuECC_VERIFY_METHOD=2"], ("secp256r1",))

    # Extra platform-specific checks
    for a in ("arm_m4", "arm32_qemu", "dspic33a", "mips"):
        add(f"rt_{a}_L0", a, ["-DuECC_OPTIMIZATION_LEVEL=0"], ("secp160r1",))
    add("rt_msp_large_L2", "msp430_mpy32_large", ["-DuECC_OPTIMIZATION_LEVEL=2"], ALL5)
    add("rt_msp_large_L6", "msp430_mpy32_large", ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_MSP430_DISABLE_INTERRUPTS=0"], ("secp256r1",))
    add("rt_msp_large_vli_L6", "msp430_mpy32_large", ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1", "-DuECC_ENABLE_VLI_API=1"], ("secp256r1",))
    add("rt_msp_large_vli_mc5_L6", "msp430_mpy32_large", ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_ENABLE_VLI_API=1"], ("secp160r1", "secp256r1"))
    add("rt_m4_noumaal_L6", "arm_m4", ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_ARM_USE_UMAAL=0"], ALL5)
    add("rt_m4_noumaal_bp_L6", "arm_m4", ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_ARM_USE_UMAAL=0"], ("brainpoolP256r1", "brainpoolP384r1"))
    add("rt_msp_large_bp_L2", "msp430_mpy32_large", ["-DuECC_OPTIMIZATION_LEVEL=2"], ("brainpoolP256r1", "brainpoolP384r1"))
    add("rt_p18_loop2_0_L2", "pic18", ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_PIC18_LOOP2=0"], ("secp256r1",))
    add("rt_m4_ptrswap0_L2", "arm_m4", ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_CONSTANT_TIME=1", "-DuECC_PTR_SWAP=0"], ALL5)
    add("rt_m4_ptrswap0_x25519_L4", "arm_m4", ["-DuECC_OPTIMIZATION_LEVEL=4", "-DuECC_CONSTANT_TIME=1", "-DuECC_SUPPORTS_x25519=1", "-DuECC_PTR_SWAP=0"], ())
    if pair_host:
        add("rt_host_ptrswap1_L2", pair_host, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_CONSTANT_TIME=1", "-DuECC_PTR_SWAP=1"], ALL5)
    # H8 regression: non-GNU volatile CT barrier fallback (!uECC_HAVE_GNU_ASM) on host C/C++
    for a in ("x64_gcc", "x64_clang", "x64_gxx"):
        add(f"rt_{a}_nongnu_ct1_L6", a, [
            "-D__IAR_SYSTEMS_ICC__=1", "-DuECC_PLATFORM=0",
            "-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1",
            "-DuECC_SUPPORTS_x25519=1", "-DuECC_SUPPORTS_ed25519=1", "-DuECC_ENABLE_VLI_API=1",
        ], ALL8)
    # H6 regression: MUL-less AVR & MSP430 -mhwmult=none under CT=1
    add("rt_avr_nomul_x25519_L1", "avr", ["-DuECC_TEST_AVR_NOMUL=1", "-DuECC_OPTIMIZATION_LEVEL=1", "-DuECC_CONSTANT_TIME=1", "-DuECC_SUPPORTS_x25519=1"], ())
    add("rt_avr_nomul_ed25519_L1", "avr", ["-DuECC_TEST_AVR_NOMUL=1", "-DuECC_OPTIMIZATION_LEVEL=1", "-DuECC_CONSTANT_TIME=1", "-DuECC_SUPPORTS_ed25519=1"], ())
    add("rt_avr_nomul_k1_L1", "avr", ["-DuECC_TEST_AVR_NOMUL=1", "-DuECC_OPTIMIZATION_LEVEL=1", "-DuECC_CONSTANT_TIME=1", "-DuECC_ASM_MMOD=0", "-DuECC_ENABLE_VLI_API=1"], ("secp256k1",))
    add("rt_msp32_nohmult_x25519_L1", "msp430_mpy32", ["-mhwmult=none", "-DuECC_OPTIMIZATION_LEVEL=1", "-DuECC_CONSTANT_TIME=1", "-DuECC_SUPPORTS_x25519=1"], ())
    add("rt_msp32_nohmult_ed25519_L1", "msp430_mpy32", ["-mhwmult=none", "-DuECC_OPTIMIZATION_LEVEL=1", "-DuECC_CONSTANT_TIME=1", "-DuECC_SUPPORTS_ed25519=1"], ())
    add("rt_msp16_nohmult_x25519_L1", "msp430_mpy16", ["-mhwmult=none", "-DuECC_OPTIMIZATION_LEVEL=1", "-DuECC_CONSTANT_TIME=1", "-DuECC_SUPPORTS_x25519=1"], ())
    add("rt_msp16_nohmult_k1_L1", "msp430_mpy16", ["-mhwmult=none", "-DuECC_OPTIMIZATION_LEVEL=1", "-DuECC_CONSTANT_TIME=1", "-DuECC_ASM_MMOD=0", "-DuECC_ENABLE_VLI_API=1"], ("secp256k1",))
    # H9 regression: MUL-less AVR 384-bit Karatsuba calls uECC_vli_add/sub(..., 24)
    # when uECC_ASM_ADDSUB_UNROLL=1 (L4-L6) and neither secp160r1 nor secp192r1 is enabled.
    add("rt_avr_nomul_p384_L4", "avr", ["-DuECC_TEST_AVR_NOMUL=1", "-DuECC_OPTIMIZATION_LEVEL=4", "-DuECC_SQUARE_FUNC=1", "-DuECC_ENABLE_VLI_API=1"], ("secp384r1",))
    add("rt_avr_nomul_p256p384_L4", "avr", ["-DuECC_TEST_AVR_NOMUL=1", "-DuECC_OPTIMIZATION_LEVEL=4", "-DuECC_SQUARE_FUNC=1"], ("secp256r1", "secp384r1"))
    add("rt_avr_nomul_p224p384_L6", "avr", ["-DuECC_TEST_AVR_NOMUL=1", "-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SQUARE_FUNC=1", "-DuECC_CONSTANT_TIME=1"], ("secp224r1", "secp384r1"))
    # H10 regression: ATmega2560 L6 code linked at >= 0x20000 (>128 KB flash) with uECC_AVR_MISC_DYN=1
    add("rt_avr_highflash_p160p256_vli_L6", "avr", ["-DuECC_TEST_AVR_HIGH_FLASH=1", "-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_ENABLE_VLI_API=1"], ("secp160r1", "secp256r1"))
    add("rt_avr_highflash_p160p256_novli_L6", "avr", ["-DuECC_TEST_AVR_HIGH_FLASH=1", "-DuECC_OPTIMIZATION_LEVEL=6"], ("secp160r1", "secp256r1"))
    add("rt_avr_highflash_p256p384_ct1_L6", "avr", ["-DuECC_TEST_AVR_HIGH_FLASH=1", "-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1", "-DuECC_ENABLE_VLI_API=1"], ("secp256r1", "secp384r1"))
    # H12 regression: inline-ASM early-clobber aliasing on RISC-V (vli_mult_loop left==right,
    # ct_select_comb_point idx==0) and MSP430 SW multiply (uECC_msp430_mul16 squaring diagonals).
    for a in ("rv32", "rv64"):
        add(f"rt_{a}_h12_sq0_L1", a, ["-DuECC_OPTIMIZATION_LEVEL=1", "-DuECC_SQUARE_FUNC=0", "-DuECC_ENABLE_VLI_API=1"], ("secp256r1",))
        add(f"rt_{a}_h12_sq0_L2", a, ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SQUARE_FUNC=0", "-DuECC_ENABLE_VLI_API=1"], ("secp224r1", "secp256r1"))
        add(f"rt_{a}_h12_p224_L6", a, ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1", "-DuECC_ENABLE_VLI_API=1"], ("secp224r1",))
    add("rt_mspsw_h12_sq0_L1", "msp430_sw", ["-DuECC_OPTIMIZATION_LEVEL=1", "-DuECC_SQUARE_FUNC=0", "-DuECC_CONSTANT_TIME=1", "-DuECC_ENABLE_VLI_API=1"], ("secp256r1",))
    add("rt_mspsw_h12_sq1_L2", "msp430_sw", ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SQUARE_FUNC=1", "-DuECC_CONSTANT_TIME=1", "-DuECC_ENABLE_VLI_API=1"], ("secp256r1",))
    # H13 regression: ARMv4T & ARMv5TE non-UMAAL UMULL (looped mult/square, FAST_SQUARE_ASM_5..8,
    # multi-size _S3_TAIL_5..8, X25519 non-UMAAL reduce_tail) & ARMv4T SafeGCD return, plus Cortex-M3 single-curve square.
    add("rt_arm32_h13_v4t_L1", "arm32_qemu", ["-march=armv4t", "-Wa,--fatal-warnings", "-DuECC_OPTIMIZATION_LEVEL=1", "-DuECC_SQUARE_FUNC=1", "-DuECC_ENABLE_VLI_API=1"], ALL5)
    for cname, cs in (("p160", ("secp160r1",)), ("p192", ("secp192r1",)),
                      ("p224", ("secp224r1",)), ("p256", ("secp256r1",))):
        add(f"rt_arm32_h13_v4t_{cname}_L6", "arm32_qemu",
            ["-march=armv4t", "-Wa,--fatal-warnings", "-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SQUARE_FUNC=1", "-DuECC_CONSTANT_TIME=1", "-DuECC_ENABLE_VLI_API=1"], cs)
    add("rt_arm32_h13_v4t_mc5_L6", "arm32_qemu",
        ["-march=armv4t", "-Wa,--fatal-warnings", "-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SQUARE_FUNC=1", "-DuECC_CONSTANT_TIME=1", "-DuECC_ENABLE_VLI_API=1"], ALL5)
    add("rt_arm32_h13_v4t_x25519_fused", "arm32_qemu",
        ["-march=armv4t", "-Wa,--fatal-warnings", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORTS_x25519=1", "-DuECC_X25519_FUSED_MUL=0", "-DuECC_X25519_ARM_FUSED=1", "-DuECC_SQUARE_FUNC=1"], ())
    add("rt_arm32_h13_v5te_all8_L6", "arm32_qemu",
        ["-march=armv5te", "-Wa,--fatal-warnings", "-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SQUARE_FUNC=1", "-DuECC_SUPPORTS_x25519=1", "-DuECC_SUPPORTS_ed25519=1", "-DuECC_ENABLE_VLI_API=1"], ALL8)
    for cname, cs in (("p160", ("secp160r1",)), ("p192", ("secp192r1",)), ("p224", ("secp224r1",))):
        add(f"rt_m3_h13_{cname}_sq1_L6", "arm_m3",
            ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SQUARE_FUNC=1", "-DuECC_CONSTANT_TIME=1", "-DuECC_ENABLE_VLI_API=1"], cs)
    return jobs


def prepare_simulators(tc, avail):
    tools = {}
    avail_set = set(avail)
    needed = []
    if "avr" in avail_set:
        needed.append("avr_full_sim")
    if avail_set & {"msp430_mpy32", "msp430_mpy32_large", "msp430_mpy16", "msp430_sw"}:
        needed.append("msp430sim")
    if "pic18" in avail_set:
        needed.append("pic18sim")
    if "pic24" in avail_set:
        needed.append("pic24sim")
    if "dspic33a" in avail_set:
        needed.append("pic33asim")
    for name in needed:
        tools[name] = tc.ensure_tool(name)
    return tools


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--list", action="store_true", help="List detected/skipped targets and exit")
    ap.add_argument("--arches", help=f"Comma-separated subset of targets ({','.join(ALL_TARGETS)})")
    ap.add_argument("--quick", action="store_true", help="Run a fast smoke subset per available target")
    ap.add_argument("--skip-upstream-tests", action="store_true", help="Skip running upstream test/*.c programs on host")
    ap.add_argument("-j", "--jobs", type=int, default=min(12, max(4, os.cpu_count() or 4)),
                    help="Max parallel test jobs")
    args = ap.parse_args()

    tc = tc_mod.Toolchains()
    req = [a.strip() for a in args.arches.split(",") if a.strip()] if args.arches else None
    avail, skipped = select_targets(ALL_TARGETS, req, lambda a: tc.check_runtime(a, need_timing=False))
    print_target_status(avail, skipped)

    if args.list:
        return
    if not avail:
        raise SystemExit("No runnable targets found.")

    tools = prepare_simulators(tc, avail)
    jobs = build_jobs(avail, quick=args.quick)

    run_upstream = (
        not args.skip_upstream_tests
        and tc.host_cc is not None
        and (req is None or any(a in ("x64_gcc", "x64_clang") for a in avail))
    )
    upstream_levels = (2, 6) if args.quick else (0, 1, 2, 3, 4, 5, 6)
    upstream_jobs = [(tf, L, (), "") for tf in UPSTREAM_C_TESTS for L in upstream_levels] if run_upstream else []
    if run_upstream:
        all8_flags = tuple(cdefs(ALL8))
        rec_all8_flags = tuple(cdefs(ALL8) + ["-DuECC_SUPPORT_RECOVER_PUBKEY=1", "-DuECC_SUPPORT_NORMALIZE_SIGNATURE=1"])
        reconly_all8_flags = tuple(cdefs(ALL8) + ["-DuECC_SUPPORT_RECOVER_PUBKEY=1"])
        normonly_all8_flags = tuple(cdefs(ALL8) + ["-DuECC_SUPPORT_NORMALIZE_SIGNATURE=1"])
        rec_rfc0_flags = tuple(cdefs(ALL8) + ["-DuECC_SUPPORT_RECOVER_PUBKEY=1", "-DuECC_RFC6979_CONFORMANT=0"])
        for L in (2, 6):
            for tf in UPSTREAM_C_TESTS:
                upstream_jobs.append((tf, L, all8_flags, "_all8"))
        for L in (3, 4, 5, 6):
            upstream_jobs.append(("public_key_test_vectors.c", L, all8_flags + ("-DuECC_CONSTANT_TIME=1",), "_ct1_all8"))
            upstream_jobs.append(("test_recovery.c", L, rec_all8_flags, "_rec_all8"))
            upstream_jobs.append(("test_recovery.c", L, reconly_all8_flags, "_reconly_all8"))
            upstream_jobs.append(("test_recovery.c", L, normonly_all8_flags, "_normonly_all8"))
        upstream_jobs.append(("test_recovery.c", 2, rec_rfc0_flags, "_rec_rfc0"))
        x25519_only_flags = tuple(cdefs(()) + ["-DuECC_SUPPORTS_x25519=1"])
        x25519_all8_flags = tuple(cdefs(ALL8) + ["-DuECC_SUPPORTS_x25519=1"])
        for L in (2, 6):
            upstream_jobs.append(("test_x25519.c", L, x25519_only_flags, "_x25519_only"))
            upstream_jobs.append(("test_x25519.c", L, x25519_all8_flags, "_x25519_all8"))
        ed_only_flags = tuple(cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1"])
        ed_full_flags = tuple(cdefs(ALL8) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_SUPPORTS_ed25519=1", "-DuECC_SUPPORT_ED25519_CONTEXT=1"])
        for L in (0, 2, 4, 6):
            upstream_jobs.append(("test_ed25519.c", L, ed_only_flags, "_ed25519_only"))
            upstream_jobs.append(("test_ed25519.c", L, ed_full_flags, "_ed25519_full"))
        upstream_jobs.append(("test_ed25519.c", 6, ed_only_flags + ("-DuECC_SAFEGCD_VT=1",), "_ed25519_vt"))
        rng_req_flags = tuple(cdefs(ALL8) + [
            "-DuECC_SUPPORT_RECOVER_PUBKEY=1", "-DuECC_SUPPORTS_SHA256=1", "-DuECC_SUPPORTS_SHA512=1",
            "-DuECC_ENABLE_VLI_API=1", "-DuECC_SUPPORTS_x25519=1", "-DuECC_SUPPORTS_ed25519=1",
        ])
        for L in (0, 2, 6):
            upstream_jobs.append(("test_rng_requirement.c", L, rng_req_flags, "_rng_ct0"))
        for L in (2, 6):
            upstream_jobs.append(("test_rng_requirement.c", L, rng_req_flags + ("-DuECC_CONSTANT_TIME=1",), "_rng_ct1"))
        upstream_jobs.append(("test_rng_requirement.c", 2, rng_req_flags + ("-DuECC_RFC6979_CONFORMANT=0",), "_rng_ct0_rfc0"))
        upstream_jobs.append(("test_rng_requirement.c", 2, rng_req_flags + ("-DuECC_CONSTANT_TIME=1", "-DuECC_RFC6979_CONFORMANT=0"), "_rng_ct1_rfc0"))
        upstream_jobs.append(("test_rng_requirement.c", 2, rng_req_flags + ("-DuECC_POSIX=0",), "_rng_posix0"))
        upstream_jobs.append(("test_rng_requirement.c", 2, rng_req_flags + ("-DuECC_POSIX_USE_GETRANDOM=0",), "_rng_urandom"))
        hash_flags = tuple(cdefs(ALL8) + ["-DuECC_SUPPORTS_SHA256=1", "-DuECC_SUPPORTS_SHA512=1"])
        hash_rec_flags = tuple(cdefs(ALL8) + ["-DuECC_SUPPORTS_SHA256=1", "-DuECC_SUPPORTS_SHA512=1", "-DuECC_SUPPORT_RECOVER_PUBKEY=1"])
        hash_le_rec_flags = tuple(cdefs(ALL8) + ["-DuECC_SUPPORTS_SHA256=1", "-DuECC_SUPPORTS_SHA512=1", "-DuECC_SUPPORT_RECOVER_PUBKEY=1", "-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1"])
        hash_rfc0_flags = tuple(cdefs(ALL8) + ["-DuECC_SUPPORTS_SHA256=1", "-DuECC_SUPPORTS_SHA512=1", "-DuECC_SUPPORT_RECOVER_PUBKEY=1", "-DuECC_RFC6979_CONFORMANT=0", "-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1"])
        ptadd_flags = tuple(cdefs(ALL8) + ["-DuECC_ENABLE_VLI_API=1"])
        for L in (0, 2, 6):
            upstream_jobs.append(("test_hash.c", L, hash_flags, "_hash_all8"))
            upstream_jobs.append(("test_point_add.c", L, ptadd_flags, "_ptadd_all8"))
            upstream_jobs.append(("test_mmod_fast.c", L, ptadd_flags, "_mmod_all8"))
            upstream_jobs.append(("test_pubkey_validation.c", L, ptadd_flags, "_pkval_all8"))
        upstream_jobs.append(("test_pubkey_validation.c", 2, ptadd_flags + ("-DuECC_CONSTANT_TIME=1",), "_pkval_ct1"))
        upstream_jobs.append(("test_pubkey_validation.c", 2, ptadd_flags + ("-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1",), "_pkval_le"))
        upstream_jobs.append(("test_pubkey_validation.c", 2, tuple(cdefs(ALL8) + ["-DuECC_SUPPORTS_ECDSA=0"]), "_pkval_ecdh_only"))
        upstream_jobs.append((
            "test_mmod_fast.c", 1,
            tuple(cdefs(ALL5) + ["-DuECC_PLATFORM=0", "-DuECC_WORD_SIZE=4", "-DuECC_MMOD_COMPACT=1", "-DuECC_ASM_MMOD=0", "-DuECC_P256_MONTGOMERY=0", "-DuECC_ENABLE_VLI_API=1"]),
            "_mmod_compact_w4",
        ))
        # H6 regression: CT=1 C multiply paths (!SUPPORTS_INT128 and ASM_MMOD=0 across word sizes)
        for L in (1, 2):
            upstream_jobs.append(("test_x25519.c", L, x25519_only_flags + ("-DSUPPORTS_INT128=0", "-DuECC_CONSTANT_TIME=1"), "_x25519_noint128_ct1"))
            upstream_jobs.append(("test_ed25519.c", L, ed_only_flags + ("-DSUPPORTS_INT128=0", "-DuECC_CONSTANT_TIME=1"), "_ed25519_noint128_ct1"))
        for ws in (1, 4):
            upstream_jobs.append((
                "test_mmod_fast.c", 1,
                tuple(cdefs(ALL8) + ["-DuECC_PLATFORM=0", f"-DuECC_WORD_SIZE={ws}", "-DuECC_ASM_MMOD=0", "-DuECC_CONSTANT_TIME=1", "-DuECC_ENABLE_VLI_API=1"]),
                f"_mmod_ct1_w{ws}",
            ))
        upstream_jobs.append((
            "test_mmod_fast.c", 1,
            tuple(cdefs(ALL8) + ["-DuECC_PLATFORM=0", "-DuECC_WORD_SIZE=8", "-DSUPPORTS_INT128=0", "-DuECC_ASM_MMOD=0", "-DuECC_CONSTANT_TIME=1", "-DuECC_ENABLE_VLI_API=1"]),
            "_mmod_ct1_w8_noint128",
        ))
        upstream_jobs.append(("test_hash.c", 2, hash_rec_flags, "_hash_rec_all8"))
        upstream_jobs.append(("test_hash.c", 2, hash_le_rec_flags, "_hash_le_rec_all8"))
        upstream_jobs.append(("test_hash.c", 2, hash_rfc0_flags, "_hash_rfc0_le_all8"))
        for sc in (0, 1, 2, 3):
            upstream_jobs.append(("test_hash.c", 2, hash_rec_flags + (f"-DuECC_SHA_COMPACT={sc}",), f"_hash_sc{sc}"))
        # Exact-size buffer regression tests (with ASan+UBSan when supported by host_cc),
        # targeting non-word-aligned curves (secp160r1, secp224r1) in NATIVE_LITTLE_ENDIAN mode.
        san_flags = detect_host_sanitizers(tc)
        exact_base = tuple(cdefs(ALL8) + [
            "-DuECC_SUPPORT_RECOVER_PUBKEY=1", "-DuECC_SUPPORT_NORMALIZE_SIGNATURE=1",
            "-DuECC_SUPPORTS_SHA256=1", "-DuECC_SUPPORTS_SHA512=1",
        ]) + san_flags
        for L in (2, 6):
            upstream_jobs.append(("test_exact_buffers.c", L, exact_base, "_all8_be"))
            upstream_jobs.append(("test_exact_buffers.c", L, exact_base + ("-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1",), "_all8_le"))
            for ws in (1, 2, 4):
                upstream_jobs.append((
                    "test_exact_buffers.c", L,
                    exact_base + ("-DuECC_PLATFORM=0", f"-DuECC_WORD_SIZE={ws}", "-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1"),
                    f"_w{ws}_le",
                ))
        upstream_jobs.append((
            "test_exact_buffers.c", 2,
            exact_base + ("-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1", "-DuECC_RFC6979_CONFORMANT=0"),
            "_rfc0_le",
        ))
        for curve in ("secp160r1", "secp224r1"):
            sc_flags = tuple(cdefs((curve,)) + ["-DuECC_CONSTANT_TIME=1", "-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1"]) + san_flags
            upstream_jobs.append(("test_exact_buffers.c", 6, sc_flags, f"_{curve}_ct1_le"))
        upstream_jobs.append((
            "test_exact_buffers.c", 6,
            tuple(cdefs(("secp160r1",)) + ["-DuECC_PLATFORM=0", "-DuECC_WORD_SIZE=4", "-DuECC_CONSTANT_TIME=1", "-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1"]) + san_flags,
            "_secp160r1_w4_ct1_le",
        ))
        # H11 regression: public uECC_VLI_API bounds, non-curve sizes, UB & ASan+UBSan checks
        vli_all8 = tuple(cdefs(ALL8) + ["-DuECC_ENABLE_VLI_API=1"]) + san_flags
        for L in (0, 2, 6):
            upstream_jobs.append(("test_vli_api.c", L, vli_all8, "_vli_all8"))
        for ct in (0, 1):
            for g in (0, 1, 2):
                if ct == 1 and g == 0:
                    continue
                upstream_jobs.append((
                    "test_vli_api.c", 6,
                    vli_all8 + (f"-DuECC_CONSTANT_TIME={ct}", f"-DuECC_SAFEGCD={g}"),
                    f"_vli_ct{ct}_g{g}",
                ))
        for ws in (1, 2, 4, 8):
            for g in (0, 1, 2):
                upstream_jobs.append((
                    "test_vli_api.c", 2,
                    vli_all8 + ("-DuECC_PLATFORM=0", f"-DuECC_WORD_SIZE={ws}", f"-DuECC_SAFEGCD={g}"),
                    f"_vli_w{ws}_g{g}",
                ))
        for curve in ("secp160r1", "secp256r1", "secp384r1"):
            upstream_jobs.append((
                "test_vli_api.c", 6,
                tuple(cdefs((curve,)) + ["-DuECC_ENABLE_VLI_API=1", "-DuECC_CONSTANT_TIME=1"]) + san_flags,
                f"_vli_{curve}_ct1",
            ))
        vli_c25519 = tuple(cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_SUPPORTS_ed25519=1", "-DuECC_ENABLE_VLI_API=1"]) + san_flags
        for L in (0, 2, 6):
            upstream_jobs.append(("test_vli_api.c", L, vli_c25519, "_vli_c25519_only"))
        upstream_jobs.append((
            "test_vli_api.c", 2,
            vli_c25519 + ("-DuECC_PLATFORM=0", "-DuECC_WORD_SIZE=1", "-DuECC_CONSTANT_TIME=1"),
            "_vli_c25519_w1_ct1",
        ))
        # M3 regression: ECDSA r = x_R mod n reduction and post-reduction r == 0 rejection
        # across all 8 Weierstrass curves under RECOVER_PUBKEY=0 (default) and =1, BE/LE, CT=0/1,
        # windowed/Co-Z mult, verify_finish / verify_check_jacobian, and uECC_LE_DIRECT word sizes.
        rmod_base = tuple(cdefs(ALL8) + [
            "-DuECC_SUPPORTS_SHA256=1", "-DuECC_FIXED_BASE_COMB=0",
        ]) + san_flags
        upstream_jobs.append(("test_sign_r_mod_n.c", 0, rmod_base + ("-DuECC_VERIFY_METHOD=0",), "_rec0_be"))
        upstream_jobs.append(("test_sign_r_mod_n.c", 2, rmod_base + ("-DuECC_VERIFY_METHOD=1",), "_rec0_be"))
        upstream_jobs.append(("test_sign_r_mod_n.c", 2, rmod_base + ("-DuECC_VERIFY_METHOD=1", "-DuECC_SUPPORT_RECOVER_PUBKEY=1"), "_rec1_be"))
        upstream_jobs.append(("test_sign_r_mod_n.c", 6, rmod_base + ("-DuECC_VERIFY_METHOD=2", "-DuECC_SECP256K1_GLV=1"), "_rec0_mw4_vm2"))
        upstream_jobs.append(("test_sign_r_mod_n.c", 6, rmod_base + ("-DuECC_VERIFY_METHOD=1", "-DuECC_CONSTANT_TIME=1", "-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1"), "_rec0_ct1_le"))
        upstream_jobs.append(("test_sign_r_mod_n.c", 2, rmod_base + ("-DuECC_VERIFY_METHOD=0", "-DuECC_RFC6979_CONFORMANT=0"), "_rec0_rfc0"))
        for ws in (1, 2, 4):
            upstream_jobs.append((
                "test_sign_r_mod_n.c", 2,
                rmod_base + ("-DuECC_PLATFORM=0", f"-DuECC_WORD_SIZE={ws}", "-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1", "-DuECC_CONSTANT_TIME=1", "-DuECC_VERIFY_METHOD=0"),
                f"_rec0_w{ws}_le_ct1",
            ))
        for L in (2, 6):
            for tf in ("public_key_test_vectors.c", "test_ecdh.c", "ecdsa_test_vectors.c"):
                upstream_jobs.append((tf, L, all8_flags + ("-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1",), "_all8_le"))

    total = len(jobs) + len(upstream_jobs)
    print(f"Running {len(jobs)} cross-arch runtime tests"
          + (f" + {len(upstream_jobs)} upstream host C tests" if upstream_jobs else "")
          + f" across {len(avail)} targets...")

    fails = []
    done = 0
    with tempfile.TemporaryDirectory(prefix="uecc_rt_") as td:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as ex:
            futs = [ex.submit(run_job, tc, tools, tag, a, extra, cs, td) for tag, a, extra, cs in jobs]
            futs.extend(ex.submit(run_upstream_test, tc, tf, L, td, ex_f, suf) for tf, L, ex_f, suf in upstream_jobs)
            for f in concurrent.futures.as_completed(futs):
                tag, err = f.result()
                done += 1
                if err:
                    fails.append((tag, err))
                    print(f"FAIL {tag}: {err}")
                elif done % 40 == 0 or done == total:
                    print(f"  progress: {done}/{total} ok ({len(fails)} fails)")

    print(f"\nRUNTIME SUMMARY: {total - len(fails)}/{total} passed, {len(fails)} failed.")
    if fails:
        sys.exit(1)


if __name__ == "__main__":
    main()
