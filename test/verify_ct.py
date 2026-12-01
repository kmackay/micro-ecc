#!/usr/bin/env python3
"""Verify 0-cycle / 0-instruction secret-dependent timing spread for uECC_CONSTANT_TIME=1.

Auto-detects installed cross-compilers, DFPs, and QEMU binaries, builds any needed
bundled simulators on demand, and measures timing across 4 contrasting secret keys/nonces
on ECDH, KeyGen (compute_public_key), and ECDSA Sign across all available embedded targets.
"""
import argparse
import concurrent.futures
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import toolchains as tc_mod
from toolchains import (
    HARNESS_DIR, REPO_ROOT, XC16_LOCK, XCDSC_LOCK,
    cdefs, print_target_status, select_targets,
)

ALL_TARGETS = [
    "arm_m4", "arm_m3", "arm_m0", "avr",
    "msp430_mpy32", "msp430_sw",
    "pic18", "pic24", "dspic33a", "mips", "rv32", "rv64",
]

CURVE_CONFIGS = {
    "secp256r1": (
        ["-DuECC_CONSTANT_TIME=1"] + cdefs(("secp256r1",)),
        r"""
#define CT_CURVE() uECC_secp256r1()
static const uint8_t PRIVS[4][32] = {
    {0xc9,0xaf,0xa9,0xd8,0x45,0xba,0x75,0x16,0x6b,0x5c,0x21,0x57,0x67,0xb1,0xd6,0x93,0x4e,0x50,0xc3,0xdb,0x36,0xe8,0x9b,0x12,0x7b,0x8a,0x62,0x2b,0x12,0x0f,0x67,0x21},
    {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x7f,0xff},
    {0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55},
    {0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01},
};
static const uint8_t PUB2[64]  = {0x1c,0xcb,0xe9,0x1c,0x07,0x5f,0xc7,0xf4,0xf0,0x33,0xbf,0xa2,0x48,0xdb,0x8f,0xcc,0xd3,0x56,0x5d,0xe9,0x4b,0xbf,0xb1,0x2f,0x3c,0x59,0xff,0x46,0xc2,0x71,0xbf,0x83,0xce,0x40,0x14,0xc6,0x88,0x11,0xf9,0xa2,0x1a,0x1f,0xdb,0x2c,0x0e,0x61,0x13,0xe0,0x6d,0xb7,0xca,0x93,0xb7,0x40,0x4e,0x78,0xdc,0x7c,0xcd,0x5c,0xa8,0x9a,0x4c,0xa9};
static const uint8_t HASH[32]  = {0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5};
static uint8_t priv[32], pub2[64], hash[32], out[64];
static unsigned rng_idx;
static int fixed_k_rng(uint8_t *d, unsigned s) {
    unsigned i;
    for (i = 0; i < s; i++) d[i] = PRIVS[rng_idx][i % 32u];
    return 1;
}
static void load_static(void) {
    unsigned i;
    for (i = 0; i < 64; i++) pub2[i] = PUB2[i];
    for (i = 0; i < 32; i++) hash[i] = HASH[i];
}
static void load_priv(unsigned k) {
    unsigned i;
    for (i = 0; i < 32; i++) priv[i] = PRIVS[k][i];
}
""",
    ),
    "secp256k1": (
        ["-DuECC_CONSTANT_TIME=1"] + cdefs(("secp256k1",)),
        r"""
#define CT_CURVE() uECC_secp256k1()
static const uint8_t PRIVS[4][32] = {
    {0xc9,0xaf,0xa9,0xd8,0x45,0xba,0x75,0x16,0x6b,0x5c,0x21,0x57,0x67,0xb1,0xd6,0x93,0x4e,0x50,0xc3,0xdb,0x36,0xe8,0x9b,0x12,0x7b,0x8a,0x62,0x2b,0x12,0x0f,0x67,0x21},
    {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x7f,0xff},
    {0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55},
#if uECC_FIXED_BASE_COMB && (uECC_COMB_TEETH == 5)
    /* Comb t5 P == Q collision scalar */
    {0xff,0xff,0xff,0xff,0xff,0xfd,0xff,0xff,0xff,0xff,0xff,0xff,0xdf,0xff,0xff,0xfe,0xba,0xae,0xde,0xe6,0xaf,0x48,0xa0,0x3b,0xbf,0xf2,0x5e,0x8c,0xd0,0x36,0x41,0x43},
#else
    /* Comb t4 P == Q collision scalar */
    {0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfd,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfc,0xba,0xae,0xdc,0xe6,0xaf,0x48,0xa0,0x39,0xbf,0xd2,0x5e,0x8c,0xd0,0x36,0x41,0x43},
#endif
};
static const uint8_t PUB2[64]  = {0xf0,0x28,0x89,0x2b,0xad,0x7e,0xd5,0x7d,0x2f,0xb5,0x7b,0xf3,0x30,0x81,0xd5,0xcf,0xcf,0x6f,0x9e,0xd3,0xd3,0xd7,0xf1,0x59,0xc2,0xe2,0xff,0xf5,0x79,0xdc,0x34,0x1a,0x07,0xcf,0x33,0xda,0x18,0xbd,0x73,0x4c,0x60,0x0b,0x96,0xa7,0x2b,0xbc,0x47,0x49,0xd5,0x14,0x1c,0x90,0xec,0x8a,0xc3,0x28,0xae,0x52,0xdd,0xfe,0x2e,0x50,0x5b,0xdb};
static const uint8_t HASH[32]  = {0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5};
static uint8_t priv[32], pub2[64], hash[32], out[64];
static unsigned rng_idx;
static int fixed_k_rng(uint8_t *d, unsigned s) {
    unsigned i;
    for (i = 0; i < s; i++) d[i] = PRIVS[rng_idx][i % 32u];
    return 1;
}
static void load_static(void) {
    unsigned i;
    for (i = 0; i < 64; i++) pub2[i] = PUB2[i];
    for (i = 0; i < 32; i++) hash[i] = HASH[i];
}
static void load_priv(unsigned k) {
    unsigned i;
    for (i = 0; i < 32; i++) priv[i] = PRIVS[k][i];
}
""",
    ),
    "secp384r1": (
        ["-DuECC_CONSTANT_TIME=1"] + cdefs(("secp384r1",)),
        r"""
#define CT_CURVE() uECC_secp384r1()
static const uint8_t PRIVS[4][48] = {
    {0x6b,0x9d,0x3d,0xad,0x2e,0x1b,0x8c,0x1c,0x05,0xb1,0x98,0x75,0xb6,0x65,0x9f,0x4d,0xe2,0x3c,0x3b,0x66,0x7b,0xf2,0x97,0xba,0x9a,0xa4,0x77,0x40,0x78,0x71,0x37,0xd8,0x96,0xd5,0x72,0x4e,0x4c,0x70,0xa8,0x25,0xf8,0x72,0xc9,0xea,0x60,0xd2,0xed,0xf5},
    {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x7f,0xff},
    {0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55},
#if uECC_FIXED_BASE_COMB && (uECC_COMB_TEETH == 5) && (uECC_COMB_TABLES == 4)
    /* Comb t5T4 P == Q collision scalar */
    {0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfd,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfd,0xff,0xff,0xff,0xff,0xff,0xff,0xc7,0x63,0x4d,0x83,0xf4,0x37,0x2d,0xdf,0x58,0x1a,0x0d,0xb2,0x48,0xb2,0xa7,0x7a,0xec,0xec,0x19,0x6a,0xcc,0xc5,0x29,0x71},
#elif uECC_FIXED_BASE_COMB && (uECC_COMB_TEETH == 5)
    /* Comb t5T2 P == Q collision scalar */
    {0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfd,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xf7,0xff,0xff,0xff,0xff,0xff,0xc7,0x63,0x4d,0x81,0xd4,0x37,0x2d,0xdf,0x58,0x1a,0x0d,0xb2,0x48,0xb0,0x27,0x7a,0xec,0xec,0x19,0x6a,0xcc,0xc5,0x29,0x71},
#else
    /* Comb t4 P == Q collision scalar */
    {0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfd,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfd,0xc7,0x63,0x4d,0x81,0xf4,0x37,0x2d,0xdf,0x58,0x1a,0x0d,0xb0,0x48,0xb0,0xa7,0x7a,0xec,0xec,0x19,0x6a,0xcc,0xc5,0x29,0x71},
#endif
};
static const uint8_t PUB2[96]  = {0xcf,0xb6,0xbd,0x53,0xde,0x2c,0x21,0x87,0x16,0x67,0x31,0x79,0xe3,0xab,0x55,0x96,0x01,0x63,0x87,0x3e,0x2a,0x40,0xbf,0xdc,0x2a,0x90,0x73,0x87,0xc7,0x79,0xb5,0xee,0xdd,0xab,0x36,0xb8,0xb8,0x68,0x1e,0x90,0x25,0xf7,0x54,0xc9,0x56,0x71,0xc0,0xb8,0x1b,0xc8,0x59,0x57,0x0e,0xe8,0x9c,0x4a,0x6e,0xfa,0x71,0x0e,0x71,0x31,0x7b,0xac,0x8d,0xe7,0xa2,0x16,0xdd,0x9d,0x23,0xc7,0x3b,0xe7,0xc2,0xd2,0xa6,0x4a,0xda,0x22,0x6c,0xad,0xaa,0x09,0x11,0x43,0x4c,0x33,0xac,0x36,0x9b,0x01,0x2a,0x22,0x3f,0x65};
static const uint8_t HASH[48]  = {0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5};
static uint8_t priv[48], pub2[96], hash[48], out[96];
static unsigned rng_idx;
static int fixed_k_rng(uint8_t *d, unsigned s) {
    unsigned i;
    for (i = 0; i < s; i++) d[i] = PRIVS[rng_idx][i % 48u];
    return 1;
}
static void load_static(void) {
    unsigned i;
    for (i = 0; i < 96; i++) pub2[i] = PUB2[i];
    for (i = 0; i < 48; i++) hash[i] = HASH[i];
}
static void load_priv(unsigned k) {
    unsigned i;
    for (i = 0; i < 48; i++) priv[i] = PRIVS[k][i];
}
""",
    ),
    "brainpoolP256r1": (
        ["-DuECC_CONSTANT_TIME=1"] + cdefs(("brainpoolP256r1",)),
        r"""
#define CT_CURVE() uECC_brainpoolP256r1()
static const uint8_t PRIVS[4][32] = {
    {0x81,0xdb,0x1e,0xe1,0x00,0x15,0x0f,0xf2,0xea,0x33,0x8d,0x70,0x82,0x71,0xbe,0x38,0x30,0x0c,0xb5,0x42,0x41,0xd7,0x99,0x50,0xf7,0x7b,0x06,0x30,0x39,0x80,0x4f,0x1d},
    {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x7f,0x7f},
    {0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a},
#if uECC_FIXED_BASE_COMB && (uECC_COMB_TEETH == 5)
    /* Comb t5 P == Q collision scalar */
    {0xa9,0xfb,0x57,0xdb,0xa1,0xec,0xa9,0xbc,0x3e,0x66,0x0a,0x90,0xbd,0x83,0x8d,0x71,0x8c,0x39,0x78,0xa3,0xb5,0x61,0xa6,0xf7,0x90,0x3e,0x0e,0x82,0x97,0x48,0x56,0xa5},
#else
    {0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01},
#endif
};
static const uint8_t PUB2[64]  = {0x8d,0x2d,0x68,0x8c,0x6c,0xf9,0x3e,0x11,0x60,0xad,0x04,0xcc,0x44,0x29,0x11,0x7d,0xc2,0xc4,0x18,0x25,0xe1,0xe9,0xfc,0xa0,0xad,0xdd,0x34,0xe6,0xf1,0xb3,0x9f,0x7b,0x99,0x0c,0x57,0x52,0x08,0x12,0xbe,0x51,0x26,0x41,0xe4,0x70,0x34,0x83,0x21,0x06,0xbc,0x7d,0x3e,0x8d,0xd0,0xe4,0xc7,0xf1,0x13,0x6d,0x70,0x06,0x54,0x7c,0xec,0x6a};
static const uint8_t HASH[32]  = {0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5};
static uint8_t priv[32], pub2[64], hash[32], out[64];
static unsigned rng_idx;
static int fixed_k_rng(uint8_t *d, unsigned s) {
    unsigned i;
    for (i = 0; i < s; i++) d[i] = PRIVS[rng_idx][i % 32u];
    return 1;
}
static void load_static(void) {
    unsigned i;
    for (i = 0; i < 64; i++) pub2[i] = PUB2[i];
    for (i = 0; i < 32; i++) hash[i] = HASH[i];
}
static void load_priv(unsigned k) {
    unsigned i;
    for (i = 0; i < 32; i++) priv[i] = PRIVS[k][i];
}
""",
    ),
    "ed25519": (
        ["-DuECC_CONSTANT_TIME=1", "-DuECC_SUPPORTS_ed25519=1"] + cdefs(()),
        r"""
#define CT_CURVE() ((uECC_Curve)0)
#define uECC_shared_secret(pub, pr, o, c) (uECC_ed25519_sign_with_public_key((pr), (pub), hash, 32, (o)), 1)
#define uECC_compute_public_key(pr, o, c) (uECC_ed25519_public_key((pr), (o)), 1)
#define uECC_sign(pr, h, hs, o, c) (uECC_ed25519_sign((pr), (h), (hs), (o)), 1)
static const uint8_t PRIVS[4][32] = {
    {0x9d,0x61,0xb1,0x9d,0xef,0xfd,0x5a,0x60,0xba,0x84,0x4a,0xf4,0x92,0xec,0x2c,0xc4,0x44,0x49,0xc5,0x69,0x7b,0x32,0x69,0x19,0x70,0x3b,0xac,0x03,0x1c,0xae,0x7f,0x60},
    {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00},
    {0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55},
    {0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff},
};
static uint8_t priv[32], pub2[32], hash[32], out[64];
static unsigned rng_idx;
static int fixed_k_rng(uint8_t *d, unsigned s) {
    unsigned i;
    for (i = 0; i < s; i++) d[i] = PRIVS[rng_idx][i % 32u];
    return 1;
}
static void load_static(void) {
    unsigned i;
    for (i = 0; i < 32; i++) hash[i] = (uint8_t)(0xa5u ^ i);
}
static void load_priv(unsigned k) {
    unsigned i;
    for (i = 0; i < 32; i++) priv[i] = PRIVS[k][i];
    uECC_ed25519_public_key(priv, pub2);
}
""",
    ),
    "x25519": (
        ["-DuECC_CONSTANT_TIME=1", "-DuECC_SUPPORTS_x25519=1"] + cdefs(()),
        r"""
#define CT_CURVE() ((uECC_Curve)0)
#define uECC_shared_secret(pub, pr, o, c) uECC_x25519_shared_secret((pub), (pr), (o))
#define uECC_compute_public_key(pr, o, c) (uECC_x25519_public_key((pr), (o)), 1)
#define uECC_sign(pr, h, hs, o, c) uECC_x25519_make_key((o), (pr))
static const uint8_t PRIVS[4][32] = {
    {0x77,0x07,0x6d,0x0a,0x73,0x18,0xa5,0x7d,0x3c,0x16,0xc1,0x72,0x51,0xb2,0x66,0x45,0xdf,0x4c,0x2f,0x87,0xeb,0xc0,0x99,0x2a,0xb1,0x77,0xfb,0xa5,0x1d,0xb9,0x2c,0x2a},
    {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00},
    {0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55},
    {0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff},
};
static const uint8_t PUB2[32] = {0xde,0x9e,0xdb,0x7d,0x7b,0x7d,0xc1,0xb4,0xd3,0x5b,0x61,0xc2,0xec,0xe4,0x35,0x37,0x3f,0x83,0x43,0xc8,0x5b,0x78,0x67,0x4d,0xad,0xfc,0x7e,0x14,0x6f,0x88,0x2b,0x4f};
static uint8_t priv[32], pub2[32], hash[32], out[32];
static unsigned rng_idx;
static int fixed_k_rng(uint8_t *d, unsigned s) {
    unsigned i;
    for (i = 0; i < s; i++) d[i] = PRIVS[rng_idx][i % 32u];
    return 1;
}
static void load_static(void) {
    unsigned i;
    for (i = 0; i < 32; i++) { pub2[i] = PUB2[i]; hash[i] = 0xa5; }
}
static void load_priv(unsigned k) {
    unsigned i;
    for (i = 0; i < 32; i++) priv[i] = PRIVS[k][i];
}
""",
    ),
    "brainpoolP384r1": (
        ["-DuECC_CONSTANT_TIME=1"] + cdefs(("brainpoolP384r1",)),
        r"""
#define CT_CURVE() uECC_brainpoolP384r1()
static const uint8_t PRIVS[4][48] = {
    {0x1e,0x20,0xf5,0xe0,0x48,0xa5,0x88,0x6f,0x1f,0x15,0x7c,0x74,0xe9,0x1b,0xde,0x2b,0x98,0xc8,0xb5,0x2d,0x58,0xe5,0x00,0x3d,0x57,0x05,0x3f,0xc4,0xb0,0xbd,0x65,0xd6,0xf1,0x5e,0xb5,0xd1,0xee,0x16,0x10,0xdf,0x87,0x07,0x95,0x14,0x36,0x27,0xd0,0x42},
    {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x7f,0x7f},
    {0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a,0x2a},
#if uECC_FIXED_BASE_COMB && (uECC_COMB_TEETH == 5) && (uECC_COMB_TABLES == 2)
    /* Comb t5T2 P == Q collision scalar */
    {0x8c,0xb9,0x1e,0x82,0xa3,0x38,0x6d,0x28,0x0d,0x5d,0x6f,0x7e,0x50,0xe6,0x41,0xdf,0x15,0x2f,0x79,0x09,0xed,0x54,0x56,0xb3,0x1f,0x16,0x6e,0x6c,0x8c,0x04,0x25,0xa7,0xcf,0x3a,0xb6,0xaf,0x6b,0x7f,0x43,0x10,0x3b,0x88,0x32,0x02,0xe9,0x04,0x65,0x67},
#else
    /* Comb t4 P == Q collision scalar */
    {0x8c,0xb9,0x1e,0x82,0xa3,0x38,0x6d,0x28,0x0f,0x5d,0x6f,0x7c,0x50,0xe6,0x41,0xdf,0x15,0x2f,0x71,0x09,0xed,0x54,0x56,0xb1,0x1f,0x16,0x6e,0x6c,0xac,0x04,0x25,0xa7,0xcf,0x3a,0xb6,0xad,0x6b,0x7f,0xc3,0x10,0x3b,0x88,0x32,0x02,0xe9,0x04,0x65,0x67},
#endif
};
static const uint8_t PUB2[96]  = {0x4d,0x44,0x32,0x6f,0x26,0x9a,0x59,0x7a,0x5b,0x58,0xbb,0xa5,0x65,0xda,0x55,0x56,0xed,0x7f,0xd9,0xa8,0xa9,0xeb,0x76,0xc2,0x5f,0x46,0xdb,0x69,0xd1,0x9d,0xc8,0xce,0x6a,0xd1,0x8e,0x40,0x4b,0x15,0x73,0x8b,0x20,0x86,0xdf,0x37,0xe7,0x1d,0x1e,0xb4,0x62,0xd6,0x92,0x13,0x6d,0xe5,0x6c,0xbe,0x93,0xbf,0x5f,0xa3,0x18,0x8e,0xf5,0x8b,0xc8,0xa3,0xa0,0xec,0x6c,0x1e,0x15,0x1a,0x21,0x03,0x8a,0x42,0xe9,0x18,0x53,0x29,0xb5,0xb2,0x75,0x90,0x3d,0x19,0x2f,0x8d,0x4e,0x1f,0x32,0xfe,0x9c,0xc7,0x8c,0x48};
static const uint8_t HASH[48]  = {0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5};
static uint8_t priv[48], pub2[96], hash[48], out[96];
static unsigned rng_idx;
static int fixed_k_rng(uint8_t *d, unsigned s) {
    unsigned i;
    for (i = 0; i < s; i++) d[i] = PRIVS[rng_idx][i % 48u];
    return 1;
}
static void load_static(void) {
    unsigned i;
    for (i = 0; i < 96; i++) pub2[i] = PUB2[i];
    for (i = 0; i < 48; i++) hash[i] = HASH[i];
}
static void load_priv(unsigned k) {
    unsigned i;
    for (i = 0; i < 48; i++) priv[i] = PRIVS[k][i];
}
""",
    ),
}

COMMON_FLAGS, KEYS_BODY = CURVE_CONFIGS["secp256r1"]


def check_ct(tc, arch):
    ok, reason = tc.check_runtime(arch, need_timing=False)
    if not ok:
        return False, reason
    if arch == "mips":
        if not (tc.xc32_nm and os.path.isfile(tc.xc32_nm)):
            return False, "xc32-nm not found"
        if not tc.host_cc:
            return False, "host C compiler not found (needed to build qcount)"
    if arch in ("rv32", "rv64"):
        if not (tc.riscv_nm and os.path.isfile(tc.riscv_nm)):
            return False, "riscv*-nm not found"
        if not tc.host_cc:
            return False, "host C compiler not found (needed to build qcount)"
    return True, ""


def parse_eks(out):
    assert "PASS=1" in out, f"Failed: {out}"
    es = [int(x) for x in re.findall(r"\bE=(\d+)", out)]
    ks = [int(x) for x in re.findall(r"\bK=(\d+)", out)]
    ss = [int(x) for x in re.findall(r"\bS=(\d+)", out)]
    assert len(es) == 4 and len(ks) == 4 and len(ss) == 4, f"Bad counts: {out}"
    return es, ks, ss


def parse_marks(marks):
    assert len(marks) == 24, f"Expected 24 marks, got {len(marks)}"
    es = [marks[6 * i + 1] - marks[6 * i + 0] for i in range(4)]
    ks = [marks[6 * i + 3] - marks[6 * i + 2] for i in range(4)]
    ss = [marks[6 * i + 5] - marks[6 * i + 4] for i in range(4)]
    return es, ks, ss


def test_arm(tc, cpu, mach, L, td):
    src = r"""
#include <stdint.h>
#include <stddef.h>
#include "uECC.c"
__attribute__((optimize("no-tree-loop-distribute-patterns")))
void *memset(void *s, int c, size_t n) { uint8_t *p = s; while (n--) *p++ = (uint8_t)c; return s; }
__attribute__((optimize("no-tree-loop-distribute-patterns")))
void *memcpy(void *d, const void *s, size_t n) { uint8_t *a = d; const uint8_t *b = s; while (n--) *a++ = *b++; return d; }
#define SYST_CSR (*(volatile uint32_t *)0xE000E010u)
#define SYST_RVR (*(volatile uint32_t *)0xE000E014u)
#define SYST_CVR (*(volatile uint32_t *)0xE000E018u)
static void semi_puts(const char *s) { __asm__ volatile("movs r0, #4\n\tmov r1, %0\n\tbkpt 0xab" : : "l"(s) : "r0", "r1", "memory"); }
static void semi_exit(int c) { uint32_t a = c ? 1u : 0x20026u; __asm__ volatile("movs r0, #0x18\n\tmov r1, %0\n\tbkpt 0xab" : : "l"(a) : "r0", "r1", "memory"); for (;;); }
static void putu(uint32_t v) { char b[16], o[16]; int i=0, k=0; if (!v) b[i++]='0'; while (v) { b[i++]='0'+(v%10u); v/=10u; } while (i--) o[k++]=b[i]; o[k]=0; semi_puts(o); }
static inline uint32_t t0(void) { SYST_CVR = 0; return SYST_CVR; }
static inline uint32_t dt(uint32_t s) { uint32_t e = SYST_CVR; return ((s - e) & 0x00FFFFFFu) * 40u; }
""" + KEYS_BODY + r"""
static void run(void) {
    SYST_RVR = 0x00FFFFFFu; SYST_CVR = 0; SYST_CSR = 5;
    uECC_Curve c = CT_CURVE(); uECC_set_rng(fixed_k_rng); load_static();
    int ok = 1; unsigned i;
    for (i = 0; i < 4; i++) {
        load_priv(i);
        uint32_t s = t0(); ok &= uECC_shared_secret(pub2, priv, out, c); uint32_t te = dt(s);
        s = t0(); ok &= uECC_compute_public_key(priv, out, c); uint32_t tk = dt(s);
        rng_idx = (i + 1) & 3;
        s = t0(); ok &= uECC_sign(priv, hash, sizeof(hash), out, c); uint32_t ts = dt(s);
        semi_puts(" E="); putu(te); semi_puts(" K="); putu(tk); semi_puts(" S="); putu(ts);
    }
    semi_puts(ok ? " PASS=1\n" : " PASS=0\n");
    semi_exit(ok ? 0 : 1);
}
extern uint32_t __etext, __data_start__, __data_end__, __bss_start__, __bss_end__, __StackTop;
void Reset_Handler(void) {
    uint32_t *s=&__etext, *d=&__data_start__; while (d<&__data_end__) *d++=*s++;
    d=&__bss_start__; while (d<&__bss_end__) *d++=0; run();
}
__attribute__((section(".isr_vector"), used)) const void *vt[16] = { &__StackTop, Reset_Handler };
"""
    c = os.path.join(td, f"arm_{cpu}_L{L}.c")
    elf = os.path.join(td, f"arm_{cpu}_L{L}.elf")
    with open(c, "w") as f:
        f.write(src)
    fl = [f"-mcpu={cpu}", "-mthumb", "-Os", "-I", REPO_ROOT, f"-DuECC_OPTIMIZATION_LEVEL={L}"] + COMMON_FLAGS
    subprocess.check_call([tc.arm_gcc, *fl, "-nostdlib", "-nostartfiles", "-ffreestanding",
                           "-T", os.path.join(HARNESS_DIR, "mps2.ld"), c, "-o", elf, "-lgcc"])
    out = subprocess.check_output(
        [tc.qemu_system_arm, "-M", mach, "-nographic", "-icount", "shift=0",
         "-semihosting-config", "enable=on,target=native", "-kernel", elf],
        stdin=subprocess.DEVNULL, stderr=subprocess.STDOUT, text=True, timeout=240,
    )
    return parse_eks(out)


def test_avr(tc, tools, L, td):
    env = tc.avr_env()
    src = r"""
#include <stdint.h>
#include "uECC.c"
#ifndef UDR0
#define UDR0 (*(volatile uint8_t *)0x00C6)
#endif
#define MON()  (*(volatile uint8_t *)0x00F0 = 1)
#define MOFF() (*(volatile uint8_t *)0x00F1 = 1)
#define EXIT(x) (*(volatile uint8_t *)0x00FF = (x))
static void ps(const char *s) { while (*s) UDR0 = *s++; }
""" + KEYS_BODY + r"""
int main(void) {
    uECC_Curve c = CT_CURVE(); uECC_set_rng(fixed_k_rng); load_static();
    int ok = 1; unsigned i;
    for (i = 0; i < 4; i++) {
        load_priv(i);
        ps(" E="); MON(); ok &= uECC_shared_secret(pub2, priv, out, c); MOFF();
        ps(" K="); MON(); ok &= uECC_compute_public_key(priv, out, c); MOFF();
        rng_idx = (i + 1) & 3;
        ps(" S="); MON(); ok &= uECC_sign(priv, hash, sizeof(hash), out, c); MOFF();
    }
    ps(ok ? " PASS=1\n" : " PASS=0\n");
    EXIT(ok ? 0 : 1);
    return 0;
}
"""
    c = os.path.join(td, f"avr_L{L}.c")
    elf = os.path.join(td, f"avr_L{L}.elf")
    bn = os.path.join(td, f"avr_L{L}.bin")
    with open(c, "w") as f:
        f.write(src)
    fl = ["-mmcu=atmega2560", "-Os", "-std=gnu99", "-I", REPO_ROOT, f"-DuECC_OPTIMIZATION_LEVEL={L}"] + COMMON_FLAGS
    subprocess.check_call([tc.avr_gcc, *fl, c, "-o", elf], env=env)
    subprocess.check_call([tc.avr_objcopy, "-O", "binary", elf, bn], env=env)
    out = subprocess.check_output([tools["avr_full_sim"], bn, "50000000000"], text=True, timeout=240)
    return parse_eks(out)


def test_msp(tc, tools, L, td, sw=False):
    src = r"""
#include <stdint.h>
#include "uECC.c"
#define PUTC(c) (*(volatile uint8_t *)0x01F2 = (c))
#define MON()   (*(volatile uint8_t *)0x01F0 = 1)
#define MOFF()  (*(volatile uint8_t *)0x01F1 = 1)
#define EXIT(x) (*(volatile uint8_t *)0x01FF = (x))
static void ps(const char *s) { while (*s) PUTC(*s++); }
""" + KEYS_BODY + r"""
int main(void) {
    uECC_Curve c = CT_CURVE(); uECC_set_rng(fixed_k_rng); load_static();
    int ok = 1; unsigned i;
    for (i = 0; i < 4; i++) {
        load_priv(i);
        ps(" E="); MON(); ok &= uECC_shared_secret(pub2, priv, out, c); MOFF();
        ps(" K="); MON(); ok &= uECC_compute_public_key(priv, out, c); MOFF();
        rng_idx = (i + 1) & 3;
        ps(" S="); MON(); ok &= uECC_sign(priv, hash, sizeof(hash), out, c); MOFF();
    }
    ps(ok ? " PASS=1\n" : " PASS=0\n");
    EXIT(ok ? 0 : 1);
    return 0;
}
"""
    tag = "msp_sw" if sw else "msp"
    c = os.path.join(td, f"{tag}_L{L}.c")
    elf = os.path.join(td, f"{tag}_L{L}.elf")
    with open(c, "w") as f:
        f.write(src)
    fl = ["-mmcu=msp430f5529", f"-I{tc.msp_inc}", f"-L{tc.msp_inc}", "-Os", "-std=gnu99",
          "-I", REPO_ROOT, f"-DuECC_OPTIMIZATION_LEVEL={L}"] + COMMON_FLAGS
    if sw:
        fl += ["-mhwmult=none", "-DuECC_MSP430_HWMULT=0"]
        sim = [tools["msp430sim"], "-r", "-X2", "--mpy=none", elf, "50000000000"]
    else:
        sim = [tools["msp430sim"], "-r", "-X2", "--mpy=32", "--mpy-base=0x4C0", elf, "50000000000"]
    subprocess.check_call([tc.msp_gcc, *fl, c, "-o", elf])
    out = subprocess.check_output(sim, text=True, timeout=240)
    return parse_eks(out)


def test_pic18(tc, tools, L, td):
    src = r"""
#include <xc.h>
#include <stdint.h>
#pragma config WDTE = OFF
#include "uECC.c"
volatile uint8_t result, expected, mcnt;
void __attribute__((noinline)) mark(void) { mcnt++; }
void __attribute__((noinline)) done(void) { for (;;) {} }
""" + KEYS_BODY + r"""
int main(void) {
    uECC_Curve c = CT_CURVE(); uECC_set_rng(fixed_k_rng); load_static();
    expected = 1;
    uint8_t ok = 1;
    unsigned i;
    /* Warm up one-time flash-to-RAM curve copy before measuring CT spread. */
    load_priv(0);
    if (!uECC_shared_secret(pub2, priv, out, c)) ok = 0;
    for (i = 0; i < 4; i++) {
        load_priv(i);
        mark(); if (!uECC_shared_secret(pub2, priv, out, c)) ok = 0; mark();
        mark(); if (!uECC_compute_public_key(priv, out, c)) ok = 0; mark();
        rng_idx = (i + 1) & 3;
        mark(); if (!uECC_sign(priv, hash, sizeof(hash), out, c)) ok = 0; mark();
    }
    result = ok;
    done();
    return 0;
}
"""
    d = os.path.join(td, f"p18_L{L}")
    os.makedirs(d, exist_ok=True)
    c = os.path.join(d, "t.c")
    elf = os.path.join(d, "t.elf")
    with open(c, "w") as f:
        f.write(src)
    res = subprocess.run(
        [tc.xc8, "-mcpu=PIC18F57Q84", f"-mdfp={tc.dfp_pic18}", "-O2", "-std=c99", "-I", REPO_ROOT,
         f"-DuECC_OPTIMIZATION_LEVEL={L}", *COMMON_FLAGS, c, "-o", elf],
        cwd=d, capture_output=True, text=True,
    )
    assert res.returncode == 0, f"PIC18 L{L} fail: {res.stderr}\n{res.stdout}"
    out = subprocess.check_output(
        [tools["pic18sim"], "-d", "PIC18F57Q84", "-l", "50000000000", "--mark", "_mark", "--done", "_done", elf],
        text=True, timeout=300,
    )
    assert "result=1 expected=1" in out and "RDVIOL" not in out, f"PIC18 L{L} sim fail: {out}"
    marks = [int(x) for x in re.findall(r"@_mark (\d+)", out)]
    return parse_marks(marks)


def test_pic24(tc, tools, L, td):
    src = r"""
#include <xc.h>
#include <stdint.h>
#pragma config FWDTEN = OFF
#include "uECC.c"
volatile uint16_t result, expected, mcnt;
void __attribute__((noinline)) mark(void) { mcnt++; }
void __attribute__((noinline)) done(void) { for (;;) {} }
""" + KEYS_BODY + r"""
int main(void) {
    uECC_Curve c = CT_CURVE(); uECC_set_rng(fixed_k_rng); load_static();
    expected = 1;
    int ok = 1; unsigned i;
    for (i = 0; i < 4; i++) {
        load_priv(i);
        mark(); ok &= uECC_shared_secret(pub2, priv, out, c); mark();
        mark(); ok &= uECC_compute_public_key(priv, out, c); mark();
        rng_idx = (i + 1) & 3;
        mark(); ok &= uECC_sign(priv, hash, sizeof(hash), out, c); mark();
    }
    result = (uint16_t)ok;
    done();
    return 0;
}
"""
    d = os.path.join(td, f"p24_L{L}")
    os.makedirs(d, exist_ok=True)
    c = os.path.join(d, "t.c")
    elf = os.path.join(d, "t.elf")
    with open(c, "w") as f:
        f.write(src)
    with XC16_LOCK:
        subprocess.check_call(
            [tc.xc16, "-mcpu=24FJ1024GB610", *tc.pic24_dfp_flags(),
             f"-Wl,--script={tc.pic24_gld},--heap=0", "-O2", "-std=gnu99", "-I", REPO_ROOT,
             f"-DuECC_OPTIMIZATION_LEVEL={L}", *COMMON_FLAGS, c, "-o", elf],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    out = subprocess.check_output(
        [tools["pic24sim"], "-d", "PIC24FJ1024GB610", "--mark", "_mark", "--done", "_done", elf],
        text=True, timeout=240,
    )
    assert "result=1 expected=1" in out, f"PIC24 L{L} fail: {out}"
    marks = [int(x) for x in re.findall(r"@_mark (\d+)", out)]
    return parse_marks(marks)


def test_dspic33a(tc, tools, L, td):
    src = r"""
#include <xc.h>
#include <stdint.h>
#include "uECC.c"
volatile uint32_t result, expected, mcnt;
void __attribute__((noinline)) mark(void) { mcnt++; }
void __attribute__((noinline)) done(void) { for (;;) {} }
""" + KEYS_BODY + r"""
int main(void) {
    uECC_Curve c = CT_CURVE(); uECC_set_rng(fixed_k_rng); load_static();
    expected = 1;
    int ok = 1; unsigned i;
    for (i = 0; i < 4; i++) {
        load_priv(i);
        mark(); ok &= uECC_shared_secret(pub2, priv, out, c); mark();
        mark(); ok &= uECC_compute_public_key(priv, out, c); mark();
        rng_idx = (i + 1) & 3;
        mark(); ok &= uECC_sign(priv, hash, sizeof(hash), out, c); mark();
    }
    result = (uint32_t)ok;
    done();
    return 0;
}
"""
    d = os.path.join(td, f"p33a_L{L}")
    os.makedirs(d, exist_ok=True)
    c = os.path.join(d, "t.c")
    elf = os.path.join(d, "t.elf")
    with open(c, "w") as f:
        f.write(src)
    with XCDSC_LOCK:
        subprocess.check_call(
            [tc.xcdsc, "-mcpu=33AK128MC106", f"-mdfp={tc.dfp_33a}",
             f"-Wl,--script={tc.pic33a_gld},--heap=0", "-O2", "-std=gnu99", "-I", REPO_ROOT,
             f"-DuECC_OPTIMIZATION_LEVEL={L}", *COMMON_FLAGS, c, "-o", elf],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    out = subprocess.check_output(
        [tools["pic33asim"], "-d", "dsPIC33AK128MC106", "--mark", "_mark", "--done", "_done", elf],
        text=True, timeout=240,
    )
    assert "result=1 expected=1" in out, f"dsPIC33A L{L} fail: {out}"
    marks = [int(x) for x in re.findall(r"@_mark (\d+)", out)]
    return parse_marks(marks)


def test_mips(tc, tools, L, td):
    src = r"""
#include <stdint.h>
#include "uECC.c"
extern void q_write(const char *buf, unsigned n);
volatile uint32_t mcnt;
void __attribute__((noinline)) mark(void) { mcnt++; }
""" + KEYS_BODY + r"""
int main(void) {
    uECC_Curve c = CT_CURVE(); uECC_set_rng(fixed_k_rng); load_static();
    int ok = 1; unsigned i;
    for (i = 0; i < 4; i++) {
        load_priv(i);
        mark(); ok &= uECC_shared_secret(pub2, priv, out, c); mark();
        mark(); ok &= uECC_compute_public_key(priv, out, c); mark();
        rng_idx = (i + 1) & 3;
        mark(); ok &= uECC_sign(priv, hash, sizeof(hash), out, c); mark();
    }
    q_write(ok ? "PASS=1\n" : "PASS=0\n", 7);
    return ok ? 0 : 1;
}
"""
    d = os.path.join(td, f"mips_L{L}")
    os.makedirs(d, exist_ok=True)
    c = os.path.join(d, "t.c")
    elf = os.path.join(d, "t.elf")
    with open(c, "w") as f:
        f.write(src)
    fl = ["-mprocessor=32MX795F512L", f"-mdfp={tc.dfp_m32mx}", "-O2", "-std=gnu99", "-DQEMU_HARNESS",
          "-I", REPO_ROOT, f"-DuECC_OPTIMIZATION_LEVEL={L}", *COMMON_FLAGS]
    subprocess.check_call(
        [tc.xc32, *fl, "-nostartfiles",
         "-T", os.path.join(HARNESS_DIR, "pic32_qemu.ld"),
         os.path.join(HARNESS_DIR, "pic32_crt0.S"), c, "-o", elf],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    nm_out = subprocess.check_output([tc.xc32_nm, elf], text=True)
    mark_hex = next(p.split()[0] for p in nm_out.splitlines() if len(p.split()) == 3 and p.split()[2] == "mark")
    p = subprocess.Popen(
        [tc.qemu_mipsel, "-cpu", "4KEc", "-d", "nochain,in_asm,exec", "-D", "/dev/stderr", elf],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    qc = subprocess.Popen([tools["qcount"], mark_hex], stdin=p.stderr, stdout=subprocess.PIPE, text=True)
    p.stderr.close()
    qout, _ = qc.communicate(timeout=300)
    pout = p.stdout.read()
    p.wait(timeout=30)
    assert "PASS=1" in pout, f"MIPS L{L} fail: {pout}"
    marks = [int(x) for x in re.findall(r"@mark (\d+)", qout)]
    return parse_marks(marks)


def test_riscv(tc, tools, arch, L, td):
    src = r"""
#include <stdint.h>
#include <stdio.h>
#include "uECC.c"
volatile uint32_t mcnt;
void __attribute__((noinline)) mark(void) { mcnt++; }
""" + KEYS_BODY + r"""
int main(void) {
    uECC_Curve c = CT_CURVE(); uECC_set_rng(fixed_k_rng); load_static();
    int ok = 1; unsigned i;
    for (i = 0; i < 4; i++) {
        load_priv(i);
        mark(); ok &= uECC_shared_secret(pub2, priv, out, c); mark();
        mark(); ok &= uECC_compute_public_key(priv, out, c); mark();
        rng_idx = (i + 1) & 3;
        mark(); ok &= uECC_sign(priv, hash, sizeof(hash), out, c); mark();
    }
    printf(ok ? "PASS=1\n" : "PASS=0\n");
    return ok ? 0 : 1;
}
"""
    d = os.path.join(td, f"{arch}_L{L}")
    os.makedirs(d, exist_ok=True)
    c = os.path.join(d, "t.c")
    elf = os.path.join(d, "t.elf")
    with open(c, "w") as f:
        f.write(src)
    mflags = ["-march=rv32imac", "-mabi=ilp32"] if arch == "rv32" else ["-march=rv64imac", "-mabi=lp64"]
    qemu = tc.qemu_riscv32 if arch == "rv32" else tc.qemu_riscv64
    fl = [*mflags, "-Os", "-std=gnu99",
          "-I", REPO_ROOT, f"-DuECC_OPTIMIZATION_LEVEL={L}", *COMMON_FLAGS]
    subprocess.check_call([tc.riscv_gcc, *fl, c, "-o", elf],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    nm_out = subprocess.check_output([tc.riscv_nm, elf], text=True)
    mark_hex = next(p.split()[0] for p in nm_out.splitlines() if len(p.split()) == 3 and p.split()[2] == "mark")
    p = subprocess.Popen(
        [qemu, "-d", "nochain,in_asm,exec", "-D", "/dev/stderr", elf],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    qc = subprocess.Popen([tools["qcount"], mark_hex], stdin=p.stderr, stdout=subprocess.PIPE, text=True)
    p.stderr.close()
    qout, _ = qc.communicate(timeout=300)
    pout = p.stdout.read()
    p.wait(timeout=30)
    assert "PASS=1" in pout, f"{arch.upper()} L{L} fail: {pout}"
    marks = [int(x) for x in re.findall(r"@mark (\d+)", qout)]
    return parse_marks(marks)

def run_one(tc, tools, arch, L, td):
    if arch == "arm_m4":
        return test_arm(tc, "cortex-m4", "mps2-an386", L, td)
    if arch == "arm_m3":
        return test_arm(tc, "cortex-m3", "mps2-an385", L, td)
    if arch == "arm_m0":
        return test_arm(tc, "cortex-m0plus", "mps2-an385", L, td)
    if arch == "avr":
        return test_avr(tc, tools, L, td)
    if arch == "msp430_mpy32":
        return test_msp(tc, tools, L, td, sw=False)
    if arch == "msp430_sw":
        return test_msp(tc, tools, L, td, sw=True)
    if arch == "pic18":
        return test_pic18(tc, tools, L, td)
    if arch == "pic24":
        return test_pic24(tc, tools, L, td)
    if arch == "dspic33a":
        return test_dspic33a(tc, tools, L, td)
    if arch == "mips":
        return test_mips(tc, tools, L, td)
    if arch in ("rv32", "rv64"):
        return test_riscv(tc, tools, arch, L, td)
    raise ValueError(arch)


def prepare_tools(tc, avail):
    tools = {}
    avail_set = set(avail)
    needed = []
    if "avr" in avail_set:
        needed.append("avr_full_sim")
    if avail_set & {"msp430_mpy32", "msp430_sw"}:
        needed.append("msp430sim")
    if "pic18" in avail_set:
        needed.append("pic18sim")
    if "pic24" in avail_set:
        needed.append("pic24sim")
    if "dspic33a" in avail_set:
        needed.append("pic33asim")
    if avail_set & {"mips", "rv32", "rv64"}:
        needed.append("qcount")
    for name in needed:
        tools[name] = tc.ensure_tool(name)
    return tools


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--list", action="store_true", help="List detected/skipped targets and exit")
    ap.add_argument("--arches", help=f"Comma-separated subset of targets ({','.join(ALL_TARGETS)})")
    ap.add_argument("--curve", choices=sorted(CURVE_CONFIGS), default="secp256r1", help="Curve to verify (default: secp256r1)")
    ap.add_argument("--levels", default="1,2,3,4,5", help="Comma-separated optimization levels (default: 1,2,3,4,5)")
    ap.add_argument("--ct0", action="store_true", help="Compile with uECC_CONSTANT_TIME=0 instead of 1")
    ap.add_argument("--extra-flag", action="append", default=[], help="Extra compiler -D flag (repeatable; overrides matching -D)")
    ap.add_argument("-j", "--jobs", type=int, default=min(8, max(2, os.cpu_count() or 4)),
                    help="Max parallel jobs")
    args = ap.parse_args()
    global COMMON_FLAGS, KEYS_BODY
    base_flags, KEYS_BODY = CURVE_CONFIGS[args.curve]
    overrides = list(args.extra_flag)
    if args.ct0:
        overrides.append("-DuECC_CONSTANT_TIME=0")
    ovr_keys = {f.split("=", 1)[0] for f in overrides if f.startswith("-D")}
    COMMON_FLAGS = [f for f in base_flags if f.split("=", 1)[0] not in ovr_keys] + overrides

    tc = tc_mod.Toolchains()
    req = [a.strip() for a in args.arches.split(",") if a.strip()] if args.arches else None
    avail, skipped = select_targets(ALL_TARGETS, req, lambda a: check_ct(tc, a))
    print_target_status(avail, skipped)

    if args.list:
        return
    if not avail:
        raise SystemExit("No cycle/instruction-accurate targets available for constant-time verification.")

    levels = [int(x.strip()) for x in args.levels.split(",") if x.strip()]
    tools = prepare_tools(tc, avail)
    print(f"Checking 0-spread constant-time execution ({args.curve}) across {len(avail)} targets x levels {levels}...")

    fails = []
    rows = []
    with tempfile.TemporaryDirectory(prefix="uecc_ct_") as td:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as ex:
            futs = {(a, L): ex.submit(run_one, tc, tools, a, L, td) for a in avail for L in levels}
            for (a, L), f in futs.items():
                try:
                    es, ks, ss = f.result()
                    se, sk, ssi = max(es) - min(es), max(ks) - min(ks), max(ss) - min(ss)
                    rows.append((a, L, min(es), se, min(ks), sk, min(ss), ssi, None))
                    if se or sk or ssi:
                        fails.append((a, L, se, sk, ssi))
                except Exception as e:
                    rows.append((a, L, 0, -1, 0, -1, 0, -1, str(e)))
                    fails.append((a, L, str(e)))

    rows.sort(key=lambda r: (avail.index(r[0]), r[1]))
    print(f"\n{'arch':13s} {'L':2s} | {'ECDH':>10s} {'spr':>6s} | {'KeyGen':>10s} {'spr':>6s} | {'Sign':>10s} {'spr':>6s}")
    print("-" * 76)
    for a, L, me, se, mk, sk, ms, ssi, err in rows:
        if err:
            print(f"{a:13s} L{L} | ERROR: {err}")
        else:
            st = "OK" if (se == 0 and sk == 0 and ssi == 0) else "LEAK!"
            print(f"{a:13s} L{L} | {me:10d} {se:6d} | {mk:10d} {sk:6d} | {ms:10d} {ssi:6d}  {st}")

    if fails:
        print(f"\nFAILED ({len(fails)}): {fails}")
        sys.exit(1)
    print(f"\nALL {len(rows)} CONFIGURATIONS VERIFIED 0-SPREAD ON ECDH, KEYGEN, AND SIGN!")


if __name__ == "__main__":
    main()
