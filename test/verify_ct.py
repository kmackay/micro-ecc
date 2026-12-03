#!/usr/bin/env python3
"""Verify 0-cycle / 0-instruction secret-dependent timing spread for uECC_CONSTANT_TIME=1.

Auto-detects installed cross-compilers, host compilers, DFPs, and QEMU binaries, builds any
needed bundled simulators on demand, and measures timing across 4 contrasting secret keys/nonces
on ECDH, KeyGen (compute_public_key), and ECDSA Sign across all available targets and common
compiler optimization settings (-O0/-O1/-O2/-O3/-Os/-Oz as supported by each toolchain).
"""
import argparse
import concurrent.futures
import os
import platform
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
    "arm_m4", "arm_m3", "arm_m0",
    "arm_m4_clang", "arm_m3_clang", "arm_m0_clang",
    "avr",
    "msp430_mpy32", "msp430_sw",
    "pic18", "pic24", "dspic33a", "mips",
    "rv32", "rv64", "rv32_clang", "rv64_clang",
    "x64_gcc", "x64_clang", "aarch64_clang",
]

# Common supported compiler optimization flags per target (first entry is the default).
# Notes:
# - ARM & AVR inline asm require register allocation that -O0 cannot satisfy.
# - Free-tier Microchip XC8 / XC16 / XC32 only enable -O0..-O2 (-O3/-Os downgrade to -O2).
TARGET_CC_OPTS = {
    "arm_m4":        ("-Os", "-O1", "-O2", "-O3"),
    "arm_m3":        ("-Os", "-O1", "-O2", "-O3"),
    "arm_m0":        ("-Os", "-O1", "-O2", "-O3"),
    "arm_m4_clang":  ("-Os", "-O1", "-O2", "-O3", "-Oz"),
    "arm_m3_clang":  ("-Os", "-O1", "-O2", "-O3", "-Oz"),
    "arm_m0_clang":  ("-Os", "-O1", "-O2", "-O3", "-Oz"),
    "avr":           ("-Os", "-O1", "-O2", "-O3"),
    "msp430_mpy32":  ("-Os", "-O0", "-O1", "-O2", "-O3"),
    "msp430_sw":     ("-Os", "-O0", "-O1", "-O2", "-O3"),
    "pic18":         ("-O2", "-O0", "-O1"),
    "pic24":         ("-O2", "-O0", "-O1"),
    "dspic33a":      ("-O2", "-O0", "-O1", "-O3", "-Os"),
    "mips":          ("-O2", "-O0", "-O1"),
    "rv32":          ("-Os", "-O0", "-O1", "-O2", "-O3"),
    "rv64":          ("-Os", "-O0", "-O1", "-O2", "-O3"),
    "rv32_clang":    ("-Os", "-O0", "-O1", "-O2", "-O3", "-Oz"),
    "rv64_clang":    ("-Os", "-O0", "-O1", "-O2", "-O3", "-Oz"),
    "x64_gcc":       ("-O2", "-O0", "-O1", "-O3", "-Os"),
    "x64_clang":     ("-O2", "-O0", "-O1", "-O3", "-Os", "-Oz"),
    "aarch64_clang": ("-O2", "-O0", "-O1", "-O3", "-Os", "-Oz"),
}

ALL_KNOWN_CC_OPTS = ("-O0", "-O1", "-O2", "-O3", "-Os", "-Oz")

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
    /* Nonzero raw bytes (uECC_x25519_make_key rejects all-zero RNG output), still clamps to min scalar 2^254. */
    {0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00},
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
    if arch in ("arm_m4_clang", "arm_m3_clang", "arm_m0_clang"):
        if not tc.clang:
            return False, "clang not found"
        return tc.check_runtime(arch.replace("_clang", ""), need_timing=False)
    if arch in ("rv32_clang", "rv64_clang"):
        if not tc.clang:
            return False, "clang not found"
        ok, reason = tc.check_runtime(arch.replace("_clang", ""), need_timing=False)
        if not ok:
            return False, reason
        if not (tc.riscv_nm and os.path.isfile(tc.riscv_nm)):
            return False, "riscv*-nm not found"
        if not tc.host_cc:
            return False, "host C compiler not found (needed to build qcount)"
        return True, ""
    if arch in ("x64_gcc", "x64_clang"):
        if not (sys.platform.startswith("linux") and platform.machine() in ("x86_64", "AMD64")):
            return False, "requires Linux x86_64 host for qemu-x86_64 instruction counting"
        ok, reason = tc.check_compile(arch)
        if not ok:
            return False, reason
        if not tc.qemu_x86_64:
            return False, "qemu-x86_64 not found (set PATH or UECC_QEMU_X86_64)"
        if not tc.host_nm:
            return False, "nm not found"
        if not tc.host_cc:
            return False, "host C compiler not found (needed to build qcount)"
        return True, ""
    if arch == "aarch64_clang":
        if not tc.clang:
            return False, "clang not found"
        if not tc.lld:
            return False, "ld.lld not found (set PATH or UECC_LLD)"
        if not tc.qemu_aarch64:
            return False, "qemu-aarch64 not found (set PATH or UECC_QEMU_AARCH64)"
        if not tc.host_nm:
            return False, "nm not found"
        if not tc.host_cc:
            return False, "host C compiler not found (needed to build qcount)"
        return True, ""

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


def _nm_symbol_hex(nm_bin, elf, sym, clear_lsb=False):
    nm_out = subprocess.check_output([nm_bin, elf], text=True)
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] == sym:
            addr = int(parts[0], 16)
            if clear_lsb:
                addr &= ~1
            return f"{addr:x}"
    raise RuntimeError(f"Symbol {sym!r} not found in {elf}")


def test_arm(tc, cpu, mach, L, opt, td, use_clang=False):
    # MPS2 CMSDK TIMER0 (25 MHz, 40 ns/tick) with QEMU -icount shift=6 (64 ns/insn = 8/5 ticks/insn):
    # resetting TIMER0 at t0() gives deterministic, phase-invariant, injective 1-instruction resolution
    # (insns = (ticks * 5 + 7) // 8) up to ~2.68 billion instructions without trace-pipe overhead.
    src = r"""
#include <stdint.h>
#include <stddef.h>
#include "uECC.c"
#if defined(__clang__)
#define NO_LOOP_IDIOM
#else
#define NO_LOOP_IDIOM __attribute__((optimize("no-tree-loop-distribute-patterns")))
#endif
NO_LOOP_IDIOM void *memset(void *s, int c, size_t n) {
    uint8_t *p = s; while (n--) { *p++ = (uint8_t)c; __asm__ volatile("" ::: "memory"); } return s;
}
NO_LOOP_IDIOM void *memcpy(void *d, const void *s, size_t n) {
    uint8_t *a = d; const uint8_t *b = s; while (n--) { *a++ = *b++; __asm__ volatile("" ::: "memory"); } return d;
}
#define T0_CTRL   (*(volatile uint32_t *)0x40000000u)
#define T0_VALUE  (*(volatile uint32_t *)0x40000004u)
#define T0_RELOAD (*(volatile uint32_t *)0x40000008u)
static void semi_puts(const char *s) {
    register const char *r1 __asm__("r1") = s;
    __asm__ volatile("movs r0, #4\n\tbkpt 0xab" : : "r"(r1) : "r0", "cc", "memory");
}
static void semi_exit(int c) {
    register uint32_t r1 __asm__("r1") = c ? 1u : 0x20026u;
    __asm__ volatile("movs r0, #0x18\n\tbkpt 0xab" : : "r"(r1) : "r0", "cc", "memory");
    for (;;);
}
static void putu(uint32_t v) { char b[16], o[16]; int i=0, k=0; if (!v) b[i++]='0'; while (v) { b[i++]='0'+(v%10u); v/=10u; } while (i--) o[k++]=b[i]; o[k]=0; semi_puts(o); }
static inline void t_start(void) { T0_CTRL = 0; T0_RELOAD = 0xFFFFFFFFu; T0_VALUE = 0xFFFFFFFFu; T0_CTRL = 1; }
static inline uint32_t t_stop(void) { uint32_t v = T0_VALUE; T0_CTRL = 0; return 0xFFFFFFFFu - v; }
""" + KEYS_BODY + r"""
static int __attribute__((noinline)) measure_one(uECC_Curve c, unsigned i) {
    int ok = 1;
    uint32_t te, tk, ts;
    load_priv(i);
    t_start(); ok &= uECC_shared_secret(pub2, priv, out, c); te = t_stop();
    t_start(); ok &= uECC_compute_public_key(priv, out, c); tk = t_stop();
    rng_idx = (i + 1) & 3;
    t_start(); ok &= uECC_sign(priv, hash, sizeof(hash), out, c); ts = t_stop();
    semi_puts(" E="); putu(te); semi_puts(" K="); putu(tk); semi_puts(" S="); putu(ts);
    return ok;
}
static void run(void) {
    uECC_Curve c = CT_CURVE(); uECC_set_rng(fixed_k_rng); load_static();
    int ok = 1; volatile unsigned i;
    for (i = 0; i < 4; i++) {
        ok &= measure_one(c, i);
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
    cc_tag = "clang" if use_clang else "gcc"
    tag = f"arm_{cpu}_{cc_tag}_L{L}_{opt.lstrip('-')}"
    c = os.path.join(td, f"{tag}.c")
    elf = os.path.join(td, f"{tag}.elf")
    with open(c, "w") as f:
        f.write(src)
    if use_clang:
        obj = os.path.join(td, f"{tag}.o")
        subprocess.check_call(
            [tc.clang, "--target=arm-none-eabi", f"-mcpu={cpu}", "-mthumb", opt, "-ffreestanding",
             "-I", REPO_ROOT, f"-DuECC_OPTIMIZATION_LEVEL={L}", *COMMON_FLAGS, "-c", c, "-o", obj],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        subprocess.check_call(
            [tc.arm_gcc, f"-mcpu={cpu}", "-mthumb", "-nostdlib", "-nostartfiles",
             "-T", os.path.join(HARNESS_DIR, "mps2.ld"), obj, "-o", elf, "-lgcc"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    else:
        fl = [f"-mcpu={cpu}", "-mthumb", opt, "-I", REPO_ROOT, f"-DuECC_OPTIMIZATION_LEVEL={L}"] + COMMON_FLAGS
        subprocess.check_call(
            [tc.arm_gcc, *fl, "-nostdlib", "-nostartfiles", "-ffreestanding",
             "-T", os.path.join(HARNESS_DIR, "mps2.ld"), c, "-o", elf, "-lgcc"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    out = subprocess.check_output(
        [tc.qemu_system_arm, "-M", mach, "-nographic", "-icount", "shift=6",
         "-semihosting-config", "enable=on,target=native", "-kernel", elf],
        stdin=subprocess.DEVNULL, stderr=subprocess.STDOUT, text=True, timeout=240,
    )
    es, ks, ss = parse_eks(out)
    # Exact 1-to-1 inverse of floor(insns * 8 / 5) -> exact instruction count.
    return (
        [(t * 5 + 7) // 8 for t in es],
        [(t * 5 + 7) // 8 for t in ks],
        [(t * 5 + 7) // 8 for t in ss],
    )


def test_avr(tc, tools, L, opt, td):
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
static int __attribute__((noinline)) measure_one(uECC_Curve c, unsigned i) {
    int ok = 1;
    load_priv(i);
    ps(" E="); MON(); ok &= uECC_shared_secret(pub2, priv, out, c); MOFF();
    ps(" K="); MON(); ok &= uECC_compute_public_key(priv, out, c); MOFF();
    rng_idx = (i + 1) & 3;
    ps(" S="); MON(); ok &= uECC_sign(priv, hash, sizeof(hash), out, c); MOFF();
    return ok;
}
int main(void) {
    uECC_Curve c = CT_CURVE(); uECC_set_rng(fixed_k_rng); load_static();
    int ok = 1; volatile unsigned i;
    for (i = 0; i < 4; i++) {
        ok &= measure_one(c, i);
    }
    ps(ok ? " PASS=1\n" : " PASS=0\n");
    EXIT(ok ? 0 : 1);
    return 0;
}
"""
    tag = f"avr_L{L}_{opt.lstrip('-')}"
    c = os.path.join(td, f"{tag}.c")
    elf = os.path.join(td, f"{tag}.elf")
    bn = os.path.join(td, f"{tag}.bin")
    with open(c, "w") as f:
        f.write(src)
    fl = ["-mmcu=atmega2560", opt, "-std=gnu99", "-I", REPO_ROOT, f"-DuECC_OPTIMIZATION_LEVEL={L}"] + COMMON_FLAGS
    subprocess.check_call([tc.avr_gcc, *fl, c, "-o", elf], env=env)
    subprocess.check_call([tc.avr_objcopy, "-O", "binary", elf, bn], env=env)
    out = subprocess.check_output([tools["avr_full_sim"], bn, "50000000000"], text=True, timeout=240)
    return parse_eks(out)


def test_msp(tc, tools, L, opt, td, sw=False):
    src = r"""
#include <stdint.h>
#include "uECC.c"
#define PUTC(c) (*(volatile uint8_t *)0x01F2 = (c))
#define MON()   (*(volatile uint8_t *)0x01F0 = 1)
#define MOFF()  (*(volatile uint8_t *)0x01F1 = 1)
#define EXIT(x) (*(volatile uint8_t *)0x01FF = (x))
static void ps(const char *s) { while (*s) PUTC(*s++); }
""" + KEYS_BODY + r"""
static int __attribute__((noinline)) measure_one(uECC_Curve c, unsigned i) {
    int ok = 1;
    load_priv(i);
    ps(" E="); MON(); ok &= uECC_shared_secret(pub2, priv, out, c); MOFF();
    ps(" K="); MON(); ok &= uECC_compute_public_key(priv, out, c); MOFF();
    rng_idx = (i + 1) & 3;
    ps(" S="); MON(); ok &= uECC_sign(priv, hash, sizeof(hash), out, c); MOFF();
    return ok;
}
int main(void) {
    uECC_Curve c = CT_CURVE(); uECC_set_rng(fixed_k_rng); load_static();
    int ok = 1; volatile unsigned i;
    for (i = 0; i < 4; i++) {
        ok &= measure_one(c, i);
    }
    ps(ok ? " PASS=1\n" : " PASS=0\n");
    EXIT(ok ? 0 : 1);
    return 0;
}
"""
    tag = f"{'msp_sw' if sw else 'msp'}_L{L}_{opt.lstrip('-')}"
    c = os.path.join(td, f"{tag}.c")
    elf = os.path.join(td, f"{tag}.elf")
    with open(c, "w") as f:
        f.write(src)
    fl = ["-mmcu=msp430f5529", f"-I{tc.msp_inc}", f"-L{tc.msp_inc}", opt, "-std=gnu99",
          "-I", REPO_ROOT, f"-DuECC_OPTIMIZATION_LEVEL={L}"] + COMMON_FLAGS
    if sw:
        fl += ["-mhwmult=none", "-DuECC_MSP430_HWMULT=0"]
        sim = [tools["msp430sim"], "-r", "-X2", "--mpy=none", elf, "50000000000"]
    else:
        sim = [tools["msp430sim"], "-r", "-X2", "--mpy=32", "--mpy-base=0x4C0", elf, "50000000000"]
    subprocess.check_call([tc.msp_gcc, *fl, c, "-o", elf])
    out = subprocess.check_output(sim, text=True, timeout=240)
    return parse_eks(out)


def test_pic18(tc, tools, L, opt, td):
    src = r"""
#include <xc.h>
#include <stdint.h>
#pragma config WDTE = OFF
#include "uECC.c"
volatile uint8_t result, expected, mcnt;
void __attribute__((noinline)) mark(void) { mcnt++; }
void __attribute__((noinline)) done(void) { for (;;) {} }
""" + KEYS_BODY + r"""
static uint8_t __attribute__((noinline)) measure_one(uECC_Curve c, unsigned i) {
    uint8_t ok = 1;
    load_priv(i);
    mark(); if (!uECC_shared_secret(pub2, priv, out, c)) ok = 0; mark();
    mark(); if (!uECC_compute_public_key(priv, out, c)) ok = 0; mark();
    rng_idx = (i + 1) & 3;
    mark(); if (!uECC_sign(priv, hash, sizeof(hash), out, c)) ok = 0; mark();
    return ok;
}
int main(void) {
    uECC_Curve c = CT_CURVE(); uECC_set_rng(fixed_k_rng); load_static();
    expected = 1;
    uint8_t ok = 1;
    volatile unsigned i;
    /* Warm up one-time flash-to-RAM curve copy before measuring CT spread. */
    load_priv(0);
    if (!uECC_shared_secret(pub2, priv, out, c)) ok = 0;
    for (i = 0; i < 4; i++) {
        ok &= measure_one(c, i);
    }
    result = ok;
    done();
    return 0;
}
"""
    d = os.path.join(td, f"p18_L{L}_{opt.lstrip('-')}")
    os.makedirs(d, exist_ok=True)
    c = os.path.join(d, "t.c")
    elf = os.path.join(d, "t.elf")
    with open(c, "w") as f:
        f.write(src)
    res = subprocess.run(
        [tc.xc8, "-mcpu=PIC18F57Q84", f"-mdfp={tc.dfp_pic18}", opt, "-std=c99", "-I", REPO_ROOT,
         f"-DuECC_OPTIMIZATION_LEVEL={L}", *COMMON_FLAGS, c, "-o", elf],
        cwd=d, capture_output=True, text=True,
    )
    assert res.returncode == 0, f"PIC18 L{L} {opt} fail: {res.stderr}\n{res.stdout}"
    out = subprocess.check_output(
        [tools["pic18sim"], "-d", "PIC18F57Q84", "-l", "50000000000", "--mark", "_mark", "--done", "_done", elf],
        text=True, timeout=300,
    )
    assert "result=1 expected=1" in out and "RDVIOL" not in out, f"PIC18 L{L} {opt} sim fail: {out}"
    marks = [int(x) for x in re.findall(r"@_mark (\d+)", out)]
    return parse_marks(marks)


def test_pic24(tc, tools, L, opt, td):
    src = r"""
#include <xc.h>
#include <stdint.h>
#pragma config FWDTEN = OFF
#include "uECC.c"
volatile uint16_t result, expected, mcnt;
void __attribute__((noinline)) mark(void) { mcnt++; }
void __attribute__((noinline)) done(void) { for (;;) {} }
""" + KEYS_BODY + r"""
static int __attribute__((noinline)) measure_one(uECC_Curve c, unsigned i) {
    int ok = 1;
    load_priv(i);
    mark(); ok &= uECC_shared_secret(pub2, priv, out, c); mark();
    mark(); ok &= uECC_compute_public_key(priv, out, c); mark();
    rng_idx = (i + 1) & 3;
    mark(); ok &= uECC_sign(priv, hash, sizeof(hash), out, c); mark();
    return ok;
}
int main(void) {
    uECC_Curve c = CT_CURVE(); uECC_set_rng(fixed_k_rng); load_static();
    expected = 1;
    int ok = 1; volatile unsigned i;
    for (i = 0; i < 4; i++) {
        ok &= measure_one(c, i);
    }
    result = (uint16_t)ok;
    done();
    return 0;
}
"""
    d = os.path.join(td, f"p24_L{L}_{opt.lstrip('-')}")
    os.makedirs(d, exist_ok=True)
    c = os.path.join(d, "t.c")
    elf = os.path.join(d, "t.elf")
    with open(c, "w") as f:
        f.write(src)
    with XC16_LOCK:
        subprocess.check_call(
            [tc.xc16, "-mcpu=24FJ1024GB610", *tc.pic24_dfp_flags(),
             f"-Wl,--script={tc.pic24_gld},--heap=0", opt, "-std=gnu99", "-I", REPO_ROOT,
             f"-DuECC_OPTIMIZATION_LEVEL={L}", *COMMON_FLAGS, c, "-o", elf],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    out = subprocess.check_output(
        [tools["pic24sim"], "-d", "PIC24FJ1024GB610", "--mark", "_mark", "--done", "_done", elf],
        text=True, timeout=240,
    )
    assert "result=1 expected=1" in out, f"PIC24 L{L} {opt} fail: {out}"
    marks = [int(x) for x in re.findall(r"@_mark (\d+)", out)]
    return parse_marks(marks)


def test_dspic33a(tc, tools, L, opt, td):
    src = r"""
#include <xc.h>
#include <stdint.h>
#include "uECC.c"
volatile uint32_t result, expected, mcnt;
void __attribute__((noinline)) mark(void) { mcnt++; }
void __attribute__((noinline)) done(void) { for (;;) {} }
""" + KEYS_BODY + r"""
static int __attribute__((noinline)) measure_one(uECC_Curve c, unsigned i) {
    int ok = 1;
    load_priv(i);
    mark(); ok &= uECC_shared_secret(pub2, priv, out, c); mark();
    mark(); ok &= uECC_compute_public_key(priv, out, c); mark();
    rng_idx = (i + 1) & 3;
    mark(); ok &= uECC_sign(priv, hash, sizeof(hash), out, c); mark();
    return ok;
}
int main(void) {
    uECC_Curve c = CT_CURVE(); uECC_set_rng(fixed_k_rng); load_static();
    expected = 1;
    int ok = 1; volatile unsigned i;
    for (i = 0; i < 4; i++) {
        ok &= measure_one(c, i);
    }
    result = (uint32_t)ok;
    done();
    return 0;
}
"""
    d = os.path.join(td, f"p33a_L{L}_{opt.lstrip('-')}")
    os.makedirs(d, exist_ok=True)
    c = os.path.join(d, "t.c")
    elf = os.path.join(d, "t.elf")
    with open(c, "w") as f:
        f.write(src)
    with XCDSC_LOCK:
        subprocess.check_call(
            [tc.xcdsc, "-mcpu=33AK128MC106", f"-mdfp={tc.dfp_33a}",
             f"-Wl,--script={tc.pic33a_gld},--heap=0", opt, "-std=gnu99", "-I", REPO_ROOT,
             f"-DuECC_OPTIMIZATION_LEVEL={L}", *COMMON_FLAGS, c, "-o", elf],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    out = subprocess.check_output(
        [tools["pic33asim"], "-d", "dsPIC33AK128MC106", "--mark", "_mark", "--done", "_done", elf],
        text=True, timeout=240,
    )
    assert "result=1 expected=1" in out, f"dsPIC33A L{L} {opt} fail: {out}"
    marks = [int(x) for x in re.findall(r"@_mark (\d+)", out)]
    return parse_marks(marks)


def test_mips(tc, tools, L, opt, td):
    src = r"""
#include <stdint.h>
#include "uECC.c"
extern void q_write(const char *buf, unsigned n);
volatile uint32_t mcnt;
void __attribute__((noinline)) mark(void) { mcnt++; }
""" + KEYS_BODY + r"""
static int __attribute__((noinline)) measure_one(uECC_Curve c, unsigned i) {
    int ok = 1;
    load_priv(i);
    mark(); ok &= uECC_shared_secret(pub2, priv, out, c); mark();
    mark(); ok &= uECC_compute_public_key(priv, out, c); mark();
    rng_idx = (i + 1) & 3;
    mark(); ok &= uECC_sign(priv, hash, sizeof(hash), out, c); mark();
    return ok;
}
int main(void) {
    uECC_Curve c = CT_CURVE(); uECC_set_rng(fixed_k_rng); load_static();
    int ok = 1; volatile unsigned i;
    for (i = 0; i < 4; i++) {
        ok &= measure_one(c, i);
    }
    q_write(ok ? "PASS=1\n" : "PASS=0\n", 7);
    return ok ? 0 : 1;
}
"""
    d = os.path.join(td, f"mips_L{L}_{opt.lstrip('-')}")
    os.makedirs(d, exist_ok=True)
    c = os.path.join(d, "t.c")
    elf = os.path.join(d, "t.elf")
    with open(c, "w") as f:
        f.write(src)
    fl = ["-mprocessor=32MX795F512L", f"-mdfp={tc.dfp_m32mx}", opt, "-std=gnu99", "-DQEMU_HARNESS",
          "-I", REPO_ROOT, f"-DuECC_OPTIMIZATION_LEVEL={L}", *COMMON_FLAGS]
    subprocess.check_call(
        [tc.xc32, *fl, "-nostartfiles",
         "-T", os.path.join(HARNESS_DIR, "pic32_qemu.ld"),
         os.path.join(HARNESS_DIR, "pic32_crt0.S"), c, "-o", elf],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    mark_hex = _nm_symbol_hex(tc.xc32_nm, elf, "mark")
    p = subprocess.Popen(
        [tc.qemu_mipsel, "-cpu", "4KEc", "-d", "nochain,in_asm,exec", "-D", "/dev/stderr", elf],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    qc = subprocess.Popen([tools["qcount"], mark_hex], stdin=p.stderr, stdout=subprocess.PIPE, text=True)
    p.stderr.close()
    qout, _ = qc.communicate(timeout=300)
    pout = p.stdout.read()
    p.wait(timeout=30)
    assert "PASS=1" in pout, f"MIPS L{L} {opt} fail: {pout}"
    marks = [int(x) for x in re.findall(r"@mark (\d+)", qout)]
    return parse_marks(marks)


def test_riscv(tc, tools, arch, L, opt, td, use_clang=False):
    is_32 = arch.startswith("rv32")
    qemu = tc.qemu_riscv32 if is_32 else tc.qemu_riscv64
    d = os.path.join(td, f"{arch}_L{L}_{opt.lstrip('-')}")
    os.makedirs(d, exist_ok=True)
    c = os.path.join(d, "t.c")
    elf = os.path.join(d, "t.elf")
    if use_clang:
        src = r"""
#include <stdint.h>
#include <stddef.h>
#include "uECC.c"
static void sys_write(int fd, const void *buf, size_t len) {
    register long a0 __asm__("a0") = fd;
    register const void *a1 __asm__("a1") = buf;
    register size_t a2 __asm__("a2") = len;
    register long a7 __asm__("a7") = 64;
    __asm__ volatile("ecall" : "+r"(a0) : "r"(a1), "r"(a2), "r"(a7) : "memory");
}
static void sys_exit(int code) {
    register long a0 __asm__("a0") = code;
    register long a7 __asm__("a7") = 93;
    __asm__ volatile("ecall" : : "r"(a0), "r"(a7) : "memory");
    for (;;);
}
void *memset(void *s, int c, size_t n) {
    uint8_t *p = s; while (n--) { *p++ = (uint8_t)c; __asm__ volatile("" ::: "memory"); } return s;
}
void *memcpy(void *d, const void *s, size_t n) {
    uint8_t *a = d; const uint8_t *b = s; while (n--) { *a++ = *b++; __asm__ volatile("" ::: "memory"); } return d;
}
volatile uint32_t mcnt;
void __attribute__((noinline)) mark(void) { mcnt++; }
""" + KEYS_BODY + r"""
static int __attribute__((noinline)) measure_one(uECC_Curve c, unsigned i) {
    int ok = 1;
    load_priv(i);
    mark(); ok &= uECC_shared_secret(pub2, priv, out, c); mark();
    mark(); ok &= uECC_compute_public_key(priv, out, c); mark();
    rng_idx = (i + 1) & 3;
    mark(); ok &= uECC_sign(priv, hash, sizeof(hash), out, c); mark();
    return ok;
}
void _start(void) {
    uECC_Curve c = CT_CURVE(); uECC_set_rng(fixed_k_rng); load_static();
    int ok = 1; volatile unsigned i;
    for (i = 0; i < 4; i++) {
        ok &= measure_one(c, i);
    }
    sys_write(1, ok ? "PASS=1\n" : "PASS=0\n", 7);
    sys_exit(ok ? 0 : 1);
}
"""
        with open(c, "w") as f:
            f.write(src)
        obj = os.path.join(d, "t.o")
        tflags = (["--target=riscv32-unknown-elf", "-march=rv32imac", "-mabi=ilp32"] if is_32
                  else ["--target=riscv64-unknown-elf", "-march=rv64imac", "-mabi=lp64"])
        lflags = (["-march=rv32imac", "-mabi=ilp32"] if is_32
                  else ["-march=rv64imac", "-mabi=lp64"])
        subprocess.check_call(
            [tc.clang, *tflags, opt, "-ffreestanding", "-I", REPO_ROOT,
             f"-DuECC_OPTIMIZATION_LEVEL={L}", *COMMON_FLAGS, "-c", c, "-o", obj],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        subprocess.check_call(
            [tc.riscv_gcc, *lflags, "-nostdlib", "-static", "-Wl,--no-relax", obj, "-o", elf, "-lgcc"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    else:
        src = r"""
#include <stdint.h>
#include <stdio.h>
#include "uECC.c"
volatile uint32_t mcnt;
void __attribute__((noinline)) mark(void) { mcnt++; }
""" + KEYS_BODY + r"""
static int __attribute__((noinline)) measure_one(uECC_Curve c, unsigned i) {
    int ok = 1;
    load_priv(i);
    mark(); ok &= uECC_shared_secret(pub2, priv, out, c); mark();
    mark(); ok &= uECC_compute_public_key(priv, out, c); mark();
    rng_idx = (i + 1) & 3;
    mark(); ok &= uECC_sign(priv, hash, sizeof(hash), out, c); mark();
    return ok;
}
int main(void) {
    uECC_Curve c = CT_CURVE(); uECC_set_rng(fixed_k_rng); load_static();
    int ok = 1; volatile unsigned i;
    for (i = 0; i < 4; i++) {
        ok &= measure_one(c, i);
    }
    printf(ok ? "PASS=1\n" : "PASS=0\n");
    return ok ? 0 : 1;
}
"""
        with open(c, "w") as f:
            f.write(src)
        mflags = ["-march=rv32imac", "-mabi=ilp32"] if is_32 else ["-march=rv64imac", "-mabi=lp64"]
        fl = [*mflags, opt, "-std=gnu99", "-I", REPO_ROOT, f"-DuECC_OPTIMIZATION_LEVEL={L}", *COMMON_FLAGS]
        subprocess.check_call([tc.riscv_gcc, *fl, c, "-o", elf],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    mark_hex = _nm_symbol_hex(tc.riscv_nm, elf, "mark")
    p = subprocess.Popen(
        [qemu, "-d", "nochain,in_asm,exec", "-D", "/dev/stderr", elf],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    qc = subprocess.Popen([tools["qcount"], mark_hex], stdin=p.stderr, stdout=subprocess.PIPE, text=True)
    p.stderr.close()
    qout, _ = qc.communicate(timeout=300)
    pout = p.stdout.read()
    rc = p.wait(timeout=30)
    assert rc == 0 and "PASS=1" in pout, f"{arch.upper()} L{L} {opt} fail (rc={rc}): {pout}"
    marks = [int(x) for x in re.findall(r"@mark (\d+)", qout)]
    return parse_marks(marks)


def test_x64(tc, tools, L, opt, td, use_clang=False):
    src = r"""
#include <stdint.h>
#include <stdio.h>
#include "uECC.c"
volatile uint32_t mcnt;
void __attribute__((noinline)) mark(void) { mcnt++; }
""" + KEYS_BODY + r"""
static int __attribute__((noinline)) measure_one(uECC_Curve c, unsigned i) {
    int ok = 1;
    load_priv(i);
    mark(); ok &= uECC_shared_secret(pub2, priv, out, c); mark();
    mark(); ok &= uECC_compute_public_key(priv, out, c); mark();
    rng_idx = (i + 1) & 3;
    mark(); ok &= uECC_sign(priv, hash, sizeof(hash), out, c); mark();
    return ok;
}
int main(void) {
    uECC_Curve c = CT_CURVE(); uECC_set_rng(fixed_k_rng); load_static();
    int ok = 1; volatile unsigned i;
    for (i = 0; i < 4; i++) {
        ok &= measure_one(c, i);
    }
    printf(ok ? "PASS=1\n" : "PASS=0\n");
    return ok ? 0 : 1;
}
"""
    tag = f"x64_{'clang' if use_clang else 'gcc'}_L{L}_{opt.lstrip('-')}"
    d = os.path.join(td, tag)
    os.makedirs(d, exist_ok=True)
    c = os.path.join(d, "t.c")
    elf = os.path.join(d, "t.elf")
    with open(c, "w") as f:
        f.write(src)
    cc = tc.clang if use_clang else tc.gcc
    subprocess.check_call(
        [cc, opt, "-no-pie", "-std=gnu99", "-I", REPO_ROOT,
         f"-DuECC_OPTIMIZATION_LEVEL={L}", *COMMON_FLAGS, c, "-o", elf],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    mark_hex = _nm_symbol_hex(tc.host_nm, elf, "mark")
    p = subprocess.Popen(
        [tc.qemu_x86_64, "-d", "nochain,in_asm,exec", "-D", "/dev/stderr", elf],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    qc = subprocess.Popen([tools["qcount"], mark_hex], stdin=p.stderr, stdout=subprocess.PIPE, text=True)
    p.stderr.close()
    qout, _ = qc.communicate(timeout=300)
    pout = p.stdout.read()
    rc = p.wait(timeout=30)
    assert rc == 0 and "PASS=1" in pout, f"{tag} fail (rc={rc}): {pout}"
    marks = [int(x) for x in re.findall(r"@mark (\d+)", qout)]
    return parse_marks(marks)


def test_aarch64_clang(tc, tools, L, opt, td):
    src = r"""
#include <stdint.h>
#include <stddef.h>
#include "uECC.c"
static void sys_write(int fd, const void *buf, size_t len) {
    register long x0 __asm__("x0") = fd;
    register const void *x1 __asm__("x1") = buf;
    register size_t x2 __asm__("x2") = len;
    register long x8 __asm__("x8") = 64;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
}
static void sys_exit(int code) {
    register long x0 __asm__("x0") = code;
    register long x8 __asm__("x8") = 93;
    __asm__ volatile("svc #0" : : "r"(x0), "r"(x8) : "memory");
    for (;;);
}
void *memset(void *s, int c, size_t n) {
    uint8_t *p = s; while (n--) { *p++ = (uint8_t)c; __asm__ volatile("" ::: "memory"); } return s;
}
void *memcpy(void *d, const void *s, size_t n) {
    uint8_t *a = d; const uint8_t *b = s; while (n--) { *a++ = *b++; __asm__ volatile("" ::: "memory"); } return d;
}
volatile uint32_t mcnt;
void __attribute__((noinline)) mark(void) { mcnt++; }
""" + KEYS_BODY + r"""
static int __attribute__((noinline)) measure_one(uECC_Curve c, unsigned i) {
    int ok = 1;
    load_priv(i);
    mark(); ok &= uECC_shared_secret(pub2, priv, out, c); mark();
    mark(); ok &= uECC_compute_public_key(priv, out, c); mark();
    rng_idx = (i + 1) & 3;
    mark(); ok &= uECC_sign(priv, hash, sizeof(hash), out, c); mark();
    return ok;
}
void _start(void) {
    uECC_Curve c = CT_CURVE(); uECC_set_rng(fixed_k_rng); load_static();
    int ok = 1; volatile unsigned i;
    for (i = 0; i < 4; i++) {
        ok &= measure_one(c, i);
    }
    sys_write(1, ok ? "PASS=1\n" : "PASS=0\n", 7);
    sys_exit(ok ? 0 : 1);
}
"""
    tag = f"aarch64_clang_L{L}_{opt.lstrip('-')}"
    d = os.path.join(td, tag)
    os.makedirs(d, exist_ok=True)
    c = os.path.join(d, "t.c")
    elf = os.path.join(d, "t.elf")
    with open(c, "w") as f:
        f.write(src)
    subprocess.check_call(
        [tc.clang, "--target=aarch64-linux-gnu", "-fuse-ld=lld", "-nostdlib", "-static",
         "-ffreestanding", "-U__linux__", "-Uunix", "-U__unix__", "-U__unix",
         opt, "-I", REPO_ROOT, f"-DuECC_OPTIMIZATION_LEVEL={L}", *COMMON_FLAGS, c, "-o", elf],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    mark_hex = _nm_symbol_hex(tc.host_nm, elf, "mark")
    p = subprocess.Popen(
        [tc.qemu_aarch64, "-d", "nochain,in_asm,exec", "-D", "/dev/stderr", elf],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    qc = subprocess.Popen([tools["qcount"], mark_hex], stdin=p.stderr, stdout=subprocess.PIPE, text=True)
    p.stderr.close()
    qout, _ = qc.communicate(timeout=300)
    pout = p.stdout.read()
    rc = p.wait(timeout=30)
    assert rc == 0 and "PASS=1" in pout, f"{tag} fail (rc={rc}): {pout}"
    marks = [int(x) for x in re.findall(r"@mark (\d+)", qout)]
    return parse_marks(marks)


def run_one(tc, tools, arch, L, opt, td):
    if arch == "arm_m4":
        return test_arm(tc, "cortex-m4", "mps2-an386", L, opt, td, use_clang=False)
    if arch == "arm_m3":
        return test_arm(tc, "cortex-m3", "mps2-an385", L, opt, td, use_clang=False)
    if arch == "arm_m0":
        return test_arm(tc, "cortex-m0plus", "mps2-an385", L, opt, td, use_clang=False)
    if arch == "arm_m4_clang":
        return test_arm(tc, "cortex-m4", "mps2-an386", L, opt, td, use_clang=True)
    if arch == "arm_m3_clang":
        return test_arm(tc, "cortex-m3", "mps2-an385", L, opt, td, use_clang=True)
    if arch == "arm_m0_clang":
        return test_arm(tc, "cortex-m0plus", "mps2-an385", L, opt, td, use_clang=True)
    if arch == "avr":
        return test_avr(tc, tools, L, opt, td)
    if arch == "msp430_mpy32":
        return test_msp(tc, tools, L, opt, td, sw=False)
    if arch == "msp430_sw":
        return test_msp(tc, tools, L, opt, td, sw=True)
    if arch == "pic18":
        return test_pic18(tc, tools, L, opt, td)
    if arch == "pic24":
        return test_pic24(tc, tools, L, opt, td)
    if arch == "dspic33a":
        return test_dspic33a(tc, tools, L, opt, td)
    if arch == "mips":
        return test_mips(tc, tools, L, opt, td)
    if arch in ("rv32", "rv64"):
        return test_riscv(tc, tools, arch, L, opt, td, use_clang=False)
    if arch in ("rv32_clang", "rv64_clang"):
        return test_riscv(tc, tools, arch, L, opt, td, use_clang=True)
    if arch == "x64_gcc":
        return test_x64(tc, tools, L, opt, td, use_clang=False)
    if arch == "x64_clang":
        return test_x64(tc, tools, L, opt, td, use_clang=True)
    if arch == "aarch64_clang":
        return test_aarch64_clang(tc, tools, L, opt, td)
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
    if avail_set & {
        "mips", "rv32", "rv64", "rv32_clang", "rv64_clang",
        "x64_gcc", "x64_clang", "aarch64_clang",
    }:
        needed.append("qcount")
    for name in needed:
        tools[name] = tc.ensure_tool(name)
    return tools


def resolve_cc_opts(avail, cc_opts_arg, explicit_arches):
    """Return dict arch -> list of compiler -O flags to test."""
    arg = cc_opts_arg.strip()
    if arg == "all":
        return {a: list(TARGET_CC_OPTS[a]) for a in avail}
    if arg == "default":
        return {a: [TARGET_CC_OPTS[a][0]] for a in avail}
    req = []
    for tok in arg.split(","):
        tok = tok.strip()
        if not tok:
            continue
        if not tok.startswith("-"):
            tok = "-" + tok
        if tok not in ALL_KNOWN_CC_OPTS:
            raise SystemExit(
                f"Unknown compiler optimization flag {tok!r}. "
                f"Valid: all, default, or comma-separated subset of {','.join(ALL_KNOWN_CC_OPTS)}"
            )
        if tok not in req:
            req.append(tok)
    if not req:
        raise SystemExit("Empty --cc-opts specification.")
    out = {}
    for a in avail:
        supported = [o for o in req if o in TARGET_CC_OPTS[a]]
        if not supported:
            if explicit_arches:
                raise SystemExit(
                    f"Target {a} does not support any of {','.join(req)} "
                    f"(supported: {','.join(TARGET_CC_OPTS[a])})"
                )
            continue
        out[a] = supported
    if not out:
        raise SystemExit(f"No available target supports any of --cc-opts={cc_opts_arg}.")
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--list", action="store_true", help="List detected/skipped targets and exit")
    ap.add_argument("--arches", help=f"Comma-separated subset of targets ({','.join(ALL_TARGETS)})")
    ap.add_argument("--curve", choices=sorted(CURVE_CONFIGS), default="secp256r1", help="Curve to verify (default: secp256r1)")
    ap.add_argument("--levels", default="1,2,3,4,5,6", help="Comma-separated uECC optimization levels (default: 1,2,3,4,5,6)")
    ap.add_argument("--cc-opts", default="all",
                    help="Compiler optimization flags: 'all' (all supported common flags per target, default), "
                         "'default' (one default flag per target), or comma-separated list (e.g. O1,O2,O3,Os,Oz or --cc-opts=-O2,-O3)")
    ap.add_argument("--ct0", action="store_true", help="Compile with uECC_CONSTANT_TIME=0 instead of 1")
    ap.add_argument("--extra-flag", action="append", default=[], help="Extra compiler -D flag (repeatable; overrides matching -D)")
    ap.add_argument("-j", "--jobs", type=int, default=min(12, max(2, os.cpu_count() or 4)),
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
        if avail:
            print("Supported --cc-opts per target:")
            for a in avail:
                print(f"  - {a:18s}: {', '.join(TARGET_CC_OPTS[a])}")
        return
    if not avail:
        raise SystemExit("No cycle/instruction-accurate targets available for constant-time verification.")

    levels = [int(x.strip()) for x in args.levels.split(",") if x.strip()]
    opt_map = resolve_cc_opts(avail, args.cc_opts, bool(req))
    run_arches = [a for a in avail if a in opt_map]
    tools = prepare_tools(tc, run_arches)
    jobs = [(a, L, opt) for a in run_arches for L in levels for opt in opt_map[a]]
    print(f"Checking 0-spread constant-time execution ({args.curve}) across {len(run_arches)} targets, "
          f"levels {levels}, cc-opts={args.cc_opts} ({len(jobs)} total configs)...")

    fails = []
    rows = []
    with tempfile.TemporaryDirectory(prefix="uecc_ct_") as td:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as ex:
            futs = {(a, L, opt): ex.submit(run_one, tc, tools, a, L, opt, td) for a, L, opt in jobs}
            for (a, L, opt), f in futs.items():
                try:
                    es, ks, ss = f.result()
                    se, sk, ssi = max(es) - min(es), max(ks) - min(ks), max(ss) - min(ss)
                    rows.append((a, L, opt, min(es), se, min(ks), sk, min(ss), ssi, None))
                    if se or sk or ssi:
                        fails.append((a, L, opt, se, sk, ssi))
                except Exception as e:
                    rows.append((a, L, opt, 0, -1, 0, -1, 0, -1, str(e)))
                    fails.append((a, L, opt, str(e)))

    rows.sort(key=lambda r: (run_arches.index(r[0]), r[1], TARGET_CC_OPTS[r[0]].index(r[2])))
    print(f"\n{'arch':14s} {'L':2s} {'opt':3s} | {'ECDH':>10s} {'spr':>6s} | {'KeyGen':>10s} {'spr':>6s} | {'Sign':>10s} {'spr':>6s}")
    print("-" * 81)
    for a, L, opt, me, se, mk, sk, ms, ssi, err in rows:
        if err:
            print(f"{a:14s} L{L} {opt:3s} | ERROR: {err}")
        else:
            st = "OK" if (se == 0 and sk == 0 and ssi == 0) else "LEAK!"
            print(f"{a:14s} L{L} {opt:3s} | {me:10d} {se:6d} | {mk:10d} {sk:6d} | {ms:10d} {ssi:6d}  {st}")

    if fails:
        print(f"\nFAILED ({len(fails)}): {fails}")
        sys.exit(1)
    print(f"\nALL {len(rows)} CONFIGURATIONS VERIFIED 0-SPREAD ON ECDH, KEYGEN, AND SIGN!")


if __name__ == "__main__":
    main()
