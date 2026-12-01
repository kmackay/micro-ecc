#!/usr/bin/env python3
"""Benchmark micro-ecc code size, RAM/stack usage, and speed across available targets.

Auto-detects installed cross-compilers, Microchip DFPs, QEMU binaries, and host
tools, builds any needed bundled simulators on demand, and benchmarks the checked-out
repository across optimization levels (default L1-L6) for all available architectures.

Supports Weierstrass modes (p256, mc5, p256_ecdh, individual curves), standalone
Curve25519 modes (x25519, ed25519), secp256k1 L6 GLV delta comparison (k256_glv),
optional target variants (msp430_mpy16, x64_adx), JSON export/re-rendering
(--json / --from-json), and ready-to-paste Markdown table generation (--markdown).
"""
import argparse
import concurrent.futures
import json
import os
import platform
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import toolchains as tc_mod
from toolchains import (
    ALL5, HARNESS_DIR, REPO_ROOT, XC16_LOCK, XCDSC_LOCK,
    cdefs, parse_gnu_size, parse_pic_sym, print_target_status, select_targets,
)

ALL_TARGETS = [
    "arm_m4", "arm_m3", "arm_m0", "avr",
    "msp430_mpy32", "msp430_sw",
    "pic18", "pic24", "dspic33a", "mips", "rv32", "rv64", "x64",
]

VARIANT_TARGETS = ["msp430_mpy16", "x64_adx"]

CANONICAL_TARGETS = [
    "arm_m4", "arm_m3", "arm_m0", "avr",
    "msp430_mpy32", "msp430_mpy16", "msp430_sw",
    "pic18", "pic24", "dspic33a", "mips", "rv32", "rv64", "x64", "x64_adx",
]

ARCH_UNITS = {
    "arm_m4": "icount",
    "arm_m3": "icount",
    "arm_m0": "icount",
    "avr": "cycles",
    "msp430_mpy32": "cycles",
    "msp430_mpy16": "cycles",
    "msp430_sw": "cycles",
    "pic18": "cycles",
    "pic24": "cycles",
    "dspic33a": "cycles",
    "mips": "insns",
    "rv32": "insns",
    "rv64": "insns",
    "x64": "us",
    "x64_adx": "us",
}

ARCH_LABELS = {
    "arm_m4": "ARM Cortex-M4",
    "arm_m3": "ARM Cortex-M3",
    "arm_m0": "ARM Cortex-M0+",
    "avr": "AVR (ATmega2560)",
    "msp430_mpy32": "MSP430 (MPY32)",
    "msp430_mpy16": "MSP430 (MPY16)",
    "msp430_sw": "MSP430 (SW mult)",
    "pic18": "PIC18 (XC8)",
    "pic24": "16-bit PIC (PIC24/dsPIC)",
    "dspic33a": "dsPIC33A (XC-DSC)",
    "mips": "MIPS32 (PIC32, XC32)",
    "rv32": "RISC-V (RV32IMAC)",
    "rv64": "RISC-V (RV64IMAC)",
    "x64": "x86-64 (`gcc -O2`)",
    "x64_adx": "x86-64 (`-mbmi2 -madx`)",
}

# Mode registry: name -> (kind, curves, bench_curve, mode_extra, display_label)
MODE_REGISTRY = {
    "p256": ("weierstrass", ("secp256r1",), "secp256r1", [], "Single-curve `secp256r1`"),
    "mc5": ("weierstrass", ALL5, "secp256r1", [], "All 5 curves enabled (`mc5`, timed on `secp256r1`)"),
    "p256_ecdh": (
        "weierstrass_ecdh", ("secp256r1",), "secp256r1", ["-DuECC_SUPPORTS_ECDSA=0"],
        "Single-curve `secp256r1` (ECDH-only, `uECC_SUPPORTS_ECDSA=0`)",
    ),
    "secp160r1": ("weierstrass", ("secp160r1",), "secp160r1", [], "Single-curve `secp160r1`"),
    "secp192r1": ("weierstrass", ("secp192r1",), "secp192r1", [], "Single-curve `secp192r1`"),
    "secp224r1": ("weierstrass", ("secp224r1",), "secp224r1", [], "Single-curve `secp224r1`"),
    "secp256r1": ("weierstrass", ("secp256r1",), "secp256r1", [], "Single-curve `secp256r1`"),
    "secp256k1": ("weierstrass", ("secp256k1",), "secp256k1", [], "Single-curve `secp256k1`"),
    "secp384r1": ("weierstrass", ("secp384r1",), "secp384r1", [], "Single-curve `secp384r1`"),
    "brainpoolP256r1": ("weierstrass", ("brainpoolP256r1",), "brainpoolP256r1", [], "Single-curve `brainpoolP256r1`"),
    "brainpoolP384r1": ("weierstrass", ("brainpoolP384r1",), "brainpoolP384r1", [], "Single-curve `brainpoolP384r1`"),
    "x25519": ("x25519", (), "x25519", ["-DuECC_SUPPORTS_x25519=1"], "Opt-In X25519"),
    "ed25519": ("ed25519", (), "ed25519", ["-DuECC_SUPPORTS_ed25519=1"], "Opt-In Ed25519"),
    "k256_glv": ("k256_glv", ("secp256k1",), "secp256k1", [], "`secp256k1` GLV Impact (L6)"),
}

VALID_MODES = list(MODE_REGISTRY.keys())
WEIERSTRASS_MODES = [m for m, info in MODE_REGISTRY.items() if info[0] in ("weierstrass", "weierstrass_ecdh")]

KIND_OPS = {
    "weierstrass": ("ecdh", "keygen", "sign", "ver"),
    "weierstrass_ecdh": ("ecdh", "keygen"),
    "x25519": ("ecdh", "keygen"),
    "ed25519": ("keygen", "sign", "ver"),
}

KEYS_P256_CONSTS = r"""
static const uint8_t PRIV1[32] = {0xc9,0xaf,0xa9,0xd8,0x45,0xba,0x75,0x16,0x6b,0x5c,0x21,0x57,0x67,0xb1,0xd6,0x93,0x4e,0x50,0xc3,0xdb,0x36,0xe8,0x9b,0x12,0x7b,0x8a,0x62,0x2b,0x12,0x0f,0x67,0x21};
static const uint8_t PUB1[64]  = {0x60,0xfe,0xd4,0xba,0x25,0x5a,0x9d,0x31,0xc9,0x61,0xeb,0x74,0xc6,0x35,0x6d,0x68,0xc0,0x49,0xb8,0x92,0x3b,0x61,0xfa,0x6c,0xe6,0x69,0x62,0x2e,0x60,0xf2,0x9f,0xb6,0x79,0x03,0xfe,0x10,0x08,0xb8,0xbc,0x99,0xa4,0x1a,0xe9,0xe9,0x56,0x28,0xbc,0x64,0xf2,0xf1,0xb2,0x0c,0x2d,0x7e,0x9f,0x51,0x77,0xa3,0xc2,0x94,0xd4,0x46,0x22,0x99};
static const uint8_t PUB2[64]  = {0x1c,0xcb,0xe9,0x1c,0x07,0x5f,0xc7,0xf4,0xf0,0x33,0xbf,0xa2,0x48,0xdb,0x8f,0xcc,0xd3,0x56,0x5d,0xe9,0x4b,0xbf,0xb1,0x2f,0x3c,0x59,0xff,0x46,0xc2,0x71,0xbf,0x83,0xce,0x40,0x14,0xc6,0x88,0x11,0xf9,0xa2,0x1a,0x1f,0xdb,0x2c,0x0e,0x61,0x13,0xe0,0x6d,0xb7,0xca,0x93,0xb7,0x40,0x4e,0x78,0xdc,0x7c,0xcd,0x5c,0xa8,0x9a,0x4c,0xa9};
static const uint8_t S_EXP[32] = {0x87,0x4c,0xc8,0x8b,0xaf,0x56,0x77,0x2e,0xba,0x61,0xb4,0xcc,0xb2,0x40,0xed,0x93,0xd9,0x6f,0x23,0x45,0xb3,0x46,0xd0,0xe7,0xf9,0xd5,0x8a,0x3a,0x55,0x55,0x35,0xd0};
"""

KEYS_X25519 = r"""
/* RFC 7748 Section 6.1 Alice/Bob vectors */
static const uint8_t X_PRIV[32] = {0x77,0x07,0x6d,0x0a,0x73,0x18,0xa5,0x7d,0x3c,0x16,0xc1,0x72,0x51,0xb2,0x66,0x45,0xdf,0x4c,0x2f,0x87,0xeb,0xc0,0x99,0x2a,0xb1,0x77,0xfb,0xa5,0x1d,0xb9,0x2c,0x2a};
static const uint8_t X_PUB[32]  = {0xde,0x9e,0xdb,0x7d,0x7b,0x7d,0xc1,0xb4,0xd3,0x5b,0x61,0xc2,0xec,0xe4,0x35,0x37,0x3f,0x83,0x43,0xc8,0x5b,0x78,0x67,0x4d,0xad,0xfc,0x7e,0x14,0x6f,0x88,0x2b,0x4f};
static const uint8_t X_PK_EXP[32] = {0x85,0x20,0xf0,0x09,0x89,0x30,0xa7,0x54,0x74,0x8b,0x7d,0xdc,0xb4,0x3e,0xf7,0x5a,0x0d,0xbf,0x3a,0x0d,0x26,0x38,0x1a,0xf4,0xeb,0xa4,0xa9,0x8e,0xaa,0x9b,0x4e,0x6a};
static const uint8_t X_DH_EXP[32] = {0x4a,0x5d,0x9d,0x5b,0xa4,0xce,0x2d,0xe1,0x72,0x8e,0x3b,0xf4,0x80,0x35,0x0f,0x25,0xe0,0x7e,0x21,0xc9,0x47,0xd1,0x9e,0x33,0x76,0xf0,0x9b,0x3c,0x1e,0x16,0x17,0x42};
static uint8_t x_priv[32], x_pub[32], x_sec[32], x_pk[32];
static void load_keys(void) {
    unsigned i;
    for (i = 0; i < 32; ++i) { x_priv[i] = X_PRIV[i]; x_pub[i] = X_PUB[i]; }
}
static int chk_x_sec(void) {
    unsigned i; for (i = 0; i < 32; ++i) if (x_sec[i] != X_DH_EXP[i]) return 0; return 1;
}
static int chk_x_pk(void) {
    unsigned i; for (i = 0; i < 32; ++i) if (x_pk[i] != X_PK_EXP[i]) return 0; return 1;
}
"""

KEYS_ED25519 = r"""
/* RFC 8032 Section 7.1 Test 1 seed/public key + 32-byte message */
static const uint8_t ED_SK[32] = {0x9d,0x61,0xb1,0x9d,0xef,0xfd,0x5a,0x60,0xba,0x84,0x4a,0xf4,0x92,0xec,0x2c,0xc4,0x44,0x49,0xc5,0x69,0x7b,0x32,0x69,0x19,0x70,0x3b,0xac,0x03,0x1c,0xae,0x7f,0x60};
static const uint8_t ED_PK_EXP[32] = {0xd7,0x5a,0x98,0x01,0x82,0xb1,0x0a,0xb7,0xd5,0x4b,0xfe,0xd3,0xc9,0x64,0x07,0x3a,0x0e,0xe1,0x72,0xf3,0xda,0xa6,0x23,0x25,0xaf,0x02,0x1a,0x68,0xf7,0x07,0x51,0x1a};
static const uint8_t ED_MSG[32] = {0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5};
static uint8_t ed_sk[32], ed_pk[32], ed_msg[32], ed_sig[64];
static void load_keys(void) {
    unsigned i;
    for (i = 0; i < 32; ++i) { ed_sk[i] = ED_SK[i]; ed_msg[i] = ED_MSG[i]; }
}
static int chk_ed_pk(void) {
    unsigned i; for (i = 0; i < 32; ++i) if (ed_pk[i] != ED_PK_EXP[i]) return 0; return 1;
}
"""


def _check_x64_adx(tc):
    ok, reason = tc.check_runtime("x64", need_timing=True)
    if not ok:
        return False, reason
    mach = platform.machine().lower()
    if mach not in ("x86_64", "amd64"):
        return False, f"host architecture is {mach}, not x86_64"
    # Check CPU supports both BMI2 and ADX before running -mbmi2 -madx binaries.
    if os.path.isfile("/proc/cpuinfo"):
        try:
            with open("/proc/cpuinfo") as f:
                for line in f:
                    if line.startswith("flags"):
                        flags = set(line.split(":", 1)[1].split())
                        missing = [fl for fl in ("bmi2", "adx") if fl not in flags]
                        if missing:
                            return False, f"host CPU lacks {', '.join(missing)}"
                        return True, ""
        except OSError:
            pass
    if sys.platform == "darwin":
        try:
            out = subprocess.check_output(
                ["sysctl", "-n", "machdep.cpu.leaf7_features"],
                stderr=subprocess.DEVNULL, text=True,
            ).lower().split()
            missing = [fl for fl in ("bmi2", "adx") if fl not in out]
            if missing:
                return False, f"host CPU lacks {', '.join(missing)}"
            return True, ""
        except Exception:
            pass
    return False, "could not confirm host CPU BMI2/ADX support"


def check_bench_target(tc, arch):
    if arch == "x64_adx":
        return _check_x64_adx(tc)
    return tc.check_runtime(arch, need_timing=True)


def wm_code(size, upward=False):
    if upward:
        return f"""
static volatile uintptr_t wm_ptr;
__attribute__((noinline)) static void wm_paint(void) {{
    volatile uint8_t buf[{size}];
    unsigned i;
    for (i = 0; i < {size}; ++i) buf[i] = 0x5Au;
    wm_ptr = (uintptr_t)&buf[0];
}}
__attribute__((noinline)) static uint16_t wm_used(void) {{
    const volatile uint8_t *p = (const volatile uint8_t *)wm_ptr;
    unsigned i = {size};
    while (i > 0 && p[i - 1] == 0x5Au) --i;
    return (uint16_t)i;
}}
"""
    return f"""
static volatile uintptr_t wm_ptr;
__attribute__((noinline)) static void wm_paint(void) {{
    volatile uint8_t buf[{size}];
    unsigned i;
    for (i = 0; i < {size}; ++i) buf[i] = 0x5Au;
    wm_ptr = (uintptr_t)&buf[0];
}}
__attribute__((noinline)) static uint16_t wm_used(void) {{
    const volatile uint8_t *p = (const volatile uint8_t *)wm_ptr;
    unsigned i = 0;
    while (i < {size} && p[i] == 0x5Au) ++i;
    return (uint16_t)({size} - i);
}}
"""


def _payload_and_ops(kind, bench_curve, use_make_key):
    """Return (payload_c, setup_c, ops) where ops is a 4-tuple for (ecdh, keygen, sign, ver).

    Each op entry is (key, active, call_expr, post_check_stmt).
    """
    if kind == "x25519":
        ops = (
            ("ecdh", True, "ok &= uECC_x25519_shared_secret(x_pub, x_priv, x_sec)", "ok &= chk_x_sec();"),
            ("keygen", True, "uECC_x25519_public_key(x_priv, x_pk)", "ok &= chk_x_pk();"),
            ("sign", False, "", ""),
            ("ver", False, "", ""),
        )
        return KEYS_X25519, "    load_keys();\n    int ok = 1;\n", ops

    if kind == "ed25519":
        ops = (
            ("ecdh", False, "", ""),
            ("keygen", True, "uECC_ed25519_public_key(ed_sk, ed_pk)", "ok &= chk_ed_pk();"),
            ("sign", True, "uECC_ed25519_sign_with_public_key(ed_sk, ed_pk, ed_msg, 32u, ed_sig)", ""),
            ("ver", True, "ok &= uECC_ed25519_verify(ed_pk, ed_msg, 32u, ed_sig)", ""),
        )
        return KEYS_ED25519, "    load_keys();\n    int ok = 1;\n", ops

    # Weierstrass (full or ECDH-only)
    has_ecdsa = (kind == "weierstrass")
    is_384 = bench_curve in ("secp384r1", "brainpoolP384r1")
    ksz = 48 if is_384 else 32
    psz = 96 if is_384 else 64
    hsz = 48 if is_384 else 32
    use_p256_vec = (bench_curve == "secp256r1" and not use_make_key)

    rng_c = (
        "static uint32_t prng = 0x13579BDFUL;\n"
        "static int det_rng(uint8_t *d, unsigned s) { "
        "while (s--) { prng ^= prng << 13; prng ^= prng >> 17; prng ^= prng << 5; *d++ = (uint8_t)prng; } "
        "return 1; }\n"
    )
    parts = [rng_c]
    if use_p256_vec:
        parts.append(KEYS_P256_CONSTS)
    if has_ecdsa:
        parts.append(
            f"static uint8_t priv1[{ksz}], pub1[{psz}], pub2[{psz}], hash[{hsz}], s1[{ksz}], sig[{psz}], pub_tmp[{psz}];\n"
        )
    else:
        parts.append(
            f"static uint8_t priv1[{ksz}], pub1[{psz}], pub2[{psz}], s1[{ksz}], pub_tmp[{psz}];\n"
        )

    load_lines = ["static void load_keys(void) {", "    unsigned i;"]
    if use_p256_vec:
        load_lines.append("    for (i = 0; i < 32; ++i) { priv1[i] = PRIV1[i]; }")
        load_lines.append("    for (i = 0; i < 64; ++i) { pub1[i] = PUB1[i]; pub2[i] = PUB2[i]; }")
    if has_ecdsa:
        load_lines.append(f"    for (i = 0; i < {hsz}; ++i) {{ hash[i] = 0xa5u; }}")
    if not use_p256_vec and not has_ecdsa:
        load_lines.append("    (void)i;")
    load_lines.append("}")
    parts.append("\n".join(load_lines) + "\n")

    if use_p256_vec:
        parts.append(
            "static int chk_s1(void) {\n"
            "    unsigned i; for (i = 0; i < 32; ++i) if (s1[i] != S_EXP[i]) return 0; return 1;\n"
            "}\n"
        )

    setup = (
        f"    uECC_Curve c = uECC_{bench_curve}();\n"
        "    uECC_set_rng(det_rng);\n"
        "    load_keys();\n"
        "    int ok = 1;\n"
    )
    if not use_p256_vec:
        setup += (
            "    ok &= uECC_make_key(pub1, priv1, c);\n"
            "    ok &= uECC_make_key(pub2, s1, c);\n"
        )

    ops = (
        ("ecdh", True, "ok &= uECC_shared_secret(pub2, priv1, s1, c)", "ok &= chk_s1();" if use_p256_vec else ""),
        ("keygen", True, "ok &= uECC_compute_public_key(priv1, pub_tmp, c)", ""),
        ("sign", has_ecdsa, f"ok &= uECC_sign(priv1, hash, {hsz}u, sig, c)" if has_ecdsa else "", ""),
        ("ver", has_ecdsa, f"ok &= uECC_verify(pub1, hash, {hsz}u, sig, c)" if has_ecdsa else "", ""),
    )
    return "".join(parts), setup, ops


def gen_bench_c(arch, kind, bench_curve, use_make_key=False):
    payload, setup, ops = _payload_and_ops(kind, bench_curve, use_make_key)
    is_384 = bench_curve in ("secp384r1", "brainpoolP384r1")
    op_vars = {
        "ecdh": ("t_ecdh", "se", "ECDH="),
        "keygen": ("t_kg", "sk", " KG="),
        "sign": ("t_sign", "ss", " SIGN="),
        "ver": ("t_ver", "sv", " VER="),
    }

    if arch in ("arm_m4", "arm_m3", "arm_m0"):
        wm = wm_code(5120 if is_384 else 4096, upward=False)
        body = []
        for k, active, call, chk in ops:
            tv, sv, _ = op_vars[k]
            if active:
                body.append(f"    wm_paint(); s = t0(); {call}; {tv} = dt(s); {sv} = wm_used();")
                if chk:
                    body.append(f"    {chk}")
        return f"""#include <stdint.h>
#include <stddef.h>
#include "uECC.c"
__attribute__((optimize("no-tree-loop-distribute-patterns")))
void *memset(void *s, int c, size_t n) {{ uint8_t *p = s; while (n--) *p++ = (uint8_t)c; return s; }}
__attribute__((optimize("no-tree-loop-distribute-patterns")))
void *memcpy(void *d, const void *s, size_t n) {{ uint8_t *a = d; const uint8_t *b = s; while (n--) *a++ = *b++; return d; }}
#define SYST_CSR (*(volatile uint32_t *)0xE000E010u)
#define SYST_RVR (*(volatile uint32_t *)0xE000E014u)
#define SYST_CVR (*(volatile uint32_t *)0xE000E018u)
static void semi_puts(const char *s) {{ __asm__ volatile("movs r0, #4\\n\\tmov r1, %0\\n\\tbkpt 0xab" : : "l"(s) : "r0", "r1", "memory"); }}
static void semi_exit(int c) {{ uint32_t a = c ? 1u : 0x20026u; __asm__ volatile("movs r0, #0x18\\n\\tmov r1, %0\\n\\tbkpt 0xab" : : "l"(a) : "r0", "r1", "memory"); for (;;); }}
static void putu(uint32_t v) {{ char b[16], o[16]; int i=0, k=0; if (!v) b[i++]='0'; while (v) {{ b[i++]='0'+(v%10u); v/=10u; }} while (i--) o[k++]=b[i]; o[k]=0; semi_puts(o); }}
static inline uint32_t t0(void) {{ SYST_CVR = 0; return SYST_CVR; }}
static inline uint32_t dt(uint32_t s) {{ uint32_t e = SYST_CVR; return ((s - e) & 0x00FFFFFFu) * 40u; }}
{payload}{wm}
static void run(void) {{
    SYST_RVR = 0x00FFFFFFu; SYST_CVR = 0; SYST_CSR = 5;
{setup}    uint32_t s = 0, t_ecdh = 0, t_kg = 0, t_sign = 0, t_ver = 0;
    uint16_t se = 0, sk = 0, ss = 0, sv = 0;
    (void)s;
{chr(10).join(body)}
    semi_puts("OK="); putu((uint32_t)ok);
    semi_puts(" ECDH="); putu(t_ecdh); semi_puts(" KG="); putu(t_kg);
    semi_puts(" SIGN="); putu(t_sign); semi_puts(" VER="); putu(t_ver);
    semi_puts(" SE="); putu(se); semi_puts(" SK="); putu(sk);
    semi_puts(" SS="); putu(ss); semi_puts(" SV="); putu(sv); semi_puts("\\n");
    semi_exit(ok ? 0 : 1);
}}
extern uint32_t __etext, __data_start__, __data_end__, __bss_start__, __bss_end__, __StackTop;
void Reset_Handler(void) {{
    uint32_t *s=&__etext, *d=&__data_start__; while (d<&__data_end__) *d++=*s++;
    d=&__bss_start__; while (d<&__bss_end__) *d++=0; run();
}}
__attribute__((section(".isr_vector"), used)) const void *vt[16] = {{ &__StackTop, Reset_Handler }};
"""

    if arch == "avr":
        wm = wm_code(3584 if is_384 else 2560, upward=False)
        body = []
        for k, active, call, chk in ops:
            _, sv, pfx = op_vars[k]
            if active:
                body.append(f'    wm_paint(); ps("{pfx}"); MON(); {call}; MOFF(); {sv} = wm_used();')
                if chk:
                    body.append(f"    {chk}")
            else:
                body.append(f'    ps("{pfx}0");')
        return f"""#include <stdint.h>
#include "uECC.c"
#ifndef UDR0
#define UDR0 (*(volatile uint8_t *)0x00C6)
#endif
#define MON()  (*(volatile uint8_t *)0x00F0 = 1)
#define MOFF() (*(volatile uint8_t *)0x00F1 = 1)
#define EXIT(x) (*(volatile uint8_t *)0x00FF = (x))
static void ps(const char *s) {{ while (*s) UDR0 = *s++; }}
static void pu(uint16_t v) {{ char b[8]; int i=0; if (!v) b[i++]='0'; while (v) {{ b[i++]='0'+(v%10u); v/=10u; }} while (i--) UDR0=b[i]; }}
{payload}{wm}
int main(void) {{
{setup}    uint16_t se = 0, sk = 0, ss = 0, sv = 0;
{chr(10).join(body)}
    ps(" SE="); pu(se); ps(" SK="); pu(sk); ps(" SS="); pu(ss); ps(" SV="); pu(sv);
    ps(ok ? " OK=1\\n" : " OK=0\\n");
    EXIT(ok ? 0 : 1);
    return 0;
}}
"""

    if arch in ("msp430_mpy32", "msp430_mpy16", "msp430_sw"):
        wm = wm_code(3584 if is_384 else 2560, upward=False)
        body = []
        for k, active, call, chk in ops:
            _, sv, pfx = op_vars[k]
            if active:
                body.append(f'    wm_paint(); ps("{pfx}"); MON(); {call}; MOFF(); {sv} = wm_used();')
                if chk:
                    body.append(f"    {chk}")
            else:
                body.append(f'    ps("{pfx}0");')
        return f"""#include <stdint.h>
#include "uECC.c"
#define PUTC(c) (*(volatile uint8_t *)0x01F2 = (c))
#define MON()   (*(volatile uint8_t *)0x01F0 = 1)
#define MOFF()  (*(volatile uint8_t *)0x01F1 = 1)
#define EXIT(x) (*(volatile uint8_t *)0x01FF = (x))
static void ps(const char *s) {{ while (*s) PUTC(*s++); }}
static void pu(uint16_t v) {{ char b[8]; int i=0; if (!v) b[i++]='0'; while (v) {{ b[i++]='0'+(v%10u); v/=10u; }} while (i--) PUTC(b[i]); }}
{payload}{wm}
int main(void) {{
{setup}    uint16_t se = 0, sk = 0, ss = 0, sv = 0;
{chr(10).join(body)}
    ps(" SE="); pu(se); ps(" SK="); pu(sk); ps(" SS="); pu(ss); ps(" SV="); pu(sv);
    ps(ok ? " OK=1\\n" : " OK=0\\n");
    EXIT(ok ? 0 : 1);
    return 0;
}}
"""

    if arch == "pic18":
        body = []
        for _, active, call, chk in ops:
            if active:
                body.append(f"    mark(); {call}; mark();")
                if chk:
                    body.append(f"    {chk}")
        return f"""#include <xc.h>
#include <stdint.h>
#pragma config WDTE = OFF
#include "uECC.c"
volatile uint8_t result, expected, mcnt;
void __attribute__((noinline)) mark(void) {{ mcnt++; }}
void __attribute__((noinline)) done(void) {{ for (;;) {{}} }}
{payload}
int main(void) {{
    expected = 1;
{setup}{chr(10).join(body)}
    result = (uint8_t)ok;
    done();
    return 0;
}}
"""

    if arch == "pic24":
        wm = wm_code(3584 if is_384 else 2560, upward=True)
        body = []
        for k, active, call, chk in ops:
            _, sv, _ = op_vars[k]
            if active:
                body.append(f"    wm_paint(); mark(); {call}; mark(); g_{sv} = wm_used();")
                if chk:
                    body.append(f"    {chk}")
            else:
                body.append(f"    g_{sv} = 0;")
        return f"""#include <xc.h>
#include <stdint.h>
#pragma config FWDTEN = OFF
#include "uECC.c"
volatile uint16_t result, expected, mcnt;
volatile uint16_t g_se, g_sk, g_ss, g_sv;
void __attribute__((noinline)) mark(void) {{ mcnt++; }}
void __attribute__((noinline)) done(void) {{ for (;;) {{}} }}
{payload}{wm}
int main(void) {{
    expected = 1;
{setup}{chr(10).join(body)}
    result = (uint16_t)ok;
    done();
    return 0;
}}
"""

    if arch == "dspic33a":
        wm = wm_code(4096 if is_384 else 3072, upward=True)
        body = []
        for k, active, call, chk in ops:
            _, sv, _ = op_vars[k]
            if active:
                body.append(f"    wm_paint(); mark(); {call}; mark(); g_{sv} = wm_used();")
                if chk:
                    body.append(f"    {chk}")
            else:
                body.append(f"    g_{sv} = 0;")
        return f"""#include <xc.h>
#include <stdint.h>
#include "uECC.c"
volatile uint32_t result, expected, mcnt;
volatile uint32_t g_se, g_sk, g_ss, g_sv;
void __attribute__((noinline)) mark(void) {{ mcnt++; }}
void __attribute__((noinline)) done(void) {{ for (;;) {{}} }}
{payload}{wm}
int main(void) {{
    expected = 1;
{setup}{chr(10).join(body)}
    result = (uint32_t)ok;
    done();
    return 0;
}}
"""

    if arch == "mips":
        wm = wm_code(5120 if is_384 else 4096, upward=False)
        body = []
        for k, active, call, chk in ops:
            _, sv, _ = op_vars[k]
            if active:
                body.append(f"    wm_paint(); mark(); {call}; mark(); {sv} = wm_used();")
                if chk:
                    body.append(f"    {chk}")
        return f"""#include <stdint.h>
#include "uECC.c"
extern void q_write(const char *buf, unsigned n);
static void ps(const char *s) {{ unsigned n=0; while (s[n]) n++; q_write(s, n); }}
static void pu(uint32_t v) {{ char b[16], o[16]; int i=0, k=0; if (!v) b[i++]='0'; while (v) {{ b[i++]='0'+(v%10u); v/=10u; }} while (i--) o[k++]=b[i]; q_write(o, (unsigned)k); }}
volatile uint32_t mcnt;
void __attribute__((noinline)) mark(void) {{ mcnt++; }}
{payload}{wm}
int main(void) {{
{setup}    uint16_t se = 0, sk = 0, ss = 0, sv = 0;
{chr(10).join(body)}
    ps("SE="); pu(se); ps(" SK="); pu(sk); ps(" SS="); pu(ss); ps(" SV="); pu(sv);
    ps(ok ? " OK=1\\n" : " OK=0\\n");
    return ok ? 0 : 1;
}}
"""

    if arch in ("rv32", "rv64"):
        wm = wm_code(8192, upward=False)
        body = []
        for k, active, call, chk in ops:
            _, sv, _ = op_vars[k]
            if active:
                body.append(f"    wm_paint(); mark(); {call}; mark(); {sv} = wm_used();")
                if chk:
                    body.append(f"    {chk}")
        return f"""#include <stdint.h>
#include <stdio.h>
#include "uECC.c"
volatile uint32_t mcnt;
void __attribute__((noinline)) mark(void) {{ mcnt++; }}
{payload}{wm}
int main(void) {{
{setup}    uint16_t se = 0, sk = 0, ss = 0, sv = 0;
{chr(10).join(body)}
    printf("SE=%u SK=%u SS=%u SV=%u OK=%d\\n", se, sk, ss, sv, ok ? 1 : 0);
    return ok ? 0 : 1;
}}
"""

    if arch in ("x64", "x64_adx"):
        wm = wm_code(8192, upward=False)
        warm_lines = []
        wm_lines = []
        run_lines = []
        t_names = {"ecdh": "te", "keygen": "tk", "sign": "ts", "ver": "tv"}
        for k, active, call, chk in ops:
            _, sv, _ = op_vars[k]
            if active:
                warm_lines.append(f"    {call};")
                wm_lines.append(f"    wm_paint(); {call}; {sv} = wm_used();")
                if chk:
                    wm_lines.append(f"    {chk}")
                run_lines.append(f"    RUN_MIN({t_names[k]}, {call});")
        return f"""#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include "uECC.c"
static inline uint64_t ns(void) {{ struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec*1000000000ULL + t.tv_nsec; }}
{payload}{wm}
#define RUN_MIN(out_var, stmt) do {{ \\
    uint64_t _p0 = ns(); stmt; uint64_t _pdt = ns() - _p0; \\
    int _iters = (_pdt > 2000000ULL) ? 2 : ((_pdt > 500000ULL) ? 10 : 40); \\
    int _rounds = (_pdt > 2000000ULL) ? 5 : 9; \\
    uint64_t best = ~0ULL; \\
    for (int w = 0; w < 2; w++) {{ stmt; }} \\
    for (int r = 0; r < _rounds; r++) {{ \\
        uint64_t t0 = ns(); \\
        for (int i = 0; i < _iters; i++) {{ stmt; }} \\
        uint64_t dt = (ns() - t0) / (uint64_t)_iters; \\
        if (dt < best) best = dt; \\
    }} \\
    out_var = best; \\
}} while (0)
int main(void) {{
{setup}{chr(10).join(warm_lines)}
    uint16_t se = 0, sk = 0, ss = 0, sv = 0;
{chr(10).join(wm_lines)}
    uint64_t te = 0, tk = 0, ts = 0, tv = 0;
{chr(10).join(run_lines)}
    printf("SE=%u SK=%u SS=%u SV=%u E=%llu K=%llu S=%llu V=%llu OK=%d\\n",
           se, sk, ss, sv, (unsigned long long)te, (unsigned long long)tk,
           (unsigned long long)ts, (unsigned long long)tv, ok ? 1 : 0);
    return ok ? 0 : 1;
}}
"""

    raise ValueError(arch)


def _unpack_marks(kind, marks, tag, ctx):
    active = KIND_OPS[kind]
    expected_marks = 2 * len(active)
    assert len(marks) == expected_marks, f"{tag} expected {expected_marks} marks, got {len(marks)}: {ctx}"
    vals = {"ecdh": 0, "keygen": 0, "sign": 0, "ver": 0}
    for idx, op in enumerate(active):
        vals[op] = marks[2 * idx + 1] - marks[2 * idx]
    return vals


def _effective_kind(kind, extra):
    if kind == "weierstrass" and any(f.replace(" ", "") == "-DuECC_SUPPORTS_ECDSA=0" for f in extra):
        return "weierstrass_ecdh"
    return kind


def _needs_make_key(extra):
    return any(f.replace(" ", "") == "-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1" for f in extra)


def run_embedded(tc, tools, arch, tag, extra, curves, bench_curve, kind, td):
    d = os.path.join(td, tag)
    os.makedirs(d, exist_ok=True)
    kind = _effective_kind(kind, extra)
    use_make_key = _needs_make_key(extra)
    cf = cdefs(curves) + extra
    uecc_c = os.path.join(REPO_ROOT, "uECC.c")
    src = gen_bench_c(arch, kind, bench_curve, use_make_key=use_make_key)

    if arch in ("arm_m4", "arm_m3", "arm_m0"):
        cpu, mach = {
            "arm_m4": ("cortex-m4", "mps2-an386"),
            "arm_m3": ("cortex-m3", "mps2-an385"),
            "arm_m0": ("cortex-m0plus", "mps2-an385"),
        }[arch]
        c = os.path.join(d, "b.c")
        with open(c, "w") as f:
            f.write(src)
        obj = os.path.join(d, "uecc.o")
        elf = os.path.join(d, "b.elf")
        fl = [f"-mcpu={cpu}", "-mthumb", "-Os", "-I", REPO_ROOT] + cf
        subprocess.check_call([tc.arm_gcc, "-c", *fl, uecc_c, "-o", obj], stderr=subprocess.PIPE)
        sz = parse_gnu_size(tc.arm_size, obj)
        subprocess.check_call(
            [tc.arm_gcc, *fl, "-nostdlib", "-nostartfiles", "-ffreestanding",
             "-T", os.path.join(HARNESS_DIR, "mps2.ld"), c, "-o", elf, "-lgcc"],
            stderr=subprocess.PIPE,
        )
        out = subprocess.check_output(
            [tc.qemu_system_arm, "-M", mach, "-nographic", "-icount", "shift=0",
             "-semihosting-config", "enable=on,target=native", "-kernel", elf],
            stdin=subprocess.DEVNULL, stderr=subprocess.STDOUT, text=True, timeout=240,
        )
        m = re.search(r"OK=(\d+) ECDH=(\d+) KG=(\d+) SIGN=(\d+) VER=(\d+) SE=(\d+) SK=(\d+) SS=(\d+) SV=(\d+)", out)
        assert m and m.group(1) == "1", f"{arch} {tag} fail: {out}"
        se, sk, ss, sv = int(m.group(6)), int(m.group(7)), int(m.group(8)), int(m.group(9))
        return dict(
            text=sz["text"], sram=sz["data"] + sz["bss"],
            stk_ecdh=se, stk_kg=sk, stk_sign=ss, stk_ver=sv, stk_max=max(se, sk, ss, sv),
            ecdh=int(m.group(2)), keygen=int(m.group(3)), sign=int(m.group(4)), ver=int(m.group(5)),
        )

    if arch == "avr":
        env = tc.avr_env()
        c = os.path.join(d, "b.c")
        with open(c, "w") as f:
            f.write(src)
        obj = os.path.join(d, "uecc.o")
        elf = os.path.join(d, "b.elf")
        bn = os.path.join(d, "b.bin")
        fl = ["-mmcu=atmega2560", "-Os", "-std=gnu99", "-I", REPO_ROOT] + cf
        subprocess.check_call([tc.avr_gcc, "-c", *fl, uecc_c, "-o", obj], env=env, stderr=subprocess.PIPE)
        sz = parse_gnu_size(tc.avr_size, obj, env=env)
        subprocess.check_call([tc.avr_gcc, *fl, c, "-o", elf], env=env, stderr=subprocess.PIPE)
        subprocess.check_call([tc.avr_objcopy, "-O", "binary", elf, bn], env=env)
        out = subprocess.check_output([tools["avr_full_sim"], bn, "40000000000"], text=True, timeout=300)
        m = re.search(r"ECDH=(\d+) KG=(\d+) SIGN=(\d+) VER=(\d+) SE=(\d+) SK=(\d+) SS=(\d+) SV=(\d+) OK=(\d+)", out)
        assert m and m.group(9) == "1", f"AVR {tag} fail: {out}"
        se, sk, ss, sv = int(m.group(5)), int(m.group(6)), int(m.group(7)), int(m.group(8))
        return dict(
            text=sz["text"], sram=sz["data"] + sz["bss"],
            stk_ecdh=se, stk_kg=sk, stk_sign=ss, stk_ver=sv, stk_max=max(se, sk, ss, sv),
            ecdh=int(m.group(1)), keygen=int(m.group(2)), sign=int(m.group(3)), ver=int(m.group(4)),
        )

    if arch in ("msp430_mpy32", "msp430_mpy16", "msp430_sw"):
        c = os.path.join(d, "b.c")
        with open(c, "w") as f:
            f.write(src)
        obj = os.path.join(d, "uecc.o")
        elf = os.path.join(d, "b.elf")
        if arch == "msp430_sw":
            hw = ["-mmcu=msp430f5529", "-mhwmult=none", "-DuECC_MSP430_HWMULT=0"]
            sim = [tools["msp430sim"], "-r", "-X2", "--mpy=none", elf, "40000000000"]
        elif arch == "msp430_mpy16":
            hw = ["-mmcu=msp430f2618", "-mhwmult=16bit", "-DuECC_MSP430_HWMULT=16"]
            sim = [tools["msp430sim"], "-r", "-X1", "--mpy=16", "--mpy-base=0x130", elf, "40000000000"]
        else:
            hw = ["-mmcu=msp430f5529", "-DuECC_MSP430_HWMULT=32"]
            sim = [tools["msp430sim"], "-r", "-X2", "--mpy=32", "--mpy-base=0x4C0", elf, "40000000000"]
        fl = [*hw, f"-I{tc.msp_inc}", f"-L{tc.msp_inc}", "-Os", "-std=gnu99", "-I", REPO_ROOT] + cf
        subprocess.check_call([tc.msp_gcc, "-c", *fl, uecc_c, "-o", obj], stderr=subprocess.PIPE)
        sz = parse_gnu_size(tc.msp_size, obj)
        subprocess.check_call([tc.msp_gcc, *fl, c, "-o", elf], stderr=subprocess.PIPE)
        out = subprocess.check_output(sim, text=True, timeout=300)
        m = re.search(r"ECDH=(\d+) KG=(\d+) SIGN=(\d+) VER=(\d+) SE=(\d+) SK=(\d+) SS=(\d+) SV=(\d+) OK=(\d+)", out)
        assert m and m.group(9) == "1", f"MSP430 {tag} fail: {out}"
        se, sk, ss, sv = int(m.group(5)), int(m.group(6)), int(m.group(7)), int(m.group(8))
        return dict(
            text=sz["text"], sram=sz["data"] + sz["bss"],
            stk_ecdh=se, stk_kg=sk, stk_sign=ss, stk_ver=sv, stk_max=max(se, sk, ss, sv),
            ecdh=int(m.group(1)), keygen=int(m.group(2)), sign=int(m.group(3)), ver=int(m.group(4)),
        )

    if arch == "pic18":
        c = os.path.join(d, "b.c")
        with open(c, "w") as f:
            f.write(src)
        elf = os.path.join(d, "b.elf")
        res = subprocess.run(
            [tc.xc8, "-mcpu=PIC18F57Q84", f"-mdfp={tc.dfp_pic18}", "-O2", "-I", REPO_ROOT] + cf + [c, "-o", elf],
            cwd=d, capture_output=True, text=True,
        )
        assert res.returncode == 0, f"PIC18 {tag} build fail: {res.stderr}\n{res.stdout}"
        out_comb = res.stdout + "\n" + res.stderr
        m_p = re.search(r"Program space\s+used\s+([0-9A-Fa-f]+)h(?:\s+\(\s*(\d+)\))?", out_comb)
        m_d = re.search(r"Data space\s+used\s+([0-9A-Fa-f]+)h(?:\s+\(\s*(\d+)\))?", out_comb)
        prog = int(m_p.group(2)) if (m_p and m_p.group(2)) else (int(m_p.group(1), 16) if m_p else 0)
        data = int(m_d.group(2)) if (m_d and m_d.group(2)) else (int(m_d.group(1), 16) if m_d else 0)
        sim_out = subprocess.check_output(
            [tools["pic18sim"], "-d", "PIC18F57Q84", "-l", "50000000000", "--mark", "_mark", "--done", "_done", elf],
            text=True, timeout=360,
        )
        marks = [int(x) for x in re.findall(r"@_mark (\d+)", sim_out)]
        assert "result=1 expected=1" in sim_out, f"PIC18 {tag} fail: {sim_out}"
        vals = _unpack_marks(kind, marks, f"PIC18 {tag}", sim_out)
        return dict(
            text=prog, sram=data,
            stk_ecdh=0, stk_kg=0, stk_sign=0, stk_ver=0, stk_max=0,
            **vals,
        )

    if arch == "pic24":
        c = os.path.join(d, "b.c")
        with open(c, "w") as f:
            f.write(src)
        mp = os.path.join(d, "b.map")
        elf = os.path.join(d, "b.elf")
        with XC16_LOCK:
            res = subprocess.run(
                [tc.xc16, "-mcpu=24FJ1024GB610", *tc.pic24_dfp_flags(),
                 f"-Wl,--script={tc.pic24_gld},--heap=0,-Map={mp}",
                 "-O2", "-std=gnu99", "-I", REPO_ROOT] + cf + [c, "-o", elf],
                capture_output=True, text=True,
            )
            assert res.returncode == 0, f"PIC24 {tag} build fail: {res.stderr}"
        ms = open(mp).read()
        m_p = re.search(r'Total "program" memory used.*?\((\d+)\)', ms)
        m_d = re.search(r'Total "data" memory used.*?\((\d+)\)', ms)
        out = subprocess.check_output(
            [tools["pic24sim"], "-d", "PIC24FJ1024GB610", "--mark", "_mark", "--done", "_done",
             "--print", "_g_se", "--print", "_g_sk", "--print", "_g_ss", "--print", "_g_sv", elf],
            text=True, timeout=240,
        )
        marks = [int(x) for x in re.findall(r"@_mark (\d+)", out)]
        assert "result=1 expected=1" in out, f"PIC24 {tag} fail: {out}"
        vals = _unpack_marks(kind, marks, f"PIC24 {tag}", out)
        se = parse_pic_sym(out, "_g_se")
        sk = parse_pic_sym(out, "_g_sk")
        ss = parse_pic_sym(out, "_g_ss")
        sv = parse_pic_sym(out, "_g_sv")
        return dict(
            text=int(m_p.group(1)), sram=int(m_d.group(1)),
            stk_ecdh=se, stk_kg=sk, stk_sign=ss, stk_ver=sv, stk_max=max(se, sk, ss, sv),
            **vals,
        )

    if arch == "dspic33a":
        c = os.path.join(d, "b.c")
        with open(c, "w") as f:
            f.write(src)
        mp = os.path.join(d, "b.map")
        elf = os.path.join(d, "b.elf")
        with XCDSC_LOCK:
            res = subprocess.run(
                [tc.xcdsc, "-mcpu=33AK128MC106", f"-mdfp={tc.dfp_33a}",
                 f"-Wl,--script={tc.pic33a_gld},--heap=0,-Map={mp}",
                 "-O2", "-std=gnu99", "-I", REPO_ROOT] + cf + [c, "-o", elf],
                capture_output=True, text=True,
            )
            assert res.returncode == 0, f"dsPIC33A {tag} build fail: {res.stderr}"
        ms = open(mp).read()
        m_p = re.search(r'Total "program" memory used.*?\((\d+)\)', ms)
        m_d = re.search(r'Total "data" memory used.*?\((\d+)\)', ms)
        out = subprocess.check_output(
            [tools["pic33asim"], "-d", "dsPIC33AK128MC106", "--mark", "_mark", "--done", "_done",
             "--print", "_g_se", "--print", "_g_sk", "--print", "_g_ss", "--print", "_g_sv", elf],
            text=True, timeout=240,
        )
        marks = [int(x) for x in re.findall(r"@_mark (\d+)", out)]
        assert "result=1 expected=1" in out, f"dsPIC33A {tag} fail: {out}"
        vals = _unpack_marks(kind, marks, f"dsPIC33A {tag}", out)
        se = parse_pic_sym(out, "_g_se")
        sk = parse_pic_sym(out, "_g_sk")
        ss = parse_pic_sym(out, "_g_ss")
        sv = parse_pic_sym(out, "_g_sv")
        return dict(
            text=int(m_p.group(1)), sram=int(m_d.group(1)),
            stk_ecdh=se, stk_kg=sk, stk_sign=ss, stk_ver=sv, stk_max=max(se, sk, ss, sv),
            **vals,
        )

    if arch in ("rv32", "rv64"):
        c = os.path.join(d, "b.c")
        with open(c, "w") as f:
            f.write(src)
        obj = os.path.join(d, "uecc.o")
        elf = os.path.join(d, "b.elf")
        mflags = ["-march=rv32imac", "-mabi=ilp32"] if arch == "rv32" else ["-march=rv64imac", "-mabi=lp64"]
        qemu = tc.qemu_riscv32 if arch == "rv32" else tc.qemu_riscv64
        fl = [*mflags, "-Os", "-std=gnu99", "-I", REPO_ROOT] + cf
        subprocess.check_call([tc.riscv_gcc, "-c", *fl, uecc_c, "-o", obj], stderr=subprocess.PIPE)
        sz = parse_gnu_size(tc.riscv_size, obj)
        subprocess.check_call([tc.riscv_gcc, *fl, c, "-o", elf], stderr=subprocess.PIPE)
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
        marks = [int(x) for x in re.findall(r"@mark (\d+)", qout)]
        m = re.search(r"SE=(\d+) SK=(\d+) SS=(\d+) SV=(\d+) OK=(\d+)", pout)
        assert m and m.group(5) == "1", f"{arch.upper()} {tag} fail: {pout} / {qout}"
        vals = _unpack_marks(kind, marks, f"{arch.upper()} {tag}", f"{pout} / {qout}")
        se, sk, ss, sv = int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4))
        return dict(
            text=sz["text"], sram=sz["data"] + sz["bss"],
            stk_ecdh=se, stk_kg=sk, stk_sign=ss, stk_ver=sv, stk_max=max(se, sk, ss, sv),
            **vals,
        )

    if arch == "mips":
        c = os.path.join(d, "b.c")
        with open(c, "w") as f:
            f.write(src)
        obj = os.path.join(d, "uecc.o")
        elf = os.path.join(d, "b.elf")
        fl = ["-mprocessor=32MX795F512L", f"-mdfp={tc.dfp_m32mx}", "-O2", "-std=gnu99", "-DQEMU_HARNESS", "-I", REPO_ROOT] + cf
        subprocess.check_call([tc.xc32, "-c", *fl, uecc_c, "-o", obj], stderr=subprocess.PIPE)
        sz = parse_gnu_size(tc.xc32_size, obj)
        subprocess.check_call(
            [tc.xc32, *fl, "-nostartfiles",
             "-T", os.path.join(HARNESS_DIR, "pic32_qemu.ld"),
             os.path.join(HARNESS_DIR, "pic32_crt0.S"), c, "-o", elf],
            stderr=subprocess.PIPE,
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
        marks = [int(x) for x in re.findall(r"@mark (\d+)", qout)]
        m = re.search(r"SE=(\d+) SK=(\d+) SS=(\d+) SV=(\d+) OK=(\d+)", pout)
        assert m and m.group(5) == "1", f"MIPS {tag} fail: {pout} / {qout}"
        vals = _unpack_marks(kind, marks, f"MIPS {tag}", f"{pout} / {qout}")
        se, sk, ss, sv = int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4))
        return dict(
            text=sz["text"], sram=sz["data"] + sz["bss"],
            stk_ecdh=se, stk_kg=sk, stk_sign=ss, stk_ver=sv, stk_max=max(se, sk, ss, sv),
            **vals,
        )

    raise ValueError(arch)


def compile_x64(tc, arch, tag, extra, curves, bench_curve, kind, td):
    d = os.path.join(td, tag)
    os.makedirs(d, exist_ok=True)
    kind = _effective_kind(kind, extra)
    use_make_key = _needs_make_key(extra)
    c = os.path.join(d, "b.c")
    with open(c, "w") as f:
        f.write(gen_bench_c(arch, kind, bench_curve, use_make_key=use_make_key))
    obj = os.path.join(d, "uecc.o")
    exe = os.path.join(d, "b")
    isa_flags = ["-mbmi2", "-madx"] if arch == "x64_adx" else []
    fl = ["-O2", *isa_flags, "-std=gnu99", "-I", REPO_ROOT] + cdefs(curves) + extra
    subprocess.check_call([tc.host_cc, "-c", *fl, os.path.join(REPO_ROOT, "uECC.c"), "-o", obj], stderr=subprocess.PIPE)
    sz = parse_gnu_size(tc.host_size, obj)
    link_fl = ["-Wl,-z,now"] if sys.platform.startswith("linux") else []
    subprocess.check_call([tc.host_cc, *fl, *link_fl, c, "-o", exe], stderr=subprocess.PIPE)
    return tag, sz, exe


def run_x64_exe(tag, sz, exe):
    out = subprocess.check_output([exe], text=True, timeout=120)
    m = re.search(r"SE=(\d+) SK=(\d+) SS=(\d+) SV=(\d+) E=(\d+) K=(\d+) S=(\d+) V=(\d+) OK=(\d+)", out)
    assert m and m.group(9) == "1", f"x64 {tag} fail: {out}"
    se, sk, ss, sv = int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4))
    return dict(
        text=sz["text"], sram=sz["data"] + sz["bss"],
        stk_ecdh=se, stk_kg=sk, stk_sign=ss, stk_ver=sv, stk_max=max(se, sk, ss, sv),
        ecdh=int(m.group(5)), keygen=int(m.group(6)), sign=int(m.group(7)), ver=int(m.group(8)),
    )


def prepare_tools(tc, avail):
    tools = {}
    avail_set = set(avail)
    needed = []
    if "avr" in avail_set:
        needed.append("avr_full_sim")
    if avail_set & {"msp430_mpy32", "msp430_mpy16", "msp430_sw"}:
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


# ---- Formatting & Markdown table rendering ----

def _fmt_time_detail(val, unit):
    if unit == "us":
        return f"{val / 1000.0:.1f} us"
    if val >= 1_000_000:
        return f"{val / 1e6:.2f}M"
    if val >= 1_000:
        return f"{round(val / 1000.0)}K"
    return str(val)


def _fmt_time_compact(val, unit):
    if unit == "us":
        return f"{val / 1000.0:.1f}"
    if val >= 10_000_000:
        return f"{val / 1e6:.1f}M"
    if val >= 1_000_000:
        return f"{val / 1e6:.2f}M"
    if val >= 1_000:
        return f"{round(val / 1000.0)}K"
    return str(val)


def _level_col_header(L):
    if L == 2:
        return "L2 *(default)*"
    if L == 6:
        return "L6 *(max)*"
    return f"L{L}"


def _level_row_label(L):
    if L == 2:
        return "**L2** *(default)*"
    return f"**L{L}**"


def _geomean_speedup(base_r, cur_r, ops):
    prod = 1.0
    n = 0
    for op in ops:
        b = base_r.get(op, 0)
        c = cur_r.get(op, 0)
        if b > 0 and c > 0:
            prod *= (b / c)
            n += 1
    return prod ** (1.0 / n) if n else 1.0


def _infer_active_ops(mode, results, arches, levels):
    if mode in ("x25519", "ed25519", "p256_ecdh"):
        return KIND_OPS[MODE_REGISTRY[mode][0]]
    # Detect Weierstrass builds compiled with --extra-flag=-DuECC_SUPPORTS_ECDSA=0
    has_sign_or_ver = False
    found_any = False
    for a in arches:
        for L in levels:
            r = results.get(f"{a}_{mode}_L{L}")
            if r is not None:
                found_any = True
                if r.get("sign", 0) > 0 or r.get("ver", 0) > 0:
                    has_sign_or_ver = True
                    break
        if has_sign_or_ver:
            break
    if found_any and not has_sign_or_ver:
        return ("ecdh", "keygen")
    return ("ecdh", "keygen", "sign", "ver")


def _arch_label(arch, host_cc_is_clang=False):
    if arch == "x64" and host_cc_is_clang:
        return "x86-64 (`clang -O2`)"
    return ARCH_LABELS.get(arch, arch)


def _render_overview_table(mode, arches, levels, results, host_cc_is_clang=False):
    pos_levels = [L for L in levels if L >= 1]
    if len(pos_levels) < 2:
        return []
    base_L = 1 if 1 in pos_levels else pos_levels[0]
    other_levels = [L for L in pos_levels if L != base_L]
    first_L, last_L = pos_levels[0], pos_levels[-1]
    ops = _infer_active_ops(mode, results, arches, pos_levels)
    compact = (mode == "mc5")

    hdr_cols = [
        "Architecture",
        f"L{base_L} (Baseline)",
        *[_level_col_header(L) for L in other_levels],
        f"Peak RAM (L{first_L} -> L{last_L})",
    ]
    align_cols = ["---"] + ["---:"] * (len(hdr_cols) - 1)
    lines = [
        "| " + " | ".join(hdr_cols) + " |",
        "| " + " | ".join(align_cols) + " |",
    ]
    for a in arches:
        base_r = results.get(f"{a}_{mode}_L{base_L}")
        if not base_r:
            continue
        base_ram = base_r["sram"] + base_r["stk_max"]
        base_kb = base_r["text"] / 1024.0
        base_cell = f"{base_kb:.1f} KB" if compact else f"{base_kb:.1f} KB<br>({base_ram:,} B RAM)"
        row = [f"**{_arch_label(a, host_cc_is_clang)}**", base_cell]
        for L in other_levels:
            r = results.get(f"{a}_{mode}_L{L}")
            if not r:
                row.append("—")
                continue
            kb = r["text"] / 1024.0
            pct = 100.0 * (r["text"] - base_r["text"]) / base_r["text"]
            g = _geomean_speedup(base_r, r, ops)
            suffix = "" if compact else " faster"
            row.append(f"{kb:.1f} KB (`{pct:+.0f}%`)<br>**{g:.1f}x**{suffix}")
        r_first = results.get(f"{a}_{mode}_L{first_L}")
        r_last = results.get(f"{a}_{mode}_L{last_L}")
        if r_first and r_last:
            ram_cell = f"{r_first['sram'] + r_first['stk_max']:,} -> {r_last['sram'] + r_last['stk_max']:,} B"
        else:
            ram_cell = "—"
        row.append(ram_cell)
        lines.append("| " + " | ".join(row) + " |")
    return lines


def _render_per_arch_table(arch, mode, levels, results, ct=False, host_cc_is_clang=False):
    unit = ARCH_UNITS[arch]
    ops = _infer_active_ops(mode, results, [arch], levels)
    has_ecdsa = ("sign" in ops and "ver" in ops)
    pos_levels = [L for L in levels if L >= 1]
    base_L = 1 if 1 in levels else (pos_levels[0] if pos_levels else levels[0])
    base_r = results.get(f"{arch}_{mode}_L{base_L}")

    if has_ecdsa:
        hdr = f"| Level | Code | Step ΔCode | Peak RAM | ECDH ({unit}) | KeyGen | Sign | Verify | Speedup vs. L{base_L} |"
        aln = "| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    else:
        hdr = f"| Level | Code | Step ΔCode | Peak RAM | ECDH ({unit}) | KeyGen | Speedup vs. L{base_L} |"
        aln = "| :---: | ---: | ---: | ---: | ---: | ---: | ---: |"

    lines = [hdr, aln]
    prev_pos_text = None
    for L in levels:
        r = results.get(f"{arch}_{mode}_L{L}")
        lbl = _level_row_label(L)
        if not r:
            dashes = ["—"] * (7 if has_ecdsa else 5)
            lines.append(f"| {lbl} | *missing/error* | " + " | ".join(dashes) + " |")
            continue
        code = r["text"]
        ram = r["sram"] + r["stk_max"]
        if L >= 1 and prev_pos_text is not None:
            pct = 100.0 * (code - prev_pos_text) / prev_pos_text
            step_delta = f"`{pct:+.1f}%`"
        else:
            step_delta = "—"
        if L >= 1:
            prev_pos_text = code

        if base_r:
            g = _geomean_speedup(base_r, r, ops)
            sp = f"{g:.2f}x" if L == 0 else f"**{g:.2f}x**"
        else:
            sp = "—"

        e_s = _fmt_time_detail(r["ecdh"], unit)
        k_s = _fmt_time_detail(r["keygen"], unit)
        if has_ecdsa:
            s_s = _fmt_time_detail(r["sign"], unit)
            v_s = _fmt_time_detail(r["ver"], unit)
            lines.append(f"| {lbl} | {code:,} B | {step_delta} | {ram:,} B | {e_s} | {k_s} | {s_s} | {v_s} | {sp} |")
        else:
            lines.append(f"| {lbl} | {code:,} B | {step_delta} | {ram:,} B | {e_s} | {k_s} | {sp} |")
    return lines


def _render_curve25519_table(mode, arches, levels, results, host_cc_is_clang=False):
    if 2 in levels and 6 in levels:
        ram_lo, ram_hi = 2, 6
    else:
        pos = [L for L in levels if L >= 1]
        seq = pos if pos else levels
        ram_lo, ram_hi = seq[0], seq[-1]
    ram_hdr = f"Peak RAM (L{ram_lo})" if ram_lo == ram_hi else f"Peak RAM (L{ram_lo} -> L{ram_hi})"
    hdr_cols = ["Architecture", "Unit", *[_level_col_header(L) for L in levels], ram_hdr]
    align_cols = ["---", ":---:"] + ["---:"] * (len(levels) + 1)
    lines = [
        "| " + " | ".join(hdr_cols) + " |",
        "| " + " | ".join(align_cols) + " |",
    ]
    for a in arches:
        unit = ARCH_UNITS[a]
        if not any(f"{a}_{mode}_L{L}" in results for L in levels):
            continue
        row = [f"**{_arch_label(a, host_cc_is_clang)}**", unit]
        for L in levels:
            r = results.get(f"{a}_{mode}_L{L}")
            if not r:
                row.append("—")
                continue
            if mode == "x25519":
                t_str = f"{_fmt_time_compact(r['ecdh'], unit)} / {_fmt_time_compact(r['keygen'], unit)}"
            else:
                t_str = (
                    f"{_fmt_time_compact(r['keygen'], unit)} / "
                    f"{_fmt_time_compact(r['sign'], unit)} / "
                    f"{_fmt_time_compact(r['ver'], unit)}"
                )
            row.append(f"{r['text']:,} B<br>{t_str}")
        r_lo = results.get(f"{a}_{mode}_L{ram_lo}")
        r_hi = results.get(f"{a}_{mode}_L{ram_hi}")
        if r_lo and r_hi:
            ram_lo_v = r_lo["sram"] + r_lo["stk_max"]
            ram_hi_v = r_hi["sram"] + r_hi["stk_max"]
            ram_cell = f"{ram_lo_v:,} B" if ram_lo == ram_hi else f"{ram_lo_v:,} -> {ram_hi_v:,} B"
        else:
            ram_cell = "—"
        row.append(ram_cell)
        lines.append("| " + " | ".join(row) + " |")
    return lines


def _render_k256_glv_table(arches, results, host_cc_is_clang=False):
    lines = [
        "| Target | L6 without GLV (Code / RAM) | L6 with GLV (Code / RAM) | ΔCode | ΔRAM | ECDH Speedup | Verify Speedup |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for a in arches:
        ng = results.get(f"{a}_k256_noglv_L6")
        g = results.get(f"{a}_k256_glv_L6")
        if not (ng and g):
            continue
        ng_ram = ng["sram"] + ng["stk_max"]
        g_ram = g["sram"] + g["stk_max"]
        dcode = g["text"] - ng["text"]
        dpct = 100.0 * dcode / ng["text"]
        dram = g_ram - ng_ram
        ecdh_sp = 100.0 * (ng["ecdh"] / g["ecdh"] - 1.0) if g["ecdh"] else 0.0
        ver_sp = 100.0 * (ng["ver"] / g["ver"] - 1.0) if g["ver"] else 0.0
        lines.append(
            f"| {_arch_label(a, host_cc_is_clang)} | {ng['text']:,} B / {ng_ram:,} B | "
            f"{g['text']:,} B / {g_ram:,} B | `{dcode:+,d} B` (`{dpct:+.1f}%`) | "
            f"`{dram:+,d} B` | **{ecdh_sp:+.1f}%** | **{ver_sp:+.1f}%** |"
        )
    return lines


def render_markdown(arches, modes, levels, results, ct=False, host_cc_is_clang=False):
    out = []
    ct_val = 1 if ct else 0

    # 1. README.md overview tables for p256 / mc5
    overview_modes = [m for m in ("p256", "mc5") if m in modes]
    pos_levels = [L for L in levels if L >= 1]
    if overview_modes and len(pos_levels) >= 2:
        out.append("## Size & Speed Overview (`README.md` format)")
        out.append("")
        for m in overview_modes:
            tbl = _render_overview_table(m, arches, levels, results, host_cc_is_clang=host_cc_is_clang)
            if len(tbl) > 2:
                title = (
                    "Single Curve (`secp256r1`)"
                    if m == "p256" else
                    "All 5 Curves Enabled (`mc5`, timed on `secp256r1`)"
                )
                out.append(f"### {title}")
                out.append("")
                out.extend(tbl)
                out.append("")

    # 2. secp256k1 GLV delta table (OPTIMIZATION.md §4B)
    if "k256_glv" in modes:
        tbl = _render_k256_glv_table(arches, results, host_cc_is_clang=host_cc_is_clang)
        if len(tbl) > 2:
            out.append("## `secp256k1` GLV Measured Impact (Single-Curve `L6`)")
            out.append("")
            out.extend(tbl)
            out.append("")

    # 3. Per-Architecture Weierstrass tables (OPTIMIZATION.md §5)
    w_modes = [m for m in modes if m in WEIERSTRASS_MODES]
    if w_modes:
        out.append("## Per-Architecture Measured Benchmarks (`OPTIMIZATION.md` §5 format)")
        out.append("")
        for a in arches:
            arch_blocks = []
            for m in w_modes:
                if not any(f"{a}_{m}_L{L}" in results for L in levels):
                    continue
                lbl = MODE_REGISTRY[m][4]
                if m == "p256":
                    hdr_line = f"**{lbl}** (`uECC_CONSTANT_TIME={ct_val}`):"
                elif m == "mc5":
                    hdr_line = f"**{lbl}:**" if not ct else f"**{lbl}** (`uECC_CONSTANT_TIME=1`):"
                else:
                    hdr_line = f"**{lbl}** (`uECC_CONSTANT_TIME={ct_val}`):"
                arch_blocks.append(hdr_line)
                arch_blocks.append("")
                arch_blocks.extend(
                    _render_per_arch_table(a, m, levels, results, ct=ct, host_cc_is_clang=host_cc_is_clang)
                )
                arch_blocks.append("")
            if arch_blocks:
                out.append(f"### {_arch_label(a, host_cc_is_clang)}")
                out.append("")
                out.extend(arch_blocks)

    # 4. Opt-In X25519 cross-architecture table (OPTIMIZATION.md §6)
    if "x25519" in modes:
        tbl = _render_curve25519_table("x25519", arches, levels, results, host_cc_is_clang=host_cc_is_clang)
        if len(tbl) > 2:
            out.append("## Opt-In X25519 Benchmarks (`OPTIMIZATION.md` §6 format)")
            out.append("")
            out.extend(tbl)
            out.append("")
            out.append("*Each cell shows standalone code size (`uECC.o` `.text` + `.rodata`, or full-image program space on PIC18/PIC24/dsPIC33A) and `ECDH / KeyGen` time.*")
            out.append("")

    # 5. Opt-In Ed25519 cross-architecture table (OPTIMIZATION.md §7)
    if "ed25519" in modes:
        tbl = _render_curve25519_table("ed25519", arches, levels, results, host_cc_is_clang=host_cc_is_clang)
        if len(tbl) > 2:
            out.append("## Opt-In Ed25519 Benchmarks (`OPTIMIZATION.md` §7 format)")
            out.append("")
            out.extend(tbl)
            out.append("")
            out.append("*Each cell shows standalone code size (`uECC.o` `.text` + `.rodata`, or full-image program space on PIC18/PIC24/dsPIC33A) and `KeyGen / Sign(pk) / Verify` time on a 32-byte message.*")
            out.append("")

    return "\n".join(out).rstrip() + "\n" if out else ""


def _parse_json_results(results):
    """Infer arches, modes, and levels present in a saved flat JSON results dict."""
    arches_found = set()
    modes_found = set()
    levels_found = set()
    arches_by_len = sorted(CANONICAL_TARGETS, key=len, reverse=True)
    for tag in results:
        m = re.search(r"_L(\d+)$", tag)
        if not m:
            continue
        L = int(m.group(1))
        prefix = tag[:m.start()]
        matched_arch = None
        for a in arches_by_len:
            if prefix.startswith(a + "_"):
                matched_arch = a
                break
        if not matched_arch:
            continue
        mode_key = prefix[len(matched_arch) + 1:]
        if mode_key in ("k256_noglv", "k256_glv"):
            arches_found.add(matched_arch)
            modes_found.add("k256_glv")
        elif mode_key in MODE_REGISTRY:
            arches_found.add(matched_arch)
            modes_found.add(mode_key)
            levels_found.add(L)
    arches = [a for a in CANONICAL_TARGETS if a in arches_found]
    modes = [m for m in VALID_MODES if m in modes_found]
    levels = sorted(levels_found) if levels_found else ([6] if "k256_glv" in modes else [])
    return arches, modes, levels


def print_text_summary(arches, modes, levels, results, check_mono=False):
    mono_fails = []
    print("\n=== BENCHMARK SUMMARY ===")
    for a in arches:
        unit = ARCH_UNITS[a]
        is_us = (unit == "us")
        div = 1000.0 if is_us else 1.0
        fmt = ".1f" if is_us else ".0f"
        print(f"\n--- {a} ({unit}) ---")
        for mname in modes:
            if mname == "k256_glv":
                ng = results.get(f"{a}_k256_noglv_L6")
                g = results.get(f"{a}_k256_glv_L6")
                for sub_name, r in (("k256_noglv", ng), ("k256_glv", g)):
                    if not r:
                        continue
                    ram = r["sram"] + r["stk_max"]
                    ram_str = (
                        f"{ram:4d} (static {r['sram']:4d})" if a == "pic18" else
                        f"{ram:4d} (E {r['sram'] + r['stk_ecdh']:4d}/V {r['sram'] + r['stk_ver']:4d})"
                    )
                    print(
                        f"  {sub_name:15s} L6 | Code={r['text']:6d} B | RAM={ram_str:20s} | "
                        f"E={r['ecdh']/div:10{fmt}} K={r['keygen']/div:10{fmt}} "
                        f"S={r['sign']/div:10{fmt}} V={r['ver']/div:10{fmt}}"
                    )
                if ng and g:
                    dcode = g["text"] - ng["text"]
                    dpct = 100.0 * dcode / ng["text"]
                    dram = (g["sram"] + g["stk_max"]) - (ng["sram"] + ng["stk_max"])
                    ecdh_sp = 100.0 * (ng["ecdh"] / g["ecdh"] - 1.0) if g["ecdh"] else 0.0
                    ver_sp = 100.0 * (ng["ver"] / g["ver"] - 1.0) if g["ver"] else 0.0
                    print(
                        f"  {'k256_glv delta':15s}    | dCode={dcode:+6d} B ({dpct:+5.1f}%) | "
                        f"dRAM={dram:+4d} B | ECDH={ecdh_sp:+5.1f}% Verify={ver_sp:+5.1f}%"
                    )
                continue

            ops = _infer_active_ops(mname, results, [a], levels)
            prev = None
            prev_L = None
            for L in levels:
                tag = f"{a}_{mname}_L{L}"
                if tag not in results:
                    continue
                r = results[tag]
                ram = r["sram"] + r["stk_max"]
                tot = sum(r[op] for op in ops)
                if a == "pic18":
                    ram_str = f"{ram:4d} (static {r['sram']:4d})"
                elif mname == "ed25519":
                    ram_str = f"{ram:4d} (K {r['sram'] + r['stk_kg']:4d}/V {r['sram'] + r['stk_ver']:4d})"
                elif ops == ("ecdh", "keygen"):
                    ram_str = f"{ram:4d} (E {r['sram'] + r['stk_ecdh']:4d}/K {r['sram'] + r['stk_kg']:4d})"
                else:
                    ram_str = f"{ram:4d} (E {r['sram'] + r['stk_ecdh']:4d}/V {r['sram'] + r['stk_ver']:4d})"

                if mname == "ed25519":
                    t_part = f"K={r['keygen']/div:10{fmt}} S={r['sign']/div:10{fmt}} V={r['ver']/div:10{fmt}}"
                elif ops == ("ecdh", "keygen"):
                    t_part = f"E={r['ecdh']/div:10{fmt}} K={r['keygen']/div:10{fmt}}"
                else:
                    t_part = (
                        f"E={r['ecdh']/div:10{fmt}} K={r['keygen']/div:10{fmt}} "
                        f"S={r['sign']/div:10{fmt}} V={r['ver']/div:10{fmt}}"
                    )
                print(f"  {mname:15s} L{L} | Code={r['text']:6d} B | RAM={ram_str:20s} | {t_part}")

                if (check_mono and mname in ("p256", "mc5", "x25519", "ed25519")
                        and prev is not None and L == prev_L + 1 and prev_L >= 1):
                    if r["text"] <= prev["text"]:
                        mono_fails.append(f"{a} {mname} L{prev_L}->L{L}: code NOT strictly increasing ({prev['text']} -> {r['text']})")
                    ptot = sum(prev[op] for op in ops)
                    if tot >= ptot:
                        mono_fails.append(f"{a} {mname} L{prev_L}->L{L}: total time NOT decreasing ({ptot} -> {tot})")
                prev = r
                prev_L = L
    return mono_fails


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--list", action="store_true", help="List detected/skipped targets and exit")
    ap.add_argument("--arches", help=f"Comma-separated subset of targets ({','.join(CANONICAL_TARGETS)})")
    ap.add_argument("--include-variants", action="store_true",
                    help=f"Also include optional variant targets ({','.join(VARIANT_TARGETS)}) when --arches is omitted")
    ap.add_argument("--levels", default=None, help="Comma-separated optimization levels (default: 1,2,3,4,5,6)")
    ap.add_argument(
        "--modes", default=None,
        help=f"Comma-separated benchmark modes (default: p256,mc5). Valid: {', '.join(VALID_MODES)}",
    )
    ap.add_argument("--all-curves", action="store_true",
                    help="Also benchmark secp160r1, secp192r1, secp224r1, and secp256k1 individually")
    ap.add_argument("--ct", action="store_true", help="Benchmark with -DuECC_CONSTANT_TIME=1")
    ap.add_argument("--extra-flag", action="append", default=[],
                    help="Additional compiler flag(s) to pass (repeatable, e.g. --extra-flag=-DuECC_SECP256K1_GLV=1)")
    ap.add_argument("--no-monotonicity-check", action="store_true",
                    help="Skip checking code-size and speed monotonicity across optimization levels")
    ap.add_argument("--strict-monotonicity", action="store_true",
                    help="Exit non-zero if any monotonicity check fails")
    ap.add_argument("--json", dest="json_path", help="Write raw benchmark results to this JSON file")
    ap.add_argument("--from-json", dest="from_json",
                    help="Load previously saved --json results and render summary/Markdown without running benchmarks")
    ap.add_argument("--markdown", nargs="?", const="-", default=None, metavar="FILE",
                    help="Generate Markdown tables (matching README.md / OPTIMIZATION.md) to stdout or FILE")
    ap.add_argument("-j", "--jobs", type=int, default=min(12, max(4, os.cpu_count() or 4)),
                    help="Max parallel jobs for embedded builds/runs")
    args = ap.parse_args()

    # Re-render mode from existing JSON without compiling/running anything
    if args.from_json:
        with open(args.from_json) as f:
            results = json.load(f)
        inf_arches, inf_modes, inf_levels = _parse_json_results(results)
        if args.arches:
            req = [a.strip() for a in args.arches.split(",") if a.strip()]
            unknown = [a for a in req if a not in CANONICAL_TARGETS]
            if unknown:
                raise SystemExit(f"Unknown target(s): {', '.join(unknown)}. Valid: {', '.join(CANONICAL_TARGETS)}")
            arches = [a for a in req if a in inf_arches]
        else:
            arches = inf_arches
        if args.modes:
            modes = [m.strip() for m in args.modes.split(",") if m.strip()]
            for m in modes:
                if m not in MODE_REGISTRY:
                    raise SystemExit(f"Unknown mode '{m}'. Valid: {', '.join(VALID_MODES)}")
        else:
            modes = inf_modes
        if args.levels is not None:
            levels = [int(x.strip()) for x in args.levels.split(",") if x.strip()]
        else:
            levels = inf_levels

        if args.markdown is not None:
            md = render_markdown(arches, modes, levels, results, ct=args.ct)
            if args.markdown == "-":
                sys.stdout.write(md)
            else:
                with open(args.markdown, "w") as f:
                    f.write(md)
                print(f"Wrote Markdown tables to {args.markdown}")
        else:
            print_text_summary(arches, modes, levels, results, check_mono=False)
        return

    tc = tc_mod.Toolchains()
    req = [a.strip() for a in args.arches.split(",") if a.strip()] if args.arches else None
    target_pool = CANONICAL_TARGETS if (req or args.include_variants) else ALL_TARGETS
    avail, skipped = select_targets(target_pool, req, lambda a: check_bench_target(tc, a))
    print_target_status(avail, skipped)

    if args.list:
        if not req and not args.include_variants:
            v_avail, v_skip = select_targets(VARIANT_TARGETS, None, lambda a: check_bench_target(tc, a))
            print(f"Optional variants ({len(v_avail)} available; pass --include-variants or --arches): {', '.join(v_avail) if v_avail else '(none)'}")
            for a, r in v_skip:
                print(f"  - {a:18s}: {r}")
        return
    if not avail:
        raise SystemExit("No benchmarkable targets found.")

    levels_str = args.levels if args.levels is not None else "1,2,3,4,5,6"
    modes_str = args.modes if args.modes is not None else "p256,mc5"
    levels = [int(x.strip()) for x in levels_str.split(",") if x.strip()]
    modes = [m.strip() for m in modes_str.split(",") if m.strip()]
    for m in modes:
        if m not in MODE_REGISTRY:
            raise SystemExit(f"Unknown mode '{m}'. Valid: {', '.join(VALID_MODES)}")
    if args.all_curves:
        for c in ("secp160r1", "secp192r1", "secp224r1", "secp256k1"):
            if c not in modes:
                modes.append(c)

    common_extra = (["-DuECC_CONSTANT_TIME=1"] if args.ct else []) + list(args.extra_flag)
    tools = prepare_tools(tc, avail)

    emb_jobs = []
    x64_jobs = []
    for a in avail:
        for mname in modes:
            kind, curves, bc, mextra, _ = MODE_REGISTRY[mname]
            if mname == "k256_glv":
                glv_pairs = [
                    ("k256_noglv", ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SECP256K1_GLV=0",
                                    "-DuECC_SECP256K1_GLV_ECDH=0", "-DuECC_VERIFY_G_WINDOW=4"]),
                    ("k256_glv", ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SECP256K1_GLV=1",
                                  "-DuECC_SECP256K1_GLV_ECDH=1", "-DuECC_VERIFY_G_WINDOW=4"]),
                ]
                for sub_name, gflags in glv_pairs:
                    tag = f"{a}_{sub_name}_L6"
                    extra = gflags + common_extra
                    if a in ("x64", "x64_adx"):
                        x64_jobs.append((a, tag, extra, curves, bc, "weierstrass"))
                    else:
                        emb_jobs.append((a, tag, extra, curves, bc, "weierstrass"))
                continue
            for L in levels:
                tag = f"{a}_{mname}_L{L}"
                extra = [f"-DuECC_OPTIMIZATION_LEVEL={L}"] + mextra + common_extra
                if a in ("x64", "x64_adx"):
                    x64_jobs.append((a, tag, extra, curves, bc, kind))
                else:
                    emb_jobs.append((a, tag, extra, curves, bc, kind))

    total_jobs = len(emb_jobs) + len(x64_jobs)
    print(f"Running {total_jobs} benchmarks across {len(avail)} targets (levels={levels}, modes={modes})...")

    results = {}
    errors = []
    with tempfile.TemporaryDirectory(prefix="uecc_bench_") as td:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as ex:
            efuts = {
                tag: ex.submit(run_embedded, tc, tools, a, tag, extra, cs, bc, kind, td)
                for a, tag, extra, cs, bc, kind in emb_jobs
            }
            xfuts = {
                tag: ex.submit(compile_x64, tc, a, tag, extra, cs, bc, kind, td)
                for a, tag, extra, cs, bc, kind in x64_jobs
            }
            xbuilt = []
            for tag, f in xfuts.items():
                try:
                    xbuilt.append(f.result())
                except Exception as e:
                    errors.append((tag, str(e)))
            for tag, f in efuts.items():
                try:
                    results[tag] = f.result()
                except Exception as e:
                    errors.append((tag, str(e)))
        # Run x64 executables sequentially AFTER all embedded workers finish so host CPU is idle.
        for tag, sz, exe in xbuilt:
            try:
                results[tag] = run_x64_exe(tag, sz, exe)
            except Exception as e:
                errors.append((tag, str(e)))

    if args.json_path:
        with open(args.json_path, "w") as f:
            json.dump(results, f, indent=2, sort_keys=True)
        print(f"Wrote JSON results to {args.json_path}")

    print(f"\nCompleted {len(results)}/{total_jobs} benchmarks ({len(errors)} errors).")
    for t, e in errors:
        print(f"ERROR {t}: {e}")

    pos_levels = [L for L in levels if L >= 1]
    check_mono = (
        not args.no_monotonicity_check
        and len(pos_levels) >= 2
        and pos_levels == sorted(pos_levels)
        and any(pos_levels[i + 1] == pos_levels[i] + 1 for i in range(len(pos_levels) - 1))
        and any(m in ("p256", "mc5", "x25519", "ed25519") for m in modes)
    )
    mono_fails = print_text_summary(avail, modes, levels, results, check_mono=check_mono)

    if check_mono:
        if mono_fails:
            print("\nMONOTONICITY WARNINGS:")
            for mf in mono_fails:
                print("  !", mf)
        else:
            print(f"\nALL {len(avail)} AVAILABLE TARGETS ARE STRICTLY MONOTONIC ACROSS LEVELS {pos_levels}!")

    if args.markdown is not None:
        md = render_markdown(avail, modes, levels, results, ct=args.ct, host_cc_is_clang=tc.host_cc_is_clang)
        if args.markdown == "-":
            print("\n=== MARKDOWN TABLES ===\n")
            sys.stdout.write(md)
        else:
            with open(args.markdown, "w") as f:
                f.write(md)
            print(f"\nWrote Markdown tables to {args.markdown}")

    if errors or (args.strict_monotonicity and mono_fails):
        sys.exit(1)


if __name__ == "__main__":
    main()
