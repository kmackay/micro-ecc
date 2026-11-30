#!/usr/bin/env python3
"""Benchmark micro-ecc code size, RAM/stack usage, and speed across available targets.

Auto-detects installed cross-compilers, Microchip DFPs, QEMU binaries, and host
tools, builds any needed bundled simulators on demand, and benchmarks the checked-out
repository across optimization levels (default L1-L6) for all available architectures.
"""
import argparse
import concurrent.futures
import json
import os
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

ARCH_UNITS = {
    "arm_m4": "icount",
    "arm_m3": "icount",
    "arm_m0": "icount",
    "avr": "cycles",
    "msp430_mpy32": "cycles",
    "msp430_sw": "cycles",
    "pic18": "cycles",
    "pic24": "cycles",
    "dspic33a": "cycles",
    "mips": "insns",
    "rv32": "insns",
    "rv64": "insns",
    "x64": "us",
}

KEYS_P256 = r"""
static const uint8_t PRIV1[32] = {0xc9,0xaf,0xa9,0xd8,0x45,0xba,0x75,0x16,0x6b,0x5c,0x21,0x57,0x67,0xb1,0xd6,0x93,0x4e,0x50,0xc3,0xdb,0x36,0xe8,0x9b,0x12,0x7b,0x8a,0x62,0x2b,0x12,0x0f,0x67,0x21};
static const uint8_t PUB1[64]  = {0x60,0xfe,0xd4,0xba,0x25,0x5a,0x9d,0x31,0xc9,0x61,0xeb,0x74,0xc6,0x35,0x6d,0x68,0xc0,0x49,0xb8,0x92,0x3b,0x61,0xfa,0x6c,0xe6,0x69,0x62,0x2e,0x60,0xf2,0x9f,0xb6,0x79,0x03,0xfe,0x10,0x08,0xb8,0xbc,0x99,0xa4,0x1a,0xe9,0xe9,0x56,0x28,0xbc,0x64,0xf2,0xf1,0xb2,0x0c,0x2d,0x7e,0x9f,0x51,0x77,0xa3,0xc2,0x94,0xd4,0x46,0x22,0x99};
static const uint8_t PUB2[64]  = {0x1c,0xcb,0xe9,0x1c,0x07,0x5f,0xc7,0xf4,0xf0,0x33,0xbf,0xa2,0x48,0xdb,0x8f,0xcc,0xd3,0x56,0x5d,0xe9,0x4b,0xbf,0xb1,0x2f,0x3c,0x59,0xff,0x46,0xc2,0x71,0xbf,0x83,0xce,0x40,0x14,0xc6,0x88,0x11,0xf9,0xa2,0x1a,0x1f,0xdb,0x2c,0x0e,0x61,0x13,0xe0,0x6d,0xb7,0xca,0x93,0xb7,0x40,0x4e,0x78,0xdc,0x7c,0xcd,0x5c,0xa8,0x9a,0x4c,0xa9};
static const uint8_t S_EXP[32] = {0x87,0x4c,0xc8,0x8b,0xaf,0x56,0x77,0x2e,0xba,0x61,0xb4,0xcc,0xb2,0x40,0xed,0x93,0xd9,0x6f,0x23,0x45,0xb3,0x46,0xd0,0xe7,0xf9,0xd5,0x8a,0x3a,0x55,0x55,0x35,0xd0};
static const uint8_t HASH[32]  = {0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0xa5};
static uint8_t priv1[32], pub1[64], pub2[64], hash[32], s1[32], sig[64], pub_tmp[64];
static void load_keys(void) {
    unsigned i;
    for (i=0;i<32;i++) { priv1[i]=PRIV1[i]; hash[i]=HASH[i]; }
    for (i=0;i<64;i++) { pub1[i]=PUB1[i]; pub2[i]=PUB2[i]; }
}
static int chk_s1(void) {
    unsigned i; for (i=0;i<32;i++) if (s1[i]!=S_EXP[i]) return 0; return 1;
}
"""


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


ARM_TPL = r"""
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
static uint32_t prng = 0x13579BDFu;
static int det_rng(uint8_t *d, unsigned s) { while (s--) { prng ^= prng << 13; prng ^= prng >> 17; prng ^= prng << 5; *d++ = (uint8_t)prng; } return 1; }
""" + KEYS_P256 + wm_code(4096, upward=False) + r"""
static void run(void) {
    SYST_RVR = 0x00FFFFFFu; SYST_CVR = 0; SYST_CSR = 5;
    uECC_Curve c = CURVE_FN(); uECC_set_rng(det_rng); load_keys();
    int ok = 1;
    if (IS_NON_P256) {
        ok &= uECC_make_key(pub1, priv1, c);
        ok &= uECC_make_key(pub2, s1, c);
    }
    uint32_t s, t_ecdh, t_kg, t_sign, t_ver;
    uint16_t se, sk, ss, sv;
    wm_paint(); s = t0(); ok &= uECC_shared_secret(pub2, priv1, s1, c); t_ecdh = dt(s); se = wm_used();
    if (!IS_NON_P256) ok &= chk_s1();
    wm_paint(); s = t0(); ok &= uECC_compute_public_key(priv1, pub_tmp, c); t_kg = dt(s); sk = wm_used();
    wm_paint(); s = t0(); ok &= uECC_sign(priv1, hash, 32, sig, c); t_sign = dt(s); ss = wm_used();
    wm_paint(); s = t0(); ok &= uECC_verify(pub1, hash, 32, sig, c); t_ver = dt(s); sv = wm_used();
    semi_puts("OK="); putu(ok);
    semi_puts(" ECDH="); putu(t_ecdh); semi_puts(" KG="); putu(t_kg);
    semi_puts(" SIGN="); putu(t_sign); semi_puts(" VER="); putu(t_ver);
    semi_puts(" SE="); putu(se); semi_puts(" SK="); putu(sk);
    semi_puts(" SS="); putu(ss); semi_puts(" SV="); putu(sv); semi_puts("\n");
    semi_exit(ok ? 0 : 1);
}
extern uint32_t __etext, __data_start__, __data_end__, __bss_start__, __bss_end__, __StackTop;
void Reset_Handler(void) {
    uint32_t *s=&__etext, *d=&__data_start__; while (d<&__data_end__) *d++=*s++;
    d=&__bss_start__; while (d<&__bss_end__) *d++=0; run();
}
__attribute__((section(".isr_vector"), used)) const void *vt[16] = { &__StackTop, Reset_Handler };
"""

AVR_TPL = r"""
#include <stdint.h>
#include "uECC.c"
#ifndef UDR0
#define UDR0 (*(volatile uint8_t *)0x00C6)
#endif
#define MON()  (*(volatile uint8_t *)0x00F0 = 1)
#define MOFF() (*(volatile uint8_t *)0x00F1 = 1)
#define EXIT(x) (*(volatile uint8_t *)0x00FF = (x))
static void ps(const char *s) { while (*s) UDR0 = *s++; }
static void pu(uint16_t v) { char b[8]; int i=0; if (!v) b[i++]='0'; while (v) { b[i++]='0'+(v%10u); v/=10u; } while (i--) UDR0=b[i]; }
static uint32_t prng = 0x13579BDFUL;
static int det_rng(uint8_t *d, unsigned s) { while (s--) { prng ^= prng << 13; prng ^= prng >> 17; prng ^= prng << 5; *d++ = (uint8_t)prng; } return 1; }
""" + KEYS_P256 + wm_code(2560, upward=False) + r"""
int main(void) {
    uECC_Curve c = CURVE_FN(); uECC_set_rng(det_rng); load_keys();
    int ok = 1;
    if (IS_NON_P256) {
        ok &= uECC_make_key(pub1, priv1, c);
        ok &= uECC_make_key(pub2, s1, c);
    }
    uint16_t se, sk, ss, sv;
    wm_paint(); ps("ECDH="); MON(); ok &= uECC_shared_secret(pub2, priv1, s1, c); MOFF(); se = wm_used();
    if (!IS_NON_P256) ok &= chk_s1();
    wm_paint(); ps(" KG="); MON(); ok &= uECC_compute_public_key(priv1, pub_tmp, c); MOFF(); sk = wm_used();
    wm_paint(); ps(" SIGN="); MON(); ok &= uECC_sign(priv1, hash, 32, sig, c); MOFF(); ss = wm_used();
    wm_paint(); ps(" VER="); MON(); ok &= uECC_verify(pub1, hash, 32, sig, c); MOFF(); sv = wm_used();
    ps(" SE="); pu(se); ps(" SK="); pu(sk); ps(" SS="); pu(ss); ps(" SV="); pu(sv);
    ps(ok ? " OK=1\n" : " OK=0\n");
    EXIT(ok ? 0 : 1);
    return 0;
}
"""

MSP_TPL = r"""
#include <stdint.h>
#include "uECC.c"
#define PUTC(c) (*(volatile uint8_t *)0x01F2 = (c))
#define MON()   (*(volatile uint8_t *)0x01F0 = 1)
#define MOFF()  (*(volatile uint8_t *)0x01F1 = 1)
#define EXIT(x) (*(volatile uint8_t *)0x01FF = (x))
static void ps(const char *s) { while (*s) PUTC(*s++); }
static void pu(uint16_t v) { char b[8]; int i=0; if (!v) b[i++]='0'; while (v) { b[i++]='0'+(v%10u); v/=10u; } while (i--) PUTC(b[i]); }
static uint32_t prng = 0x13579BDFUL;
static int det_rng(uint8_t *d, unsigned s) { while (s--) { prng ^= prng << 13; prng ^= prng >> 17; prng ^= prng << 5; *d++ = (uint8_t)prng; } return 1; }
""" + KEYS_P256 + wm_code(2560, upward=False) + r"""
int main(void) {
    uECC_Curve c = CURVE_FN(); uECC_set_rng(det_rng); load_keys();
    int ok = 1;
    if (IS_NON_P256) {
        ok &= uECC_make_key(pub1, priv1, c);
        ok &= uECC_make_key(pub2, s1, c);
    }
    uint16_t se, sk, ss, sv;
    wm_paint(); ps("ECDH="); MON(); ok &= uECC_shared_secret(pub2, priv1, s1, c); MOFF(); se = wm_used();
    if (!IS_NON_P256) ok &= chk_s1();
    wm_paint(); ps(" KG="); MON(); ok &= uECC_compute_public_key(priv1, pub_tmp, c); MOFF(); sk = wm_used();
    wm_paint(); ps(" SIGN="); MON(); ok &= uECC_sign(priv1, hash, 32, sig, c); MOFF(); ss = wm_used();
    wm_paint(); ps(" VER="); MON(); ok &= uECC_verify(pub1, hash, 32, sig, c); MOFF(); sv = wm_used();
    ps(" SE="); pu(se); ps(" SK="); pu(sk); ps(" SS="); pu(ss); ps(" SV="); pu(sv);
    ps(ok ? " OK=1\n" : " OK=0\n");
    EXIT(ok ? 0 : 1);
    return 0;
}
"""

PIC18_TPL = r"""
#include <xc.h>
#include <stdint.h>
#pragma config WDTE = OFF
#include "uECC.c"
volatile uint8_t result, expected, mcnt;
void __attribute__((noinline)) mark(void) { mcnt++; }
void __attribute__((noinline)) done(void) { for (;;) {} }
static uint32_t prng = 0x13579BDFUL;
static int det_rng(uint8_t *d, unsigned s) { while (s--) { prng ^= prng << 13; prng ^= prng >> 17; prng ^= prng << 5; *d++ = (uint8_t)prng; } return 1; }
""" + KEYS_P256 + r"""
int main(void) {
    uECC_Curve c = CURVE_FN(); uECC_set_rng(det_rng); load_keys();
    expected = 1;
    int ok = 1;
    if (IS_NON_P256) {
        ok &= uECC_make_key(pub1, priv1, c);
        ok &= uECC_make_key(pub2, s1, c);
    }
    mark(); ok &= uECC_shared_secret(pub2, priv1, s1, c); mark();
    if (!IS_NON_P256) ok &= chk_s1();
    mark(); ok &= uECC_compute_public_key(priv1, pub_tmp, c); mark();
    mark(); ok &= uECC_sign(priv1, hash, 32, sig, c); mark();
    mark(); ok &= uECC_verify(pub1, hash, 32, sig, c); mark();
    result = (uint8_t)ok;
    done();
    return 0;
}
"""

PIC24_TPL = r"""
#include <xc.h>
#include <stdint.h>
#pragma config FWDTEN = OFF
#include "uECC.c"
volatile uint16_t result, expected, mcnt;
volatile uint16_t g_se, g_sk, g_ss, g_sv;
void __attribute__((noinline)) mark(void) { mcnt++; }
void __attribute__((noinline)) done(void) { for (;;) {} }
static uint32_t prng = 0x13579BDFUL;
static int det_rng(uint8_t *d, unsigned s) { while (s--) { prng ^= prng << 13; prng ^= prng >> 17; prng ^= prng << 5; *d++ = (uint8_t)prng; } return 1; }
""" + KEYS_P256 + wm_code(2560, upward=True) + r"""
int main(void) {
    uECC_Curve c = CURVE_FN(); uECC_set_rng(det_rng); load_keys();
    expected = 1;
    int ok = 1;
    if (IS_NON_P256) {
        ok &= uECC_make_key(pub1, priv1, c);
        ok &= uECC_make_key(pub2, s1, c);
    }
    wm_paint(); mark(); ok &= uECC_shared_secret(pub2, priv1, s1, c); mark(); g_se = wm_used();
    if (!IS_NON_P256) ok &= chk_s1();
    wm_paint(); mark(); ok &= uECC_compute_public_key(priv1, pub_tmp, c); mark(); g_sk = wm_used();
    wm_paint(); mark(); ok &= uECC_sign(priv1, hash, 32, sig, c); mark(); g_ss = wm_used();
    wm_paint(); mark(); ok &= uECC_verify(pub1, hash, 32, sig, c); mark(); g_sv = wm_used();
    result = (uint16_t)ok;
    done();
    return 0;
}
"""

PIC33A_TPL = r"""
#include <xc.h>
#include <stdint.h>
#include "uECC.c"
volatile uint32_t result, expected, mcnt;
volatile uint32_t g_se, g_sk, g_ss, g_sv;
void __attribute__((noinline)) mark(void) { mcnt++; }
void __attribute__((noinline)) done(void) { for (;;) {} }
static uint32_t prng = 0x13579BDFUL;
static int det_rng(uint8_t *d, unsigned s) { while (s--) { prng ^= prng << 13; prng ^= prng >> 17; prng ^= prng << 5; *d++ = (uint8_t)prng; } return 1; }
""" + KEYS_P256 + wm_code(3072, upward=True) + r"""
int main(void) {
    uECC_Curve c = CURVE_FN(); uECC_set_rng(det_rng); load_keys();
    expected = 1;
    int ok = 1;
    if (IS_NON_P256) {
        ok &= uECC_make_key(pub1, priv1, c);
        ok &= uECC_make_key(pub2, s1, c);
    }
    wm_paint(); mark(); ok &= uECC_shared_secret(pub2, priv1, s1, c); mark(); g_se = wm_used();
    if (!IS_NON_P256) ok &= chk_s1();
    wm_paint(); mark(); ok &= uECC_compute_public_key(priv1, pub_tmp, c); mark(); g_sk = wm_used();
    wm_paint(); mark(); ok &= uECC_sign(priv1, hash, 32, sig, c); mark(); g_ss = wm_used();
    wm_paint(); mark(); ok &= uECC_verify(pub1, hash, 32, sig, c); mark(); g_sv = wm_used();
    result = (uint32_t)ok;
    done();
    return 0;
}
"""

MIPS_TPL = r"""
#include <stdint.h>
#include "uECC.c"
extern void q_write(const char *buf, unsigned n);
static void ps(const char *s) { unsigned n=0; while (s[n]) n++; q_write(s, n); }
static void pu(uint32_t v) { char b[16], o[16]; int i=0, k=0; if (!v) b[i++]='0'; while (v) { b[i++]='0'+(v%10u); v/=10u; } while (i--) o[k++]=b[i]; q_write(o, (unsigned)k); }
volatile uint32_t mcnt;
void __attribute__((noinline)) mark(void) { mcnt++; }
static uint32_t prng = 0x13579BDFUL;
static int det_rng(uint8_t *d, unsigned s) { while (s--) { prng ^= prng << 13; prng ^= prng >> 17; prng ^= prng << 5; *d++ = (uint8_t)prng; } return 1; }
""" + KEYS_P256 + wm_code(4096, upward=False) + r"""
int main(void) {
    uECC_Curve c = CURVE_FN(); uECC_set_rng(det_rng); load_keys();
    int ok = 1;
    if (IS_NON_P256) {
        ok &= uECC_make_key(pub1, priv1, c);
        ok &= uECC_make_key(pub2, s1, c);
    }
    uint16_t se, sk, ss, sv;
    wm_paint(); mark(); ok &= uECC_shared_secret(pub2, priv1, s1, c); mark(); se = wm_used();
    if (!IS_NON_P256) ok &= chk_s1();
    wm_paint(); mark(); ok &= uECC_compute_public_key(priv1, pub_tmp, c); mark(); sk = wm_used();
    wm_paint(); mark(); ok &= uECC_sign(priv1, hash, 32, sig, c); mark(); ss = wm_used();
    wm_paint(); mark(); ok &= uECC_verify(pub1, hash, 32, sig, c); mark(); sv = wm_used();
    ps("SE="); pu(se); ps(" SK="); pu(sk); ps(" SS="); pu(ss); ps(" SV="); pu(sv);
    ps(ok ? " OK=1\n" : " OK=0\n");
    return ok ? 0 : 1;
}
"""

RISCV_TPL = r"""
#include <stdint.h>
#include <stdio.h>
#include "uECC.c"
static uint32_t prng = 0x13579BDFUL;
static int det_rng(uint8_t *d, unsigned s) { while (s--) { prng ^= prng << 13; prng ^= prng >> 17; prng ^= prng << 5; *d++ = (uint8_t)prng; } return 1; }
volatile uint32_t mcnt;
void __attribute__((noinline)) mark(void) { mcnt++; }
""" + KEYS_P256 + wm_code(8192, upward=False) + r"""
int main(void) {
    uECC_Curve c = CURVE_FN(); uECC_set_rng(det_rng); load_keys();
    int ok = 1;
    if (IS_NON_P256) {
        ok &= uECC_make_key(pub1, priv1, c);
        ok &= uECC_make_key(pub2, s1, c);
    }
    uint16_t se, sk, ss, sv;
    wm_paint(); mark(); ok &= uECC_shared_secret(pub2, priv1, s1, c); mark(); se = wm_used();
    if (!IS_NON_P256) ok &= chk_s1();
    wm_paint(); mark(); ok &= uECC_compute_public_key(priv1, pub_tmp, c); mark(); sk = wm_used();
    wm_paint(); mark(); ok &= uECC_sign(priv1, hash, 32, sig, c); mark(); ss = wm_used();
    wm_paint(); mark(); ok &= uECC_verify(pub1, hash, 32, sig, c); mark(); sv = wm_used();
    printf("SE=%u SK=%u SS=%u SV=%u OK=%d\n", se, sk, ss, sv, ok ? 1 : 0);
    return ok ? 0 : 1;
}
"""

X64_TPL = r"""
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include "uECC.c"
static inline uint64_t ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec*1000000000ULL + t.tv_nsec; }
static uint32_t prng = 0x13579BDFUL;
static int det_rng(uint8_t *d, unsigned s) { while (s--) { prng ^= prng << 13; prng ^= prng >> 17; prng ^= prng << 5; *d++ = (uint8_t)prng; } return 1; }
""" + KEYS_P256 + wm_code(8192, upward=False) + r"""
#define RUN_MIN(out_var, stmt) do { \
    uint64_t best = ~0ULL; \
    for (int w = 0; w < 3; w++) { stmt; } \
    for (int r = 0; r < 9; r++) { \
        uint64_t t0 = ns(); \
        for (int i = 0; i < 40; i++) { stmt; } \
        uint64_t dt = (ns() - t0) / 40; \
        if (dt < best) best = dt; \
    } \
    out_var = best; \
} while (0)
int main(void) {
    uECC_Curve c = CURVE_FN(); uECC_set_rng(det_rng); load_keys();
    int ok = 1;
    if (IS_NON_P256) {
        ok &= uECC_make_key(pub1, priv1, c);
        ok &= uECC_make_key(pub2, s1, c);
    }
    ok &= uECC_shared_secret(pub2, priv1, s1, c);
    ok &= uECC_compute_public_key(priv1, pub_tmp, c);
    ok &= uECC_sign(priv1, hash, 32, sig, c);
    ok &= uECC_verify(pub1, hash, 32, sig, c);
    uint16_t se, sk, ss, sv;
    wm_paint(); ok &= uECC_shared_secret(pub2, priv1, s1, c); se = wm_used();
    if (!IS_NON_P256) ok &= chk_s1();
    wm_paint(); ok &= uECC_compute_public_key(priv1, pub_tmp, c); sk = wm_used();
    wm_paint(); ok &= uECC_sign(priv1, hash, 32, sig, c); ss = wm_used();
    wm_paint(); ok &= uECC_verify(pub1, hash, 32, sig, c); sv = wm_used();
    uint64_t te, tk, ts, tv;
    RUN_MIN(te, ok &= uECC_shared_secret(pub2, priv1, s1, c));
    RUN_MIN(tk, ok &= uECC_compute_public_key(priv1, pub_tmp, c));
    RUN_MIN(ts, ok &= uECC_sign(priv1, hash, 32, sig, c));
    RUN_MIN(tv, ok &= uECC_verify(pub1, hash, 32, sig, c));
    printf("SE=%u SK=%u SS=%u SV=%u E=%llu K=%llu S=%llu V=%llu OK=%d\n",
           se, sk, ss, sv, (unsigned long long)te, (unsigned long long)tk,
           (unsigned long long)ts, (unsigned long long)tv, ok);
    return ok ? 0 : 1;
}
"""


def run_embedded(tc, tools, arch, tag, extra, curves, bench_curve, td):
    d = os.path.join(td, tag)
    os.makedirs(d, exist_ok=True)
    is_non_p256 = 1 if bench_curve != "secp256r1" else 0
    cf = cdefs(curves) + extra
    uecc_c = os.path.join(REPO_ROOT, "uECC.c")

    if arch in ("arm_m4", "arm_m3", "arm_m0"):
        cpu, mach = {
            "arm_m4": ("cortex-m4", "mps2-an386"),
            "arm_m3": ("cortex-m3", "mps2-an385"),
            "arm_m0": ("cortex-m0plus", "mps2-an385"),
        }[arch]
        c = os.path.join(d, "b.c")
        with open(c, "w") as f:
            f.write(ARM_TPL.replace("CURVE_FN", f"uECC_{bench_curve}").replace("IS_NON_P256", str(is_non_p256)))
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
            f.write(AVR_TPL.replace("CURVE_FN", f"uECC_{bench_curve}").replace("IS_NON_P256", str(is_non_p256)))
        obj = os.path.join(d, "uecc.o")
        elf = os.path.join(d, "b.elf")
        bn = os.path.join(d, "b.bin")
        fl = ["-mmcu=atmega2560", "-Os", "-std=gnu99", "-I", REPO_ROOT] + cf
        subprocess.check_call([tc.avr_gcc, "-c", *fl, uecc_c, "-o", obj], env=env, stderr=subprocess.PIPE)
        sz = parse_gnu_size(tc.avr_size, obj, env=env)
        subprocess.check_call([tc.avr_gcc, *fl, c, "-o", elf], env=env, stderr=subprocess.PIPE)
        subprocess.check_call([tc.avr_objcopy, "-O", "binary", elf, bn], env=env)
        out = subprocess.check_output([tools["avr_full_sim"], bn, "20000000000"], text=True, timeout=300)
        m = re.search(r"ECDH=(\d+) KG=(\d+) SIGN=(\d+) VER=(\d+) SE=(\d+) SK=(\d+) SS=(\d+) SV=(\d+) OK=(\d+)", out)
        assert m and m.group(9) == "1", f"AVR {tag} fail: {out}"
        se, sk, ss, sv = int(m.group(5)), int(m.group(6)), int(m.group(7)), int(m.group(8))
        return dict(
            text=sz["text"], sram=sz["data"] + sz["bss"],
            stk_ecdh=se, stk_kg=sk, stk_sign=ss, stk_ver=sv, stk_max=max(se, sk, ss, sv),
            ecdh=int(m.group(1)), keygen=int(m.group(2)), sign=int(m.group(3)), ver=int(m.group(4)),
        )

    if arch in ("msp430_mpy32", "msp430_sw"):
        sw = arch == "msp430_sw"
        c = os.path.join(d, "b.c")
        with open(c, "w") as f:
            f.write(MSP_TPL.replace("CURVE_FN", f"uECC_{bench_curve}").replace("IS_NON_P256", str(is_non_p256)))
        obj = os.path.join(d, "uecc.o")
        elf = os.path.join(d, "b.elf")
        hw = ["-mhwmult=none", "-DuECC_MSP430_HWMULT=0"] if sw else ["-DuECC_MSP430_HWMULT=32"]
        fl = ["-mmcu=msp430f5529", *hw, f"-I{tc.msp_inc}", f"-L{tc.msp_inc}", "-Os", "-std=gnu99", "-I", REPO_ROOT] + cf
        subprocess.check_call([tc.msp_gcc, "-c", *fl, uecc_c, "-o", obj], stderr=subprocess.PIPE)
        sz = parse_gnu_size(tc.msp_size, obj)
        subprocess.check_call([tc.msp_gcc, *fl, c, "-o", elf], stderr=subprocess.PIPE)
        sim = (
            [tools["msp430sim"], "-r", "-X2", "--mpy=none", elf, "20000000000"] if sw else
            [tools["msp430sim"], "-r", "-X2", "--mpy=32", "--mpy-base=0x4C0", elf, "20000000000"]
        )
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
            f.write(PIC18_TPL.replace("CURVE_FN", f"uECC_{bench_curve}").replace("IS_NON_P256", str(is_non_p256)))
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
        assert "result=1 expected=1" in sim_out and len(marks) == 8, f"PIC18 {tag} fail: {sim_out}"
        return dict(
            text=prog, sram=data,
            stk_ecdh=0, stk_kg=0, stk_sign=0, stk_ver=0, stk_max=0,
            ecdh=marks[1] - marks[0], keygen=marks[3] - marks[2],
            sign=marks[5] - marks[4], ver=marks[7] - marks[6],
        )

    if arch == "pic24":
        c = os.path.join(d, "b.c")
        with open(c, "w") as f:
            f.write(PIC24_TPL.replace("CURVE_FN", f"uECC_{bench_curve}").replace("IS_NON_P256", str(is_non_p256)))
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
        assert "result=1 expected=1" in out and len(marks) == 8, f"PIC24 {tag} fail: {out}"
        se = parse_pic_sym(out, "_g_se")
        sk = parse_pic_sym(out, "_g_sk")
        ss = parse_pic_sym(out, "_g_ss")
        sv = parse_pic_sym(out, "_g_sv")
        return dict(
            text=int(m_p.group(1)), sram=int(m_d.group(1)),
            stk_ecdh=se, stk_kg=sk, stk_sign=ss, stk_ver=sv, stk_max=max(se, sk, ss, sv),
            ecdh=marks[1] - marks[0], keygen=marks[3] - marks[2],
            sign=marks[5] - marks[4], ver=marks[7] - marks[6],
        )

    if arch == "dspic33a":
        c = os.path.join(d, "b.c")
        with open(c, "w") as f:
            f.write(PIC33A_TPL.replace("CURVE_FN", f"uECC_{bench_curve}").replace("IS_NON_P256", str(is_non_p256)))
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
        assert "result=1 expected=1" in out and len(marks) == 8, f"dsPIC33A {tag} fail: {out}"
        se = parse_pic_sym(out, "_g_se")
        sk = parse_pic_sym(out, "_g_sk")
        ss = parse_pic_sym(out, "_g_ss")
        sv = parse_pic_sym(out, "_g_sv")
        return dict(
            text=int(m_p.group(1)), sram=int(m_d.group(1)),
            stk_ecdh=se, stk_kg=sk, stk_sign=ss, stk_ver=sv, stk_max=max(se, sk, ss, sv),
            ecdh=marks[1] - marks[0], keygen=marks[3] - marks[2],
            sign=marks[5] - marks[4], ver=marks[7] - marks[6],
        )

    if arch in ("rv32", "rv64"):
        c = os.path.join(d, "b.c")
        with open(c, "w") as f:
            f.write(RISCV_TPL.replace("CURVE_FN", f"uECC_{bench_curve}").replace("IS_NON_P256", str(is_non_p256)))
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
        assert m and m.group(5) == "1" and len(marks) == 8, f"{arch.upper()} {tag} fail: {pout} / {qout}"
        se, sk, ss, sv = int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4))
        return dict(
            text=sz["text"], sram=sz["data"] + sz["bss"],
            stk_ecdh=se, stk_kg=sk, stk_sign=ss, stk_ver=sv, stk_max=max(se, sk, ss, sv),
            ecdh=marks[1] - marks[0], keygen=marks[3] - marks[2],
            sign=marks[5] - marks[4], ver=marks[7] - marks[6],
        )

    if arch == "mips":
        c = os.path.join(d, "b.c")
        with open(c, "w") as f:
            f.write(MIPS_TPL.replace("CURVE_FN", f"uECC_{bench_curve}").replace("IS_NON_P256", str(is_non_p256)))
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
        assert m and m.group(5) == "1" and len(marks) == 8, f"MIPS {tag} fail: {pout} / {qout}"
        se, sk, ss, sv = int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4))
        return dict(
            text=sz["text"], sram=sz["data"] + sz["bss"],
            stk_ecdh=se, stk_kg=sk, stk_sign=ss, stk_ver=sv, stk_max=max(se, sk, ss, sv),
            ecdh=marks[1] - marks[0], keygen=marks[3] - marks[2],
            sign=marks[5] - marks[4], ver=marks[7] - marks[6],
        )

    raise ValueError(arch)


def compile_x64(tc, tag, extra, curves, bench_curve, td):
    d = os.path.join(td, tag)
    os.makedirs(d, exist_ok=True)
    is_non_p256 = 1 if bench_curve != "secp256r1" else 0
    c = os.path.join(d, "b.c")
    with open(c, "w") as f:
        f.write(X64_TPL.replace("CURVE_FN", f"uECC_{bench_curve}").replace("IS_NON_P256", str(is_non_p256)))
    obj = os.path.join(d, "uecc.o")
    exe = os.path.join(d, "b")
    fl = ["-O2", "-std=gnu99", "-I", REPO_ROOT] + cdefs(curves) + extra
    subprocess.check_call([tc.host_cc, "-c", *fl, os.path.join(REPO_ROOT, "uECC.c"), "-o", obj], stderr=subprocess.PIPE)
    sz = parse_gnu_size(tc.host_size, obj)
    link_fl = ["-Wl,-z,now"] if sys.platform.startswith("linux") else []
    subprocess.check_call([tc.host_cc, *fl, *link_fl, c, "-o", exe], stderr=subprocess.PIPE)
    return tag, sz, exe


def run_x64_exe(tag, sz, exe):
    out = subprocess.check_output([exe], text=True, timeout=60)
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
    ap.add_argument("--levels", default="1,2,3,4,5,6", help="Comma-separated optimization levels (default: 1,2,3,4,5,6)")
    ap.add_argument("--modes", default="p256,mc5",
                    help="Comma-separated P-256 build modes: p256 (single curve), mc5 (all 5 curves); default: p256,mc5")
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
    ap.add_argument("-j", "--jobs", type=int, default=min(12, max(4, os.cpu_count() or 4)),
                    help="Max parallel jobs for embedded builds/runs")
    args = ap.parse_args()

    tc = tc_mod.Toolchains()
    req = [a.strip() for a in args.arches.split(",") if a.strip()] if args.arches else None
    avail, skipped = select_targets(ALL_TARGETS, req, lambda a: tc.check_runtime(a, need_timing=True))
    print_target_status(avail, skipped)

    if args.list:
        return
    if not avail:
        raise SystemExit("No benchmarkable targets found.")

    levels = [int(x.strip()) for x in args.levels.split(",") if x.strip()]
    modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    for m in modes:
        if m not in ("p256", "mc5"):
            raise SystemExit(f"Unknown mode '{m}'. Valid: p256, mc5")

    common_extra = (["-DuECC_CONSTANT_TIME=1"] if args.ct else []) + list(args.extra_flag)
    tools = prepare_tools(tc, avail)

    emb_jobs = []
    x64_jobs = []
    mode_specs = []
    for m in modes:
        curves = ("secp256r1",) if m == "p256" else ALL5
        mode_specs.append((m, curves, "secp256r1"))
    if args.all_curves:
        for c in ("secp160r1", "secp192r1", "secp224r1", "secp256k1"):
            mode_specs.append((c, (c,), c))

    for a in avail:
        for mname, curves, bc in mode_specs:
            for L in levels:
                tag = f"{a}_{mname}_L{L}"
                extra = [f"-DuECC_OPTIMIZATION_LEVEL={L}"] + common_extra
                if a == "x64":
                    x64_jobs.append((tag, extra, curves, bc))
                else:
                    emb_jobs.append((a, tag, extra, curves, bc))

    total_jobs = len(emb_jobs) + len(x64_jobs)
    print(f"Running {total_jobs} benchmarks across {len(avail)} targets (levels={levels}, modes={[m[0] for m in mode_specs]})...")

    results = {}
    errors = []
    with tempfile.TemporaryDirectory(prefix="uecc_bench_") as td:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as ex:
            efuts = {
                tag: ex.submit(run_embedded, tc, tools, a, tag, extra, cs, bc, td)
                for a, tag, extra, cs, bc in emb_jobs
            }
            xfuts = {
                tag: ex.submit(compile_x64, tc, tag, extra, cs, bc, td)
                for tag, extra, cs, bc in x64_jobs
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

    mono_fails = []
    check_mono = not args.no_monotonicity_check and len(levels) >= 2 and all(L >= 1 for L in levels) and levels == sorted(levels)

    print("\n=== BENCHMARK SUMMARY ===")
    for a in avail:
        unit = ARCH_UNITS[a]
        div = 1000.0 if a == "x64" else 1.0
        fmt = ".1f" if a == "x64" else ".0f"
        print(f"\n--- {a} ({unit}) ---")
        for mname, _, _ in mode_specs:
            prev = None
            prev_L = None
            for L in levels:
                tag = f"{a}_{mname}_L{L}"
                if tag not in results:
                    continue
                r = results[tag]
                ram = r["sram"] + r["stk_max"]
                tot = r["ecdh"] + r["keygen"] + r["sign"] + r["ver"]
                ram_str = (
                    f"{ram:4d} (static {r['sram']:4d})" if a == "pic18" else
                    f"{ram:4d} (E {r['sram'] + r['stk_ecdh']:4d}/V {r['sram'] + r['stk_ver']:4d})"
                )
                print(
                    f"  {mname:9s} L{L} | Code={r['text']:6d} B | RAM={ram_str:20s} | "
                    f"E={r['ecdh']/div:10{fmt}} K={r['keygen']/div:10{fmt}} "
                    f"S={r['sign']/div:10{fmt}} V={r['ver']/div:10{fmt}}"
                )
                if check_mono and mname in ("p256", "mc5") and prev is not None and L == prev_L + 1:
                    if r["text"] <= prev["text"]:
                        mono_fails.append(f"{a} {mname} L{prev_L}->L{L}: code NOT strictly increasing ({prev['text']} -> {r['text']})")
                    ptot = prev["ecdh"] + prev["keygen"] + prev["sign"] + prev["ver"]
                    if tot >= ptot:
                        mono_fails.append(f"{a} {mname} L{prev_L}->L{L}: total time NOT decreasing ({ptot} -> {tot})")
                prev = r
                prev_L = L

    if check_mono:
        if mono_fails:
            print("\nMONOTONICITY WARNINGS:")
            for mf in mono_fails:
                print("  !", mf)
        else:
            print(f"\nALL {len(avail)} AVAILABLE TARGETS ARE STRICTLY MONOTONIC ACROSS LEVELS {levels}!")

    if errors or (args.strict_monotonicity and mono_fails):
        sys.exit(1)


if __name__ == "__main__":
    main()
