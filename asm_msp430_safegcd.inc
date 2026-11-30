/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

/* MSP430 / MSP430X hardware-multiplier (MPY16 / MPY32) matrix updates for the 14-bit safegcd
   modular inversion (uECC_SAFEGCD == 2; see uECC_vli_modInv in modinv.inc). Uses the signed
   multiply-accumulate (MACS) register and disables interrupts once per matrix update instead
   of per limb product.

   Layout: de = { d[N], e[N], mod[N] } and fg = { f[N], g[N] } (signed 14-bit limbs,
   N = S14_LIMBS_MAX = 19 or 28 with 384-bit curves, 38 or 56 bytes per array); t = { u, v, q, r }. Works on classic MSP430 and MSP430X, in both
   small and large memory models. */

#ifndef _UECC_ASM_MSP430_SAFEGCD_H_
#define _UECC_ASM_MSP430_SAFEGCD_H_

#if uECC_SUPPORTS_384
    #define MSP_S14_E0 "56"   /* 2 * 28 */
    #define MSP_S14_E2 "58"   /* 2 * 28 + 2 */
    #define MSP_S14_M0 "112"  /* 4 * 28 */
    #define MSP_S14_M2 "114"  /* 4 * 28 + 2 */
#else
    #define MSP_S14_E0 "38"   /* 2 * 19 */
    #define MSP_S14_E2 "40"   /* 2 * 19 + 2 */
    #define MSP_S14_M0 "76"   /* 4 * 19 */
    #define MSP_S14_M2 "78"   /* 4 * 19 + 2 */
#endif

/* Arithmetic shift right by 14 of signed 32-bit (hi:lo) using scratch s:
   (sign:hi:lo) << 2, then (hi:lo) = (s:hi). 10 cycles. */
#if uECC_MSP430_CPUX && !(defined(__MSP430_HAS_MPY__) && !defined(__MSP430_HAS_MPY32__))
    #define uECC_MSP430_S14_GAP "nop \n\t"
#else
    #define uECC_MSP430_S14_GAP
#endif

#define uECC_MSP430_S14_SHR(lo, hi, s) \
    "mov " hi ", " s " \n\t" \
    "rla " s " \n\t" \
    "subc " s ", " s " \n\t" \
    "inv " s " \n\t" \
    "rla " lo " \n\t" \
    "rlc " hi " \n\t" \
    "rlc " s " \n\t" \
    "rla " lo " \n\t" \
    "rlc " hi " \n\t" \
    "rlc " s " \n\t" \
    "mov " hi ", " lo " \n\t" \
    "mov " s ", " hi " \n\t"

/* (d, e) = t * (d, e) / 2^14 mod modulus (see s14_update_de in uECC.c).
   de = { d[19], e[19], mod[19] } (stride 38 bytes), t = &t.u, len >= 1. */
__attribute__((noinline))
static void s14_update_de_asm(int16_t *de, const int16_t *t, uint16_t mod_inv14, uint16_t len) {
    register int16_t *r12 __asm__("r12") = de;
    register const int16_t *r13 __asm__("r13") = t;
    register uint16_t r14 __asm__("r14") = mod_inv14;
    register uint16_t r15 __asm__("r15") = len;
    __asm__ volatile (
        uECC_MSP430_PUSH("r4")
        uECC_MSP430_DINT
        "mov 0(r13), r4 \n\t"               /* u */
        "mov 2(r13), r5 \n\t"               /* v */
        "mov 4(r13), r6 \n\t"               /* q */
        "mov 6(r13), r7 \n\t"               /* r */
        "dec r15 \n\t"                      /* len - 1 */
        "push r15 \n\t"                     /* 0(r1) = loop count (len - 1) */
        /* sd = d[len - 1] >> 15, se = e[len - 1] >> 15. */
        "rla r15 \n\t"
        uECC_MSP430_MOVA " r12, r13 \n\t"
        uECC_MSP430_ADDA " r15, r13 \n\t"   /* r13 = &d[len - 1] */
        "mov 0(r13), r8 \n\t"
        "rla r8 \n\t"
        "subc r8, r8 \n\t"
        "inv r8 \n\t"                       /* r8 = sd */
        "mov " MSP_S14_E0 "(r13), r9 \n\t"
        "rla r9 \n\t"
        "subc r9, r9 \n\t"
        "inv r9 \n\t"                       /* r9 = se */
        /* md = (u & sd) + (v & se) in r13; me = (q & sd) + (r & se) in r14 (save inv in r11). */
        "mov r4, r13 \n\t"
        "and r8, r13 \n\t"
        "mov r5, r10 \n\t"
        "and r9, r10 \n\t"
        "add r10, r13 \n\t"                 /* r13 = md */
        "mov r6, r15 \n\t"
        "and r8, r15 \n\t"
        "mov r7, r10 \n\t"
        "and r9, r10 \n\t"
        "add r10, r15 \n\t"                 /* r15 = me */
        "mov r14, r11 \n\t"                 /* r11 = mod_inv14 */
        "mov r15, r14 \n\t"                 /* r14 = me */
        /* Limb 0: cd = u * d[0] + v * e[0]. */
        "mov r4, " uECC_MSP430_MPYS " \n\t"
        "mov 0(r12), " uECC_MSP430_OP2 " \n\t"
        uECC_MSP430_S14_GAP
        "mov r5, " uECC_MSP430_MACS " \n\t"
        "mov " MSP_S14_E0 "(r12), " uECC_MSP430_OP2 " \n\t"
        "mov " uECC_MSP430_RESLO ", r8 \n\t"
        "mov " uECC_MSP430_RESHI ", r9 \n\t"
        /* md -= (mod_inv14 * cd + md) & 0x3FFF; cd += m[0] * md. */
        "mov r11, " uECC_MSP430_MPY " \n\t"
        "mov r8, " uECC_MSP430_OP2 " \n\t"
        "mov " uECC_MSP430_RESLO ", r15 \n\t"
        "add r13, r15 \n\t"
        "and #0x3FFF, r15 \n\t"
        "sub r15, r13 \n\t"
        "mov r8, " uECC_MSP430_RESLO " \n\t"
        "mov r9, " uECC_MSP430_RESHI " \n\t"
        "mov r13, " uECC_MSP430_MACS " \n\t"
        "mov " MSP_S14_M0 "(r12), " uECC_MSP430_OP2 " \n\t"
        "mov " uECC_MSP430_RESLO ", r8 \n\t"
        "mov " uECC_MSP430_RESHI ", r9 \n\t"
        /* Limb 0: ce = q * d[0] + r * e[0]; me -= (mod_inv14 * ce + me) & 0x3FFF; ce += m[0] * me. */
        "mov r6, " uECC_MSP430_MPYS " \n\t"
        "mov 0(r12), " uECC_MSP430_OP2 " \n\t"
        uECC_MSP430_S14_GAP
        "mov r7, " uECC_MSP430_MACS " \n\t"
        "mov " MSP_S14_E0 "(r12), " uECC_MSP430_OP2 " \n\t"
        "mov " uECC_MSP430_RESLO ", r10 \n\t"
        "mov " uECC_MSP430_RESHI ", r15 \n\t"
        "mov r11, " uECC_MSP430_MPY " \n\t"
        "mov r10, " uECC_MSP430_OP2 " \n\t"
        "mov " uECC_MSP430_RESLO ", r11 \n\t"
        "add r14, r11 \n\t"
        "and #0x3FFF, r11 \n\t"
        "sub r11, r14 \n\t"
        "mov r10, " uECC_MSP430_RESLO " \n\t"
        "mov r15, " uECC_MSP430_RESHI " \n\t"
        "mov r14, " uECC_MSP430_MACS " \n\t"
        "mov " MSP_S14_M0 "(r12), " uECC_MSP430_OP2 " \n\t"
        "mov " uECC_MSP430_RESLO ", r10 \n\t"
        "mov " uECC_MSP430_RESHI ", r11 \n\t"
        uECC_MSP430_S14_SHR("r8", "r9", "r15")
        uECC_MSP430_S14_SHR("r10", "r11", "r15")
        "tst 0(r1) \n\t"
        "jz 2f \n\t"
        /* Limbs 1..len-1: 0(r12) = d[i-1], 2(r12) = d[i], 40(r12) = e[i], 78(r12) = m[i]. */
        "1: \n\t"
        "mov r8, " uECC_MSP430_RESLO " \n\t"
        "mov r9, " uECC_MSP430_RESHI " \n\t"
        "mov r4, " uECC_MSP430_MACS " \n\t"
        "mov 2(r12), " uECC_MSP430_OP2 " \n\t"
        uECC_MSP430_S14_GAP
        "mov r5, " uECC_MSP430_MACS " \n\t"
        "mov " MSP_S14_E2 "(r12), " uECC_MSP430_OP2 " \n\t"
        uECC_MSP430_S14_GAP
        "mov r13, " uECC_MSP430_MACS " \n\t"
        "mov " MSP_S14_M2 "(r12), " uECC_MSP430_OP2 " \n\t"
        "mov " uECC_MSP430_RESLO ", r8 \n\t"
        "mov " uECC_MSP430_RESHI ", r9 \n\t"
        "mov r10, " uECC_MSP430_RESLO " \n\t"
        "mov r11, " uECC_MSP430_RESHI " \n\t"
        "mov r6, " uECC_MSP430_MACS " \n\t"
        "mov 2(r12), " uECC_MSP430_OP2 " \n\t"
        uECC_MSP430_S14_GAP
        "mov r7, " uECC_MSP430_MACS " \n\t"
        "mov " MSP_S14_E2 "(r12), " uECC_MSP430_OP2 " \n\t"
        uECC_MSP430_S14_GAP
        "mov r14, " uECC_MSP430_MACS " \n\t"
        "mov " MSP_S14_M2 "(r12), " uECC_MSP430_OP2 " \n\t"
        "mov " uECC_MSP430_RESLO ", r10 \n\t"
        "mov " uECC_MSP430_RESHI ", r11 \n\t"
        "mov r8, r15 \n\t"
        "and #0x3FFF, r15 \n\t"
        "mov r15, 0(r12) \n\t"
        "mov r10, r15 \n\t"
        "and #0x3FFF, r15 \n\t"
        "mov r15, " MSP_S14_E0 "(r12) \n\t"
        uECC_MSP430_S14_SHR("r8", "r9", "r15")
        uECC_MSP430_S14_SHR("r10", "r11", "r15")
        uECC_MSP430_ADDA " #2, r12 \n\t"
        "dec 0(r1) \n\t"
        "jnz 1b \n\t"
        "2: \n\t"
        "mov r8, 0(r12) \n\t"
        "mov r10, " MSP_S14_E0 "(r12) \n\t"
        uECC_MSP430_ADDA " #2, r1 \n\t"
        uECC_MSP430_RINT
        uECC_MSP430_POP("r4")
        : "+r" (r12), "+r" (r13), "+r" (r14), "+r" (r15)
        :
        : "r5", "r6", "r7", "r8", "r9", "r10", "r11", "cc", "memory"
    );
}

/* (f, g) = t * (f, g) / 2^14, exact (see s14_update_fg in uECC.c).
   fg = { f[19], g[19] } (stride 38 bytes), t = &t.u, len >= 1. */
__attribute__((noinline))
static void s14_update_fg_asm(int16_t *fg, const int16_t *t, uint16_t len) {
    register int16_t *r12 __asm__("r12") = fg;
    register const int16_t *r13 __asm__("r13") = t;
    register uint16_t r14 __asm__("r14") = len;
    __asm__ volatile (
        uECC_MSP430_PUSH("r4")
        uECC_MSP430_DINT
        "mov 0(r13), r4 \n\t"               /* u */
        "mov 2(r13), r5 \n\t"               /* v */
        "mov 4(r13), r6 \n\t"               /* q */
        "mov 6(r13), r7 \n\t"               /* r */
        /* Limb 0: cf = u * f[0] + v * g[0], cg = q * f[0] + r * g[0]. */
        "mov 0(r12), r13 \n\t"
        "mov r4, " uECC_MSP430_MPYS " \n\t"
        "mov r13, " uECC_MSP430_OP2 " \n\t"
        "mov " MSP_S14_E0 "(r12), r15 \n\t"
        "mov r5, " uECC_MSP430_MACS " \n\t"
        "mov r15, " uECC_MSP430_OP2 " \n\t"
        "mov " uECC_MSP430_RESLO ", r8 \n\t"
        "mov " uECC_MSP430_RESHI ", r9 \n\t"
        "mov r6, " uECC_MSP430_MPYS " \n\t"
        "mov r13, " uECC_MSP430_OP2 " \n\t"
        uECC_MSP430_S14_GAP
        "mov r7, " uECC_MSP430_MACS " \n\t"
        "mov r15, " uECC_MSP430_OP2 " \n\t"
        "mov " uECC_MSP430_RESLO ", r10 \n\t"
        "mov " uECC_MSP430_RESHI ", r11 \n\t"
        uECC_MSP430_S14_SHR("r8", "r9", "r13")
        uECC_MSP430_S14_SHR("r10", "r11", "r13")
        "dec r14 \n\t"
        "jz 2f \n\t"
        /* Limbs 1..len-1. */
        "1: \n\t"
        "mov 2(r12), r13 \n\t"
        "mov r8, " uECC_MSP430_RESLO " \n\t"
        "mov r9, " uECC_MSP430_RESHI " \n\t"
        "mov r4, " uECC_MSP430_MACS " \n\t"
        "mov r13, " uECC_MSP430_OP2 " \n\t"
        "mov " MSP_S14_E2 "(r12), r15 \n\t"
        "mov r5, " uECC_MSP430_MACS " \n\t"
        "mov r15, " uECC_MSP430_OP2 " \n\t"
        "mov " uECC_MSP430_RESLO ", r8 \n\t"
        "mov " uECC_MSP430_RESHI ", r9 \n\t"
        "mov r10, " uECC_MSP430_RESLO " \n\t"
        "mov r11, " uECC_MSP430_RESHI " \n\t"
        "mov r6, " uECC_MSP430_MACS " \n\t"
        "mov r13, " uECC_MSP430_OP2 " \n\t"
        uECC_MSP430_S14_GAP
        "mov r7, " uECC_MSP430_MACS " \n\t"
        "mov r15, " uECC_MSP430_OP2 " \n\t"
        "mov " uECC_MSP430_RESLO ", r10 \n\t"
        "mov " uECC_MSP430_RESHI ", r11 \n\t"
        "mov r8, r13 \n\t"
        "and #0x3FFF, r13 \n\t"
        "mov r13, 0(r12) \n\t"
        "mov r10, r15 \n\t"
        "and #0x3FFF, r15 \n\t"
        "mov r15, " MSP_S14_E0 "(r12) \n\t"
        uECC_MSP430_S14_SHR("r8", "r9", "r13")
        uECC_MSP430_S14_SHR("r10", "r11", "r13")
        uECC_MSP430_ADDA " #2, r12 \n\t"
        "dec r14 \n\t"
        "jnz 1b \n\t"
        "2: \n\t"
        "mov r8, 0(r12) \n\t"
        "mov r10, " MSP_S14_E0 "(r12) \n\t"
        uECC_MSP430_RINT
        uECC_MSP430_POP("r4")
        : "+r" (r12), "+r" (r13), "+r" (r14)
        :
        : "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r15", "cc", "memory"
    );
}

#undef uECC_MSP430_S14_SHR
#undef uECC_MSP430_S14_GAP
#undef MSP_S14_E0
#undef MSP_S14_E2
#undef MSP_S14_M0
#undef MSP_S14_M2

#define asm_s14_update 1

#endif /* _UECC_ASM_MSP430_SAFEGCD_H_ */
