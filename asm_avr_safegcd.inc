/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

/* AVR hardware-multiplier (mul/muls/mulsu) matrix updates for the 14-bit
   safegcd modular inversion (uECC_SAFEGCD == 2; see uECC_vli_modInv in modinv.inc).
   Both functions are strictly constant-time and keep the 32-bit accumulators
   (cd/ce or cf/cg) in registers r4..r11 across the entire limb loop.

   Layout: de = { d[N], e[N], mod[N] } and fg = { f[N], g[N] } (signed
   14-bit limbs, N = S14_LIMBS_MAX = 19 or 28 with 384-bit curves, stride 38 or
   56 bytes); t = { u, v, q, r }. */

#ifndef _UECC_ASM_AVR_SAFEGCD_H_
#define _UECC_ASM_AVR_SAFEGCD_H_

#if uECC_SUPPORTS_384
    #define AVR_S14_E0    "56"   /* 2 * 28 */
    #define AVR_S14_E1    "57"   /* 2 * 28 + 1 */
    #define AVR_S14_E2    "58"   /* 2 * 28 + 2 */
    #define AVR_S14_E3    "59"   /* 2 * 28 + 3 (<= 63, valid for ldd/std) */
    #define AVR_S14_ADD_M "adiw  r26, 56 \n\t" "adiw  r26, 56 \n\t" /* +112 */
#else
    #define AVR_S14_E0    "38"   /* 2 * 19 */
    #define AVR_S14_E1    "39"   /* 2 * 19 + 1 */
    #define AVR_S14_E2    "40"   /* 2 * 19 + 2 */
    #define AVR_S14_E3    "41"   /* 2 * 19 + 3 */
    #define AVR_S14_ADD_M "adiw  r26, 60 \n\t" "adiw  r26, 16 \n\t" /* +76 */
#endif

/* Signed 16x16->32 MAC: (a3:a2:a1:a0) += (x1:x0) * (y1:y0), assuming r2 == 0.
   All of x0, x1, y0, y1 must be in r16..r23 (required by mulsu). */
#define AVR_S14_MAC_BODY(a0, a1, a2, a3, x0, x1, y0, y1) \
    "mul   " x0 ", " y0 " \n\t" \
    "add   " a0 ", r0 \n\t" \
    "adc   " a1 ", r1 \n\t" \
    "adc   " a2 ", r2 \n\t" \
    "adc   " a3 ", r2 \n\t" \
    "mulsu " x1 ", " y0 " \n\t" \
    "sbc   " a3 ", r2 \n\t" \
    "add   " a1 ", r0 \n\t" \
    "adc   " a2 ", r1 \n\t" \
    "adc   " a3 ", r2 \n\t" \
    "mulsu " y1 ", " x0 " \n\t" \
    "sbc   " a3 ", r2 \n\t" \
    "add   " a1 ", r0 \n\t" \
    "adc   " a2 ", r1 \n\t" \
    "adc   " a3 ", r2 \n\t" \
    "muls  " x1 ", " y1 " \n\t" \
    "add   " a2 ", r0 \n\t" \
    "adc   " a3 ", r1 \n\t"

/* Signed*non-negative 16x16->32 MAC (y >= 0, e.g. mod[i] in [0, 2^14)). */
#define AVR_S14_MAC_POSY(a0, a1, a2, a3, x0, x1, y0, y1) \
    "mul   " x0 ", " y0 " \n\t" \
    "add   " a0 ", r0 \n\t" \
    "adc   " a1 ", r1 \n\t" \
    "adc   " a2 ", r2 \n\t" \
    "adc   " a3 ", r2 \n\t" \
    "mulsu " x1 ", " y0 " \n\t" \
    "sbc   " a3 ", r2 \n\t" \
    "add   " a1 ", r0 \n\t" \
    "adc   " a2 ", r1 \n\t" \
    "adc   " a3 ", r2 \n\t" \
    "mul   " y1 ", " x0 " \n\t" \
    "add   " a1 ", r0 \n\t" \
    "adc   " a2 ", r1 \n\t" \
    "adc   " a3 ", r2 \n\t" \
    "mulsu " x1 ", " y1 " \n\t" \
    "add   " a2 ", r0 \n\t" \
    "adc   " a3 ", r1 \n\t"

/* Arithmetic shift right by 14 of (a3:a2:a1:a0) (a0:a1 and a2:a3 even pairs),
   using r16 as scratch: (sign:a3:a2:a1) << 2, then a = sign_ext(top 24 bits). */
#define AVR_S14_SHR14(a0, a1, a2, a3) \
    "mov   r16, " a3 " \n\t" \
    "lsl   r16 \n\t" \
    "sbc   r16, r16 \n\t" \
    "lsl   " a1 " \n\t" \
    "rol   " a2 " \n\t" \
    "rol   " a3 " \n\t" \
    "rol   r16 \n\t" \
    "lsl   " a1 " \n\t" \
    "rol   " a2 " \n\t" \
    "rol   " a3 " \n\t" \
    "rol   r16 \n\t" \
    "movw  " a0 ", " a2 " \n\t" \
    "mov   " a2 ", r16 \n\t" \
    "lsl   r16 \n\t" \
    "sbc   " a3 ", " a3 " \n\t"

/* (d, e) = t * (d, e) / 2^14 mod modulus (see s14_update_de in uECC.c).
   de = { d[19], e[19], mod[19] } (stride 38 bytes), t = &t.u, len >= 1. */
__attribute__((noinline))
static void s14_update_de_asm(int16_t *de, const int16_t *t, uint16_t mod_inv14, uint16_t len) {
    register const int16_t *y_ptr __asm__("r28") = t;
    register uint16_t inv_reg __asm__("r20") = mod_inv14;
    register uint8_t len_reg __asm__("r18") = (uint8_t)len;
    __asm__ volatile (
        /* r2 = 0, r3 = len - 1, r24:r25 = mod_inv14, X = &mod[0] (de + 76), Y = &t.u, Z = &d[0]. */
        "clr   r2 \n\t"
        "mov   r3, r18 \n\t"
        "dec   r3 \n\t"
        "movw  r24, r20 \n\t"               /* save mod_inv14 in r25:r24 */
        "movw  r26, r30 \n\t"
        AVR_S14_ADD_M                        /* X = &mod[0] */
        /* sd = d[len - 1] >> 15 -> r16 (0x00 or 0xFF); se = e[len - 1] >> 15 -> r17. */
        "mov   r18, r3 \n\t"
        "lsl   r18 \n\t"                    /* r18 = 2 * (len - 1) <= 36 */
        "add   r30, r18 \n\t"
        "adc   r31, r2 \n\t"                /* Z = &d[len - 1] */
        "ldd   r16, Z+1 \n\t"
        "lsl   r16 \n\t"
        "sbc   r16, r16 \n\t"               /* r16 = sd */
        "ldd   r17, Z+" AVR_S14_E1 " \n\t"
        "lsl   r17 \n\t"
        "sbc   r17, r17 \n\t"               /* r17 = se */
        "sub   r30, r18 \n\t"
        "sbc   r31, r2 \n\t"                /* Z = &d[0] */
        /* md = (u & sd) + (v & se) -> r13:r12; me = (q & sd) + (r & se) -> r15:r14. */
        "ldd   r12, Y+0 \n\t"
        "and   r12, r16 \n\t"
        "ldd   r13, Y+1 \n\t"
        "and   r13, r16 \n\t"
        "ldd   r22, Y+2 \n\t"
        "and   r22, r17 \n\t"
        "ldd   r23, Y+3 \n\t"
        "and   r23, r17 \n\t"
        "add   r12, r22 \n\t"
        "adc   r13, r23 \n\t"
        "ldd   r14, Y+4 \n\t"
        "and   r14, r16 \n\t"
        "ldd   r15, Y+5 \n\t"
        "and   r15, r16 \n\t"
        "ldd   r22, Y+6 \n\t"
        "and   r22, r17 \n\t"
        "ldd   r23, Y+7 \n\t"
        "and   r23, r17 \n\t"
        "add   r14, r22 \n\t"
        "adc   r15, r23 \n\t"
        /* Clear cd (r7:r6:r5:r4) and ce (r11:r10:r9:r8). */
        "clr   r4 \n\t"
        "clr   r5 \n\t"
        "movw  r6, r4 \n\t"
        "movw  r8, r4 \n\t"
        "movw  r10, r4 \n\t"
        /* Limb 0: d[0] -> r21:r20, e[0] -> r23:r22. */
        "ldd   r20, Z+0 \n\t"
        "ldd   r21, Z+1 \n\t"
        "ldd   r22, Z+" AVR_S14_E0 " \n\t"
        "ldd   r23, Z+" AVR_S14_E1 " \n\t"
        /* cd = u * d[0] + v * e[0]; ce = q * d[0] + r * e[0]. */
        "ldd   r16, Y+0 \n\t"
        "ldd   r17, Y+1 \n\t"
        "movw  r18, r20 \n\t"
        "rcall 80f \n\t"
        "ldd   r16, Y+2 \n\t"
        "ldd   r17, Y+3 \n\t"
        "movw  r18, r22 \n\t"
        "rcall 80f \n\t"
        "ldd   r16, Y+4 \n\t"
        "ldd   r17, Y+5 \n\t"
        "movw  r18, r20 \n\t"
        "rcall 81f \n\t"
        "ldd   r16, Y+6 \n\t"
        "ldd   r17, Y+7 \n\t"
        "movw  r18, r22 \n\t"
        "rcall 81f \n\t"
        /* md -= (mod_inv14 * (uint16_t)cd + md) & 0x3FFF (inv in r25:r24). */
        "mul   r24, r4 \n\t"
        "movw  r16, r0 \n\t"
        "mul   r25, r4 \n\t"
        "add   r17, r0 \n\t"
        "mul   r24, r5 \n\t"
        "add   r17, r0 \n\t"
        "add   r16, r12 \n\t"
        "adc   r17, r13 \n\t"
        "andi  r17, 0x3F \n\t"
        "sub   r12, r16 \n\t"
        "sbc   r13, r17 \n\t"
        /* me -= (mod_inv14 * (uint16_t)ce + me) & 0x3FFF. */
        "mul   r24, r8 \n\t"
        "movw  r16, r0 \n\t"
        "mul   r25, r8 \n\t"
        "add   r17, r0 \n\t"
        "mul   r24, r9 \n\t"
        "add   r17, r0 \n\t"
        "add   r16, r14 \n\t"
        "adc   r17, r15 \n\t"
        "andi  r17, 0x3F \n\t"
        "sub   r14, r16 \n\t"
        "sbc   r15, r17 \n\t"
        /* cd += mod[0] * md; ce += mod[0] * me (X advances to &mod[1]). */
        "ld    r18, X+ \n\t"
        "ld    r19, X+ \n\t"
        "movw  r16, r12 \n\t"
        "rcall 80f \n\t"
        "movw  r16, r14 \n\t"
        "rcall 81f \n\t"
        AVR_S14_SHR14("r4", "r5", "r6", "r7")
        AVR_S14_SHR14("r8", "r9", "r10", "r11")
        "tst   r3 \n\t"
        "brne  3f \n\t"
        "rjmp  2f \n\t"
        "3: \n\t"
#if uECC_S14_FAST
        /* Cache u in r25:r24 across the loop; inline MACs directly on r16..r23. */
        "ldd   r24, Y+0 \n\t"
        "ldd   r25, Y+1 \n\t"
        "1: \n\t"
        "ldd   r20, Z+2 \n\t"
        "ldd   r21, Z+3 \n\t"
        "ldd   r22, Z+" AVR_S14_E2 " \n\t"
        "ldd   r23, Z+" AVR_S14_E3 " \n\t"
        "ld    r18, X+ \n\t"
        "ld    r19, X+ \n\t"
        "movw  r16, r24 \n\t"
        AVR_S14_MAC_BODY("r4", "r5", "r6", "r7", "r16", "r17", "r20", "r21")
        "ldd   r16, Y+2 \n\t"
        "ldd   r17, Y+3 \n\t"
        AVR_S14_MAC_BODY("r4", "r5", "r6", "r7", "r16", "r17", "r22", "r23")
        "movw  r16, r12 \n\t"
        AVR_S14_MAC_POSY("r4", "r5", "r6", "r7", "r16", "r17", "r18", "r19")
        "ldd   r16, Y+4 \n\t"
        "ldd   r17, Y+5 \n\t"
        AVR_S14_MAC_BODY("r8", "r9", "r10", "r11", "r16", "r17", "r20", "r21")
        "ldd   r16, Y+6 \n\t"
        "ldd   r17, Y+7 \n\t"
        AVR_S14_MAC_BODY("r8", "r9", "r10", "r11", "r16", "r17", "r22", "r23")
        "movw  r16, r14 \n\t"
        AVR_S14_MAC_POSY("r8", "r9", "r10", "r11", "r16", "r17", "r18", "r19")
#else
        /* Limbs 1..len-1: Z = &d[i-1], Z+2 = &d[i], Z+40 = &e[i], X = &mod[i]. */
        "1: \n\t"
        "ldd   r20, Z+2 \n\t"
        "ldd   r21, Z+3 \n\t"
        "ldd   r22, Z+" AVR_S14_E2 " \n\t"
        "ldd   r23, Z+" AVR_S14_E3 " \n\t"
        "ld    r24, X+ \n\t"
        "ld    r25, X+ \n\t"
        "ldd   r16, Y+0 \n\t"
        "ldd   r17, Y+1 \n\t"
        "movw  r18, r20 \n\t"
        "rcall 80f \n\t"
        "ldd   r16, Y+2 \n\t"
        "ldd   r17, Y+3 \n\t"
        "movw  r18, r22 \n\t"
        "rcall 80f \n\t"
        "movw  r16, r12 \n\t"
        "movw  r18, r24 \n\t"
        "rcall 80f \n\t"
        "ldd   r16, Y+4 \n\t"
        "ldd   r17, Y+5 \n\t"
        "movw  r18, r20 \n\t"
        "rcall 81f \n\t"
        "ldd   r16, Y+6 \n\t"
        "ldd   r17, Y+7 \n\t"
        "movw  r18, r22 \n\t"
        "rcall 81f \n\t"
        "movw  r16, r14 \n\t"
        "movw  r18, r24 \n\t"
        "rcall 81f \n\t"
#endif
        /* d[i - 1] = cd & 0x3FFF; e[i - 1] = ce & 0x3FFF. */
        "mov   r16, r5 \n\t"
        "andi  r16, 0x3F \n\t"
        "std   Z+0, r4 \n\t"
        "std   Z+1, r16 \n\t"
        "mov   r16, r9 \n\t"
        "andi  r16, 0x3F \n\t"
        "std   Z+" AVR_S14_E0 ", r8 \n\t"
        "std   Z+" AVR_S14_E1 ", r16 \n\t"
        AVR_S14_SHR14("r4", "r5", "r6", "r7")
        AVR_S14_SHR14("r8", "r9", "r10", "r11")
        "adiw  r30, 2 \n\t"
        "dec   r3 \n\t"
        "breq  4f \n\t"
        "rjmp  1b \n\t"
        "4: \n\t"
        "2: \n\t"
        "std   Z+0, r4 \n\t"
        "std   Z+1, r5 \n\t"
        "std   Z+" AVR_S14_E0 ", r8 \n\t"
        "std   Z+" AVR_S14_E1 ", r9 \n\t"
        "rjmp  90f \n\t"
        "80: \n\t"
        AVR_S14_MAC_BODY("r4", "r5", "r6", "r7", "r16", "r17", "r18", "r19")
        "ret \n\t"
        "81: \n\t"
        AVR_S14_MAC_BODY("r8", "r9", "r10", "r11", "r16", "r17", "r18", "r19")
        "ret \n\t"
        "90: \n\t"
        "clr   __zero_reg__ \n\t"
        : "+z" (de), "+r" (y_ptr), "+r" (inv_reg), "+r" (len_reg)
        :
        : "r0", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10",
          "r11", "r12", "r13", "r14", "r15", "r16", "r17", "r19", "r22",
          "r23", "r24", "r25", "r26", "r27", "cc", "memory"
    );
}

/* (f, g) = t * (f, g) / 2^14, exact (see s14_update_fg in uECC.c).
   fg = { f[19], g[19] } (stride 38 bytes), t = &t.u, len >= 1. */
__attribute__((noinline))
static void s14_update_fg_asm(int16_t *fg, const int16_t *t, uint16_t len) {
    register const int16_t *y_ptr __asm__("r28") = t;
    register uint8_t len_reg __asm__("r18") = (uint8_t)len;
    __asm__ volatile (
        /* Keep u in r13:r12, v in r15:r14, q in r25:r24, r in r27:r26. */
        "clr   r2 \n\t"
        "mov   r3, r18 \n\t"
        "dec   r3 \n\t"
        "ldd   r12, Y+0 \n\t"
        "ldd   r13, Y+1 \n\t"
        "ldd   r14, Y+2 \n\t"
        "ldd   r15, Y+3 \n\t"
        "ldd   r24, Y+4 \n\t"
        "ldd   r25, Y+5 \n\t"
        "ldd   r26, Y+6 \n\t"
        "ldd   r27, Y+7 \n\t"
        /* Clear cf (r7:r6:r5:r4) and cg (r11:r10:r9:r8). */
        "clr   r4 \n\t"
        "clr   r5 \n\t"
        "movw  r6, r4 \n\t"
        "movw  r8, r4 \n\t"
        "movw  r10, r4 \n\t"
        /* Limb 0: f[0] -> r21:r20, g[0] -> r23:r22. */
        "ldd   r20, Z+0 \n\t"
        "ldd   r21, Z+1 \n\t"
        "ldd   r22, Z+" AVR_S14_E0 " \n\t"
        "ldd   r23, Z+" AVR_S14_E1 " \n\t"
        "movw  r16, r12 \n\t"
        "movw  r18, r20 \n\t"
        "rcall 80f \n\t"
        "movw  r16, r14 \n\t"
        "movw  r18, r22 \n\t"
        "rcall 80f \n\t"
        "movw  r16, r24 \n\t"
        "movw  r18, r20 \n\t"
        "rcall 81f \n\t"
        "movw  r16, r26 \n\t"
        "movw  r18, r22 \n\t"
        "rcall 81f \n\t"
        AVR_S14_SHR14("r4", "r5", "r6", "r7")
        AVR_S14_SHR14("r8", "r9", "r10", "r11")
        "tst   r3 \n\t"
        "brne  3f \n\t"
        "rjmp  2f \n\t"
        "3: \n\t"
        /* Limbs 1..len-1. */
        "1: \n\t"
        "ldd   r20, Z+2 \n\t"
        "ldd   r21, Z+3 \n\t"
        "ldd   r22, Z+" AVR_S14_E2 " \n\t"
        "ldd   r23, Z+" AVR_S14_E3 " \n\t"
#if uECC_S14_FAST
        "movw  r16, r12 \n\t"
        AVR_S14_MAC_BODY("r4", "r5", "r6", "r7", "r16", "r17", "r20", "r21")
        "movw  r16, r14 \n\t"
        AVR_S14_MAC_BODY("r4", "r5", "r6", "r7", "r16", "r17", "r22", "r23")
        "movw  r16, r24 \n\t"
        AVR_S14_MAC_BODY("r8", "r9", "r10", "r11", "r16", "r17", "r20", "r21")
        "movw  r16, r26 \n\t"
        AVR_S14_MAC_BODY("r8", "r9", "r10", "r11", "r16", "r17", "r22", "r23")
#else
        "movw  r16, r12 \n\t"
        "movw  r18, r20 \n\t"
        "rcall 80f \n\t"
        "movw  r16, r14 \n\t"
        "movw  r18, r22 \n\t"
        "rcall 80f \n\t"
        "movw  r16, r24 \n\t"
        "movw  r18, r20 \n\t"
        "rcall 81f \n\t"
        "movw  r16, r26 \n\t"
        "movw  r18, r22 \n\t"
        "rcall 81f \n\t"
#endif
        "mov   r16, r5 \n\t"
        "andi  r16, 0x3F \n\t"
        "std   Z+0, r4 \n\t"
        "std   Z+1, r16 \n\t"
        "mov   r16, r9 \n\t"
        "andi  r16, 0x3F \n\t"
        "std   Z+" AVR_S14_E0 ", r8 \n\t"
        "std   Z+" AVR_S14_E1 ", r16 \n\t"
        AVR_S14_SHR14("r4", "r5", "r6", "r7")
        AVR_S14_SHR14("r8", "r9", "r10", "r11")
        "adiw  r30, 2 \n\t"
        "dec   r3 \n\t"
        "breq  4f \n\t"
        "rjmp  1b \n\t"
        "4: \n\t"
        "2: \n\t"
        "std   Z+0, r4 \n\t"
        "std   Z+1, r5 \n\t"
        "std   Z+" AVR_S14_E0 ", r8 \n\t"
        "std   Z+" AVR_S14_E1 ", r9 \n\t"
        "rjmp  90f \n\t"
        "80: \n\t"
        AVR_S14_MAC_BODY("r4", "r5", "r6", "r7", "r16", "r17", "r18", "r19")
        "ret \n\t"
        "81: \n\t"
        AVR_S14_MAC_BODY("r8", "r9", "r10", "r11", "r16", "r17", "r18", "r19")
        "ret \n\t"
        "90: \n\t"
        "clr   __zero_reg__ \n\t"
        : "+z" (fg), "+r" (y_ptr), "+r" (len_reg)
        :
        : "r0", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10",
          "r11", "r12", "r13", "r14", "r15", "r16", "r17", "r19", "r20",
          "r21", "r22", "r23", "r24", "r25", "r26", "r27", "cc", "memory"
    );
}

#undef AVR_S14_MAC_BODY
#undef AVR_S14_MAC_POSY
#undef AVR_S14_SHR14
#undef AVR_S14_E0
#undef AVR_S14_E1
#undef AVR_S14_E2
#undef AVR_S14_E3
#undef AVR_S14_ADD_M
#define asm_s14_update 1

#endif /* _UECC_ASM_AVR_SAFEGCD_H_ */
