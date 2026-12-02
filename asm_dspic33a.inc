/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

#ifndef _UECC_ASM_DSPIC33A_H_
#define _UECC_ASM_DSPIC33A_H_

/* Assembly for the dsPIC33A (32-bit DSC core, dsPIC33AK) with XC-DSC, as GCC extended inline
   assembly.

   Calling convention (XC-DSC, dsPIC33A): arguments in W0-W7, return value in W0, W0-W7
   caller-saved, W8-W13 callee-saved (the compiler saves the ones listed as clobbers), W14 frame
   pointer, W15 stack pointer. W14 and W15 are not used here.

   Constant time: loop counts and branches depend only on num_words, never on the data. The
   32x32->64-bit multiply (MULUU.d into a W register pair) takes one cycle whatever the operands,
   and the multi-precision code doesn't use the DSP accumulators. Loops are closed with DTB
   (decrement and branch, which doesn't change the status flags) so that the carry survives from
   word to word.

   Timing notes: an instruction that uses a W register as an address pointer right after an
   instruction that wrote that register (directly or as a pre/post-modified destination pointer)
   stalls for a cycle; the code below avoids that pattern where it is cheap to do so.

   num_words must be at most uECC_MAX_WORDS; num_words == 0 does nothing. */

/* (a < b) as 0 or 1 for the C code (Montgomery multiplication), without a branch (XC-DSC compiles
   the comparison to a conditional branch): the borrow of a - b. */
static __inline__ __attribute__((always_inline)) uint32_t uECC_dspic33a_lt(uint32_t a, uint32_t b) {
    uint32_t r;
    __asm__ (
        "sub.l %1, %2, %0 \n\t"         /* C = !borrow */
        "subb.l %0, %0, %0 \n\t"        /* r = -borrow */
        "lsr.l %0, #31, %0 \n\t"
        : "=r" (r)
        : "r" (a), "r" (b)
        : "cc"
    );
    return r;
}
#define uECC_WORD_LT(a, b) uECC_dspic33a_lt((a), (b))

/* With uECC_ASM_MULT_UNROLL, uECC_vli_mult and uECC_vli_square (and uECC_vli_modAdd /
   uECC_vli_modSub with uECC_ASM_MODADDSUB when uECC_CONSTANT_TIME is enabled) call fully unrolled
   code (asm_dspic33a_mult_square.inc) for every enabled curve size (5, 6, 7 and 8 words), and the
   loops below for other lengths. */
#define uECC_DSPIC33A_DO_MULT_UNROLL uECC_ASM_MULT_UNROLL
#define uECC_DSPIC33A_MODADDSUB (uECC_DSPIC33A_DO_MULT_UNROLL && !uECC_ONLY_384 && uECC_ASM_MODADDSUB && uECC_CONSTANT_TIME)
#if uECC_DSPIC33A_DO_MULT_UNROLL
    #define uECC_DSPIC33A_LOOPED_MULT static void vli_mult_loop
#else
    #define uECC_DSPIC33A_LOOPED_MULT uECC_VLI_API void uECC_vli_mult
#endif
#if uECC_DSPIC33A_MODADDSUB
    #define uECC_DSPIC33A_LOOPED_MOD(name) static void vli_##name##_loop
#else
    #define uECC_DSPIC33A_LOOPED_MOD(name) uECC_VLI_API void uECC_vli_##name
#endif

/* Computes result = left + right, returning carry. Can modify in place. */
__attribute__((noinline))
uECC_VLI_API uECC_word_t uECC_vli_add(uECC_word_t *result,
                                      const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return 0;
    }
#endif
    {
    register uECC_word_t *w0 __asm__("w0") = result;
    register const uECC_word_t *w1 __asm__("w1") = left;
    register const uECC_word_t *w2 __asm__("w2") = right;
    register uint32_t w3 __asm__("w3") = (uint32_t)(uint8_t)num_words;
    __asm__ volatile (
        "add.l w3, #0, w3 \n\t"         /* C = 0, Z = (num_words == 0) */
        "bra z, 2f \n\t"
        "1: \n\t"
        "mov.l [w1++], w4 \n\t"
        "addc.l w4, [w2++], [w0++] \n\t"
        "dtb w3, 1b \n\t"
        "2: \n\t"
        "addc.l w3, #0, w0 \n\t"        /* w3 = 0: w0 = carry (0 if num_words == 0) */
        : "+r" (w0), "+r" (w1), "+r" (w2), "+r" (w3)
        :
        : "w4", "cc", "memory"
    );
    return (uECC_word_t)(uintptr_t)w0;
    }
}
#define asm_add 1

/* Computes result = left - right, returning borrow. Can modify in place. */
__attribute__((noinline))
uECC_VLI_API uECC_word_t uECC_vli_sub(uECC_word_t *result,
                                      const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return 0;
    }
#endif
    {
    register uECC_word_t *w0 __asm__("w0") = result;
    register const uECC_word_t *w1 __asm__("w1") = left;
    register const uECC_word_t *w2 __asm__("w2") = right;
    register uint32_t w3 __asm__("w3") = (uint32_t)(uint8_t)num_words;
    __asm__ volatile (
        "sub.l w3, #0, w4 \n\t"         /* C = 1 (no borrow) */
        "cp0.l w3 \n\t"                 /* (C stays 1) */
        "bra z, 2f \n\t"
        "1: \n\t"
        "mov.l [w1++], w4 \n\t"
        "subb.l w4, [w2++], [w0++] \n\t"
        "dtb w3, 1b \n\t"
        "2: \n\t"
        "addc.l w3, #0, w0 \n\t"        /* w0 = C = !borrow */
        "xor.l w0, #1, w0 \n\t"
        : "+r" (w0), "+r" (w1), "+r" (w2), "+r" (w3)
        :
        : "w4", "cc", "memory"
    );
    return (uECC_word_t)(uintptr_t)w0;
    }
}
#define asm_sub 1

/* Computes vli = vli >> 1, from the top word down with the carry chain (RRC). */
__attribute__((noinline))
uECC_VLI_MAYBE_UNUSED uECC_VLI_API void uECC_vli_rshift1(uECC_word_t *vli, wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return;
    }
#endif
    {
    register uECC_word_t *w0 __asm__("w0") = vli;
    register uint32_t w1 __asm__("w1") = (uint32_t)(uint8_t)num_words;
    __asm__ volatile (
        "cp0.l w1 \n\t"
        "bra z, 2f \n\t"
        "sl.l w1, #2, w2 \n\t"
        "add.l w0, w2, w0 \n\t"
        "sub.l w0, #4, w0 \n\t"         /* w0 = &vli[num_words - 1] */
        "add.l w2, #0, w2 \n\t"         /* C = 0 */
        "1: \n\t"
        "rrc.l [w0], [w0--] \n\t"
        "dtb w1, 1b \n\t"
        "2: \n\t"
        : "+r" (w0), "+r" (w1)
        :
        : "w2", "cc", "memory"
    );
    }
}
#define asm_rshift1 1

/* Computes result = left * right (result must not overlap left or right). Product scanning:
   column k accumulates left[i] * right[k - i] (MULUU.d into W7:W6) in the 96-bit accumulator
   W10:W9:W8, stores W8 and shifts the accumulator down one word. W1/W2 are the first left/right
   words of the column (W11 ascends from W1, W12 descends from W2), W5 the number of products in
   the column, W3 = &right[num_words - 1]. The product loop is unrolled twice; an odd count enters
   it at the second product. */
__attribute__((noinline))
uECC_DSPIC33A_LOOPED_MULT(uECC_word_t *result,
                           const uECC_word_t *left,
                           const uECC_word_t *right,
                           wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return;
    }
#endif
    {
    register uECC_word_t *w0 __asm__("w0") = result;
    register const uECC_word_t *w1 __asm__("w1") = left;
    register const uECC_word_t *w2 __asm__("w2") = right;
    register uint32_t w3 __asm__("w3") = (uint32_t)(uint8_t)num_words;
    __asm__ volatile (
        "cp0.l w3 \n\t"
        "bra z, 9f \n\t"
        "sl.l w3, #2, w3 \n\t"
        "add.l w2, w3, w3 \n\t"
        "sub.l w3, #4, w3 \n\t"         /* w3 = &right[num_words - 1] */
        "clr.l w8 \n\t"
        "clr.l w9 \n\t"
        "clr.l w10 \n\t"
        "movs.l #1, w5 \n\t"
        "1: \n\t"
        "mov.l w1, w11 \n\t"
        "mov.l w2, w12 \n\t"
        "lsr.l w5, w13 \n\t"            /* w13 = count / 2, C = count & 1 (shift by 1) */
        "bra nc, 2f \n\t"
        "inc.l w13, w13 \n\t"
        "bra 3f \n\t"
        "2: \n\t"
        "mov.l [w11++], w4 \n\t"
        "muluu.d w4, [w12--], w6 \n\t"
        "add.l w6, w8, w8 \n\t"
        "addc.l w7, w9, w9 \n\t"
        "addc.l w10, #0, w10 \n\t"
        "3: \n\t"
        "mov.l [w11++], w4 \n\t"
        "muluu.d w4, [w12--], w6 \n\t"
        "add.l w6, w8, w8 \n\t"
        "addc.l w7, w9, w9 \n\t"
        "addc.l w10, #0, w10 \n\t"
        "dtb w13, 2b \n\t"
        "mov.l w8, [w0++] \n\t"
        "mov.l w9, w8 \n\t"
        "mov.l w10, w9 \n\t"
        "clr.l w10 \n\t"
        /* Next column: one more product until right[num_words - 1] is reached, then one fewer. */
        "cp.l w2, w3 \n\t"
        "bra z, 4f \n\t"
        "add.l w2, #4, w2 \n\t"
        "inc.l w5, w5 \n\t"
        "bra 1b \n\t"
        "4: \n\t"
        "add.l w1, #4, w1 \n\t"
        "dec.l w5, w5 \n\t"
        "bra nz, 1b \n\t"
        "mov.l w8, [w0] \n\t"
        "9: \n\t"
        : "+r" (w0), "+r" (w1), "+r" (w2), "+r" (w3)
        :
        : "w4", "w5", "w6", "w7", "w8", "w9", "w10", "w11", "w12", "w13", "cc", "memory"
    );
    }
}
#if !uECC_DSPIC33A_DO_MULT_UNROLL
#define asm_mult 1
#endif

/* Computes result = (left + right) % mod, constant time (left, right < mod; result may alias
   left and/or right but not mod): result = left + right (carry c), then the borrow b of
   result - mod (read-only pass), then result -= mod & m with m = -(c | !b). */
__attribute__((noinline))
uECC_DSPIC33A_LOOPED_MOD(modAdd)(uECC_word_t *result,
                             const uECC_word_t *left,
                             const uECC_word_t *right,
                             const uECC_word_t *mod,
                             wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
#endif
    {
    register uECC_word_t *w0 __asm__("w0") = result;
    register const uECC_word_t *w1 __asm__("w1") = left;
    register const uECC_word_t *w2 __asm__("w2") = right;
    register const uECC_word_t *w3 __asm__("w3") = mod;
    register uint32_t w4 __asm__("w4") = (uint32_t)(uint8_t)num_words;
#if uECC_CONSTANT_TIME
    __asm__ volatile (
        "cp0.l w4 \n\t"
        "bra z, 9f \n\t"
        "mov.l w0, w5 \n\t"             /* w5 = result */
        "mov.l w4, w6 \n\t"             /* w6 = num_words */
        "add.l w4, #0, w4 \n\t"         /* C = 0 */
        "1: \n\t"
        "mov.l [w1++], w7 \n\t"
        "addc.l w7, [w2++], [w0++] \n\t"
        "dtb w4, 1b \n\t"
        "addc.l w4, #0, w2 \n\t"        /* w2 = carry */
        "mov.l w5, w0 \n\t"
        "mov.l w3, w1 \n\t"
        "mov.l w6, w4 \n\t"
        "sub.l w4, #0, w7 \n\t"         /* C = 1 */
        "2: \n\t"
        "mov.l [w0++], w7 \n\t"
        "subb.l w7, [w1++], w7 \n\t"
        "dtb w4, 2b \n\t"
        "addc.l w4, #0, w7 \n\t"        /* w7 = !borrow */
        "ior.l w2, w7, w2 \n\t"
        "sub.l w4, w2, w2 \n\t"         /* w2 = mask = -(c | !b) */
        "mov.l w5, w0 \n\t"
        "mov.l w3, w1 \n\t"
        "mov.l w6, w4 \n\t"
        "sub.l w4, #0, w7 \n\t"         /* C = 1 */
        "3: \n\t"
        "mov.l [w1++], w7 \n\t"
        "and.l w7, w2, w7 \n\t"
        "mov.l [w0], w6 \n\t"
        "subb.l w6, w7, [w0++] \n\t"
        "dtb w4, 3b \n\t"
        "9: \n\t"
        : "+r" (w0), "+r" (w1), "+r" (w2), "+r" (w3), "+r" (w4)
        :
        : "w5", "w6", "w7", "cc", "memory"
    );
#else
    __asm__ volatile (
        "cp0.l w4 \n\t"
        "bra z, 9f \n\t"
        "mov.l w0, w5 \n\t"             /* w5 = result */
        "mov.l w4, w6 \n\t"             /* w6 = num_words */
        "add.l w4, #0, w4 \n\t"         /* C = 0 */
        "1: \n\t"
        "mov.l [w1++], w7 \n\t"
        "addc.l w7, [w2++], [w0++] \n\t"
        "dtb w4, 1b \n\t"
        "bra c, 3f \n\t"                /* carry -> subtract mod */
        "sl.l w6, #2, w7 \n\t"
        "add.l w3, w7, w1 \n\t"         /* w1 = &mod[num_words] */
        "mov.l w6, w4 \n\t"
        "2: \n\t"
        "mov.l [--w0], w7 \n\t"
        "mov.l [--w1], w2 \n\t"
        "cp.l w7, w2 \n\t"              /* result[i] - mod[i] */
        "bra nc, 9f \n\t"               /* result < mod -> done */
        "bra nz, 3f \n\t"               /* result > mod -> subtract mod */
        "dtb w4, 2b \n\t"
        "3: \n\t"
        "mov.l w5, w0 \n\t"
        "mov.l w6, w4 \n\t"
        "sub.l w4, #0, w7 \n\t"         /* C = 1 */
        "4: \n\t"
        "mov.l [w0], w7 \n\t"
        "subb.l w7, [w3++], [w0++] \n\t"
        "dtb w4, 4b \n\t"
        "9: \n\t"
        : "+r" (w0), "+r" (w1), "+r" (w2), "+r" (w3), "+r" (w4)
        :
        : "w5", "w6", "w7", "cc", "memory"
    );
#endif
    }
}
#if !uECC_DSPIC33A_MODADDSUB
#define asm_modAdd 1
#endif

/* Computes result = (left - right) % mod, constant time (left, right < mod; result may alias
   left and/or right but not mod): result = left - right (borrow b), then result += mod & -b. */
__attribute__((noinline))
uECC_DSPIC33A_LOOPED_MOD(modSub)(uECC_word_t *result,
                             const uECC_word_t *left,
                             const uECC_word_t *right,
                             const uECC_word_t *mod,
                             wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
#endif
    {
    register uECC_word_t *w0 __asm__("w0") = result;
    register const uECC_word_t *w1 __asm__("w1") = left;
    register const uECC_word_t *w2 __asm__("w2") = right;
    register const uECC_word_t *w3 __asm__("w3") = mod;
    register uint32_t w4 __asm__("w4") = (uint32_t)(uint8_t)num_words;
#if uECC_CONSTANT_TIME
    __asm__ volatile (
        "cp0.l w4 \n\t"
        "bra z, 9f \n\t"
        "mov.l w0, w5 \n\t"             /* w5 = result */
        "mov.l w4, w6 \n\t"             /* w6 = num_words */
        "sub.l w4, #0, w7 \n\t"         /* C = 1 */
        "1: \n\t"
        "mov.l [w1++], w7 \n\t"
        "subb.l w7, [w2++], [w0++] \n\t"
        "dtb w4, 1b \n\t"
        "addc.l w4, #0, w2 \n\t"        /* w2 = !borrow */
        "sub.l w2, #1, w2 \n\t"         /* w2 = mask = -borrow */
        "mov.l w5, w0 \n\t"
        "mov.l w6, w4 \n\t"
        "add.l w4, #0, w7 \n\t"         /* C = 0 */
        "2: \n\t"
        "mov.l [w3++], w7 \n\t"
        "and.l w7, w2, w7 \n\t"
        "mov.l [w0], w6 \n\t"
        "addc.l w6, w7, [w0++] \n\t"
        "dtb w4, 2b \n\t"
        "9: \n\t"
        : "+r" (w0), "+r" (w1), "+r" (w2), "+r" (w3), "+r" (w4)
        :
        : "w5", "w6", "w7", "cc", "memory"
    );
#else
    __asm__ volatile (
        "cp0.l w4 \n\t"
        "bra z, 9f \n\t"
        "mov.l w0, w5 \n\t"             /* w5 = result */
        "mov.l w4, w6 \n\t"             /* w6 = num_words */
        "sub.l w4, #0, w7 \n\t"         /* C = 1 */
        "1: \n\t"
        "mov.l [w1++], w7 \n\t"
        "subb.l w7, [w2++], [w0++] \n\t"
        "dtb w4, 1b \n\t"
        "bra c, 9f \n\t"                /* C=1 -> no borrow, done */
        "mov.l w5, w0 \n\t"
        "mov.l w6, w4 \n\t"
        "add.l w4, #0, w7 \n\t"         /* C = 0 */
        "2: \n\t"
        "mov.l [w0], w7 \n\t"
        "addc.l w7, [w3++], [w0++] \n\t"
        "dtb w4, 2b \n\t"
        "9: \n\t"
        : "+r" (w0), "+r" (w1), "+r" (w2), "+r" (w3), "+r" (w4)
        :
        : "w5", "w6", "w7", "cc", "memory"
    );
#endif
    }
}
#if !uECC_DSPIC33A_MODADDSUB
#define asm_modSub 1
#endif

#if uECC_SQUARE_FUNC && !uECC_DSPIC33A_DO_MULT_UNROLL
/* Computes result = left^2 (result must not overlap left), with the multiplication (a looped
   squaring with the doubled cross products isn't faster here). */
uECC_VLI_API void uECC_vli_square(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  wordcount_t num_words) {
    uECC_vli_mult(result, left, left, num_words);
}
#define asm_square 1
#endif

#if uECC_DSPIC33A_DO_MULT_UNROLL
/* uECC_DSPIC33A_DSP - Opt-in DSP-engine (MAC.L) multiplication and squaring for dsPIC33A.
   Relies on unsigned 64-bit products being zero-extended into the 72-bit accumulator per PRM;
   MPLAB X simulator sign-extends them, so confirm on target silicon before enabling. Default: 0. */
#ifndef uECC_DSPIC33A_DSP
    #define uECC_DSPIC33A_DSP 0
#endif
#if uECC_DSPIC33A_DSP
#include "asm_dspic33a_dsp.inc"
#endif
#if !uECC_DSPIC33A_DSP || uECC_DSPIC33A_MODADDSUB
#include "asm_dspic33a_mult_square.inc"
#endif
#if uECC_DSPIC33A_DSP
#define vli_mult_8 vli_mult_dsp_8
#define vli_mult_7 vli_mult_dsp_7
#define vli_mult_6 vli_mult_dsp_6
#define vli_mult_5 vli_mult_dsp_5
#define vli_square_8 vli_square_dsp_8
#define vli_square_7 vli_square_dsp_7
#define vli_square_6 vli_square_dsp_6
#define vli_square_5 vli_square_dsp_5
#endif

#define uECC_DSPIC33A_DISPATCH(call8, call7, call6, call5) \
    uECC_DSPIC33A_D8(call8) uECC_DSPIC33A_D7(call7) uECC_DSPIC33A_D6(call6) uECC_DSPIC33A_D5(call5)
#if uECC_SUPPORTS_256
    #define uECC_DSPIC33A_D8(call) if (num_words == 8) { call; return; }
#else
    #define uECC_DSPIC33A_D8(call)
#endif
#if uECC_SUPPORTS_224
    #define uECC_DSPIC33A_D7(call) if (num_words == 7) { call; return; }
#else
    #define uECC_DSPIC33A_D7(call)
#endif
#if uECC_SUPPORTS_192
    #define uECC_DSPIC33A_D6(call) if (num_words == 6) { call; return; }
#else
    #define uECC_DSPIC33A_D6(call)
#endif
#if uECC_SUPPORTS_160
    #define uECC_DSPIC33A_D5(call) if (num_words == 5) { call; return; }
#else
    #define uECC_DSPIC33A_D5(call)
#endif

/* Computes result = left * right (result must not overlap left or right). */
uECC_VLI_API void uECC_vli_mult(uECC_word_t *result,
                                const uECC_word_t *left,
                                const uECC_word_t *right,
                                wordcount_t num_words) {
    uECC_DSPIC33A_DISPATCH(vli_mult_8(result, left, right), vli_mult_7(result, left, right),
                           vli_mult_6(result, left, right), vli_mult_5(result, left, right))
    vli_mult_loop(result, left, right, num_words);
}
#define asm_mult 1

#if uECC_SQUARE_FUNC
#if uECC_SUPPORTS_384
static void vli_square_192(uECC_word_t *result, const uECC_word_t *left) {
    vli_square_6(result, left);
}
#define asm_square_192 1
static void vli_square_karatsuba_384(uECC_word_t *result, const uECC_word_t *left);
#endif

/* Computes result = left^2 (result must not overlap left). */
uECC_VLI_API void uECC_vli_square(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  wordcount_t num_words) {
#if uECC_SUPPORTS_384
    if (num_words == 12) { vli_square_karatsuba_384(result, left); return; }
#endif
    uECC_DSPIC33A_DISPATCH(vli_square_8(result, left), vli_square_7(result, left),
                           vli_square_6(result, left), vli_square_5(result, left))
    vli_mult_loop(result, left, left, num_words);
}
#define asm_square 1
#endif

#if uECC_DSPIC33A_MODADDSUB
/* Computes result = (left + right) % mod, constant time (see above). */
uECC_VLI_API void uECC_vli_modAdd(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  const uECC_word_t *right,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
    uECC_DSPIC33A_DISPATCH(vli_modAdd_8(result, left, right, mod),
                           vli_modAdd_7(result, left, right, mod),
                           vli_modAdd_6(result, left, right, mod),
                           vli_modAdd_5(result, left, right, mod))
    vli_modAdd_loop(result, left, right, mod, num_words);
}
#define asm_modAdd 1

/* Computes result = (left - right) % mod, constant time (see above). */
uECC_VLI_API void uECC_vli_modSub(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  const uECC_word_t *right,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
    uECC_DSPIC33A_DISPATCH(vli_modSub_8(result, left, right, mod),
                           vli_modSub_7(result, left, right, mod),
                           vli_modSub_6(result, left, right, mod),
                           vli_modSub_5(result, left, right, mod))
    vli_modSub_loop(result, left, right, mod, num_words);
}
#define asm_modSub 1
#endif /* uECC_DSPIC33A_MODADDSUB */
#endif /* uECC_ASM_MULT_UNROLL */

/* Assembly fast reductions (smaller and faster than C from level 1). */
#if uECC_ASM_MMOD
#include "asm_dspic33a_mmod.inc"
#endif

#if uECC_FIXED_BASE_COMB && (uECC_COMB_SELECT_FAST >= 2) && defined(__GNUC__)
/* Constant-time comb table selection: 4-word chunks of every entry accumulated in W registers. */
#define asm_ct_select_comb_point 1
#define uECC_COMB_SELECT_CONTIG 1
#define uECC_33A_SC_FIRST \
    "mov.l [%[mp]++], %[mk] \n\t" \
    "and.l %[mk], [%[p]++], %[a0] \n\t" \
    "and.l %[mk], [%[p]++], %[a1] \n\t" \
    "and.l %[mk], [%[p]++], %[a2] \n\t" \
    "and.l %[mk], [%[p]++], %[a3] \n\t" \
    "add.l %[p], %[st], %[p] \n\t"
#define uECC_33A_SC_NEXT \
    "mov.l [%[mp]++], %[mk] \n\t" \
    "and.l %[mk], [%[p]++], %[t] \n\t" \
    "ior.l %[t], %[a0], %[a0] \n\t" \
    "and.l %[mk], [%[p]++], %[t] \n\t" \
    "ior.l %[t], %[a1], %[a1] \n\t" \
    "and.l %[mk], [%[p]++], %[t] \n\t" \
    "ior.l %[t], %[a2], %[a2] \n\t" \
    "and.l %[mk], [%[p]++], %[t] \n\t" \
    "ior.l %[t], %[a3], %[a3] \n\t" \
    "add.l %[p], %[st], %[p] \n\t"
#if (uECC_COMB_PTS == 16)
#define uECC_33A_SC_ALL uECC_33A_SC_FIRST \
    uECC_33A_SC_NEXT uECC_33A_SC_NEXT uECC_33A_SC_NEXT uECC_33A_SC_NEXT uECC_33A_SC_NEXT \
    uECC_33A_SC_NEXT uECC_33A_SC_NEXT uECC_33A_SC_NEXT uECC_33A_SC_NEXT uECC_33A_SC_NEXT \
    uECC_33A_SC_NEXT uECC_33A_SC_NEXT uECC_33A_SC_NEXT uECC_33A_SC_NEXT uECC_33A_SC_NEXT
#else
#define uECC_33A_SC_ALL uECC_33A_SC_FIRST \
    uECC_33A_SC_NEXT uECC_33A_SC_NEXT uECC_33A_SC_NEXT uECC_33A_SC_NEXT uECC_33A_SC_NEXT \
    uECC_33A_SC_NEXT uECC_33A_SC_NEXT
#endif
uECC_NOINLINE
static void ct_select_comb_point(uECC_word_t *out,
                                 const uECC_word_t *tbl,
                                 uint8_t idx,
                                 uint8_t neg,
                                 uECC_Curve curve) {
    uECC_word_t ny[uECC_MAX_WORDS];
    uECC_word_t masks[uECC_COMB_PTS];
    uECC_word_t nmask = (uECC_word_t)0 - (uECC_word_t)neg;
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    unsigned nw_u = (unsigned)nw, n2 = 2u * nw_u, j;
    uECC_word_t st = (uECC_word_t)((n2 - 4u) * uECC_WORD_SIZE);
    uECC_word_t *oy = out + nw_u;
    uint8_t m;

    for (m = 0; m < (uint8_t)uECC_COMB_PTS; ++m) {
        masks[m] = ct_eq_mask(m, idx);
    }
    for (j = 0; j + 4u <= n2; j += 4u) {
        const uECC_word_t *p = tbl + j;
        const uECC_word_t *mp = masks;
        uECC_word_t a0, a1, a2, a3, mk, t;
        __asm__ volatile (
            uECC_33A_SC_ALL
            : [a0] "=&r" (a0), [a1] "=&r" (a1), [a2] "=&r" (a2), [a3] "=&r" (a3),
              [mk] "=&r" (mk), [t] "=&r" (t), [p] "+r" (p), [mp] "+r" (mp)
            : [st] "r" (st)
            : "cc", "memory"
        );
        out[j] = a0;
        out[j + 1] = a1;
        out[j + 2] = a2;
        out[j + 3] = a3;
    }
    if (j < n2) { /* 2 * num_words = 10 or 14: last 2 words */
        const uECC_word_t *p = tbl + j;
        uECC_word_t a0 = 0, a1 = 0;
        for (m = 0; m < (uint8_t)uECC_COMB_PTS; ++m, p += n2) {
            a0 |= p[0] & masks[m];
            a1 |= p[1] & masks[m];
        }
        out[j] = a0;
        out[j + 1] = a1;
    }
    uECC_vli_sub(ny, curve->p, oy, nw);
    uECC_BARRIER_G(nmask);
    for (j = 0; j < nw_u; ++j) {
        oy[j] ^= (oy[j] ^ ny[j]) & nmask;
    }
}
#undef uECC_33A_SC_FIRST
#undef uECC_33A_SC_NEXT
#undef uECC_33A_SC_ALL
#endif /* ct_select_comb_point */

#if uECC_USE_MONT_REDC
/* Constant-time 32-bit FIPS product-scanning Montgomery reduction for dsPIC33A:
   result = product * R^-1 mod mod. Stores q[0..n-1] in place in product[0..n-1];
   result may alias product. */
uECC_MAYBE_UNUSED __attribute__((noinline))
static void uECC_vli_mont_redc(uECC_word_t *result,
                               uECC_word_t *product,
                               const uECC_word_t *mod,
                               uECC_mont_inv_t m0inv,
                               wordcount_t num_words) {
    uECC_word_t tmp[uECC_MAX_WORDS];
    uECC_word_t top_carry, borrow, mask;
    wordcount_t i;

    {
        register uECC_word_t *w0 __asm__("w0") = result;
        register uECC_word_t *w1 __asm__("w1") = product;
        register const uECC_word_t *w2 __asm__("w2") = mod;
        register uint32_t w3 __asm__("w3") = (uint32_t)(uint8_t)num_words;
        register uint32_t w4 __asm__("w4") = m0inv;
        __asm__ volatile (
            "push.l w0 \n\t"            /* [w15-12] = result */
            "push.l w4 \n\t"            /* [w15-8]  = m0inv */
            "push.l w3 \n\t"            /* [w15-4]  = n */
            "mov.l w1, w0 \n\t"         /* w0 = tk_ptr = &product[0] */
            "mov.l [w2], w3 \n\t"       /* w3 = mod[0] */
            "clr.l w8 \n\t"
            "clr.l w9 \n\t"
            "clr.l w10 \n\t"
            "clr.l w5 \n\t"             /* w5 = len = 0 */

            /* Phase 1: k = 0 .. n - 1. */
            "1: \n\t"
            "cp0.l w5 \n\t"
            "bra z, 4f \n\t"
            "mov.l w1, w11 \n\t"
            "mov.l w2, w12 \n\t"
            "lsr.l w5, w13 \n\t"
            "bra nc, 2f \n\t"
            "inc.l w13, w13 \n\t"
            "bra 3f \n\t"
            "2: \n\t"
            "mov.l [w11++], w4 \n\t"
            "muluu.d w4, [w12--], w6 \n\t"
            "add.l w6, w8, w8 \n\t"
            "addc.l w7, w9, w9 \n\t"
            "addc.l w10, #0, w10 \n\t"
            "3: \n\t"
            "mov.l [w11++], w4 \n\t"
            "muluu.d w4, [w12--], w6 \n\t"
            "add.l w6, w8, w8 \n\t"
            "addc.l w7, w9, w9 \n\t"
            "addc.l w10, #0, w10 \n\t"
            "dtb w13, 2b \n\t"
            "4: \n\t"
            /* acc += product[k] (*w0). */
            "mov.l [w0], w4 \n\t"
            "add.l w4, w8, w8 \n\t"
            "addc.l w9, #0, w9 \n\t"
            "addc.l w10, #0, w10 \n\t"
            /* q_k = w8 * m0inv mod 2^32; store to *w0++; acc += q_k * mod[0]. */
            "mov.l [w15-8], w4 \n\t"
            "muluu.d w8, w4, w6 \n\t"
            "mov.l w6, [w0++] \n\t"
            "mov.l w6, w4 \n\t"
            "muluu.d w4, w3, w6 \n\t"
            "add.l w6, w8, w8 \n\t"
            "addc.l w7, w9, w9 \n\t"
            "addc.l w10, #0, w10 \n\t"
            "mov.l w9, w8 \n\t"
            "mov.l w10, w9 \n\t"
            "clr.l w10 \n\t"
            "add.l w2, #4, w2 \n\t"
            "inc.l w5, w5 \n\t"
            "mov.l [w15-4], w4 \n\t"
            "cp.l w5, w4 \n\t"
            "bra nz, 1b \n\t"

            /* Transition to Phase 2 (k = n .. 2n - 1): w5 == n here. */
            "mov.l w0, w3 \n\t"         /* w3 = tk_ptr = &product[n] */
            "sub.l w15, #8, w15 \n\t"   /* discard n and m0inv */
            "pop.l w0 \n\t"             /* w0 = result */
            "sub.l w2, #4, w2 \n\t"     /* w2 = &mod[n - 1] */
            "add.l w1, #4, w1 \n\t"     /* w1 = &product[1] */
            "dec.l w5, w5 \n\t"         /* w5 = len = n - 1 */

            "5: \n\t"
            "mov.l [w3++], w4 \n\t"
            "add.l w4, w8, w8 \n\t"
            "addc.l w9, #0, w9 \n\t"
            "addc.l w10, #0, w10 \n\t"
            "cp0.l w5 \n\t"
            "bra z, 8f \n\t"
            "mov.l w1, w11 \n\t"
            "mov.l w2, w12 \n\t"
            "lsr.l w5, w13 \n\t"
            "bra nc, 6f \n\t"
            "inc.l w13, w13 \n\t"
            "bra 7f \n\t"
            "6: \n\t"
            "mov.l [w11++], w4 \n\t"
            "muluu.d w4, [w12--], w6 \n\t"
            "add.l w6, w8, w8 \n\t"
            "addc.l w7, w9, w9 \n\t"
            "addc.l w10, #0, w10 \n\t"
            "7: \n\t"
            "mov.l [w11++], w4 \n\t"
            "muluu.d w4, [w12--], w6 \n\t"
            "add.l w6, w8, w8 \n\t"
            "addc.l w7, w9, w9 \n\t"
            "addc.l w10, #0, w10 \n\t"
            "dtb w13, 6b \n\t"
            "8: \n\t"
            "mov.l w8, [w0++] \n\t"
            "mov.l w9, w8 \n\t"
            "mov.l w10, w9 \n\t"
            "clr.l w10 \n\t"
            "add.l w1, #4, w1 \n\t"
            "sub.l w5, #1, w5 \n\t"
            "bra c, 5b \n\t"
            "mov.l w8, w3 \n\t"         /* return carry_out in w3 */
            : "+r" (w0), "+r" (w1), "+r" (w2), "+r" (w3), "+r" (w4)
            :
            : "w5", "w6", "w7", "w8", "w9", "w10", "w11", "w12", "w13", "cc", "memory"
        );
        top_carry = w3;
    }

    borrow = uECC_vli_sub(tmp, result, mod, num_words);
    mask = (uECC_word_t)0 - (uECC_word_t)(borrow & (top_carry ^ 1u));
    uECC_BARRIER_R(mask);
    for (i = 0; i < num_words; ++i) {
        result[i] = (uECC_word_t)((result[i] & mask) |
                                  (tmp[i] & (uECC_word_t)~mask));
    }
}
#define asm_mont_redc 1
#endif /* uECC_USE_MONT_REDC */

#endif /* _UECC_ASM_DSPIC33A_H_ */
