/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

#ifndef _UECC_ASM_PIC24_H_
#define _UECC_ASM_PIC24_H_

/* Assembly for the 16-bit PICs (PIC24F/H/E, dsPIC30F, dsPIC33F/E/C) with XC16 or XC-DSC, as GCC
   extended inline assembly. Only base instructions common to all these cores are used.

   Calling convention (XC16/XC-DSC): arguments in W0-W7, return value in W0, W0-W7 caller-saved,
   W8-W13 callee-saved (the compiler saves the ones listed as clobbers), W14 frame pointer, W15 stack
   pointer. W14 is not used here.

   Loops are closed with CPSEQ (compare and skip, no status change) where the carry must survive
   the loop control, otherwise with DEC + BRA NZ. All loop counts and branches depend only on
   num_words, never on the data. Pointers are plain 16-bit data addresses: curve constants are read
   through the program space visibility window like the C code reads them.

   num_words must be at most uECC_MAX_WORDS; num_words == 0 does nothing. */

/* (a < b) as 0 or 1 for the C code (Montgomery multiplication), without a branch: the borrow of
   a - b. XC16 compiles the C comparison to a conditional branch, whose timing depends on the
   result on dsPIC33E and dsPIC33C. */
static __inline__ __attribute__((always_inline)) uint16_t uECC_pic24_lt(uint16_t a, uint16_t b) {
    uint16_t r;
    __asm__ (
        "sub %1, %2, %0 \n\t"           /* C = !borrow */
        "subb %0, %0, %0 \n\t"          /* r = -borrow */
        "lsr %0, #15, %0 \n\t"
        : "=&r" (r)
        : "r" (a), "r" (b)
        : "cc"
    );
    return r;
}
#define uECC_WORD_LT(a, b) uECC_pic24_lt((a), (b))

/* uECC_PIC24_DSP - Opt-in DSP-engine multiplication and squaring for dsPIC30F/33F/33E/33C
   parts (__HAS_DSP__). Significantly faster (~36-56%) and smaller at levels 1-6, but uses
   64-68 bytes of static X/Y RAM (96-100 bytes with 384-bit curves; non-reentrant), modifies CORCON/DSRPAG, clobbers ACCA/ACCB,
   and may set OA/OB overflow status bits (incompatible with OVATE/OVBTE traps). Default: 0. */
#ifndef uECC_PIC24_DSP
    #define uECC_PIC24_DSP 0
#endif
#if uECC_PIC24_DSP && !defined(__HAS_DSP__)
    #error "uECC_PIC24_DSP=1 requires a dsPIC part with the DSP engine (__HAS_DSP__)"
#endif
#define uECC_PIC24_DO_MULT_UNROLL uECC_ASM_MULT_UNROLL
#define uECC_PIC24_DO_ADDSUB_UNROLL (uECC_ASM_ADDSUB_UNROLL && !uECC_ONLY_384)
#define uECC_PIC24_DSP_LOOP (uECC_PIC24_DSP && !uECC_PIC24_DO_MULT_UNROLL)

/* A loop over the words, unrolled twice: body is executed once per word while ptr != end (the
   body advances ptr by one word). bytes = 2 * num_words: if num_words is odd, the loop is entered
   at the second copy. BTSC, CPSEQ and BRA don't change the status flags, so the carry survives
   from word to word. Uses the local labels 1, 2 and 3. */
#define uECC_PIC24_LOOP2(bytes, ptr, end, body) \
    "btsc " bytes ", #1 \n\t" \
    "bra 2f \n\t" \
    "bra 3f \n\t" \
    "1: \n\t" \
    body \
    "2: \n\t" \
    body \
    "3: \n\t" \
    "cpseq " ptr ", " end " \n\t" \
    "bra 1b \n\t"

/* With uECC_ASM_MULT_UNROLL, uECC_vli_mult / uECC_vli_square call unrolled code
   (asm_pic24_mult_square.inc) for every enabled curve size (10, 12, 14 and 16 words for secp160r1,
   secp192r1, secp224r1 and secp256r1/secp256k1), selected by uECC_PIC24_UNROLL(n), and the looped
   versions below for other sizes. uECC_ASM_ADDSUB_UNROLL does the same for add / sub / modAdd /
   modSub (asm_pic24_modaddsub.inc, uECC_PIC24_UNROLL_L4(n)). */
#if uECC_PIC24_DO_MULT_UNROLL
    #define uECC_PIC24_LOOPED(name) static void vli_##name##_loop
#else
    #define uECC_PIC24_LOOPED(name) uECC_VLI_API void uECC_vli_##name
#endif
#define uECC_PIC24_CURVE_SIZE(n) \
    (((n) == 10 && uECC_SUPPORTS_160) || ((n) == 12 && uECC_SUPPORTS_192) || \
     ((n) == 14 && uECC_SUPPORTS_224) || \
     ((n) == 16 && uECC_SUPPORTS_256))
#define uECC_PIC24_MULT_SIZE(n) \
    (uECC_PIC24_CURVE_SIZE(n) || ((n) == 12 && uECC_SUPPORTS_384))
#define uECC_PIC24_UNROLL(n) (uECC_PIC24_DO_MULT_UNROLL && uECC_PIC24_MULT_SIZE(n))
#define uECC_PIC24_UNROLL_L4(n) (uECC_PIC24_DO_ADDSUB_UNROLL && uECC_PIC24_CURVE_SIZE(n))
#if uECC_PIC24_DO_ADDSUB_UNROLL
    #define uECC_PIC24_ADD_LOOP    static uECC_word_t vli_add_loop
    #define uECC_PIC24_SUB_LOOP    static uECC_word_t vli_sub_loop
    #define uECC_PIC24_MODADD_LOOP static void vli_modAdd_loop
    #define uECC_PIC24_MODSUB_LOOP static void vli_modSub_loop
#else
    #define uECC_PIC24_ADD_LOOP    uECC_VLI_API uECC_word_t uECC_vli_add
    #define uECC_PIC24_SUB_LOOP    uECC_VLI_API uECC_word_t uECC_vli_sub
    #define uECC_PIC24_MODADD_LOOP uECC_VLI_API void uECC_vli_modAdd
    #define uECC_PIC24_MODSUB_LOOP uECC_VLI_API void uECC_vli_modSub
#endif

/* Computes result = left + right, returning carry. Can modify in place. */
__attribute__((noinline))
uECC_PIC24_ADD_LOOP(uECC_word_t *result,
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
    register uint16_t w3 __asm__("w3") = (uint16_t)(uint8_t)num_words;
    __asm__ volatile (
        "add w3, w3, w5 \n\t"           /* w5 = 2 * num_words */
        "add w0, w5, w3 \n\t"           /* w3 = result + num_words */
        "bclr SR, #0 \n\t"              /* C = 0 */
        uECC_PIC24_LOOP2("w5", "w0", "w3",
            "mov [w1++], w4 \n\t"
            "addc w4, [w2++], [w0++] \n\t")
        "mov #0, w0 \n\t"
        "addc w0, #0, w0 \n\t"          /* w0 = carry */
        : "+r" (w0), "+r" (w1), "+r" (w2), "+r" (w3)
        :
        : "w4", "w5", "cc", "memory"
    );
    return (uECC_word_t)(uintptr_t)w0;
    }
}
#define asm_add 1

/* Computes result = left - right, returning borrow. Can modify in place. */
__attribute__((noinline))
uECC_PIC24_SUB_LOOP(uECC_word_t *result,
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
    register uint16_t w3 __asm__("w3") = (uint16_t)(uint8_t)num_words;
    __asm__ volatile (
        "add w3, w3, w5 \n\t"
        "add w0, w5, w3 \n\t"           /* w3 = result + num_words */
        "bset SR, #0 \n\t"              /* C = 1 (no borrow) */
        uECC_PIC24_LOOP2("w5", "w0", "w3",
            "mov [w1++], w4 \n\t"
            "subb w4, [w2++], [w0++] \n\t")
        "mov #0, w0 \n\t"
        "addc w0, #0, w0 \n\t"
        "xor w0, #1, w0 \n\t"           /* w0 = borrow = !C */
        : "+r" (w0), "+r" (w1), "+r" (w2), "+r" (w3)
        :
        : "w4", "w5", "cc", "memory"
    );
    return (uECC_word_t)(uintptr_t)w0;
    }
}
#define asm_sub 1

/* Computes vli = vli >> 1, from the top word down with REPEAT + RRC. */
__attribute__((noinline))
uECC_VLI_MAYBE_UNUSED uECC_VLI_API void uECC_vli_rshift1(uECC_word_t *vli, wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return;
    }
#endif
    {
    register uECC_word_t *w0 __asm__("w0") = vli;
    register uint16_t w1 __asm__("w1") = (uint16_t)(uint8_t)num_words;
    __asm__ volatile (
        "sub w1, #1, w1 \n\t"           /* w1 = num_words - 1; C = (num_words != 0) */
        "bra nc, 9f \n\t"
        "add w0, w1, w0 \n\t"
        "add w0, w1, w0 \n\t"           /* w0 = &vli[num_words - 1] */
        "bclr SR, #0 \n\t"
        "repeat w1 \n\t"
        "rrc [w0], [w0--] \n\t"
        "9: \n\t"
        : "+r" (w0), "+r" (w1)
        :
        : "cc", "memory"
    );
    }
}
#define asm_rshift1 1

#if uECC_PIC24_DSP_LOOP
#include "asm_pic24_dsp_loop.inc"
#else
/* Computes result = left * right (result must not overlap left or right). Product scanning:
   column k accumulates left[i] * right[k - i] (MUL.UU) into the 48-bit accumulator W9:W8:W7,
   stores W7 and shifts the accumulator down one word. W1/W2 are the first left/right words of
   the column (W11 ascends from W1, W12 descends from W2), W10 the number of products in the
   column, W3 = &right[num_words - 1]. The product loop is unrolled twice; an odd count enters
   it at the second product. */
__attribute__((noinline))
uECC_PIC24_LOOPED(mult)(uECC_word_t *result,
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
    register uint16_t w3 __asm__("w3") = (uint16_t)(uint8_t)num_words;
    __asm__ volatile (
        "cp0 w3 \n\t"
        "bra z, 9f \n\t"
        "add w3, w3, w3 \n\t"
        "add w2, w3, w3 \n\t"
        "dec2 w3, w3 \n\t"              /* w3 = &right[num_words - 1] */
        "mov #0, w7 \n\t"
        "mov #0, w8 \n\t"
        "mov #0, w9 \n\t"
        "mov #1, w10 \n\t"
        "1: \n\t"
        "mov w1, w11 \n\t"
        "mov w2, w12 \n\t"
        "lsr w10, w13 \n\t"             /* w13 = count / 2, C = count & 1 */
        "bra nc, 2f \n\t"
        "inc w13, w13 \n\t"
        "bra 3f \n\t"
        "2: \n\t"
        "mov [w11++], w4 \n\t"
        "mul.uu w4, [w12--], w4 \n\t"
        "add w7, w4, w7 \n\t"
        "addc w8, w5, w8 \n\t"
        "addc w9, #0, w9 \n\t"
        "3: \n\t"
        "mov [w11++], w4 \n\t"
        "mul.uu w4, [w12--], w4 \n\t"
        "add w7, w4, w7 \n\t"
        "addc w8, w5, w8 \n\t"
        "addc w9, #0, w9 \n\t"
        "dec w13, w13 \n\t"
        "bra nz, 2b \n\t"
        "mov w7, [w0++] \n\t"
        "mov w8, w7 \n\t"
        "mov w9, w8 \n\t"
        "mov #0, w9 \n\t"
        /* Next column: one more product until right[num_words - 1] is reached, then one fewer. */
        "cp w2, w3 \n\t"
        "bra z, 4f \n\t"
        "inc2 w2, w2 \n\t"
        "inc w10, w10 \n\t"
        "bra 1b \n\t"
        "4: \n\t"
        "inc2 w1, w1 \n\t"
        "dec w10, w10 \n\t"
        "bra nz, 1b \n\t"
        "mov w7, [w0] \n\t"
        "9: \n\t"
        : "+r" (w0), "+r" (w1), "+r" (w2), "+r" (w3)
        :
        : "w4", "w5", "w7", "w8", "w9", "w10", "w11", "w12", "w13", "cc", "memory"
    );
    }
}
#if !uECC_PIC24_DO_MULT_UNROLL
#define asm_mult 1
#endif

#if uECC_SQUARE_FUNC
/* Computes result = left^2 (result must not overlap left). Product scanning as in
   uECC_vli_mult: the cross products left[i] * left[j] (i < j, W10 ascending from W1, W11
   descending from W2, while W10 < W11) of a column are summed in W6:W13:W12, which is doubled
   and added to the accumulator together with the square left[k/2]^2 for even k (W10 == W11). */
__attribute__((noinline))
uECC_PIC24_LOOPED(square)(uECC_word_t *result,
                          const uECC_word_t *left,
                          wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return;
    }
#endif
    {
    register uECC_word_t *w0 __asm__("w0") = result;
    register const uECC_word_t *w1 __asm__("w1") = left;
    register uint16_t w2 __asm__("w2") = (uint16_t)(uint8_t)num_words;
    __asm__ volatile (
        "cp0 w2 \n\t"
        "bra z, 9f \n\t"
        "add w2, w2, w3 \n\t"
        "add w1, w3, w3 \n\t"
        "dec2 w3, w3 \n\t"              /* w3 = &left[num_words - 1] */
        "mov w1, w2 \n\t"               /* w1/w2 = first/last word of the column */
        "mov #0, w7 \n\t"
        "mov #0, w8 \n\t"
        "mov #0, w9 \n\t"
        "1: \n\t"
        "mov w1, w10 \n\t"
        "mov w2, w11 \n\t"
        "mov #0, w12 \n\t"
        "mov #0, w13 \n\t"
        "mov #0, w6 \n\t"
        "bra 3f \n\t"
        "2: \n\t"
        "mov [w10++], w4 \n\t"
        "mul.uu w4, [w11--], w4 \n\t"
        "add w12, w4, w12 \n\t"
        "addc w13, w5, w13 \n\t"
        "addc w6, #0, w6 \n\t"
        "3: \n\t"
        "cp w10, w11 \n\t"
        "bra ltu, 2b \n\t"
        "bra nz, 5f \n\t"               /* odd column: no square term */
        "mov [w10], w4 \n\t"
        "mul.uu w4, w4, w4 \n\t"
        "add w7, w4, w7 \n\t"
        "addc w8, w5, w8 \n\t"
        "addc w9, #0, w9 \n\t"
        "5: \n\t"
        "sl w12, w12 \n\t"              /* cross sum * 2 */
        "rlc w13, w13 \n\t"
        "rlc w6, w6 \n\t"
        "add w7, w12, w7 \n\t"
        "addc w8, w13, w8 \n\t"
        "addc w9, w6, w9 \n\t"
        "mov w7, [w0++] \n\t"
        "mov w8, w7 \n\t"
        "mov w9, w8 \n\t"
        "mov #0, w9 \n\t"
        "cp w2, w3 \n\t"
        "bra z, 4f \n\t"
        "inc2 w2, w2 \n\t"
        "bra 1b \n\t"
        "4: \n\t"
        "cp w1, w3 \n\t"
        "bra z, 6f \n\t"
        "inc2 w1, w1 \n\t"
        "bra 1b \n\t"
        "6: \n\t"
        "mov w7, [w0] \n\t"
        "9: \n\t"
        : "+r" (w0), "+r" (w1), "+r" (w2)
        :
        : "w3", "w4", "w5", "w6", "w7", "w8", "w9", "w10", "w11", "w12", "w13", "cc", "memory"
    );
    }
}
#if !uECC_PIC24_DO_MULT_UNROLL
#define asm_square 1
#endif
#endif /* uECC_SQUARE_FUNC */
#endif /* uECC_PIC24_DSP_LOOP */

/* Computes result = (left + right) % mod, constant time (left, right < mod; result may alias
   left and/or right but not mod). Three passes: result = left + right (carry c); the borrow b of
   result - mod (not stored); result -= mod & M, M = 0xFFFF if c or !b, else 0. */
__attribute__((noinline))
uECC_PIC24_MODADD_LOOP(uECC_word_t *result,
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
    register uint16_t w4 __asm__("w4") = (uint16_t)(uint8_t)num_words;
#if uECC_CONSTANT_TIME
    __asm__ volatile (
        "add w4, w4, w4 \n\t"
        "mov w0, w5 \n\t"               /* w5 = result */
        "add w0, w4, w6 \n\t"           /* w6 = result + num_words (end) */
        "bclr SR, #0 \n\t"
        uECC_PIC24_LOOP2("w4", "w0", "w6",
            "mov [w1++], w7 \n\t"
            "addc w7, [w2++], [w0++] \n\t")
        "mov #0, w7 \n\t"
        "addc w7, #0, w7 \n\t"          /* w7 = c */
        "mov w5, w0 \n\t"
        "mov w3, w1 \n\t"               /* w1 = mod */
        "bset SR, #0 \n\t"
        uECC_PIC24_LOOP2("w4", "w0", "w6",
            "mov [w0++], w2 \n\t"
            "subb w2, [w3++], w2 \n\t")
        "mov #0, w2 \n\t"
        "addc w2, #0, w2 \n\t"          /* w2 = !b */
        "ior w2, w7, w2 \n\t"
        "neg w2, w2 \n\t"               /* w2 = M */
        "mov w5, w0 \n\t"
        "bset SR, #0 \n\t"
        uECC_PIC24_LOOP2("w4", "w0", "w6",
            "mov [w1++], w7 \n\t"
            "and w7, w2, w7 \n\t"       /* (AND doesn't change C) */
            "subbr w7, [w0], [w0++] \n\t") /* result[i] -= mod[i] & M */
        : "+r" (w0), "+r" (w1), "+r" (w2), "+r" (w3), "+r" (w4)
        :
        : "w5", "w6", "w7", "cc", "memory"
    );
#else
    __asm__ volatile (
        "cp0 w4 \n\t"
        "bra z, 9f \n\t"
        "add w4, w4, w4 \n\t"
        "mov w0, w5 \n\t"               /* w5 = result */
        "add w0, w4, w6 \n\t"           /* w6 = result + num_words (end) */
        "bclr SR, #0 \n\t"
        uECC_PIC24_LOOP2("w4", "w0", "w6",
            "mov [w1++], w7 \n\t"
            "addc w7, [w2++], [w0++] \n\t")
        "bra c, 5f \n\t"                /* carry -> subtract mod */
        "add w3, w4, w1 \n\t"           /* w1 = &mod[num_words] */
        "4: \n\t"
        "mov [--w0], w7 \n\t"
        "cp w7, [--w1] \n\t"            /* result[i] - mod[i] */
        "bra nc, 9f \n\t"               /* result < mod -> done */
        "bra nz, 5f \n\t"               /* result > mod -> subtract mod */
        "cp w0, w5 \n\t"
        "bra nz, 4b \n\t"
        "5: \n\t"
        "mov w5, w0 \n\t"
        "bset SR, #0 \n\t"
        uECC_PIC24_LOOP2("w4", "w0", "w6",
            "mov [w3++], w7 \n\t"
            "subbr w7, [w0], [w0++] \n\t") /* result[i] -= mod[i] */
        "9: \n\t"
        : "+r" (w0), "+r" (w1), "+r" (w2), "+r" (w3), "+r" (w4)
        :
        : "w5", "w6", "w7", "cc", "memory"
    );
#endif
    }
}
#define asm_modAdd 1

/* Computes result = (left - right) % mod, constant time (left, right < mod; result may alias
   left and/or right but not mod). Two passes: result = left - right (borrow b); result +=
   mod & M, M = 0xFFFF if b, else 0. */
__attribute__((noinline))
uECC_PIC24_MODSUB_LOOP(uECC_word_t *result,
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
    register uint16_t w4 __asm__("w4") = (uint16_t)(uint8_t)num_words;
#if uECC_CONSTANT_TIME
    __asm__ volatile (
        "add w4, w4, w4 \n\t"
        "mov w0, w5 \n\t"
        "add w0, w4, w6 \n\t"
        "bset SR, #0 \n\t"
        uECC_PIC24_LOOP2("w4", "w0", "w6",
            "mov [w1++], w7 \n\t"
            "subb w7, [w2++], [w0++] \n\t")
        "mov #0, w2 \n\t"
        "subb w2, #0, w2 \n\t"          /* w2 = M = -b */
        "mov w5, w0 \n\t"
        "bclr SR, #0 \n\t"
        uECC_PIC24_LOOP2("w4", "w0", "w6",
            "mov [w3++], w7 \n\t"
            "and w7, w2, w7 \n\t"
            "addc w7, [w0], [w0++] \n\t")  /* result[i] += mod[i] & M */
        : "+r" (w0), "+r" (w1), "+r" (w2), "+r" (w3), "+r" (w4)
        :
        : "w5", "w6", "w7", "cc", "memory"
    );
#else
    __asm__ volatile (
        "add w4, w4, w4 \n\t"
        "mov w0, w5 \n\t"
        "add w0, w4, w6 \n\t"
        "bset SR, #0 \n\t"
        uECC_PIC24_LOOP2("w4", "w0", "w6",
            "mov [w1++], w7 \n\t"
            "subb w7, [w2++], [w0++] \n\t")
        "bra c, 9f \n\t"                /* C=1 -> no borrow, done */
        "mov w5, w0 \n\t"
        "bclr SR, #0 \n\t"
        uECC_PIC24_LOOP2("w4", "w0", "w6",
            "mov [w3++], w7 \n\t"
            "addc w7, [w0], [w0++] \n\t")  /* result[i] += mod[i] */
        "9: \n\t"
        : "+r" (w0), "+r" (w1), "+r" (w2), "+r" (w3), "+r" (w4)
        :
        : "w5", "w6", "w7", "cc", "memory"
    );
#endif
    }
}
#define asm_modSub 1

#if uECC_PIC24_DO_MULT_UNROLL
#if uECC_PIC24_DSP
#include "asm_pic24_dsp.inc"
#else
#include "asm_pic24_mult_square.inc"
#endif

#if uECC_SUPPORTS_384
static void vli_mult_192(uECC_word_t *result,
                         const uECC_word_t *left,
                         const uECC_word_t *right) {
#if defined(uECC_PIC24_DSP_MULT_12) && uECC_PIC24_DSP_MULT_12
    vli_mult_dsp_12(result, left, right);
#else
    vli_mult_12(result, left, right);
#endif
}
#define asm_mult_192 1
static void vli_mult_karatsuba_384(uECC_word_t *result, const uECC_word_t *left, const uECC_word_t *right);
#endif

/* Computes result = left * right: unrolled code for the generated sizes, else the loop. The
   branches depend only on num_words. */
uECC_VLI_API void uECC_vli_mult(uECC_word_t *result,
                                const uECC_word_t *left,
                                const uECC_word_t *right,
                                wordcount_t num_words) {
#if uECC_SUPPORTS_384
    if (num_words == 24) { vli_mult_karatsuba_384(result, left, right); return; }
#endif
#if defined(uECC_PIC24_DSP_MULT_16) && uECC_PIC24_DSP_MULT_16
    if (num_words == 16) { vli_mult_dsp_16(result, left, right); return; }
#elif defined(uECC_PIC24_MULT_16) && uECC_PIC24_MULT_16
    if (num_words == 16) { vli_mult_16(result, left, right); return; }
#endif
#if defined(uECC_PIC24_DSP_MULT_14) && uECC_PIC24_DSP_MULT_14
    if (num_words == 14) { vli_mult_dsp_14(result, left, right); return; }
#elif defined(uECC_PIC24_MULT_14) && uECC_PIC24_MULT_14
    if (num_words == 14) { vli_mult_14(result, left, right); return; }
#endif
#if defined(uECC_PIC24_DSP_MULT_12) && uECC_PIC24_DSP_MULT_12
    if (num_words == 12) { vli_mult_dsp_12(result, left, right); return; }
#elif defined(uECC_PIC24_MULT_12) && uECC_PIC24_MULT_12
    if (num_words == 12) { vli_mult_12(result, left, right); return; }
#endif
#if defined(uECC_PIC24_DSP_MULT_10) && uECC_PIC24_DSP_MULT_10
    if (num_words == 10) { vli_mult_dsp_10(result, left, right); return; }
#elif defined(uECC_PIC24_MULT_10) && uECC_PIC24_MULT_10
    if (num_words == 10) { vli_mult_10(result, left, right); return; }
#endif
    vli_mult_loop(result, left, right, num_words);
}
#define asm_mult 1

#if uECC_SQUARE_FUNC
#if uECC_SUPPORTS_384
static void vli_square_192(uECC_word_t *result, const uECC_word_t *left) {
#if defined(uECC_PIC24_DSP_SQUARE_12) && uECC_PIC24_DSP_SQUARE_12
    vli_square_dsp_12(result, left);
#else
    vli_square_12(result, left);
#endif
}
#define asm_square_192 1
static void vli_square_karatsuba_384(uECC_word_t *result, const uECC_word_t *left);
#endif

/* Computes result = left^2: unrolled code for the generated sizes, else the loop. */
uECC_VLI_API void uECC_vli_square(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  wordcount_t num_words) {
#if uECC_SUPPORTS_384
    if (num_words == 24) { vli_square_karatsuba_384(result, left); return; }
#endif
#if defined(uECC_PIC24_DSP_SQUARE_16) && uECC_PIC24_DSP_SQUARE_16
    if (num_words == 16) { vli_square_dsp_16(result, left); return; }
#elif defined(uECC_PIC24_SQUARE_16) && uECC_PIC24_SQUARE_16
    if (num_words == 16) { vli_square_16(result, left); return; }
#endif
#if defined(uECC_PIC24_DSP_SQUARE_14) && uECC_PIC24_DSP_SQUARE_14
    if (num_words == 14) { vli_square_dsp_14(result, left); return; }
#elif defined(uECC_PIC24_SQUARE_14) && uECC_PIC24_SQUARE_14
    if (num_words == 14) { vli_square_14(result, left); return; }
#endif
#if defined(uECC_PIC24_DSP_SQUARE_12) && uECC_PIC24_DSP_SQUARE_12
    if (num_words == 12) { vli_square_dsp_12(result, left); return; }
#elif defined(uECC_PIC24_SQUARE_12) && uECC_PIC24_SQUARE_12
    if (num_words == 12) { vli_square_12(result, left); return; }
#endif
#if defined(uECC_PIC24_DSP_SQUARE_10) && uECC_PIC24_DSP_SQUARE_10
    if (num_words == 10) { vli_square_dsp_10(result, left); return; }
#elif defined(uECC_PIC24_SQUARE_10) && uECC_PIC24_SQUARE_10
    if (num_words == 10) { vli_square_10(result, left); return; }
#endif
    vli_square_loop(result, left, num_words);
}
#define asm_square 1
#endif /* uECC_SQUARE_FUNC */
#endif /* uECC_PIC24_DO_MULT_UNROLL */

#if uECC_PIC24_DO_ADDSUB_UNROLL
#include "asm_pic24_modaddsub.inc"

__attribute__((noinline))
uECC_VLI_MAYBE_UNUSED uECC_VLI_API uECC_word_t uECC_vli_add(uECC_word_t *result,
                                      const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words) {
#if defined(uECC_PIC24_L4_16) && uECC_PIC24_L4_16
    if (num_words == 16) { return vli_add_16(result, left, right); }
#endif
#if defined(uECC_PIC24_L4_14) && uECC_PIC24_L4_14
    if (num_words == 14) { return vli_add_14(result, left, right); }
#endif
#if defined(uECC_PIC24_L4_12) && uECC_PIC24_L4_12
    if (num_words == 12) { return vli_add_12(result, left, right); }
#endif
#if defined(uECC_PIC24_L4_10) && uECC_PIC24_L4_10
    if (num_words == 10) { return vli_add_10(result, left, right); }
#endif
    return vli_add_loop(result, left, right, num_words);
}

__attribute__((noinline))
uECC_VLI_MAYBE_UNUSED uECC_VLI_API uECC_word_t uECC_vli_sub(uECC_word_t *result,
                                      const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words) {
#if defined(uECC_PIC24_L4_16) && uECC_PIC24_L4_16
    if (num_words == 16) { return vli_sub_16(result, left, right); }
#endif
#if defined(uECC_PIC24_L4_14) && uECC_PIC24_L4_14
    if (num_words == 14) { return vli_sub_14(result, left, right); }
#endif
#if defined(uECC_PIC24_L4_12) && uECC_PIC24_L4_12
    if (num_words == 12) { return vli_sub_12(result, left, right); }
#endif
#if defined(uECC_PIC24_L4_10) && uECC_PIC24_L4_10
    if (num_words == 10) { return vli_sub_10(result, left, right); }
#endif
    return vli_sub_loop(result, left, right, num_words);
}

__attribute__((noinline))
uECC_VLI_API void uECC_vli_modAdd(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  const uECC_word_t *right,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
#if defined(uECC_PIC24_L4_16) && uECC_PIC24_L4_16
    if (num_words == 16) { vli_modAdd_16(result, left, right, mod); return; }
#endif
#if defined(uECC_PIC24_L4_14) && uECC_PIC24_L4_14
    if (num_words == 14) { vli_modAdd_14(result, left, right, mod); return; }
#endif
#if defined(uECC_PIC24_L4_12) && uECC_PIC24_L4_12
    if (num_words == 12) { vli_modAdd_12(result, left, right, mod); return; }
#endif
#if defined(uECC_PIC24_L4_10) && uECC_PIC24_L4_10
    if (num_words == 10) { vli_modAdd_10(result, left, right, mod); return; }
#endif
    vli_modAdd_loop(result, left, right, mod, num_words);
}

__attribute__((noinline))
uECC_VLI_API void uECC_vli_modSub(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  const uECC_word_t *right,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
#if defined(uECC_PIC24_L4_16) && uECC_PIC24_L4_16
    if (num_words == 16) { vli_modSub_16(result, left, right, mod); return; }
#endif
#if defined(uECC_PIC24_L4_14) && uECC_PIC24_L4_14
    if (num_words == 14) { vli_modSub_14(result, left, right, mod); return; }
#endif
#if defined(uECC_PIC24_L4_12) && uECC_PIC24_L4_12
    if (num_words == 12) { vli_modSub_12(result, left, right, mod); return; }
#endif
#if defined(uECC_PIC24_L4_10) && uECC_PIC24_L4_10
    if (num_words == 10) { vli_modSub_10(result, left, right, mod); return; }
#endif
    vli_modSub_loop(result, left, right, mod, num_words);
}
#endif /* uECC_PIC24_DO_ADDSUB_UNROLL */

#if uECC_ASM_MMOD
    #include "asm_pic24_mmod.inc"
#endif

#if uECC_FIXED_BASE_COMB && (uECC_COMB_SELECT_FAST >= 2) && defined(__GNUC__)
/* Constant-time comb table selection: 4-word chunks of every entry accumulated in W registers. */
#define asm_ct_select_comb_point 1
#define uECC_COMB_SELECT_CONTIG 1
#define uECC_PIC24_SC_FIRST \
    "mov [%[mp]++], %[mk] \n\t" \
    "and %[mk], [%[p]++], %[a0] \n\t" \
    "and %[mk], [%[p]++], %[a1] \n\t" \
    "and %[mk], [%[p]++], %[a2] \n\t" \
    "and %[mk], [%[p]++], %[a3] \n\t" \
    "add %[p], %[st], %[p] \n\t"
#define uECC_PIC24_SC_NEXT \
    "mov [%[mp]++], %[mk] \n\t" \
    "and %[mk], [%[p]++], %[t] \n\t" \
    "ior %[t], %[a0], %[a0] \n\t" \
    "and %[mk], [%[p]++], %[t] \n\t" \
    "ior %[t], %[a1], %[a1] \n\t" \
    "and %[mk], [%[p]++], %[t] \n\t" \
    "ior %[t], %[a2], %[a2] \n\t" \
    "and %[mk], [%[p]++], %[t] \n\t" \
    "ior %[t], %[a3], %[a3] \n\t" \
    "add %[p], %[st], %[p] \n\t"
#if (uECC_COMB_PTS == 16)
#define uECC_PIC24_SC_ALL uECC_PIC24_SC_FIRST \
    uECC_PIC24_SC_NEXT uECC_PIC24_SC_NEXT uECC_PIC24_SC_NEXT uECC_PIC24_SC_NEXT uECC_PIC24_SC_NEXT \
    uECC_PIC24_SC_NEXT uECC_PIC24_SC_NEXT uECC_PIC24_SC_NEXT uECC_PIC24_SC_NEXT uECC_PIC24_SC_NEXT \
    uECC_PIC24_SC_NEXT uECC_PIC24_SC_NEXT uECC_PIC24_SC_NEXT uECC_PIC24_SC_NEXT uECC_PIC24_SC_NEXT
#else
#define uECC_PIC24_SC_ALL uECC_PIC24_SC_FIRST \
    uECC_PIC24_SC_NEXT uECC_PIC24_SC_NEXT uECC_PIC24_SC_NEXT uECC_PIC24_SC_NEXT uECC_PIC24_SC_NEXT \
    uECC_PIC24_SC_NEXT uECC_PIC24_SC_NEXT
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
            uECC_PIC24_SC_ALL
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
    if (j < n2) {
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
#undef uECC_PIC24_SC_FIRST
#undef uECC_PIC24_SC_NEXT
#undef uECC_PIC24_SC_ALL
#endif /* ct_select_comb_point */

#if uECC_USE_MONT_REDC
/* Constant-time 16-bit FIPS product-scanning Montgomery reduction for PIC24/dsPIC33:
   result = product * R^-1 mod mod. Copies mod to stack RAM once to avoid PSV stalls
   on the n^2 reads; stores q[0..n-1] in place in product[0..n-1]; result may alias product. */
uECC_MAYBE_UNUSED __attribute__((noinline))
static void uECC_vli_mont_redc(uECC_word_t *result,
                               uECC_word_t *product,
                               const uECC_word_t *mod,
                               uECC_mont_inv_t m0inv,
                               wordcount_t num_words) {
    uECC_word_t mod_ram[uECC_MAX_WORDS];
    uECC_word_t tmp[uECC_MAX_WORDS];
    uECC_word_t top_carry, borrow, mask;
    wordcount_t i;

    for (i = 0; i < num_words; ++i) { mod_ram[i] = mod[i]; }
    {
        register uECC_word_t *w0 __asm__("w0") = result;
        register uECC_word_t *w1 __asm__("w1") = product;
        register const uECC_word_t *w2 __asm__("w2") = mod_ram;
        register uint16_t w3 __asm__("w3") = (uint16_t)(uint8_t)num_words;
        register uint16_t w6 __asm__("w6") = (uint16_t)m0inv;
        __asm__ volatile (
            "push w0 \n\t"              /* [w15-4] = result */
            "push w6 \n\t"              /* [w15-2] = inv16 */
            "mov w1, w0 \n\t"           /* w0 = tk_ptr = &product[0] */
            "mov w3, w6 \n\t"           /* w6 = kcnt = n */
            "mov [w2], w3 \n\t"         /* w3 = mod_ram[0] */
            "mov #0, w7 \n\t"
            "mov #0, w8 \n\t"
            "mov #0, w9 \n\t"
            "mov #0, w10 \n\t"          /* w10 = len = 0 */

            /* Phase 1: k = 0 .. n - 1. */
            "1: \n\t"
            "cp0 w10 \n\t"
            "bra z, 4f \n\t"
            "mov w1, w11 \n\t"
            "mov w2, w12 \n\t"
            "lsr w10, w13 \n\t"
            "bra nc, 2f \n\t"
            "inc w13, w13 \n\t"
            "bra 3f \n\t"
            "2: \n\t"
            "mov [w11++], w4 \n\t"
            "mul.uu w4, [w12--], w4 \n\t"
            "add w7, w4, w7 \n\t"
            "addc w8, w5, w8 \n\t"
            "addc w9, #0, w9 \n\t"
            "3: \n\t"
            "mov [w11++], w4 \n\t"
            "mul.uu w4, [w12--], w4 \n\t"
            "add w7, w4, w7 \n\t"
            "addc w8, w5, w8 \n\t"
            "addc w9, #0, w9 \n\t"
            "dec w13, w13 \n\t"
            "bra nz, 2b \n\t"
            "4: \n\t"
            /* acc += product[k] (*w0). */
            "mov [w0], w4 \n\t"
            "add w7, w4, w7 \n\t"
            "addc w8, #0, w8 \n\t"
            "addc w9, #0, w9 \n\t"
            /* q_k = (w7 * inv16) & 0xFFFF; store to *w0++; acc += q_k * mod[0]. */
            "mov [w15-2], w4 \n\t"
            "mul.uu w7, w4, w4 \n\t"
            "mov w4, [w0++] \n\t"
            "mul.uu w4, w3, w4 \n\t"
            "add w7, w4, w7 \n\t"
            "addc w8, w5, w8 \n\t"
            "addc w9, #0, w9 \n\t"
            "mov w8, w7 \n\t"
            "mov w9, w8 \n\t"
            "mov #0, w9 \n\t"
            "inc2 w2, w2 \n\t"
            "inc w10, w10 \n\t"
            "dec w6, w6 \n\t"
            "bra nz, 1b \n\t"

            /* Transition to Phase 2 (k = n .. 2n - 1): w10 == n here. */
            "mov w0, w3 \n\t"           /* w3 = tk_ptr = &product[n] */
            "pop w4 \n\t"               /* discard inv16 */
            "pop w0 \n\t"               /* w0 = result */
            "dec2 w2, w2 \n\t"          /* w2 = &mod_ram[n - 1] */
            "inc2 w1, w1 \n\t"          /* w1 = &product[1] */
            "mov w10, w6 \n\t"          /* w6 = kcnt = n */
            "dec w10, w10 \n\t"         /* w10 = len = n - 1 */

            "5: \n\t"
            "mov [w3++], w4 \n\t"
            "add w7, w4, w7 \n\t"
            "addc w8, #0, w8 \n\t"
            "addc w9, #0, w9 \n\t"
            "cp0 w10 \n\t"
            "bra z, 8f \n\t"
            "mov w1, w11 \n\t"
            "mov w2, w12 \n\t"
            "lsr w10, w13 \n\t"
            "bra nc, 6f \n\t"
            "inc w13, w13 \n\t"
            "bra 7f \n\t"
            "6: \n\t"
            "mov [w11++], w4 \n\t"
            "mul.uu w4, [w12--], w4 \n\t"
            "add w7, w4, w7 \n\t"
            "addc w8, w5, w8 \n\t"
            "addc w9, #0, w9 \n\t"
            "7: \n\t"
            "mov [w11++], w4 \n\t"
            "mul.uu w4, [w12--], w4 \n\t"
            "add w7, w4, w7 \n\t"
            "addc w8, w5, w8 \n\t"
            "addc w9, #0, w9 \n\t"
            "dec w13, w13 \n\t"
            "bra nz, 6b \n\t"
            "8: \n\t"
            "mov w7, [w0++] \n\t"
            "mov w8, w7 \n\t"
            "mov w9, w8 \n\t"
            "mov #0, w9 \n\t"
            "inc2 w1, w1 \n\t"
            "dec w10, w10 \n\t"
            "dec w6, w6 \n\t"
            "bra nz, 5b \n\t"
            "mov w7, w3 \n\t"           /* return carry_out in w3 */
            : "+r" (w0), "+r" (w1), "+r" (w2), "+r" (w3), "+r" (w6)
            :
            : "w4", "w5", "w7", "w8", "w9", "w10", "w11", "w12", "w13", "cc", "memory"
        );
        top_carry = w3;
    }

    borrow = uECC_vli_sub(tmp, result, mod_ram, num_words);
    mask = (uECC_word_t)0 - (uECC_word_t)(borrow & (top_carry ^ 1u));
    uECC_BARRIER_R(mask);
    for (i = 0; i < num_words; ++i) {
        result[i] = (uECC_word_t)((result[i] & mask) |
                                  (tmp[i] & (uECC_word_t)~mask));
    }
}
#define asm_mont_redc 1
#endif /* uECC_USE_MONT_REDC */

#endif /* _UECC_ASM_PIC24_H_ */
