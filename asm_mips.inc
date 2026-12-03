/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

#ifndef _UECC_ASM_MIPS_H_
#define _UECC_ASM_MIPS_H_

/* Assembly for 32-bit MIPS with HI/LO (MIPS32r1-r5: PIC32MX/MZ/MK/MM with XC32, or GCC for other
   MIPS32 targets), as GCC extended inline assembly. The same source assembles as MIPS32 and as
   microMIPS (PIC32MM): only instructions with both encodings are used, and the loops are written
   with explicit branch delay slots inside ".set noreorder" (the delay slot instructions are valid
   in both encodings). Registers are allocated by the compiler (operands), HI/LO are clobbers.

   Constant time: loop counts and branches depend only on num_words. MIPS has no carry flag, so
   carries are computed with SLTU. The multiply/divide unit of the M4K (and, as modeled by
   MPLAB's simulator, of all PIC32M cores) takes 1 cycle for MULT/MADD with a 16-bit rt operand
   and 2 for a 32-bit one (repeat rate likewise), so a dependent MFHI/MFLO or MDU instruction
   right after it would stall depending on the data. Every MADDU here is followed by at least two
   other instructions before the next MDU access, so its timing doesn't depend on the operands on
   fixed-latency MIPS32 cores and PIC32 fast-MDU cores (M4K / microAptiv fast MDU). Area-optimized
   MIPS32 cores synthesized with an iterative multi-cycle early-out MDU are not covered by the
   2-instruction spacing and may still exhibit operand-dependent multiply stalls.

   num_words <= 0 does nothing (or returns 0); modAdd and modSub also require
   num_words <= uECC_MAX_WORDS (returning early otherwise). */

/* Multiplication hooks for the C code (uECC.c) at optimization levels >= 1 (level 0 is
   disallowed when uECC_CONSTANT_TIME != 0): the products of uECC_MUL_WORD / uECC_MUL_WORD_LO
   (Montgomery multiplication mod n and C helpers) and of the safegcd inversion with 14-bit
   limbs (uECC_SAFEGCD == 2) are computed with
   MULT/MULTU followed by two other instructions before MFLO/MFHI, so their timing doesn't depend
   on the operands whatever the compiler would have scheduled (XC32 emits MUL, or MULT/MADD
   followed directly by MFLO, with a secret 32-bit rt operand). The safegcd option 1 (30-bit
   limbs, the default) uses the assembly matrix updates of asm_mips_safegcd.inc. */
#if uECC_CONSTANT_TIME
static __inline__ __attribute__((always_inline))
uint64_t uECC_mips_mul_word(uint32_t a, uint32_t b) {
    uint32_t lo, hi;
    __asm__ volatile (
        "multu %2, %3\n\t"
        "nop\n\t"
        "nop\n\t"
        "mflo %0\n\t"
        "mfhi %1\n\t"
        : "=r"(lo), "=r"(hi)
        : "r"(a), "r"(b)
        : "hi", "lo"
    );
    return ((uint64_t)hi << 32) | lo;
}

static __inline__ __attribute__((always_inline))
uint32_t uECC_mips_mul_lo(uint32_t a, uint32_t b) {
    uint32_t lo;
    __asm__ volatile (
        "multu %1, %2\n\t"
        "nop\n\t"
        "nop\n\t"
        "mflo %0\n\t"
        : "=r"(lo)
        : "r"(a), "r"(b)
        : "hi", "lo"
    );
    return lo;
}

/* acc += a * b (signed, low 32 bits). */
static __inline__ __attribute__((always_inline))
int32_t uECC_mips_mac(int32_t acc, int32_t a, int32_t b) {
    uint32_t lo;
    __asm__ volatile (
        "mult %2, %3\n\t"
        "nop\n\t"
        "nop\n\t"
        "mflo %0\n\t"
        "addu %0, %0, %1\n\t"
        : "=&r"(lo)
        : "r"(acc), "r"(a), "r"(b)
        : "hi", "lo"
    );
    return (int32_t)lo;
}

#define uECC_MUL_WORD(a, b) uECC_mips_mul_word((a), (b))
#define uECC_MUL_WORD_LO(a, b) uECC_mips_mul_lo((a), (b))
#define S14_MAC(acc, a, b) ((acc) = uECC_mips_mac((acc), (int32_t)(a), (int32_t)(b)))
#define S14_MUL_LO(a, b) uECC_mips_mul_lo((uint32_t)(b), (uint32_t)(a)) /* public a as rt */
#endif /* uECC_CONSTANT_TIME */

/* The safegcd inversion with 30-bit limbs uses assembly matrix updates. */
#if (uECC_SAFEGCD == 1)
#include "asm_mips_safegcd.inc"
#endif

/* With uECC_ASM_MULT_UNROLL, uECC_vli_mult / uECC_vli_square call unrolled code
   (asm_mips_mult_square.inc) for every enabled curve size (5, 6, 7 and 8 words for secp160r1,
   secp192r1, secp224r1 and secp256r1/secp256k1), and the loop below for other lengths.
   With uECC_ASM_MODADDSUB, uECC_vli_modAdd / uECC_vli_modSub call unrolled code
   (asm_mips_modaddsub.inc). */
#define uECC_MIPS_DO_MULT_UNROLL uECC_ASM_MULT_UNROLL
#define uECC_MIPS_DO_MODADDSUB (uECC_ASM_MODADDSUB && !uECC_ONLY_384)
#if uECC_MIPS_DO_MULT_UNROLL
    #define uECC_MIPS_MULT_LOOP static void vli_mult_loop
#else
    #define uECC_MIPS_MULT_LOOP uECC_VLI_API void uECC_vli_mult
#endif
#define uECC_MIPS_CURVE_SIZE(n) \
    (((n) == 5 && uECC_SUPPORTS_160) || ((n) == 6 && uECC_SUPPORTS_192) || \
     ((n) == 7 && uECC_SUPPORTS_224) || \
     ((n) == 8 && uECC_SUPPORTS_256))
#define uECC_MIPS_MULT_SIZE(n) \
    (uECC_MIPS_CURVE_SIZE(n) || ((n) == 6 && uECC_SUPPORTS_384 && uECC_SQUARE_FUNC))
#define uECC_MIPS_UNROLL(n) (uECC_MIPS_DO_MULT_UNROLL && uECC_MIPS_MULT_SIZE(n))
#define uECC_MIPS_UNROLL_L4(n) (uECC_MIPS_DO_MODADDSUB && uECC_MIPS_CURVE_SIZE(n))
#if uECC_MIPS_DO_MODADDSUB
    #define uECC_MIPS_MODADD_LOOP  static void vli_modAdd_loop
    #define uECC_MIPS_MODSUB_LOOP  static void vli_modSub_loop
#else
    #define uECC_MIPS_MODADD_LOOP  uECC_VLI_API void uECC_vli_modAdd
    #define uECC_MIPS_MODSUB_LOOP  uECC_VLI_API void uECC_vli_modSub
#endif

/* Computes result = left + right, returning carry. Can modify in place. Two words per loop
   iteration (an odd count does one word first). */
__attribute__((noinline))
uECC_VLI_API uECC_word_t uECC_vli_add(uECC_word_t *result,
                                      const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words) {
    uECC_word_t carry = 0, a, b, a1, b1, t, last;
    if (num_words <= 0) {
        return 0;
    }
    __asm__ volatile (
        ".set push \n\t"
        ".set noreorder \n\t"
        "andi %[t], %[n], 1 \n\t"
        "beqz %[t], 2f \n\t"
        "srl %[last], %[n], 1 \n\t"            /* (delay slot) pairs */
        "lw %[a], 0(%[l]) \n\t"                 /* odd count: one word first */
        "lw %[b], 0(%[rt]) \n\t"
        "addiu %[l], %[l], 4 \n\t"
        "addiu %[rt], %[rt], 4 \n\t"
        "addu %[a], %[a], %[b] \n\t"
        "sltu %[c], %[a], %[b] \n\t"
        "sw %[a], 0(%[r]) \n\t"
        "addiu %[r], %[r], 4 \n\t"
        "2: \n\t"
        "beqz %[last], 9f \n\t"
        "sll %[last], %[last], 3 \n\t"         /* (delay slot) */
        "addu %[last], %[last], %[r] \n\t"
        "addiu %[last], %[last], -8 \n\t"       /* last = the last pair */
        "1: \n\t"
        "lw %[a], 0(%[l]) \n\t"
        "lw %[b], 0(%[rt]) \n\t"
        "lw %[a1], 4(%[l]) \n\t"
        "lw %[b1], 4(%[rt]) \n\t"
        "addu %[a], %[a], %[c] \n\t"
        "sltu %[c], %[a], %[c] \n\t"   /* carry out of a + c */
        "addu %[a], %[a], %[b] \n\t"
        "sltu %[t], %[a], %[b] \n\t"   /* carry out of (a + c) + b */
        "or %[c], %[c], %[t] \n\t"
        "addu %[a1], %[a1], %[c] \n\t"
        "sltu %[c], %[a1], %[c] \n\t"   /* carry out of a + c */
        "addu %[a1], %[a1], %[b1] \n\t"
        "sltu %[t], %[a1], %[b1] \n\t"   /* carry out of (a + c) + b */
        "or %[c], %[c], %[t] \n\t"
        "addiu %[l], %[l], 8 \n\t"
        "addiu %[rt], %[rt], 8 \n\t"
        "sw %[a], 0(%[r]) \n\t"
        "sw %[a1], 4(%[r]) \n\t"
        "bne %[r], %[last], 1b \n\t"
        "addiu %[r], %[r], 8 \n\t"              /* (delay slot) */
        "9: \n\t"
        ".set pop \n\t"
        : [c] "+r" (carry), [a] "=&r" (a), [b] "=&r" (b), [a1] "=&r" (a1), [b1] "=&r" (b1),
          [t] "=&r" (t), [last] "=&r" (last), [r] "+r" (result), [l] "+r" (left), [rt] "+r" (right)
        : [n] "r" ((uint32_t)(uint8_t)num_words)
        : "memory"
    );
    return carry;
}
#define asm_add 1

/* Computes result = left - right, returning borrow. Can modify in place. Two words per loop
   iteration (an odd count does one word first). */
__attribute__((noinline))
uECC_VLI_API uECC_word_t uECC_vli_sub(uECC_word_t *result,
                                      const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words) {
    uECC_word_t borrow = 0, a, b, a1, b1, t, last;
    if (num_words <= 0) {
        return 0;
    }
    __asm__ volatile (
        ".set push \n\t"
        ".set noreorder \n\t"
        "andi %[t], %[n], 1 \n\t"
        "beqz %[t], 2f \n\t"
        "srl %[last], %[n], 1 \n\t"            /* (delay slot) pairs */
        "lw %[a], 0(%[l]) \n\t"                 /* odd count: one word first */
        "lw %[b], 0(%[rt]) \n\t"
        "addiu %[l], %[l], 4 \n\t"
        "addiu %[rt], %[rt], 4 \n\t"
        "sltu %[c], %[a], %[b] \n\t"
        "subu %[a], %[a], %[b] \n\t"
        "sw %[a], 0(%[r]) \n\t"
        "addiu %[r], %[r], 4 \n\t"
        "2: \n\t"
        "beqz %[last], 9f \n\t"
        "sll %[last], %[last], 3 \n\t"         /* (delay slot) */
        "addu %[last], %[last], %[r] \n\t"
        "addiu %[last], %[last], -8 \n\t"       /* last = the last pair */
        "1: \n\t"
        "lw %[a], 0(%[l]) \n\t"
        "lw %[b], 0(%[rt]) \n\t"
        "lw %[a1], 4(%[l]) \n\t"
        "lw %[b1], 4(%[rt]) \n\t"
        "sltu %[t], %[a], %[b] \n\t"   /* borrow out of a - b */
        "subu %[a], %[a], %[b] \n\t"
        "sltu %[b], %[a], %[c] \n\t"   /* borrow out of (a - b) - c */
        "subu %[a], %[a], %[c] \n\t"
        "or %[c], %[t], %[b] \n\t"
        "sltu %[t], %[a1], %[b1] \n\t"   /* borrow out of a - b */
        "subu %[a1], %[a1], %[b1] \n\t"
        "sltu %[b1], %[a1], %[c] \n\t"   /* borrow out of (a - b) - c */
        "subu %[a1], %[a1], %[c] \n\t"
        "or %[c], %[t], %[b1] \n\t"
        "addiu %[l], %[l], 8 \n\t"
        "addiu %[rt], %[rt], 8 \n\t"
        "sw %[a], 0(%[r]) \n\t"
        "sw %[a1], 4(%[r]) \n\t"
        "bne %[r], %[last], 1b \n\t"
        "addiu %[r], %[r], 8 \n\t"              /* (delay slot) */
        "9: \n\t"
        ".set pop \n\t"
        : [c] "+r" (borrow), [a] "=&r" (a), [b] "=&r" (b), [a1] "=&r" (a1), [b1] "=&r" (b1),
          [t] "=&r" (t), [last] "=&r" (last), [r] "+r" (result), [l] "+r" (left), [rt] "+r" (right)
        : [n] "r" ((uint32_t)(uint8_t)num_words)
        : "memory"
    );
    return borrow;
}
#define asm_sub 1

/* Computes vli = vli >> 1, from the top word down. */
__attribute__((noinline))
uECC_VLI_MAYBE_UNUSED uECC_VLI_API void uECC_vli_rshift1(uECC_word_t *vli, wordcount_t num_words) {
    uECC_word_t carry = 0, a, t, p;
    if (num_words <= 0) {
        return;
    }
    __asm__ volatile (
        ".set push \n\t"
        ".set noreorder \n\t"
        "sll %[p], %[n], 2 \n\t"
        "addu %[p], %[p], %[v] \n\t"
        "addiu %[p], %[p], -4 \n\t"             /* p = &vli[n - 1] */
        "1: \n\t"
        "lw %[a], 0(%[p]) \n\t"
        "srl %[t], %[a], 1 \n\t"
        "or %[t], %[t], %[c] \n\t"
        "sll %[c], %[a], 31 \n\t"
        "sw %[t], 0(%[p]) \n\t"
        "bne %[p], %[v], 1b \n\t"
        "addiu %[p], %[p], -4 \n\t"
        ".set pop \n\t"
        : [c] "+r" (carry), [a] "=&r" (a), [t] "=&r" (t), [p] "=&r" (p)
        : [v] "r" (vli), [n] "r" ((uint32_t)(uint8_t)num_words)
        : "memory"
    );
}
#define asm_rshift1 1

/* Computes result = left * right (result must not overlap left or right). Product scanning:
   column k sums left[i] * right[k - i] with MADDU into HI:LO plus a third word c2; an overflow of
   HI is detected by comparing HI after the step with HI before it (h), since one step adds less
   than 2^64. Each step reads HI (for the previous product) two instructions after its loads and
   at least five after the previous MADDU. LO is then stored, and the window shifts down one word
   (LO = HI, HI = c2, c2 = 0). pa0/pb0 are the first left/right words of the column, cnt0 its
   number of products. The product loop is unrolled twice; an odd count enters at the second
   product. */
__attribute__((noinline))
uECC_MIPS_MULT_LOOP(uECC_word_t *result,
                    const uECC_word_t *left,
                    const uECC_word_t *right,
                    wordcount_t num_words) {
    uECC_word_t a, b, t, h, x, c2, pa, pb, cnt, cnt0, endb;
    const uECC_word_t *pa0 = left, *pb0 = right;
    if (num_words <= 0) {
        return;
    }
    __asm__ volatile (
        ".set push \n\t"
        ".set noreorder \n\t"
        "sll %[endb], %[n], 2 \n\t"
        "addu %[endb], %[endb], %[pb0] \n\t"
        "addiu %[endb], %[endb], -4 \n\t"       /* endb = &right[n - 1] */
        "mtlo $0 \n\t"
        "mthi $0 \n\t"
        "move %[c2], $0 \n\t"
        "move %[h], $0 \n\t"
        "li %[cnt0], 1 \n\t"
        "2: \n\t"                               /* column */
        "move %[pa], %[pa0] \n\t"
        "move %[pb], %[pb0] \n\t"
        "andi %[x], %[cnt0], 1 \n\t"
        "srl %[cnt], %[cnt0], 1 \n\t"         /* pairs of products */
        "beqz %[x], 1f \n\t"
        "move %[t], %[h] \n\t"                /* (delay slot) t = h = HI */
        "addiu %[pa], %[pa], -4 \n\t"         /* odd count: enter at the second product */
        "addiu %[pb], %[pb], 4 \n\t"
        "b 4f \n\t"
        "addiu %[cnt], %[cnt], 1 \n\t"
        "1: \n\t"
        "lw %[a], 0(%[pa]) \n\t"
        "lw %[b], 0(%[pb]) \n\t"
        "mfhi %[t] \n\t"                      /* HI after the previous product */
        "sltu %[x], %[t], %[h] \n\t"
        "addu %[c2], %[c2], %[x] \n\t"
        "maddu %[a], %[b] \n\t"
        "4: \n\t"
        "lw %[a], 4(%[pa]) \n\t"
        "lw %[b], -4(%[pb]) \n\t"
        "mfhi %[h] \n\t"
        "sltu %[x], %[h], %[t] \n\t"
        "addu %[c2], %[c2], %[x] \n\t"
        "maddu %[a], %[b] \n\t"
        "addiu %[cnt], %[cnt], -1 \n\t"
        "addiu %[pa], %[pa], 8 \n\t"
        "bnez %[cnt], 1b \n\t"
        "addiu %[pb], %[pb], -8 \n\t"         /* (delay slot) */
        "mfhi %[t] \n\t"                      /* (three instructions after the MADDU) */
        "sltu %[x], %[t], %[h] \n\t"
        "addu %[c2], %[c2], %[x] \n\t"
        "mflo %[x] \n\t"
        "sw %[x], 0(%[r]) \n\t"
        "addiu %[r], %[r], 4 \n\t"
        "mtlo %[t] \n\t"                        /* LO = HI */
        "mthi %[c2] \n\t"                       /* HI = c2 */
        "move %[h], %[c2] \n\t"
        "move %[c2], $0 \n\t"
        /* Next column: one more product until right[n - 1] is reached, then one fewer. */
        "beq %[pb0], %[endb], 3f \n\t"
        "nop \n\t"
        "addiu %[pb0], %[pb0], 4 \n\t"
        "b 2b \n\t"
        "addiu %[cnt0], %[cnt0], 1 \n\t"
        "3: \n\t"
        "addiu %[cnt0], %[cnt0], -1 \n\t"
        "bnez %[cnt0], 2b \n\t"
        "addiu %[pa0], %[pa0], 4 \n\t"
        "mflo %[x] \n\t"
        "sw %[x], 0(%[r]) \n\t"                 /* top word */
        ".set pop \n\t"
        : [a] "=&r" (a), [b] "=&r" (b), [t] "=&r" (t), [h] "=&r" (h), [x] "=&r" (x),
          [c2] "=&r" (c2), [pa] "=&r" (pa), [pb] "=&r" (pb), [cnt] "=&r" (cnt),
          [cnt0] "=&r" (cnt0), [endb] "=&r" (endb), [r] "+r" (result), [pa0] "+r" (pa0),
          [pb0] "+r" (pb0)
        : [n] "r" ((uint32_t)(uint8_t)num_words)
        : "hi", "lo", "memory"
    );
}

#if uECC_MIPS_DO_MULT_UNROLL
#include "asm_mips_mult_square.inc"

/* Computes result = left * right: unrolled code for the enabled curve sizes, else the loop
   (the branches depend only on num_words). */
uECC_VLI_API void uECC_vli_mult(uECC_word_t *result,
                                const uECC_word_t *left,
                                const uECC_word_t *right,
                                wordcount_t num_words) {
#if defined(uECC_MIPS_MULT_8) && uECC_MIPS_MULT_8
    if (num_words == 8) { vli_mult_8(result, left, right); return; }
#endif
#if defined(uECC_MIPS_MULT_7) && uECC_MIPS_MULT_7
    if (num_words == 7) { vli_mult_7(result, left, right); return; }
#endif
#if defined(uECC_MIPS_MULT_6) && uECC_MIPS_MULT_6
    if (num_words == 6) { vli_mult_6(result, left, right); return; }
#endif
#if defined(uECC_MIPS_MULT_5) && uECC_MIPS_MULT_5
    if (num_words == 5) { vli_mult_5(result, left, right); return; }
#endif
    vli_mult_loop(result, left, right, num_words);
}
#endif /* uECC_MIPS_DO_MULT_UNROLL */
#define asm_mult 1

#if uECC_SQUARE_FUNC
#if uECC_SUPPORTS_384 && defined(uECC_MIPS_SQUARE_6) && uECC_MIPS_SQUARE_6
static void vli_square_192(uECC_word_t *result, const uECC_word_t *left) {
    vli_square_6(result, left);
}
#define asm_square_192 1
static void vli_square_karatsuba_384(uECC_word_t *result, const uECC_word_t *left);
#endif

/* Computes result = left^2: unrolled code for the enabled curve sizes when uECC_ASM_MULT_UNROLL is set,
   else the multiplication. */
uECC_VLI_API void uECC_vli_square(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  wordcount_t num_words) {
#if uECC_SUPPORTS_384 && defined(uECC_MIPS_SQUARE_6) && uECC_MIPS_SQUARE_6
    if (num_words == 12) { vli_square_karatsuba_384(result, left); return; }
#endif
#if defined(uECC_MIPS_SQUARE_8) && uECC_MIPS_SQUARE_8
    if (num_words == 8) { vli_square_8(result, left); return; }
#endif
#if defined(uECC_MIPS_SQUARE_7) && uECC_MIPS_SQUARE_7
    if (num_words == 7) { vli_square_7(result, left); return; }
#endif
#if defined(uECC_MIPS_SQUARE_6) && uECC_MIPS_SQUARE_6
    if (num_words == 6) { vli_square_6(result, left); return; }
#endif
#if defined(uECC_MIPS_SQUARE_5) && uECC_MIPS_SQUARE_5
    if (num_words == 5) { vli_square_5(result, left); return; }
#endif
    uECC_vli_mult(result, left, left, num_words);
}
#define asm_square 1
#endif /* uECC_SQUARE_FUNC */

/* Computes result = (left + right) % mod, constant time (left, right < mod; result may alias
   left and/or right but not mod): result = left + right (carry c), then the borrow b of
   result - mod (read-only pass), then result -= mod & m with m = -(c | !b). */
#if uECC_CONSTANT_TIME
__attribute__((noinline))
uECC_MIPS_MODADD_LOOP(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  const uECC_word_t *right,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
    uECC_word_t c, br, a, m, t, p, q, last;
    if (num_words <= 0) {
        return;
    }
#if uECC_ENABLE_VLI_API
    if (num_words > uECC_MAX_WORDS) {
        return;
    }
#endif
    c = uECC_vli_add(result, left, right, num_words);
    __asm__ volatile (
        ".set push \n\t"
        ".set noreorder \n\t"
        "sll %[last], %[n], 2 \n\t"
        "addu %[last], %[last], %[r] \n\t"
        "addiu %[last], %[last], -4 \n\t"     /* last = &result[n - 1] */
        "move %[p], %[r] \n\t"
        "move %[q], %[mod] \n\t"
        "move %[br], $0 \n\t"
        "1: \n\t"                             /* br = borrow of result - mod */
        "lw %[a], 0(%[p]) \n\t"
        "lw %[m], 0(%[q]) \n\t"
        "addiu %[q], %[q], 4 \n\t"
        "sltu %[t], %[a], %[m] \n\t"
        "subu %[a], %[a], %[m] \n\t"
        "sltu %[a], %[a], %[br] \n\t"
        "or %[br], %[t], %[a] \n\t"
        "bne %[p], %[last], 1b \n\t"
        "addiu %[p], %[p], 4 \n\t"
        "xori %[br], %[br], 1 \n\t"
        "or %[br], %[br], %[c] \n\t"
        "subu %[c], $0, %[br] \n\t"           /* c = mask */
        "move %[p], %[r] \n\t"
        "move %[q], %[mod] \n\t"
        "move %[br], $0 \n\t"
        "2: \n\t"                             /* result -= mod & mask */
        "lw %[a], 0(%[p]) \n\t"
        "lw %[m], 0(%[q]) \n\t"
        "addiu %[q], %[q], 4 \n\t"
        "and %[m], %[m], %[c] \n\t"
        "sltu %[t], %[a], %[m] \n\t"
        "subu %[a], %[a], %[m] \n\t"
        "sltu %[m], %[a], %[br] \n\t"
        "subu %[a], %[a], %[br] \n\t"
        "or %[br], %[t], %[m] \n\t"
        "sw %[a], 0(%[p]) \n\t"
        "bne %[p], %[last], 2b \n\t"
        "addiu %[p], %[p], 4 \n\t"
        ".set pop \n\t"
        : [c] "+r" (c), [br] "=&r" (br), [a] "=&r" (a), [m] "=&r" (m), [t] "=&r" (t),
          [p] "=&r" (p), [q] "=&r" (q), [last] "=&r" (last)
        : [r] "r" (result), [mod] "r" (mod), [n] "r" ((uint32_t)(uint8_t)num_words)
        : "memory"
    );
}
#define asm_modAdd 1

/* Computes result = (left - right) % mod, constant time (left, right < mod; result may alias
   left and/or right but not mod): result = left - right (borrow b), then result += mod & -b. */
__attribute__((noinline))
uECC_MIPS_MODSUB_LOOP(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  const uECC_word_t *right,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
    uECC_word_t mask, c, a, m, t, p, q, last;
    if (num_words <= 0) {
        return;
    }
#if uECC_ENABLE_VLI_API
    if (num_words > uECC_MAX_WORDS) {
        return;
    }
#endif
    mask = uECC_vli_sub(result, left, right, num_words);
    __asm__ volatile (
        ".set push \n\t"
        ".set noreorder \n\t"
        "sll %[last], %[n], 2 \n\t"
        "addu %[last], %[last], %[r] \n\t"
        "addiu %[last], %[last], -4 \n\t"
        "subu %[mask], $0, %[mask] \n\t"      /* mask = -borrow */
        "move %[p], %[r] \n\t"
        "move %[q], %[mod] \n\t"
        "move %[c], $0 \n\t"
        "1: \n\t"                             /* result += mod & mask */
        "lw %[a], 0(%[p]) \n\t"
        "lw %[m], 0(%[q]) \n\t"
        "addiu %[q], %[q], 4 \n\t"
        "and %[m], %[m], %[mask] \n\t"
        "addu %[a], %[a], %[c] \n\t"
        "sltu %[c], %[a], %[c] \n\t"
        "addu %[a], %[a], %[m] \n\t"
        "sltu %[t], %[a], %[m] \n\t"
        "or %[c], %[c], %[t] \n\t"
        "sw %[a], 0(%[p]) \n\t"
        "bne %[p], %[last], 1b \n\t"
        "addiu %[p], %[p], 4 \n\t"
        ".set pop \n\t"
        : [mask] "+r" (mask), [c] "=&r" (c), [a] "=&r" (a), [m] "=&r" (m), [t] "=&r" (t),
          [p] "=&r" (p), [q] "=&r" (q), [last] "=&r" (last)
        : [r] "r" (result), [mod] "r" (mod), [n] "r" ((uint32_t)(uint8_t)num_words)
        : "memory"
    );
}
#define asm_modSub 1
#else /* !uECC_CONSTANT_TIME */
__attribute__((noinline))
uECC_MIPS_MODADD_LOOP(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  const uECC_word_t *right,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
    uECC_word_t c;
    wordcount_t i;
    if (num_words <= 0) {
        return;
    }
#if uECC_ENABLE_VLI_API
    if (num_words > uECC_MAX_WORDS) {
        return;
    }
#endif
    c = uECC_vli_add(result, left, right, num_words);
    if (!c) {
        for (i = num_words - 1; i >= 0; --i) {
            if (result[i] < mod[i]) {
                return;
            }
            if (result[i] > mod[i]) {
                break;
            }
        }
    }
    uECC_vli_sub(result, result, mod, num_words);
}
#define asm_modAdd 1

__attribute__((noinline))
uECC_MIPS_MODSUB_LOOP(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  const uECC_word_t *right,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
    if (num_words <= 0) {
        return;
    }
#if uECC_ENABLE_VLI_API
    if (num_words > uECC_MAX_WORDS) {
        return;
    }
#endif
    if (uECC_vli_sub(result, left, right, num_words)) {
        uECC_vli_add(result, result, mod, num_words);
    }
}
#define asm_modSub 1
#endif /* uECC_CONSTANT_TIME */

#if uECC_MIPS_DO_MODADDSUB
#include "asm_mips_modaddsub.inc"

__attribute__((noinline))
uECC_VLI_API void uECC_vli_modAdd(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  const uECC_word_t *right,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
#if defined(uECC_MIPS_L4_8) && uECC_MIPS_L4_8
    if (num_words == 8) { vli_modAdd_8(result, left, right, mod); return; }
#endif
#if defined(uECC_MIPS_L4_7) && uECC_MIPS_L4_7
    if (num_words == 7) { vli_modAdd_7(result, left, right, mod); return; }
#endif
#if defined(uECC_MIPS_L4_6) && uECC_MIPS_L4_6
    if (num_words == 6) { vli_modAdd_6(result, left, right, mod); return; }
#endif
#if defined(uECC_MIPS_L4_5) && uECC_MIPS_L4_5
    if (num_words == 5) { vli_modAdd_5(result, left, right, mod); return; }
#endif
    vli_modAdd_loop(result, left, right, mod, num_words);
}

__attribute__((noinline))
uECC_VLI_API void uECC_vli_modSub(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  const uECC_word_t *right,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
#if defined(uECC_MIPS_L4_8) && uECC_MIPS_L4_8
    if (num_words == 8) { vli_modSub_8(result, left, right, mod); return; }
#endif
#if defined(uECC_MIPS_L4_7) && uECC_MIPS_L4_7
    if (num_words == 7) { vli_modSub_7(result, left, right, mod); return; }
#endif
#if defined(uECC_MIPS_L4_6) && uECC_MIPS_L4_6
    if (num_words == 6) { vli_modSub_6(result, left, right, mod); return; }
#endif
#if defined(uECC_MIPS_L4_5) && uECC_MIPS_L4_5
    if (num_words == 5) { vli_modSub_5(result, left, right, mod); return; }
#endif
    vli_modSub_loop(result, left, right, mod, num_words);
}
#endif /* uECC_MIPS_DO_MODADDSUB */

/* Assembly fast reductions (smaller and faster than C from level 1). */
#if uECC_ASM_MMOD
#include "asm_mips_mmod.inc"
#endif

#if uECC_FIXED_BASE_COMB && (uECC_COMB_SELECT_FAST >= 2) && defined(__GNUC__)
/* Constant-time comb table selection: 4-word chunks of every entry loaded and kept with
   branchless movn. */
#define asm_ct_select_comb_point 1
#define uECC_COMB_SELECT_CONTIG 1
#define uECC_MIPS_SC_ENT(off) \
    "lw %[bt], " #off "(%[mp]) \n\t" \
    "lw %[t0], 0(%[p]) \n\t" \
    "lw %[t1], 4(%[p]) \n\t" \
    "lw %[t2], 8(%[p]) \n\t" \
    "lw %[t3], 12(%[p]) \n\t" \
    "addu %[p], %[p], %[st] \n\t" \
    "movn %[a0], %[t0], %[bt] \n\t" \
    "movn %[a1], %[t1], %[bt] \n\t" \
    "movn %[a2], %[t2], %[bt] \n\t" \
    "movn %[a3], %[t3], %[bt] \n\t"
#if (uECC_COMB_PTS == 16)
#define uECC_MIPS_SC_ALL \
    uECC_MIPS_SC_ENT(0) uECC_MIPS_SC_ENT(4) uECC_MIPS_SC_ENT(8) uECC_MIPS_SC_ENT(12) \
    uECC_MIPS_SC_ENT(16) uECC_MIPS_SC_ENT(20) uECC_MIPS_SC_ENT(24) uECC_MIPS_SC_ENT(28) \
    uECC_MIPS_SC_ENT(32) uECC_MIPS_SC_ENT(36) uECC_MIPS_SC_ENT(40) uECC_MIPS_SC_ENT(44) \
    uECC_MIPS_SC_ENT(48) uECC_MIPS_SC_ENT(52) uECC_MIPS_SC_ENT(56) uECC_MIPS_SC_ENT(60)
#else
#define uECC_MIPS_SC_ALL \
    uECC_MIPS_SC_ENT(0) uECC_MIPS_SC_ENT(4) uECC_MIPS_SC_ENT(8) uECC_MIPS_SC_ENT(12) \
    uECC_MIPS_SC_ENT(16) uECC_MIPS_SC_ENT(20) uECC_MIPS_SC_ENT(24) uECC_MIPS_SC_ENT(28)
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
    uint32_t st = (uint32_t)n2 * 4u;
    uECC_word_t *oy = out + nw_u;
    uint8_t m;

    for (m = 0; m < (uint8_t)uECC_COMB_PTS; ++m) {
        masks[m] = ct_eq_mask(m, idx);
    }
    for (j = 0; j + 4u <= n2; j += 4u) {
        const uECC_word_t *p = tbl + j;
        uint32_t a0 = 0, a1 = 0, a2 = 0, a3 = 0, t0, t1, t2, t3, bt;
        __asm__ volatile (
            ".set push \n\t"
            ".set noreorder \n\t"
            uECC_MIPS_SC_ALL
            ".set pop \n\t"
            : [a0] "+r" (a0), [a1] "+r" (a1), [a2] "+r" (a2), [a3] "+r" (a3),
              [t0] "=&r" (t0), [t1] "=&r" (t1), [t2] "=&r" (t2), [t3] "=&r" (t3),
              [bt] "=&r" (bt), [p] "+r" (p)
            : [st] "r" (st), [mp] "r" (masks)
            : "memory"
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
#undef uECC_MIPS_SC_ENT
#undef uECC_MIPS_SC_ALL
#endif /* ct_select_comb_point */

#if uECC_USE_MONT_REDC
/* Constant-time 32-bit FIPS product-scanning Montgomery reduction for MIPS32 and
   microMIPS: result = product * R^-1 mod mod. Maintains >= 2 non-MDU instructions
   after every MADDU/MULTU so execution time never depends on operand sizes.
   Stores q[0..n-1] in place in product[0..n-1]; result may alias product. */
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
        uECC_word_t a, b, t, h, x, c2, pa, pb, cnt, cnt0, kcnt;
        uECC_word_t *res = result;
        uECC_word_t *pa0 = product;
        uECC_word_t *tk = product;
        const uECC_word_t *pb0 = mod;
        uECC_word_t mod0 = mod[0];
        uECC_word_t n = (uint32_t)(uint8_t)num_words;

        __asm__ volatile (
            ".set push \n\t"
            ".set noreorder \n\t"
            "mtlo $0 \n\t"
            "mthi $0 \n\t"
            "move %[c2], $0 \n\t"
            "move %[h], $0 \n\t"
            "move %[cnt0], $0 \n\t"
            "move %[kcnt], %[n] \n\t"

            /* Phase 1: k = 0 .. n - 1. */
            "1: \n\t"
            "beqz %[cnt0], 4f \n\t"
            "move %[t], %[h] \n\t"          /* (delay slot) t = h = HI */
            "move %[pa], %[pa0] \n\t"
            "move %[pb], %[pb0] \n\t"
            "andi %[x], %[cnt0], 1 \n\t"
            "srl %[cnt], %[cnt0], 1 \n\t"
            "beqz %[x], 2f \n\t"
            "nop \n\t"
            "addiu %[pa], %[pa], -4 \n\t"
            "addiu %[pb], %[pb], 4 \n\t"
            "b 3f \n\t"
            "addiu %[cnt], %[cnt], 1 \n\t"
            "2: \n\t"
            "lw %[a], 0(%[pa]) \n\t"
            "lw %[b], 0(%[pb]) \n\t"
            "mfhi %[t] \n\t"
            "sltu %[x], %[t], %[h] \n\t"
            "addu %[c2], %[c2], %[x] \n\t"
            "maddu %[a], %[b] \n\t"
            "3: \n\t"
            "lw %[a], 4(%[pa]) \n\t"
            "lw %[b], -4(%[pb]) \n\t"
            "mfhi %[h] \n\t"
            "sltu %[x], %[h], %[t] \n\t"
            "addu %[c2], %[c2], %[x] \n\t"
            "maddu %[a], %[b] \n\t"
            "addiu %[cnt], %[cnt], -1 \n\t"
            "addiu %[pa], %[pa], 8 \n\t"
            "bnez %[cnt], 2b \n\t"
            "addiu %[pb], %[pb], -8 \n\t"
            "mfhi %[t] \n\t"
            "sltu %[x], %[t], %[h] \n\t"
            "addu %[c2], %[c2], %[x] \n\t"
            "4: \n\t"
            /* Extract LO into a; add product[k] (*tk) into (c2 : t : a). */
            "mflo %[a] \n\t"
            "lw %[b], 0(%[tk]) \n\t"
            "addu %[a], %[a], %[b] \n\t"
            "sltu %[x], %[a], %[b] \n\t"
            "addu %[t], %[t], %[x] \n\t"
            "sltu %[x], %[t], %[x] \n\t"
            "addu %[c2], %[c2], %[x] \n\t"
            /* q_k = a * m0inv mod 2^32 (2 non-MDU insns before mflo). */
            "multu %[a], %[inv] \n\t"
            "addiu %[pb0], %[pb0], 4 \n\t"
            "addiu %[cnt0], %[cnt0], 1 \n\t"
            "mflo %[b] \n\t"
            "sw %[b], 0(%[tk]) \n\t"
            /* Restore (t : a) into HI:LO and accumulate q_k * mod[0]. */
            "mtlo %[a] \n\t"
            "mthi %[t] \n\t"
            "maddu %[b], %[m0] \n\t"
            "addiu %[tk], %[tk], 4 \n\t"
            "addiu %[kcnt], %[kcnt], -1 \n\t"
            "mfhi %[a] \n\t"
            "sltu %[x], %[a], %[t] \n\t"
            "addu %[c2], %[c2], %[x] \n\t"
            /* Shift window down 1 word (LO was 0). */
            "mtlo %[a] \n\t"
            "mthi %[c2] \n\t"
            "move %[h], %[c2] \n\t"
            "bnez %[kcnt], 1b \n\t"
            "move %[c2], $0 \n\t"

            /* Transition to Phase 2 (k = n .. 2n - 1): tk == &product[n]. */
            "addiu %[pb0], %[pb0], -4 \n\t" /* pb0 = &mod[n - 1] */
            "addiu %[pa0], %[pa0], 4 \n\t"  /* pa0 = &product[1] */
            "addiu %[cnt0], %[cnt0], -1 \n\t" /* cnt0 = n - 1 */
            "move %[kcnt], %[n] \n\t"

            "5: \n\t"
            "beqz %[cnt0], 8f \n\t"
            "move %[t], %[h] \n\t"
            "move %[pa], %[pa0] \n\t"
            "move %[pb], %[pb0] \n\t"
            "andi %[x], %[cnt0], 1 \n\t"
            "srl %[cnt], %[cnt0], 1 \n\t"
            "beqz %[x], 6f \n\t"
            "nop \n\t"
            "addiu %[pa], %[pa], -4 \n\t"
            "addiu %[pb], %[pb], 4 \n\t"
            "b 7f \n\t"
            "addiu %[cnt], %[cnt], 1 \n\t"
            "6: \n\t"
            "lw %[a], 0(%[pa]) \n\t"
            "lw %[b], 0(%[pb]) \n\t"
            "mfhi %[t] \n\t"
            "sltu %[x], %[t], %[h] \n\t"
            "addu %[c2], %[c2], %[x] \n\t"
            "maddu %[a], %[b] \n\t"
            "7: \n\t"
            "lw %[a], 4(%[pa]) \n\t"
            "lw %[b], -4(%[pb]) \n\t"
            "mfhi %[h] \n\t"
            "sltu %[x], %[h], %[t] \n\t"
            "addu %[c2], %[c2], %[x] \n\t"
            "maddu %[a], %[b] \n\t"
            "addiu %[cnt], %[cnt], -1 \n\t"
            "addiu %[pa], %[pa], 8 \n\t"
            "bnez %[cnt], 6b \n\t"
            "addiu %[pb], %[pb], -8 \n\t"
            "mfhi %[t] \n\t"
            "sltu %[x], %[t], %[h] \n\t"
            "addu %[c2], %[c2], %[x] \n\t"
            "8: \n\t"
            "mflo %[a] \n\t"
            "lw %[b], 0(%[tk]) \n\t"
            "addiu %[tk], %[tk], 4 \n\t"
            "addu %[a], %[a], %[b] \n\t"
            "sltu %[x], %[a], %[b] \n\t"
            "addu %[t], %[t], %[x] \n\t"
            "sltu %[x], %[t], %[x] \n\t"
            "addu %[c2], %[c2], %[x] \n\t"
            "sw %[a], 0(%[res]) \n\t"
            "addiu %[res], %[res], 4 \n\t"
            "mtlo %[t] \n\t"
            "mthi %[c2] \n\t"
            "move %[h], %[c2] \n\t"
            "move %[c2], $0 \n\t"
            "addiu %[pa0], %[pa0], 4 \n\t"
            "addiu %[cnt0], %[cnt0], -1 \n\t"
            "addiu %[kcnt], %[kcnt], -1 \n\t"
            "bnez %[kcnt], 5b \n\t"
            "nop \n\t"

            "mflo %[tc] \n\t"
            ".set pop \n\t"
            : [a] "=&r" (a), [b] "=&r" (b), [t] "=&r" (t), [h] "=&r" (h), [x] "=&r" (x),
              [c2] "=&r" (c2), [pa] "=&r" (pa), [pb] "=&r" (pb), [cnt] "=&r" (cnt),
              [cnt0] "=&r" (cnt0), [kcnt] "=&r" (kcnt), [tc] "=&r" (top_carry),
              [res] "+r" (res), [pa0] "+r" (pa0), [pb0] "+r" (pb0), [tk] "+r" (tk)
            : [n] "r" (n), [inv] "r" (m0inv), [m0] "r" (mod0)
            : "hi", "lo", "memory"
        );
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

#endif /* _UECC_ASM_MIPS_H_ */
