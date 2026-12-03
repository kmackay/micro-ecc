/* Copyright 2015, Kenneth MacKay. Licensed under the BSD 2-clause license. */

#ifndef _UECC_ASM_ARM_H_
#define _UECC_ASM_ARM_H_

#if uECC_ARM_NEED_12
    #define uECC_MIN_WORDS 12
#endif
#if uECC_ARM_NEED_8
    #undef uECC_MIN_WORDS
    #define uECC_MIN_WORDS 8
#endif
#if uECC_ARM_NEED_7
    #undef uECC_MIN_WORDS
    #define uECC_MIN_WORDS 7
#endif
#if uECC_SUPPORTS_192 || (uECC_ARM_NEED_MULT_6 && uECC_ASM_MULT_UNROLL)
    #undef uECC_MIN_WORDS
    #define uECC_MIN_WORDS 6
#endif
#if uECC_ARM_NEED_5
    #undef uECC_MIN_WORDS
    #define uECC_MIN_WORDS 5
#endif

/* uECC_ARM_NEED_5..8, uECC_ARM_NEED_12, and uECC_ARM_NUM_SIZES (the word sizes needed by the enabled curves)
   are defined in optimization-levels.inc. */

/* Operand constraints. An output only needs an early-clobber '&' if it is
   written before the asm has finished reading an input-only operand (outputs
   never share registers with each other, and the input value of a '+' operand
   is in its own register). REG_RW / REG_WRITE are used by the small add / sub
   loops: the ARM / Thumb-2 versions read the input-only [lend] after writing
   their outputs, so they need the '&'. The Thumb-1 versions have no input-only
   operands and do not need it, but without it GCC allocates registers slightly
   worse in callers that inline them (e.g. modInv). */
#if (uECC_PLATFORM == uECC_arm_thumb)
    #define REG_RW "+&l"
    #define REG_WRITE "=&l"
#else
    #define REG_RW "+&r"
    #define REG_WRITE "=&r"
#endif

#if (uECC_PLATFORM == uECC_arm_thumb || uECC_PLATFORM == uECC_arm_thumb2)
    #define REG_RW_LO "+l"
#else
    #define REG_RW_LO "+r"
#endif

/* GCC assembles inline asm for Thumb-1 / ARM in divided syntax, so templates
   switch to unified syntax and switch back at the end. Clang's integrated
   assembler always uses unified syntax and rejects ".syntax divided". */
#if (uECC_PLATFORM == uECC_arm_thumb2) || defined(__clang__)
    #define RESUME_SYNTAX
#else
    #define RESUME_SYNTAX ".syntax divided \n\t"
#endif

/* Branchless (a < b) as 0 or 1 for C carry/borrow propagation. On Thumb-1 (Cortex-M0/M0+),
   Clang compiles plain C (a < b) into a conditional branch (cmp; blo; mov); on ARM/Thumb-2,
   this also avoids conditional branches / IT blocks across all optimization levels. */
static __inline__ __attribute__((always_inline)) uint32_t uECC_arm_lt(uint32_t a, uint32_t b) {
    uint32_t r;
    __asm__ (
        ".syntax unified \n\t"
        "subs %0, %1, %2 \n\t"         /* C = !borrow (0 if a < b, 1 if a >= b) */
#if (uECC_PLATFORM == uECC_arm_thumb)
        "sbcs %0, %0 \n\t"             /* r = -borrow (0xFFFFFFFF if a < b, 0 otherwise) */
#else
        "sbcs %0, %0, %0 \n\t"         /* r = -borrow (0xFFFFFFFF if a < b, 0 otherwise) */
#endif
        "lsrs %0, %0, #31 \n\t"        /* r = 1 if a < b, 0 otherwise */
        RESUME_SYNTAX
#if (uECC_PLATFORM == uECC_arm_thumb)
        : "=l" (r)
        : "l" (a), "l" (b)
#else
        : "=r" (r)
        : "r" (a), "r" (b)
#endif
        : "cc"
    );
    return r;
}
#define uECC_WORD_LT(a, b) uECC_arm_lt((a), (b))

#if (uECC_PLATFORM == uECC_arm_thumb) && uECC_CONSTANT_TIME
/* Constant-time 32x32->64-bit unsigned multiply for Thumb-1. Avoids libgcc's
   __aeabi_lmul, which branches on the middle cross-product carry and does a
   full 64x64 multiply. Pure ARMv4T Thumb-1 instructions, zero branches. (unused: with
   uECC_MODN_MULT != 0, some configurations have no word-level multiplication in C.) */
__attribute__((noinline, unused))
static uint64_t uECC_thumb1_mul_word(uint32_t a, uint32_t b) {
    register uint32_t r0 __asm__("r0") = a;
    register uint32_t r1 __asm__("r1") = b;
    __asm__ volatile (
        ".syntax unified \n\t"
        "lsrs r2, r0, #16 \n\t"         /* r2 = a1 */
        "lsls r0, r0, #16 \n\t"
        "lsrs r0, r0, #16 \n\t"         /* r0 = a0 */
        "lsrs r3, r1, #16 \n\t"         /* r3 = b1 */
        "lsls r1, r1, #16 \n\t"
        "lsrs r1, r1, #16 \n\t"         /* r1 = b0 */
        "movs r4, r0 \n\t"
        "muls r4, r1, r4 \n\t"          /* r4 = a0 * b0 */
        "muls r0, r3, r0 \n\t"          /* r0 = a0 * b1 */
        "muls r1, r2, r1 \n\t"          /* r1 = a1 * b0 */
        "muls r2, r3, r2 \n\t"          /* r2 = a1 * b1 */
        "lsls r3, r0, #16 \n\t"
        "lsrs r0, r0, #16 \n\t"
        "adds r4, r4, r3 \n\t"          /* r4 += (a0 * b1) << 16 */
        "adcs r2, r2, r0 \n\t"          /* r2 += (a0 * b1) >> 16 + C */
        "lsls r3, r1, #16 \n\t"
        "lsrs r1, r1, #16 \n\t"
        "adds r0, r4, r3 \n\t"          /* r0 = lo */
        "adcs r1, r1, r2 \n\t"          /* r1 = hi */
        RESUME_SYNTAX
        : "+l" (r0), "+l" (r1)
        :
        : "r2", "r3", "r4", "cc"
    );
    return ((uint64_t)r1 << 32) | r0;
}
#define uECC_MUL_WORD(a, b) uECC_thumb1_mul_word((a), (b))
#endif

#if uECC_ASM_ADDSUB_UNROLL

#if uECC_ENABLE_VLI_API
static uECC_word_t arm_vli_add_loop(uECC_word_t *result,
                                    const uECC_word_t *left,
                                    const uECC_word_t *right,
                                    wordcount_t num_words);
static uECC_word_t arm_vli_sub_loop(uECC_word_t *result,
                                    const uECC_word_t *left,
                                    const uECC_word_t *right,
                                    wordcount_t num_words);
#endif

/* Keep a single out-of-line copy of add/sub (inlining increases flash with no
   speedup, especially under Clang -Oz on Thumb-1). */
#define ARM_ADDSUB_ATTR __attribute__((noinline))

/* Constant-time fully unrolled add/sub. Branches depend only on num_words (the
   public curve size). The smallest supported size (uECC_MIN_WORDS) is handled
   unconditionally as the last case, so every path returns a value. */

#if (uECC_PLATFORM == uECC_arm_thumb)

/* Two words per step. FIRST starts the carry chain; NEXT and LAST1 (one word)
   continue it. ldmia / stmia do not affect the flags. */
#define ARM_THUMB1_ADD_PAIR_FIRST \
    "ldmia %[lptr]!, {r3, r4} \n\t" \
    "ldmia %[rptr]!, {r5, r6} \n\t" \
    "adds  r3, r5 \n\t" \
    "adcs  r4, r6 \n\t" \
    "stmia %[dptr]!, {r3, r4} \n\t"

#define ARM_THUMB1_ADD_PAIR_NEXT \
    "ldmia %[lptr]!, {r3, r4} \n\t" \
    "ldmia %[rptr]!, {r5, r6} \n\t" \
    "adcs  r3, r5 \n\t" \
    "adcs  r4, r6 \n\t" \
    "stmia %[dptr]!, {r3, r4} \n\t"

#define ARM_THUMB1_ADD_LAST1 \
    "ldr   r3, [%[lptr]] \n\t" \
    "ldr   r5, [%[rptr]] \n\t" \
    "adcs  r3, r5 \n\t" \
    "str   r3, [%[dptr]] \n\t"

#define ARM_THUMB1_SUB_PAIR_FIRST \
    "ldmia %[lptr]!, {r3, r4} \n\t" \
    "ldmia %[rptr]!, {r5, r6} \n\t" \
    "subs  r3, r5 \n\t" \
    "sbcs  r4, r6 \n\t" \
    "stmia %[dptr]!, {r3, r4} \n\t"

#define ARM_THUMB1_SUB_PAIR_NEXT \
    "ldmia %[lptr]!, {r3, r4} \n\t" \
    "ldmia %[rptr]!, {r5, r6} \n\t" \
    "sbcs  r3, r5 \n\t" \
    "sbcs  r4, r6 \n\t" \
    "stmia %[dptr]!, {r3, r4} \n\t"

#define ARM_THUMB1_SUB_LAST1 \
    "ldr   r3, [%[lptr]] \n\t" \
    "ldr   r5, [%[rptr]] \n\t" \
    "sbcs  r3, r5 \n\t" \
    "str   r3, [%[dptr]] \n\t"

/* r3 is used as scratch by BODY and then holds the carry / borrow output. */
#define ARM_T1_ASM(BODY, OUT) \
    __asm__ volatile ( \
        ".syntax unified \n\t" \
        BODY \
        RESUME_SYNTAX \
        : [dptr] "+l" (result), [lptr] "+l" (left), [rptr] "+l" (right), \
          [out] "=l" (OUT) \
        : \
        : "r4", "r5", "r6", "cc", "memory" \
    )

/* Convert the C flag to 0 / 1: sbcs gives r3 = C - 1, then add 1 for the
   carry, or negate for the borrow (C = 1 means no borrow). */
#define ARM_T1_CARRY  "sbcs  r3, r3 \n\t" "adds  r3, #1 \n\t"
#define ARM_T1_BORROW "sbcs  r3, r3 \n\t" "rsbs  r3, r3, #0 \n\t"

ARM_ADDSUB_ATTR
uECC_VLI_API uECC_word_t uECC_vli_add(uECC_word_t *result,
                                      const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words) {
    (void)num_words;
    {
        register uint32_t carry __asm__("r3");
#if uECC_ARM_NEED_12
#if (uECC_MIN_WORDS < 12) || uECC_ENABLE_VLI_API
        if (num_words == 12)
#endif
        {
            ARM_T1_ASM(ARM_THUMB1_ADD_PAIR_FIRST ARM_THUMB1_ADD_PAIR_NEXT
                       ARM_THUMB1_ADD_PAIR_NEXT ARM_THUMB1_ADD_PAIR_NEXT
                       ARM_THUMB1_ADD_PAIR_NEXT ARM_THUMB1_ADD_PAIR_NEXT ARM_T1_CARRY, carry);
            return carry;
        }
#endif
#if uECC_ARM_NEED_8
#if (uECC_MIN_WORDS < 8) || uECC_ENABLE_VLI_API
        if (num_words == 8)
#endif
        {
            ARM_T1_ASM(ARM_THUMB1_ADD_PAIR_FIRST ARM_THUMB1_ADD_PAIR_NEXT
                       ARM_THUMB1_ADD_PAIR_NEXT ARM_THUMB1_ADD_PAIR_NEXT ARM_T1_CARRY, carry);
            return carry;
        }
#endif
#if uECC_ARM_NEED_7
#if (uECC_MIN_WORDS < 7) || uECC_ENABLE_VLI_API
        if (num_words == 7)
#endif
        {
            ARM_T1_ASM(ARM_THUMB1_ADD_PAIR_FIRST ARM_THUMB1_ADD_PAIR_NEXT
                       ARM_THUMB1_ADD_PAIR_NEXT ARM_THUMB1_ADD_LAST1 ARM_T1_CARRY, carry);
            return carry;
        }
#endif
#if uECC_ARM_NEED_6 || (uECC_ARM_NEED_MULT_6 && uECC_ASM_MULT_UNROLL)
#if (uECC_MIN_WORDS < 6) || uECC_ENABLE_VLI_API
        if (num_words == 6)
#endif
        {
            ARM_T1_ASM(ARM_THUMB1_ADD_PAIR_FIRST ARM_THUMB1_ADD_PAIR_NEXT
                       ARM_THUMB1_ADD_PAIR_NEXT ARM_T1_CARRY, carry);
            return carry;
        }
#endif
#if uECC_ARM_NEED_5
#if (uECC_MIN_WORDS < 5) || uECC_ENABLE_VLI_API
        if (num_words == 5)
#endif
        {
            ARM_T1_ASM(ARM_THUMB1_ADD_PAIR_FIRST ARM_THUMB1_ADD_PAIR_NEXT
                       ARM_THUMB1_ADD_LAST1 ARM_T1_CARRY, carry);
            return carry;
        }
#endif
    }
#if uECC_ENABLE_VLI_API
    return arm_vli_add_loop(result, left, right, num_words);
#endif
}
#define asm_add 1

ARM_ADDSUB_ATTR
uECC_VLI_API uECC_word_t uECC_vli_sub(uECC_word_t *result,
                                      const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words) {
    (void)num_words;
    {
        register uint32_t borrow __asm__("r3");
#if uECC_ARM_NEED_12
#if (uECC_MIN_WORDS < 12) || uECC_ENABLE_VLI_API
        if (num_words == 12)
#endif
        {
            ARM_T1_ASM(ARM_THUMB1_SUB_PAIR_FIRST ARM_THUMB1_SUB_PAIR_NEXT
                       ARM_THUMB1_SUB_PAIR_NEXT ARM_THUMB1_SUB_PAIR_NEXT
                       ARM_THUMB1_SUB_PAIR_NEXT ARM_THUMB1_SUB_PAIR_NEXT ARM_T1_BORROW, borrow);
            return borrow;
        }
#endif
#if uECC_ARM_NEED_8
#if (uECC_MIN_WORDS < 8) || uECC_ENABLE_VLI_API
        if (num_words == 8)
#endif
        {
            ARM_T1_ASM(ARM_THUMB1_SUB_PAIR_FIRST ARM_THUMB1_SUB_PAIR_NEXT
                       ARM_THUMB1_SUB_PAIR_NEXT ARM_THUMB1_SUB_PAIR_NEXT ARM_T1_BORROW, borrow);
            return borrow;
        }
#endif
#if uECC_ARM_NEED_7
#if (uECC_MIN_WORDS < 7) || uECC_ENABLE_VLI_API
        if (num_words == 7)
#endif
        {
            ARM_T1_ASM(ARM_THUMB1_SUB_PAIR_FIRST ARM_THUMB1_SUB_PAIR_NEXT
                       ARM_THUMB1_SUB_PAIR_NEXT ARM_THUMB1_SUB_LAST1 ARM_T1_BORROW, borrow);
            return borrow;
        }
#endif
#if uECC_ARM_NEED_6 || (uECC_ARM_NEED_MULT_6 && uECC_ASM_MULT_UNROLL)
#if (uECC_MIN_WORDS < 6) || uECC_ENABLE_VLI_API
        if (num_words == 6)
#endif
        {
            ARM_T1_ASM(ARM_THUMB1_SUB_PAIR_FIRST ARM_THUMB1_SUB_PAIR_NEXT
                       ARM_THUMB1_SUB_PAIR_NEXT ARM_T1_BORROW, borrow);
            return borrow;
        }
#endif
#if uECC_ARM_NEED_5
#if (uECC_MIN_WORDS < 5) || uECC_ENABLE_VLI_API
        if (num_words == 5)
#endif
        {
            ARM_T1_ASM(ARM_THUMB1_SUB_PAIR_FIRST ARM_THUMB1_SUB_PAIR_NEXT
                       ARM_THUMB1_SUB_LAST1 ARM_T1_BORROW, borrow);
            return borrow;
        }
#endif
    }
#if uECC_ENABLE_VLI_API
    return arm_vli_sub_loop(result, left, right, num_words);
#endif
}
#define asm_sub 1

#else /* Thumb-2 or 32-bit ARM */

/* First 4 words, starting the carry chain. */
#define ARM_ADD_HEAD4 \
    "ldmia %[lptr]!, {r3, r4, r5, r6} \n\t" \
    "ldmia %[rptr]!, {r8, r9, r10, r12} \n\t" \
    "adds  r3, r3, r8 \n\t" \
    "adcs  r4, r4, r9 \n\t" \
    "adcs  r5, r5, r10 \n\t" \
    "adcs  r6, r6, r12 \n\t" \
    "stmia %[dptr]!, {r3, r4, r5, r6} \n\t"

#define ARM_SUB_HEAD4 \
    "ldmia %[lptr]!, {r3, r4, r5, r6} \n\t" \
    "ldmia %[rptr]!, {r8, r9, r10, r12} \n\t" \
    "subs  r3, r3, r8 \n\t" \
    "sbcs  r4, r4, r9 \n\t" \
    "sbcs  r5, r5, r10 \n\t" \
    "sbcs  r6, r6, r12 \n\t" \
    "stmia %[dptr]!, {r3, r4, r5, r6} \n\t"

/* Middle 4 words (with pointer writeback) for 12-word add/sub. */
#define ARM_MID4(op) \
    "ldmia %[lptr]!, {r3, r4, r5, r6} \n\t" \
    "ldmia %[rptr]!, {r8, r9, r10, r12} \n\t" \
    op "  r3, r3, r8 \n\t" \
    op "  r4, r4, r9 \n\t" \
    op "  r5, r5, r10 \n\t" \
    op "  r6, r6, r12 \n\t" \
    "stmia %[dptr]!, {r3, r4, r5, r6} \n\t"

/* Tail of N words (N = 1..4) after the 4-word head, with op = adcs or sbcs. */
#define ARM_TAIL4(op) \
    "ldmia %[lptr], {r3, r4, r5, r6} \n\t" \
    "ldmia %[rptr], {r8, r9, r10, r12} \n\t" \
    op "  r3, r3, r8 \n\t" \
    op "  r4, r4, r9 \n\t" \
    op "  r5, r5, r10 \n\t" \
    op "  r6, r6, r12 \n\t" \
    "stmia %[dptr], {r3, r4, r5, r6} \n\t"

#define ARM_TAIL3(op) \
    "ldmia %[lptr], {r3, r4, r5} \n\t" \
    "ldmia %[rptr], {r8, r9, r10} \n\t" \
    op "  r3, r3, r8 \n\t" \
    op "  r4, r4, r9 \n\t" \
    op "  r5, r5, r10 \n\t" \
    "stmia %[dptr], {r3, r4, r5} \n\t"

#define ARM_TAIL2(op) \
    "ldmia %[lptr], {r3, r4} \n\t" \
    "ldmia %[rptr], {r5, r6} \n\t" \
    op "  r3, r3, r5 \n\t" \
    op "  r4, r4, r6 \n\t" \
    "stmia %[dptr], {r3, r4} \n\t"

#define ARM_TAIL1(op) \
    "ldr   r3, [%[lptr]] \n\t" \
    "ldr   r4, [%[rptr]] \n\t" \
    op "  r3, r3, r4 \n\t" \
    "str   r3, [%[dptr]] \n\t"

/* r3 is used as scratch by BODY and then holds the carry / borrow output. */
#define ARM_T2_ASM(BODY, OUT) \
    __asm__ volatile ( \
        ".syntax unified \n\t" \
        BODY \
        RESUME_SYNTAX \
        : [dptr] REG_RW_LO (result), [lptr] REG_RW_LO (left), [rptr] REG_RW_LO (right), \
          [out] "=l" (OUT) \
        : \
        : "r4", "r5", "r6", "r8", "r9", "r10", "r12", "cc", "memory" \
    )

/* C flag to 0 / 1, as for ARM_T1_CARRY / ARM_T1_BORROW. */
#define ARM_T2_CARRY  "sbcs  r3, r3, r3 \n\t" "adds  r3, r3, #1 \n\t"
#define ARM_T2_BORROW "sbcs  r3, r3, r3 \n\t" "rsbs  r3, r3, #0 \n\t"

ARM_ADDSUB_ATTR
uECC_VLI_API uECC_word_t uECC_vli_add(uECC_word_t *result,
                                      const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words) {
    (void)num_words;
    {
        register uint32_t carry __asm__("r3");
#if uECC_ARM_NEED_12
#if (uECC_MIN_WORDS < 12) || uECC_ENABLE_VLI_API
        if (num_words == 12)
#endif
        {
            ARM_T2_ASM(ARM_ADD_HEAD4 ARM_MID4("adcs") ARM_TAIL4("adcs") ARM_T2_CARRY, carry);
            return carry;
        }
#endif
#if uECC_ARM_NEED_8
#if (uECC_MIN_WORDS < 8) || uECC_ENABLE_VLI_API
        if (num_words == 8)
#endif
        {
            ARM_T2_ASM(ARM_ADD_HEAD4 ARM_TAIL4("adcs") ARM_T2_CARRY, carry);
            return carry;
        }
#endif
#if uECC_ARM_NEED_7
#if (uECC_MIN_WORDS < 7) || uECC_ENABLE_VLI_API
        if (num_words == 7)
#endif
        {
            ARM_T2_ASM(ARM_ADD_HEAD4 ARM_TAIL3("adcs") ARM_T2_CARRY, carry);
            return carry;
        }
#endif
#if uECC_ARM_NEED_6 || (uECC_ARM_NEED_MULT_6 && uECC_ASM_MULT_UNROLL)
#if (uECC_MIN_WORDS < 6) || uECC_ENABLE_VLI_API
        if (num_words == 6)
#endif
        {
            ARM_T2_ASM(ARM_ADD_HEAD4 ARM_TAIL2("adcs") ARM_T2_CARRY, carry);
            return carry;
        }
#endif
#if uECC_ARM_NEED_5
#if (uECC_MIN_WORDS < 5) || uECC_ENABLE_VLI_API
        if (num_words == 5)
#endif
        {
            ARM_T2_ASM(ARM_ADD_HEAD4 ARM_TAIL1("adcs") ARM_T2_CARRY, carry);
            return carry;
        }
#endif
    }
#if uECC_ENABLE_VLI_API
    return arm_vli_add_loop(result, left, right, num_words);
#endif
}
#define asm_add 1

ARM_ADDSUB_ATTR
uECC_VLI_API uECC_word_t uECC_vli_sub(uECC_word_t *result,
                                      const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words) {
    (void)num_words;
    {
        register uint32_t borrow __asm__("r3");
#if uECC_ARM_NEED_12
#if (uECC_MIN_WORDS < 12) || uECC_ENABLE_VLI_API
        if (num_words == 12)
#endif
        {
            ARM_T2_ASM(ARM_SUB_HEAD4 ARM_MID4("sbcs") ARM_TAIL4("sbcs") ARM_T2_BORROW, borrow);
            return borrow;
        }
#endif
#if uECC_ARM_NEED_8
#if (uECC_MIN_WORDS < 8) || uECC_ENABLE_VLI_API
        if (num_words == 8)
#endif
        {
            ARM_T2_ASM(ARM_SUB_HEAD4 ARM_TAIL4("sbcs") ARM_T2_BORROW, borrow);
            return borrow;
        }
#endif
#if uECC_ARM_NEED_7
#if (uECC_MIN_WORDS < 7) || uECC_ENABLE_VLI_API
        if (num_words == 7)
#endif
        {
            ARM_T2_ASM(ARM_SUB_HEAD4 ARM_TAIL3("sbcs") ARM_T2_BORROW, borrow);
            return borrow;
        }
#endif
#if uECC_ARM_NEED_6 || (uECC_ARM_NEED_MULT_6 && uECC_ASM_MULT_UNROLL)
#if (uECC_MIN_WORDS < 6) || uECC_ENABLE_VLI_API
        if (num_words == 6)
#endif
        {
            ARM_T2_ASM(ARM_SUB_HEAD4 ARM_TAIL2("sbcs") ARM_T2_BORROW, borrow);
            return borrow;
        }
#endif
#if uECC_ARM_NEED_5
#if (uECC_MIN_WORDS < 5) || uECC_ENABLE_VLI_API
        if (num_words == 5)
#endif
        {
            ARM_T2_ASM(ARM_SUB_HEAD4 ARM_TAIL1("sbcs") ARM_T2_BORROW, borrow);
            return borrow;
        }
#endif
    }
#if uECC_ENABLE_VLI_API
    return arm_vli_sub_loop(result, left, right, num_words);
#endif
}
#define asm_sub 1

#endif /* uECC_PLATFORM == uECC_arm_thumb */

/* Unrolled rshift1 (enabled alongside unrolled add/sub). */
#include "asm_arm_rshift.inc"

/* Fused modAdd / modSub for Thumb-2 and ARM (uECC_ASM_MODADDSUB). */
#if uECC_ASM_MODADDSUB && (uECC_PLATFORM != uECC_arm_thumb) && !uECC_ONLY_384
#include "asm_arm_modaddsub.inc"
#endif

#endif /* unrolled add/sub/rshift1 */

/* Multiplication / squaring: unrolled with uECC_ASM_MULT_UNROLL for Thumb-2 / ARM; for
   Thumb-1 the compact word-row loops (smaller and faster than the generic
   versions) are used without uECC_ASM_MULT_UNROLL, and Karatsuba unrolled versions with it. */
#if uECC_ASM_MULT_UNROLL || (uECC_PLATFORM == uECC_arm_thumb)

#if (uECC_PLATFORM != uECC_arm_thumb)

#if uECC_ARM_USE_UMAAL
    #include "asm_arm_mult_square_umaal.inc"
#else
    #include "asm_arm_mult_square.inc"
#endif

#if uECC_ENABLE_VLI_API
static void arm_vli_mult_loop(uECC_word_t *result,
                              const uECC_word_t *left,
                              const uECC_word_t *right,
                              wordcount_t num_words);
#if uECC_SQUARE_FUNC
static void arm_vli_square_loop(uECC_word_t *result,
                                const uECC_word_t *left,
                                wordcount_t num_words);
#endif
#endif

#define uECC_ARM_NUM_UNROLL_MULT_SIZES \
    (uECC_ARM_NEED_5 + uECC_ARM_NEED_MULT_6 + uECC_ARM_NEED_7 + uECC_ARM_NEED_8)
#define uECC_ARM_NUM_UNROLL_SQUARE_SIZES \
    (uECC_ARM_NEED_5 + uECC_ARM_NEED_SQUARE_6 + uECC_ARM_NEED_7 + uECC_ARM_NEED_8)
#if uECC_ARM_NEED_12
    #define uECC_ARM_MULT_UNROLL_FN   static void arm_vli_mult_unroll
    #define uECC_ARM_SQUARE_UNROLL_FN static void arm_vli_square_unroll
#else
    #define uECC_ARM_MULT_UNROLL_FN   uECC_VLI_API void uECC_vli_mult
    #define uECC_ARM_SQUARE_UNROLL_FN uECC_VLI_API void uECC_vli_square
#endif

#if (uECC_ARM_NUM_UNROLL_MULT_SIZES > 1)
uECC_ARM_MULT_UNROLL_FN(uint32_t *result,
                                const uint32_t *left,
                                const uint32_t *right,
                                wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (!((uECC_ARM_NEED_5 && (num_words == 5)) ||
          (uECC_ARM_NEED_MULT_6 && (num_words == 6)) ||
          (uECC_ARM_NEED_7 && (num_words == 7)) ||
          (uECC_ARM_NEED_8 && (num_words == 8)))) {
        arm_vli_mult_loop(result, left, right, num_words);
        return;
    }
#endif
    {
    register uint32_t *r0 __asm__("r0") = result;
    register const uint32_t *r1 __asm__("r1") = left;
    register const uint32_t *r2 __asm__("r2") = right;
    register uint32_t r3 __asm__("r3") = (uint32_t)num_words;

    __asm__ volatile (
        ".syntax unified \n\t"
        FAST_MULT_ASM_LEVEL3
        "1: \n\t"
        RESUME_SYNTAX
        : "+r" (r0), "+r" (r1), "+r" (r2), "+r" (r3)
        :
        : "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r14", "cc", "memory"
    );
    }
}
#elif (uECC_ARM_NUM_UNROLL_MULT_SIZES == 1)
uECC_ARM_MULT_UNROLL_FN(uint32_t *result,
                                const uint32_t *left,
                                const uint32_t *right,
                                wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (!((uECC_ARM_NEED_5 && (num_words == 5)) ||
          (uECC_ARM_NEED_MULT_6 && (num_words == 6)) ||
          (uECC_ARM_NEED_7 && (num_words == 7)) ||
          (uECC_ARM_NEED_8 && (num_words == 8)))) {
        arm_vli_mult_loop(result, left, right, num_words);
        return;
    }
#endif
    {
    register uint32_t *r0 __asm__("r0") = result;
    register const uint32_t *r1 __asm__("r1") = left;
    register const uint32_t *r2 __asm__("r2") = right;
    (void)num_words;
    __asm__ volatile (
        ".syntax unified \n\t"
#if uECC_ARM_NEED_5
        FAST_MULT_ASM_5
#elif uECC_ARM_NEED_MULT_6
        FAST_MULT_ASM_6
#elif uECC_ARM_NEED_7
        FAST_MULT_ASM_7
#elif uECC_ARM_NEED_8
        FAST_MULT_ASM_8
#endif
        RESUME_SYNTAX
        : "+r" (r0), "+r" (r1), "+r" (r2)
        :
        : "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r14", "cc", "memory"
    );
    }
}
#endif

#if uECC_ARM_NEED_12
#if uECC_ARM_USE_UMAAL
static void arm_vli_mult_12(uint32_t *result,
                            const uint32_t *left,
                            const uint32_t *right) {
    register uint32_t *r0 __asm__("r0") = result;
    register const uint32_t *r1 __asm__("r1") = left;
    register const uint32_t *r2 __asm__("r2") = right;
    __asm__ volatile (
        ".syntax unified \n\t"
        FAST_MULT_ASM_12
        RESUME_SYNTAX
        : "+r" (r0), "+r" (r1), "+r" (r2)
        :
        : "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r14", "cc", "memory"
    );
}
#else
static void vli_mult_192(uECC_word_t *result,
                         const uECC_word_t *left,
                         const uECC_word_t *right) {
    arm_vli_mult_unroll(result, left, right, 6);
}
#define asm_mult_192 1
static void vli_mult_karatsuba_384(uECC_word_t *result, const uECC_word_t *left, const uECC_word_t *right);
#endif
uECC_VLI_API void uECC_vli_mult(uint32_t *result,
                                const uint32_t *left,
                                const uint32_t *right,
                                wordcount_t num_words) {
    (void)num_words;
#if (uECC_ARM_NUM_UNROLL_MULT_SIZES > 0) || uECC_ENABLE_VLI_API
    if (num_words == 12)
#endif
    {
#if uECC_ARM_USE_UMAAL
        arm_vli_mult_12(result, left, right);
#else
        vli_mult_karatsuba_384(result, left, right);
#endif
        return;
    }
#if (uECC_ARM_NUM_UNROLL_MULT_SIZES > 0)
    arm_vli_mult_unroll(result, left, right, num_words);
#elif uECC_ENABLE_VLI_API
    arm_vli_mult_loop(result, left, right, num_words);
#endif
}
#endif /* uECC_ARM_NEED_12 */
#define asm_mult 1

#if uECC_SQUARE_FUNC
#if (uECC_ARM_NUM_UNROLL_SQUARE_SIZES > 1)
uECC_ARM_SQUARE_UNROLL_FN(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (!((uECC_ARM_NEED_5 && (num_words == 5)) ||
          (uECC_ARM_NEED_SQUARE_6 && (num_words == 6)) ||
          (uECC_ARM_NEED_7 && (num_words == 7)) ||
          (uECC_ARM_NEED_8 && (num_words == 8)))) {
        arm_vli_square_loop(result, left, num_words);
        return;
    }
#endif
    {
    register uint32_t *r0 __asm__("r0") = result;
    register const uint32_t *r1 __asm__("r1") = left;
    register uint32_t r2 __asm__("r2") = (uint32_t)num_words;

    __asm__ volatile (
        ".syntax unified \n\t"
        FAST_SQUARE_ASM_LEVEL3
        "1: \n\t"
        RESUME_SYNTAX
        : "+r" (r0), "+r" (r1), "+r" (r2)
        :
        : "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r14", "cc", "memory"
    );
    }
}
#elif (uECC_ARM_NUM_UNROLL_SQUARE_SIZES == 1)
uECC_ARM_SQUARE_UNROLL_FN(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (!((uECC_ARM_NEED_5 && (num_words == 5)) ||
          (uECC_ARM_NEED_SQUARE_6 && (num_words == 6)) ||
          (uECC_ARM_NEED_7 && (num_words == 7)) ||
          (uECC_ARM_NEED_8 && (num_words == 8)))) {
        arm_vli_square_loop(result, left, num_words);
        return;
    }
#endif
    {
    register uint32_t *r0 __asm__("r0") = result;
    register const uint32_t *r1 __asm__("r1") = left;
    (void)num_words;
    __asm__ volatile (
        ".syntax unified \n\t"
#if uECC_ARM_NEED_5
        FAST_SQUARE_ASM_5
#elif uECC_ARM_NEED_SQUARE_6
        FAST_SQUARE_ASM_6
#elif uECC_ARM_NEED_7
        FAST_SQUARE_ASM_7
#elif uECC_ARM_NEED_8
        FAST_SQUARE_ASM_8
#endif
        RESUME_SYNTAX
        : "+r" (r0), "+r" (r1)
        :
        : "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r14", "cc", "memory"
    );
    }
}
#endif

#if uECC_ARM_NEED_12
#if uECC_ARM_USE_UMAAL
static void arm_vli_square_12(uECC_word_t *result, const uECC_word_t *left) {
    register uint32_t *r0 __asm__("r0") = result;
    register const uint32_t *r1 __asm__("r1") = left;
    __asm__ volatile (
        ".syntax unified \n\t"
        FAST_SQUARE_ASM_12
        RESUME_SYNTAX
        : "+r" (r0), "+r" (r1)
        :
        : "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r14", "cc", "memory"
    );
}
#else
static void vli_square_192(uECC_word_t *result, const uECC_word_t *left) {
    arm_vli_square_unroll(result, left, 6);
}
#define asm_square_192 1
static void vli_square_karatsuba_384(uECC_word_t *result, const uECC_word_t *left);
#endif
uECC_VLI_API void uECC_vli_square(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  wordcount_t num_words) {
    (void)num_words;
#if (uECC_ARM_NUM_UNROLL_SQUARE_SIZES > 0) || uECC_ENABLE_VLI_API
    if (num_words == 12)
#endif
    {
#if uECC_ARM_USE_UMAAL
        arm_vli_square_12(result, left);
#else
        vli_square_karatsuba_384(result, left);
#endif
        return;
    }
#if (uECC_ARM_NUM_UNROLL_SQUARE_SIZES > 0)
    arm_vli_square_unroll(result, left, num_words);
#elif uECC_ENABLE_VLI_API
    arm_vli_square_loop(result, left, num_words);
#endif
}
#endif /* uECC_ARM_NEED_12 */
#define asm_square 1
#endif /* uECC_SQUARE_FUNC */
#undef uECC_ARM_MULT_UNROLL_FN
#undef uECC_ARM_SQUARE_UNROLL_FN

#else /* uECC_PLATFORM == uECC_arm_thumb */

#define uECC_THUMB1_DO_MULT_UNROLL uECC_ASM_MULT_UNROLL

#if !uECC_THUMB1_DO_MULT_UNROLL || uECC_ENABLE_VLI_API

/* Computes result = left * right for Thumb-1 (Cortex-M0) with a row loop: for
   each left[i], result[i..] += left[i] * right. muls is only 32x32->32, so each
   word product is built from four 16x16 products; the halves of left[i] stay in
   r8 / r9 for the whole row. Used at levels 1-3 (and as VLI API fallback at L4+). */
#if uECC_THUMB1_DO_MULT_UNROLL
static void thumb1_vli_mult_loop(
#else
uECC_VLI_API void uECC_vli_mult(
#endif
                                uECC_word_t *result,
                                const uECC_word_t *left,
                                const uECC_word_t *right,
                                wordcount_t num_words) {
    uint32_t r4, r5, r6, r7;
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return;
    }
#endif

    __asm__ volatile (
        ".syntax unified \n\t"
        "lsls %[r3], %[r3], #2 \n\t"        /* r3 = num_words * 4 */
        "mov  r12, %[r2] \n\t"              /* r12 = right_base */
        "adds %[r2], %[r2], %[r3] \n\t"     /* r2 = right_end */
        "mov  r10, %[r2] \n\t"              /* r10 = right_end */
        "adds %[r3], %[r1], %[r3] \n\t"
        "mov  r11, %[r3] \n\t"              /* r11 = left_end */

        /* Pre-zero result[0 .. num_words - 1]. Each row stores (not adds) its
           top word, so the upper half needs no clearing. */
        "movs %[r4], #0 \n\t"
        "movs %[r5], %[r0] \n\t"
        "mov  %[r6], r12 \n\t"
        "1: \n\t"
        "stmia %[r5]!, {%[r4]} \n\t"
        "adds %[r6], #4 \n\t"
        "cmp  %[r6], r10 \n\t"
        "bne  1b \n\t"

        /* Outer loop over left[i] */
        "2: \n\t"
        "ldmia %[r1]!, {%[r3]} \n\t"        /* r3 = left[i] */
        "uxth %[r4], %[r3] \n\t"
        "mov  r8, %[r4] \n\t"               /* r8 = a_lo */
        "lsrs %[r4], %[r3], #16 \n\t"
        "mov  r9, %[r4] \n\t"               /* r9 = a_hi */

        "mov  %[r2], r12 \n\t"              /* r2 = right */
        "movs %[r4], #0 \n\t"               /* r4 = carry = 0 */

        /* Inner loop over right[j]: r4:result[i + j] = left[i] * right[j] +
           result[i + j] + r4. muls, movs #imm and mov to/from high registers
           leave C unchanged, so the carries C_1 .. C_4 survive across them. */
        "3: \n\t"
        "ldmia %[r2]!, {%[r5]} \n\t"        /* r5 = right[j] */
        "ldr  %[r3], [%[r0]] \n\t"          /* r3 = result[i + j] */
        "uxth %[r6], %[r5] \n\t"            /* r6 = b_lo */
        "lsrs %[r5], %[r5], #16 \n\t"       /* r5 = b_hi */

        "adds %[r3], %[r3], %[r4] \n\t"     /* r3 = result[i + j] + carry (C = C_1) */
        "mov  %[r4], r9 \n\t"               /* r4 = a_hi (C = C_1) */
        "muls %[r4], %[r5] \n\t"            /* r4 = a_hi * b_hi (C = C_1) */
        "movs %[r7], #0 \n\t"               /* r7 = 0 (C = C_1) */
        "adcs %[r4], %[r7] \n\t"            /* r4 = a_hi * b_hi + C_1 */

        "mov  %[r7], r8 \n\t"               /* r7 = a_lo */
        "muls %[r5], %[r7] \n\t"            /* r5 = b_hi * a_lo */
        "muls %[r7], %[r6] \n\t"            /* r7 = a_lo * b_lo */
        "adds %[r3], %[r3], %[r7] \n\t"     /* r3 += a_lo * b_lo (C = C_2) */

        "mov  %[r7], r9 \n\t"               /* r7 = a_hi (C = C_2) */
        "muls %[r6], %[r7] \n\t"            /* r6 = b_lo * a_hi (C = C_2) */
        "movs %[r7], #0 \n\t"               /* r7 = 0 (C = C_2) */
        "adcs %[r4], %[r7] \n\t"            /* r4 += C_2 */

        "adds %[r5], %[r5], %[r6] \n\t"     /* r5 = mid1 + mid2 (C = C_3) */
        "adcs %[r7], %[r7] \n\t"            /* r7 = C_3 (0 or 1) */
        "lsls %[r7], %[r7], #16 \n\t"       /* r7 = C_3 << 16 */
        "lsrs %[r6], %[r5], #16 \n\t"       /* r6 = mid >> 16 */
        "lsls %[r5], %[r5], #16 \n\t"       /* r5 = mid << 16 */

        "adds %[r3], %[r3], %[r5] \n\t"     /* r3 += mid << 16 (C = C_4) */
        "stmia %[r0]!, {%[r3]} \n\t"        /* store result[i + j] */
        "adcs %[r4], %[r6] \n\t"            /* r4 += (mid >> 16) + C_4 */
        "adds %[r4], %[r4], %[r7] \n\t"     /* r4 += C_3 << 16 */

        "cmp  %[r2], r10 \n\t"
        "bne  3b \n\t"

        "str  %[r4], [%[r0]] \n\t"          /* result[i + num_words] = carry */
        "mov  %[r3], r10 \n\t"
        "mov  %[r4], r12 \n\t"
        "subs %[r3], %[r3], %[r4] \n\t"     /* r3 = num_words * 4 */
        "subs %[r3], #4 \n\t"               /* r3 = (num_words - 1) * 4 */
        "subs %[r0], %[r0], %[r3] \n\t"     /* r0 = &result[i + 1] */

        "cmp  %[r1], r11 \n\t"
        "bne  2b \n\t"
        RESUME_SYNTAX
        : [r0] "+l" (result), [r1] "+l" (left), [r2] "+l" (right), [r3] "+l" (num_words),
          [r4] "=l" (r4), [r5] "=l" (r5), [r6] "=l" (r6), [r7] "=l" (r7)
        :
        : "r8", "r9", "r10", "r11", "r12", "cc", "memory"
    );
}
#if !uECC_THUMB1_DO_MULT_UNROLL
#define asm_mult 1
#endif
#endif /* !uECC_THUMB1_DO_MULT_UNROLL || uECC_ENABLE_VLI_API */

#if uECC_THUMB1_DO_MULT_UNROLL

#include "asm_arm_mult_square.inc"

/* Karatsuba sub-multiplies (3x3 and 4x4 words), called with bl from the
   unrolled multiplies in asm_arm_mult_square.inc (shared to save flash). The
   asm label fixes the symbol name, and "used" keeps them although they are only
   referenced from asm. They are global (hidden) rather than static: with LTO,
   the compiler cannot see the references from the asm, and may place a static
   function in a different partition than its callers, where its local symbol
   is not visible to the linker. */
#if (uECC_ARM_NEED_MULT_6 || uECC_ARM_NEED_7)
__attribute__((naked, noinline, used, visibility("hidden")))
void uECC_vli_mul3_thumb1(void) __asm__("uECC_vli_mul3_thumb1");
__attribute__((naked, noinline, used, visibility("hidden")))
void uECC_vli_mul3_thumb1(void) {
    __asm__ volatile (
        ".syntax unified \n\t"
        FAST_MULT_THUMB1_MUL3_BODY
        RESUME_SYNTAX
    );
}
#endif

#if (uECC_ARM_NEED_7 || uECC_ARM_NEED_8)
__attribute__((naked, noinline, used, visibility("hidden")))
void uECC_vli_mul4_thumb1(void) __asm__("uECC_vli_mul4_thumb1");
__attribute__((naked, noinline, used, visibility("hidden")))
void uECC_vli_mul4_thumb1(void) {
    __asm__ volatile (
        ".syntax unified \n\t"
        FAST_MULT_THUMB1_MUL4_BODY
        RESUME_SYNTAX
    );
}
#endif

#if uECC_ARM_NEED_12
static void vli_mult_192(uECC_word_t *result,
                         const uECC_word_t *left,
                         const uECC_word_t *right) {
    register uint32_t *r0 __asm__("r0") = result;
    register const uint32_t *r1 __asm__("r1") = left;
    register const uint32_t *r2 __asm__("r2") = right;
    __asm__ volatile (
        ".syntax unified \n\t"
        FAST_MULT_THUMB1_ASM_6
        RESUME_SYNTAX
        : "+l" (r0), "+l" (r1), "+l" (r2)
        :
        : "r3", "r8", "r9", "r10", "r12", "r14", "cc", "memory"
    );
}
#define asm_mult_192 1
static void vli_mult_karatsuba_384(uECC_word_t *result, const uECC_word_t *left, const uECC_word_t *right);
#endif

/* Computes result = left * right using the unrolled Thumb-1 code in
   asm_arm_mult_square.inc (uECC_ASM_MULT_UNROLL, default L4+). r14 is clobbered by the bl calls. */
uECC_VLI_API void uECC_vli_mult(uECC_word_t *result,
                                const uECC_word_t *left,
                                const uECC_word_t *right,
                                wordcount_t num_words) {
    (void)num_words;
#if uECC_ARM_NEED_12
    #if !uECC_ONLY_384 || uECC_ENABLE_VLI_API
    if (num_words == 12)
    #endif
    {
        vli_mult_karatsuba_384(result, left, right);
        return;
    }
#endif
#if uECC_ARM_NEED_5
    if (num_words == 5) {
        register uint32_t *r0 __asm__("r0") = result;
        register const uint32_t *r1 __asm__("r1") = left;
        register const uint32_t *r2 __asm__("r2") = right;
        __asm__ volatile (
            ".syntax unified \n\t"
            FAST_MULT_THUMB1_ASM_5
            RESUME_SYNTAX
            : "+l" (r0), "+l" (r1), "+l" (r2)
            :
            : "r3", "r8", "r9", "r10", "r11", "r12", "r14", "cc", "memory"
        );
        return;
    }
#endif
#if uECC_ARM_NEED_6
    if (num_words == 6) {
    #if uECC_ARM_NEED_12
        vli_mult_192(result, left, right);
    #else
        register uint32_t *r0 __asm__("r0") = result;
        register const uint32_t *r1 __asm__("r1") = left;
        register const uint32_t *r2 __asm__("r2") = right;
        __asm__ volatile (
            ".syntax unified \n\t"
            FAST_MULT_THUMB1_ASM_6
            RESUME_SYNTAX
            : "+l" (r0), "+l" (r1), "+l" (r2)
            :
            : "r3", "r8", "r9", "r10", "r12", "r14", "cc", "memory"
        );
    #endif
        return;
    }
#endif
#if uECC_ARM_NEED_7
    if (num_words == 7) {
        register uint32_t *r0 __asm__("r0") = result;
        register const uint32_t *r1 __asm__("r1") = left;
        register const uint32_t *r2 __asm__("r2") = right;
        __asm__ volatile (
            ".syntax unified \n\t"
            FAST_MULT_THUMB1_ASM_7
            RESUME_SYNTAX
            : "+l" (r0), "+l" (r1), "+l" (r2)
            :
            : "r3", "r8", "r9", "r10", "r11", "r12", "r14", "cc", "memory"
        );
        return;
    }
#endif
#if uECC_ARM_NEED_8
    if (num_words == 8) {
        register uint32_t *r0 __asm__("r0") = result;
        register const uint32_t *r1 __asm__("r1") = left;
        register const uint32_t *r2 __asm__("r2") = right;
        __asm__ volatile (
            ".syntax unified \n\t"
            FAST_MULT_THUMB1_ASM_8
            RESUME_SYNTAX
            : "+l" (r0), "+l" (r1), "+l" (r2)
            :
            : "r3", "r8", "r9", "r10", "r11", "r12", "r14", "cc", "memory"
        );
        return;
    }
#endif
#if uECC_ENABLE_VLI_API
    thumb1_vli_mult_loop(result, left, right, num_words);
#endif
}
#define asm_mult 1

#endif /* uECC_THUMB1_DO_MULT_UNROLL */

#if uECC_SQUARE_FUNC
#if !uECC_THUMB1_DO_MULT_UNROLL || uECC_ENABLE_VLI_API
/* Computes result = left^2 for Thumb-1 (levels 2-3, and VLI API fallback at L4+).
   Phase 1 accumulates the cross products left[i] * left[j] (i < j) with the row
   loop of uECC_vli_mult; phase 2 doubles them and adds the squares left[i]^2 in a
   single pass. */
#if uECC_THUMB1_DO_MULT_UNROLL
static void thumb1_vli_square_loop(
#else
uECC_VLI_API void uECC_vli_square(
#endif
                                  uECC_word_t *result,
                                  const uECC_word_t *left,
                                  wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return;
    }
#endif
    {
    /* Operands are pinned to their namesake registers so that the register
       list of "stmia %[r0]!, {%[r2], %[r3]}" below is always in ascending
       order (stmia stores the lowest-numbered register first). */
    register uECC_word_t *r0 __asm__("r0") = result;
    register const uECC_word_t *r1 __asm__("r1") = left;
    register uint32_t r2 __asm__("r2") = (uint32_t)num_words;
    register uint32_t r3 __asm__("r3");
    register uint32_t r4 __asm__("r4");
    register uint32_t r5 __asm__("r5");
    register uint32_t r6 __asm__("r6");
    register uint32_t r7 __asm__("r7");

    __asm__ volatile (
        ".syntax unified \n\t"
        "mov  r10, %[r0] \n\t"              /* r10 = result_base */
        "mov  r11, %[r1] \n\t"              /* r11 = left_base */
        "lsls %[r2], %[r2], #2 \n\t"        /* r2 = num_words * 4 */
        "adds %[r3], %[r1], %[r2] \n\t"
        "mov  r12, %[r3] \n\t"              /* r12 = left_end */

        /* Pre-zero result[0 .. 2*num_words - 1] (phase 2 reads all of it). */
        "movs %[r4], #0 \n\t"
        "movs %[r5], %[r0] \n\t"
        "lsls %[r6], %[r2], #1 \n\t"        /* r6 = num_words * 8 */
        "adds %[r6], %[r0], %[r6] \n\t"     /* r6 = result_end */
        "1: \n\t"
        "stmia %[r5]!, {%[r4]} \n\t"
        "cmp  %[r5], %[r6] \n\t"
        "bne  1b \n\t"

        "adds %[r0], #4 \n\t"               /* r0 = &result[1] (for i = 0, j = 1) */

        /* Outer loop: i = 0 .. num_words - 2 */
        "2: \n\t"
        "ldmia %[r1]!, {%[r3]} \n\t"        /* r3 = left[i], r1 = &left[i + 1] */
        "cmp  %[r1], r12 \n\t"
        "beq  4f \n\t"                      /* if i == num_words - 1, done with upper triangle */

        "uxth %[r4], %[r3] \n\t"
        "mov  r8, %[r4] \n\t"               /* r8 = a_lo */
        "lsrs %[r4], %[r3], #16 \n\t"
        "mov  r9, %[r4] \n\t"               /* r9 = a_hi */

        "movs %[r2], %[r1] \n\t"            /* r2 = &left[i + 1] (j = i + 1) */
        "movs %[r4], #0 \n\t"               /* r4 = carry = 0 */

        /* Inner loop: j = i + 1 .. num_words - 1. Same as in uECC_vli_mult
           (muls / movs #imm / mov high leave C unchanged). */
        "3: \n\t"
        "ldmia %[r2]!, {%[r5]} \n\t"        /* r5 = left[j] */
        "ldr  %[r3], [%[r0]] \n\t"          /* r3 = result[i + j] */
        "uxth %[r6], %[r5] \n\t"            /* r6 = b_lo */
        "lsrs %[r5], %[r5], #16 \n\t"       /* r5 = b_hi */

        "adds %[r3], %[r3], %[r4] \n\t"     /* r3 = result[i + j] + carry (C = C_1) */
        "mov  %[r4], r9 \n\t"               /* r4 = a_hi (C = C_1) */
        "muls %[r4], %[r5] \n\t"            /* r4 = a_hi * b_hi (C = C_1) */
        "movs %[r7], #0 \n\t"               /* r7 = 0 (C = C_1) */
        "adcs %[r4], %[r7] \n\t"            /* r4 = a_hi * b_hi + C_1 */

        "mov  %[r7], r8 \n\t"               /* r7 = a_lo */
        "muls %[r5], %[r7] \n\t"            /* r5 = b_hi * a_lo */
        "muls %[r7], %[r6] \n\t"            /* r7 = a_lo * b_lo */
        "adds %[r3], %[r3], %[r7] \n\t"     /* r3 += a_lo * b_lo (C = C_2) */

        "mov  %[r7], r9 \n\t"               /* r7 = a_hi (C = C_2) */
        "muls %[r6], %[r7] \n\t"            /* r6 = b_lo * a_hi (C = C_2) */
        "movs %[r7], #0 \n\t"               /* r7 = 0 (C = C_2) */
        "adcs %[r4], %[r7] \n\t"            /* r4 += C_2 */

        "adds %[r5], %[r5], %[r6] \n\t"     /* r5 = mid1 + mid2 (C = C_3) */
        "adcs %[r7], %[r7] \n\t"            /* r7 = C_3 */
        "lsls %[r7], %[r7], #16 \n\t"       /* r7 = C_3 << 16 */
        "lsrs %[r6], %[r5], #16 \n\t"       /* r6 = mid >> 16 */
        "lsls %[r5], %[r5], #16 \n\t"       /* r5 = mid << 16 */

        "adds %[r3], %[r3], %[r5] \n\t"     /* r3 += mid << 16 (C = C_4) */
        "stmia %[r0]!, {%[r3]} \n\t"        /* store result[i + j] */
        "adcs %[r4], %[r6] \n\t"            /* r4 += (mid >> 16) + C_4 */
        "adds %[r4], %[r4], %[r7] \n\t"     /* r4 += C_3 << 16 */

        "cmp  %[r2], r12 \n\t"
        "bne  3b \n\t"

        "str  %[r4], [%[r0]] \n\t"          /* result[i + num_words] = carry */
        "subs %[r2], %[r2], %[r1] \n\t"
        "subs %[r0], %[r0], %[r2] \n\t"
        "adds %[r0], #8 \n\t"               /* r0 = &result[2*(i + 1) + 1] */
        "b    2b \n\t"

        /* Phase 2: Double upper triangle and add diagonal squares left[i]^2 */
        "4: \n\t"
        "mov  %[r0], r10 \n\t"              /* r0 = result_base */
        "mov  %[r1], r11 \n\t"              /* r1 = left_base */
        "movs %[r6], #0 \n\t"               /* r6 = carry in {0, 1, 2} */

        "5: \n\t"
        /* d1:d0 = left[i]^2 = a_lo^2 + a_hi^2 << 32 + (a_lo * a_hi) << 17. */
        "ldmia %[r1]!, {%[r3]} \n\t"        /* r3 = left[i] */
        "uxth %[r2], %[r3] \n\t"            /* r2 = a_lo */
        "lsrs %[r3], %[r3], #16 \n\t"       /* r3 = a_hi */
        "movs %[r4], %[r2] \n\t"
        "muls %[r4], %[r3] \n\t"            /* r4 = a_lo * a_hi */
        "muls %[r2], %[r2] \n\t"            /* r2 = a_lo^2 (d0) */
        "muls %[r3], %[r3] \n\t"            /* r3 = a_hi^2 (d1) */
        "lsrs %[r5], %[r4], #15 \n\t"       /* r5 = (a_lo * a_hi) >> 15 */
        "lsls %[r4], %[r4], #17 \n\t"       /* r4 = (a_lo * a_hi) << 17 */
        "adds %[r2], %[r2], %[r4] \n\t"     /* d0 += (a_lo * a_hi) << 17 */
        "adcs %[r3], %[r5] \n\t"            /* d1 += ((a_lo * a_hi) >> 15) + C */

        "adds %[r2], %[r2], %[r6] \n\t"     /* d0 += carry_in */
        "movs %[r6], #0 \n\t"               /* r6 = 0 (C unchanged) */
        "adcs %[r3], %[r6] \n\t"            /* d1 += C */

        /* Add 2 * u1:u0, where u1:u0 = result[2i + 1]:result[2i] (cross products). */
        "ldr  %[r4], [%[r0], #0] \n\t"      /* r4 = u0 */
        "ldr  %[r5], [%[r0], #4] \n\t"      /* r5 = u1 */
        "adds %[r4], %[r4], %[r4] \n\t"     /* 2 * u0 */
        "adcs %[r5], %[r5] \n\t"            /* 2 * u1 + C */
        "adcs %[r6], %[r6] \n\t"            /* r6 = C (0 or 1) */

        "adds %[r2], %[r2], %[r4] \n\t"     /* r2 = d0 + 2 * u0 */
        "adcs %[r3], %[r5] \n\t"            /* r3 = d1 + 2 * u1 + C */
        "movs %[r7], #0 \n\t"
        "adcs %[r6], %[r7] \n\t"            /* r6 += C (carry_out in {0, 1, 2}) */

        "stmia %[r0]!, {%[r2], %[r3]} \n\t" /* store result[2*i] and result[2*i + 1] */
        "cmp  %[r1], r12 \n\t"
        "bne  5b \n\t"
        RESUME_SYNTAX
        : [r0] "+l" (r0), [r1] "+l" (r1), [r2] "+l" (r2),
          [r3] "=l" (r3), [r4] "=l" (r4), [r5] "=l" (r5), [r6] "=l" (r6), [r7] "=l" (r7)
        :
        : "r8", "r9", "r10", "r11", "r12", "cc", "memory"
    );
    }
}
#endif /* !uECC_THUMB1_DO_MULT_UNROLL || uECC_ENABLE_VLI_API */

#if uECC_THUMB1_DO_MULT_UNROLL

#include "asm_arm_thumb1_square.inc"

#if (uECC_ARM_NEED_SQUARE_6 || uECC_ARM_NEED_7)
__attribute__((naked, noinline, used, visibility("hidden")))
void uECC_vli_sqr3_thumb1(void) __asm__("uECC_vli_sqr3_thumb1");
__attribute__((naked, noinline, used, visibility("hidden")))
void uECC_vli_sqr3_thumb1(void) {
    __asm__ volatile (
        ".syntax unified \n\t"
        FAST_SQUARE_THUMB1_SQR3_BODY
        RESUME_SYNTAX
    );
}
#endif

#if (uECC_ARM_NEED_7 || uECC_ARM_NEED_8)
__attribute__((naked, noinline, used, visibility("hidden")))
void uECC_vli_sqr4_thumb1(void) __asm__("uECC_vli_sqr4_thumb1");
__attribute__((naked, noinline, used, visibility("hidden")))
void uECC_vli_sqr4_thumb1(void) {
    __asm__ volatile (
        ".syntax unified \n\t"
        FAST_SQUARE_THUMB1_SQR4_BODY
        RESUME_SYNTAX
    );
}
#endif

#if uECC_ARM_NEED_12
static void vli_square_192(uECC_word_t *result, const uECC_word_t *left) {
    register uint32_t *r0 __asm__("r0") = result;
    register const uint32_t *r1 __asm__("r1") = left;
    __asm__ volatile (
        ".syntax unified \n\t"
        FAST_SQUARE_THUMB1_ASM_6
        RESUME_SYNTAX
        : "+l" (r0), "+l" (r1)
        :
        : "r2", "r3", "r8", "r9", "r10", "r12", "r14", "cc", "memory"
    );
}
#define asm_square_192 1
static void vli_square_karatsuba_384(uECC_word_t *result, const uECC_word_t *left);
#endif

/* Computes result = left^2 using the unrolled Karatsuba E/O Thumb-1 code in
   asm_arm_thumb1_square.inc (uECC_ASM_MULT_UNROLL, default L4+). r14 is clobbered by the bl calls. */
uECC_VLI_API void uECC_vli_square(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  wordcount_t num_words) {
    (void)num_words;
#if uECC_ARM_NEED_12
    #if !uECC_ONLY_384 || uECC_ENABLE_VLI_API
    if (num_words == 12)
    #endif
    {
        vli_square_karatsuba_384(result, left);
        return;
    }
#endif
#if uECC_ARM_NEED_5
    if (num_words == 5) {
        register uint32_t *r0 __asm__("r0") = result;
        register const uint32_t *r1 __asm__("r1") = left;
        __asm__ volatile (
            ".syntax unified \n\t"
            FAST_SQUARE_THUMB1_ASM_5
            RESUME_SYNTAX
            : "+l" (r0), "+l" (r1)
            :
            : "r2", "r3", "r8", "r9", "r10", "r12", "r14", "cc", "memory"
        );
        return;
    }
#endif
#if uECC_ARM_NEED_6
    if (num_words == 6) {
    #if uECC_ARM_NEED_12
        vli_square_192(result, left);
    #else
        register uint32_t *r0 __asm__("r0") = result;
        register const uint32_t *r1 __asm__("r1") = left;
        __asm__ volatile (
            ".syntax unified \n\t"
            FAST_SQUARE_THUMB1_ASM_6
            RESUME_SYNTAX
            : "+l" (r0), "+l" (r1)
            :
            : "r2", "r3", "r8", "r9", "r10", "r12", "r14", "cc", "memory"
        );
    #endif
        return;
    }
#endif
#if uECC_ARM_NEED_7
    if (num_words == 7) {
        register uint32_t *r0 __asm__("r0") = result;
        register const uint32_t *r1 __asm__("r1") = left;
        __asm__ volatile (
            ".syntax unified \n\t"
            FAST_SQUARE_THUMB1_ASM_7
            RESUME_SYNTAX
            : "+l" (r0), "+l" (r1)
            :
            : "r2", "r3", "r8", "r9", "r10", "r11", "r12", "r14", "cc", "memory"
        );
        return;
    }
#endif
#if uECC_ARM_NEED_8
    if (num_words == 8) {
        register uint32_t *r0 __asm__("r0") = result;
        register const uint32_t *r1 __asm__("r1") = left;
        __asm__ volatile (
            ".syntax unified \n\t"
            FAST_SQUARE_THUMB1_ASM_8
            RESUME_SYNTAX
            : "+l" (r0), "+l" (r1)
            :
            : "r2", "r3", "r8", "r9", "r10", "r11", "r12", "r14", "cc", "memory"
        );
        return;
    }
#endif
#if uECC_ENABLE_VLI_API
    thumb1_vli_square_loop(result, left, num_words);
#endif
}
#endif /* uECC_THUMB1_DO_MULT_UNROLL */
#define asm_square 1
#endif /* uECC_SQUARE_FUNC */

#endif /* uECC_PLATFORM != uECC_arm_thumb */

#endif /* uECC_ASM_MULT_UNROLL || Thumb-1 */

/* Constant-time assembly fast reductions (uECC_ASM_MMOD; otherwise the C versions, which
   are smaller and variable-time with uECC_MMOD_COMPACT). */
#if uECC_ASM_MMOD
#include "asm_arm_mmod.inc"
#endif

/* ---- "Small" implementations ---- */

#if !defined(asm_add) || uECC_ENABLE_VLI_API
__attribute__((noinline))
#if defined(asm_add)
static uECC_word_t arm_vli_add_loop(uECC_word_t *result,
#else
uECC_VLI_API uECC_word_t uECC_vli_add(uECC_word_t *result,
#endif
                                      const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return 0;
    }
#endif
#if (uECC_PLATFORM != uECC_arm_thumb)
    {
    /* Carry kept in the flags (faster); Thumb-1 uses the loop below. */
    const uECC_word_t *left_end = left + num_words;
    uint32_t left_word;
    uint32_t right_word;

    __asm__ volatile (
        ".syntax unified \n\t"
        "movs %[left], #0 \n\t"
        "lsrs %[left], %[left], #1 \n\t"          /* Clear carry flag (C = 0). */
        "1: \n\t"
        "ldmia %[lptr]!, {%[left]} \n\t"          /* Load left word. */
        "ldmia %[rptr]!, {%[right]} \n\t"         /* Load right word. */
        "adcs %[left], %[left], %[right] \n\t"    /* Add with carry. */
        "stmia %[dptr]!, {%[left]} \n\t"          /* Store result word. */
        "teq %[lptr], %[lend] \n\t"               /* Compare pointer (preserves C). */
        "bne 1b \n\t"
        "sbcs %[left], %[left], %[left] \n\t"
        "adds %[left], %[left], #1 \n\t"          /* left = carry (0 or 1). */
        RESUME_SYNTAX
        /* All outputs are written before the last read of [lend], so they need
           the '&' (for the pointers, only if GCC knows that left_end has the
           same value, e.g. result == left + num_words). */
        : [dptr] REG_RW (result), [lptr] REG_RW (left), [rptr] REG_RW (right),
          [left] REG_WRITE (left_word), [right] REG_WRITE (right_word)
        : [lend] "r" (left_end)
        : "cc", "memory"
    );
    return left_word;
    }
#else
    {
    uint32_t carry = 0;
    uint32_t left_word;
    uint32_t right_word;

    __asm__ volatile (
        ".syntax unified \n\t"
        "1: \n\t"
        "ldmia %[lptr]!, {%[left]} \n\t"  /* Load left word. */
        "ldmia %[rptr]!, {%[right]} \n\t" /* Load right word. */
        "lsrs %[carry], #1 \n\t"          /* Set up carry flag (carry = 0 after this). */
        "adcs %[left], %[left], %[right] \n\t"   /* Add with carry. */
        "adcs %[carry], %[carry], %[carry] \n\t" /* Store carry bit. */
        "stmia %[dptr]!, {%[left]} \n\t"  /* Store result word. */
        "subs %[ctr], #1 \n\t"            /* Decrement counter. */
        "bne 1b \n\t"                     /* Loop until counter == 0. */
        RESUME_SYNTAX
        : [dptr] REG_RW (result), [lptr] REG_RW (left), [rptr] REG_RW (right),
          [ctr] REG_RW (num_words), [carry] REG_RW (carry),
          [left] REG_WRITE (left_word), [right] REG_WRITE (right_word)
        :
        : "cc", "memory"
    );
    return carry;
    }
#endif
}
#if !defined(asm_add)
#define asm_add 1
#endif
#endif

#if !defined(asm_sub) || uECC_ENABLE_VLI_API
__attribute__((noinline))
#if defined(asm_sub)
static uECC_word_t arm_vli_sub_loop(uECC_word_t *result,
#else
uECC_VLI_API uECC_word_t uECC_vli_sub(uECC_word_t *result,
#endif
                                      const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return 0;
    }
#endif
#if (uECC_PLATFORM != uECC_arm_thumb)
    {
    /* Carry kept in the flags (faster); Thumb-1 uses the loop below. */
    const uECC_word_t *left_end = left + num_words;
    uint32_t left_word;
    uint32_t right_word;

    __asm__ volatile (
        ".syntax unified \n\t"
        "cmp %[lptr], %[lptr] \n\t"               /* Set carry flag (C = 1, no borrow). */
        "1: \n\t"
        "ldmia %[lptr]!, {%[left]} \n\t"          /* Load left word. */
        "ldmia %[rptr]!, {%[right]} \n\t"         /* Load right word. */
        "sbcs %[left], %[left], %[right] \n\t"    /* Subtract with borrow. */
        "stmia %[dptr]!, {%[left]} \n\t"          /* Store result word. */
        "teq %[lptr], %[lend] \n\t"               /* Compare pointer (preserves C). */
        "bne 1b \n\t"
        "sbcs %[left], %[left], %[left] \n\t"
        "rsbs %[left], %[left], #0 \n\t"          /* left = borrow (0 or 1). */
        RESUME_SYNTAX
        /* All outputs are written before the last read of [lend], so they need
           the '&' (for the pointers, only if GCC knows that left_end has the
           same value, e.g. result == left + num_words). */
        : [dptr] REG_RW (result), [lptr] REG_RW (left), [rptr] REG_RW (right),
          [left] REG_WRITE (left_word), [right] REG_WRITE (right_word)
        : [lend] "r" (left_end)
        : "cc", "memory"
    );
    return left_word;
    }
#else
    {
    uint32_t carry = 1; /* carry = 1 initially (means don't borrow) */
    uint32_t left_word;
    uint32_t right_word;

    __asm__ volatile (
        ".syntax unified \n\t"
        "1: \n\t"
        "ldmia %[lptr]!, {%[left]} \n\t"  /* Load left word. */
        "ldmia %[rptr]!, {%[right]} \n\t" /* Load right word. */
        "lsrs %[carry], #1 \n\t"          /* Set up carry flag (carry = 0 after this). */
        "sbcs %[left], %[left], %[right] \n\t"   /* Subtract with borrow. */
        "adcs %[carry], %[carry], %[carry] \n\t" /* Store carry bit. */
        "stmia %[dptr]!, {%[left]} \n\t"  /* Store result word. */
        "subs %[ctr], #1 \n\t"            /* Decrement counter. */
        "bne 1b \n\t"                     /* Loop until counter == 0. */
        RESUME_SYNTAX
        : [dptr] REG_RW (result), [lptr] REG_RW (left), [rptr] REG_RW (right),
          [ctr] REG_RW (num_words), [carry] REG_RW (carry),
          [left] REG_WRITE (left_word), [right] REG_WRITE (right_word)
        :
        : "cc", "memory"
    );
    return !carry;
    }
#endif
}
#if !defined(asm_sub)
#define asm_sub 1
#endif
#endif

#if !defined(asm_mult) || (uECC_ENABLE_VLI_API && (uECC_PLATFORM != uECC_arm_thumb))
#if defined(asm_mult)
static void arm_vli_mult_loop(
#else
uECC_VLI_API void uECC_vli_mult(
#endif
                                uECC_word_t *result,
                                const uECC_word_t *left,
                                const uECC_word_t *right,
                                wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return;
    }
#endif
#if (uECC_PLATFORM != uECC_arm_thumb)
    {
    uint32_t c0 = 0;
    uint32_t c1 = 0;
    uint32_t c2 = 0;
    uint32_t k = 0;
    uint32_t i;
    uint32_t t0, t1, t2;

    __asm__ volatile (
        ".syntax unified \n\t"

        "1: \n\t" /* outer loop (k < num_words) */
        "movs %[i], #0 \n\t" /* i = 0 */
        "b 3f \n\t"

        "2: \n\t" /* outer loop (k >= num_words) */
        "movs %[i], %[k] \n\t"         /* i = k */
        "subs %[i], %[last_word] \n\t" /* i = k - (num_words - 1) (times 4) */

        "3: \n\t" /* inner loop */
        "subs %[t0], %[k], %[i] \n\t" /* t0 = k-i */

        "ldr %[t1], [%[right], %[t0]] \n\t" /* t1 = right[k - i] */
        "ldr %[t0], [%[left], %[i]] \n\t"   /* t0 = left[i] */

        "umull %[t2], %[t1], %[t0], %[t1] \n\t" /* (t2, t1) = left[i] * right[k - i] */

        "adds %[c0], %[c0], %[t2] \n\t" /* add low word to c0 */
        "adcs %[c1], %[c1], %[t1] \n\t" /* add high word to c1, including carry */
        "adcs %[c2], %[c2], #0 \n\t"    /* add carry to c2 */

        "adds %[i], #4 \n\t"          /* i += 4 */
        "cmp %[i], %[last_word] \n\t" /* i > (num_words - 1) (times 4)? */
        "bgt 4f \n\t"                 /*   if so, exit the loop */
        "cmp %[i], %[k] \n\t"         /* i <= k? */
        "ble 3b \n\t"                 /*   if so, continue looping */

        "4: \n\t" /* end inner loop */

        "str %[c0], [%[result], %[k]] \n\t" /* result[k] = c0 */
        "mov %[c0], %[c1] \n\t"       /* c0 = c1 */
        "mov %[c1], %[c2] \n\t"       /* c1 = c2 */
        "movs %[c2], #0 \n\t"         /* c2 = 0 */
        "adds %[k], #4 \n\t"          /* k += 4 */
        "cmp %[k], %[last_word] \n\t" /* k <= (num_words - 1) (times 4) ? */
        "ble 1b \n\t"                 /*   if so, loop back, start with i = 0 */
        "cmp %[k], %[last_word], lsl #1 \n\t" /* k <= (num_words * 2 - 2) (times 4) ? */
        "ble 2b \n\t"                 /*   if so, loop back, start with i = (k + 1) - num_words */
        /* end outer loop */

        "str %[c0], [%[result], %[k]] \n\t" /* result[num_words * 2 - 1] = c0 */
        RESUME_SYNTAX
        : [c0] "+&r" (c0), [c1] "+&r" (c1), [c2] "+&r" (c2),
          [k] "+&r" (k), [i] "=&r" (i), [t0] "=&r" (t0), [t1] "=&r" (t1), [t2] "=&r" (t2)
        : [result] "r" (result), [left] "r" (left), [right] "r" (right),
          [last_word] "r" ((num_words - 1) * 4)
        : "cc", "memory"
    );
    }

#else /* Thumb-1 */
    {
    uint32_t r4, r5, r6, r7;

    __asm__ volatile (
        ".syntax unified \n\t"
        "subs %[r3], #1 \n\t" /* r3 = num_words - 1 */
        "lsls %[r3], #2 \n\t" /* r3 = (num_words - 1) * 4 */
        "mov r8, %[r3] \n\t"  /* r8 = (num_words - 1) * 4 */
        "lsls %[r3], #1 \n\t" /* r3 = (num_words - 1) * 8 */
        "mov r9, %[r3] \n\t"  /* r9 = (num_words - 1) * 8 */
        "movs %[r3], #0 \n\t" /* c0 = 0 */
        "movs %[r4], #0 \n\t" /* c1 = 0 */
        "movs %[r5], #0 \n\t" /* c2 = 0 */
        "movs %[r6], #0 \n\t" /* k = 0 */

        "push {%[r0]} \n\t" /* keep result on the stack */

        "1: \n\t" /* outer loop (k < num_words) */
        "movs %[r7], #0 \n\t" /* r7 = i = 0 */
        "b 3f \n\t"

        "2: \n\t" /* outer loop (k >= num_words) */
        "movs %[r7], %[r6] \n\t" /* r7 = k */
        "mov %[r0], r8 \n\t"     /* r0 = (num_words - 1) * 4 */
        "subs %[r7], %[r0] \n\t" /* r7 = i = k - (num_words - 1) (times 4) */

        "3: \n\t" /* inner loop */
        "mov r10, %[r3] \n\t"
        "mov r11, %[r4] \n\t"
        "mov r12, %[r5] \n\t"
        "mov r14, %[r6] \n\t"
        "subs %[r0], %[r6], %[r7] \n\t"          /* r0 = k - i */

        "ldr %[r4], [%[r2], %[r0]] \n\t" /* r4 = right[k - i] */
        "ldr %[r0], [%[r1], %[r7]] \n\t" /* r0 = left[i] */

        "lsrs %[r3], %[r0], #16 \n\t" /* r3 = a1 */
        "uxth %[r0], %[r0] \n\t"      /* r0 = a0 */

        "lsrs %[r5], %[r4], #16 \n\t" /* r5 = b1 */
        "uxth %[r4], %[r4] \n\t"      /* r4 = b0 */

        "movs %[r6], %[r3] \n\t"        /* r6 = a1 */
        "muls %[r6], %[r5], %[r6] \n\t" /* r6 = a1 * b1 */
        "muls %[r3], %[r4], %[r3] \n\t" /* r3 = b0 * a1 */
        "muls %[r5], %[r0], %[r5] \n\t" /* r5 = a0 * b1 */
        "muls %[r0], %[r4], %[r0] \n\t" /* r0 = a0 * b0 */

        /* Add middle terms */
        "lsls %[r4], %[r3], #16 \n\t"
        "lsrs %[r3], %[r3], #16 \n\t"
        "adds %[r0], %[r4] \n\t"
        "adcs %[r6], %[r3] \n\t"

        "lsls %[r4], %[r5], #16 \n\t"
        "lsrs %[r5], %[r5], #16 \n\t"
        "adds %[r0], %[r4] \n\t"
        "adcs %[r6], %[r5] \n\t"

        "mov %[r3], r10\n\t"
        "mov %[r4], r11\n\t"
        "mov %[r5], r12\n\t"
        "adds %[r3], %[r0] \n\t"         /* add low word to c0 */
        "adcs %[r4], %[r6] \n\t"         /* add high word to c1, including carry */
        "movs %[r0], #0 \n\t"            /* r0 = 0 (does not affect carry bit) */
        "adcs %[r5], %[r0] \n\t"         /* add carry to c2 */

        "mov %[r6], r14\n\t" /* r6 = k */

        "adds %[r7], #4 \n\t"   /* i += 4 */
        "cmp %[r7], r8 \n\t"    /* i > (num_words - 1) (times 4)? */
        "bgt 4f \n\t"           /*   if so, exit the loop */
        "cmp %[r7], %[r6] \n\t" /* i <= k? */
        "ble 3b \n\t"           /*   if so, continue looping */

        "4: \n\t" /* end inner loop */

        "ldr %[r0], [sp, #0] \n\t" /* r0 = result */

        "str %[r3], [%[r0], %[r6]] \n\t" /* result[k] = c0 */
        "mov %[r3], %[r4] \n\t"          /* c0 = c1 */
        "mov %[r4], %[r5] \n\t"          /* c1 = c2 */
        "movs %[r5], #0 \n\t"            /* c2 = 0 */
        "adds %[r6], #4 \n\t"            /* k += 4 */
        "cmp %[r6], r8 \n\t"             /* k <= (num_words - 1) (times 4) ? */
        "ble 1b \n\t"                    /*   if so, loop back, start with i = 0 */
        "cmp %[r6], r9 \n\t"             /* k <= (num_words * 2 - 2) (times 4) ? */
        "ble 2b \n\t"                    /*   if so, loop back, with i = (k + 1) - num_words */
        /* end outer loop */

        "str %[r3], [%[r0], %[r6]] \n\t" /* result[num_words * 2 - 1] = c0 */
        "pop {%[r0]} \n\t"               /* pop result off the stack */

        RESUME_SYNTAX
        : [r0] "+&l" (result), [r3] "+&l" (num_words), [r4] "=&l" (r4),
          [r5] "=&l" (r5), [r6] "=&l" (r6), [r7] "=&l" (r7)
        : [r1] "l" (left), [r2] "l" (right)
        : "r8", "r9", "r10", "r11", "r12", "r14", "cc", "memory"
    );
    }
#endif
}
#if !defined(asm_mult)
#define asm_mult 1
#endif
#endif

#if uECC_SQUARE_FUNC
#if !defined(asm_square) || (uECC_ENABLE_VLI_API && (uECC_PLATFORM != uECC_arm_thumb))
#if defined(asm_square)
static void arm_vli_square_loop(
#else
uECC_VLI_API void uECC_vli_square(
#endif
                                  uECC_word_t *result,
                                  const uECC_word_t *left,
                                  wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return;
    }
#endif
#if (uECC_PLATFORM != uECC_arm_thumb)
    {
    uint32_t c0 = 0;
    uint32_t c1 = 0;
    uint32_t c2 = 0;
    uint32_t k = 0;
    uint32_t i, tt;
    uint32_t t0, t1, t2;

    __asm__ volatile (
        ".syntax unified \n\t"

        "1: \n\t" /* outer loop (k < num_words) */
        "movs %[i], #0 \n\t" /* i = 0 */
        "b 3f \n\t"

        "2: \n\t" /* outer loop (k >= num_words) */
        "movs %[i], %[k] \n\t"         /* i = k */
        "subs %[i], %[last_word] \n\t" /* i = k - (num_words - 1) (times 4) */

        "3: \n\t" /* inner loop */
        "subs %[tt], %[k], %[i] \n\t" /* tt = k-i */

        "ldr %[t1], [%[left], %[tt]] \n\t" /* t1 = left[k - i] */
        "ldr %[t0], [%[left], %[i]] \n\t"  /* t0 = left[i] */

        "umull %[t2], %[t1], %[t0], %[t1] \n\t" /* (t2, t1) = left[i] * left[k - i] */

        "cmp %[i], %[tt] \n\t"      /* (i < k - i) ? */
        "bge 4f \n\t"               /*   if i >= k - i, skip */
        "adds %[c0], %[c0], %[t2] \n\t" /* add low word to c0 */
        "adcs %[c1], %[c1], %[t1] \n\t" /* add high word to c1, including carry */
        "adcs %[c2], %[c2], #0 \n\t"    /* add carry to c2 */

        "4: \n\t"
        "adds %[c0], %[c0], %[t2] \n\t" /* add low word to c0 */
        "adcs %[c1], %[c1], %[t1] \n\t" /* add high word to c1, including carry */
        "adcs %[c2], %[c2], #0 \n\t"    /* add carry to c2 */

        "adds %[i], #4 \n\t"          /* i += 4 */
        "cmp %[i], %[k] \n\t"         /* i >= k? */
        "bge 5f \n\t"                 /*   if so, exit the loop */
        "subs %[tt], %[k], %[i] \n\t" /* tt = k - i */
        "cmp %[i], %[tt] \n\t"        /* i <= k - i? */
        "ble 3b \n\t"                 /*   if so, continue looping */

        "5: \n\t" /* end inner loop */

        "str %[c0], [%[result], %[k]] \n\t" /* result[k] = c0 */
        "mov %[c0], %[c1] \n\t"       /* c0 = c1 */
        "mov %[c1], %[c2] \n\t"       /* c1 = c2 */
        "movs %[c2], #0 \n\t"         /* c2 = 0 */
        "adds %[k], #4 \n\t"          /* k += 4 */
        "cmp %[k], %[last_word] \n\t" /* k <= (num_words - 1) (times 4) ? */
        "ble 1b \n\t"                 /*   if so, loop back, start with i = 0 */
        "cmp %[k], %[last_word], lsl #1 \n\t" /* k <= (num_words * 2 - 2) (times 4) ? */
        "ble 2b \n\t"                 /*   if so, loop back, start with i = (k + 1) - num_words */
        /* end outer loop */

        "str %[c0], [%[result], %[k]] \n\t" /* result[num_words * 2 - 1] = c0 */
        RESUME_SYNTAX
        : [c0] "+&r" (c0), [c1] "+&r" (c1), [c2] "+&r" (c2),
          [k] "+&r" (k), [i] "=&r" (i), [tt] "=&r" (tt), [t0] "=&r" (t0), [t1] "=&r" (t1), [t2] "=&r" (t2)
        : [result] "r" (result), [left] "r" (left), [last_word] "r" ((num_words - 1) * 4)
        : "cc", "memory"
    );
    }

#else
    {
    uint32_t r3, r4, r5, r6, r7;

    __asm__ volatile (
        ".syntax unified \n\t"
        "subs %[r2], #1 \n\t" /* r2 = num_words - 1 */
        "lsls %[r2], #2 \n\t" /* r2 = (num_words - 1) * 4 */
        "mov r8, %[r2] \n\t"  /* r8 = (num_words - 1) * 4 */
        "lsls %[r2], #1 \n\t" /* r2 = (num_words - 1) * 8 */
        "mov r9, %[r2] \n\t"  /* r9 = (num_words - 1) * 8 */
        "movs %[r2], #0 \n\t" /* c0 = 0 */
        "movs %[r3], #0 \n\t" /* c1 = 0 */
        "movs %[r4], #0 \n\t" /* c2 = 0 */
        "movs %[r5], #0 \n\t" /* k = 0 */

        "push {%[r0]} \n\t" /* keep result on the stack */

        "1: \n\t" /* outer loop (k < num_words) */
        "movs %[r6], #0 \n\t" /* r6 = i = 0 */
        "b 3f \n\t"

        "2: \n\t" /* outer loop (k >= num_words) */
        "movs %[r6], %[r5] \n\t" /* r6 = k */
        "mov %[r0], r8 \n\t"     /* r0 = (num_words - 1) * 4 */
        "subs %[r6], %[r0] \n\t" /* r6 = i = k - (num_words - 1) (times 4) */

        "3: \n\t" /* inner loop */
        "mov r10, %[r2] \n\t"
        "mov r11, %[r3] \n\t"
        "mov r12, %[r4] \n\t"
        "mov r14, %[r5] \n\t"
        "subs %[r7], %[r5], %[r6] \n\t"  /* r7 = k - i */

        "ldr %[r3], [%[r1], %[r7]] \n\t" /* r3 = left[k - i] */
        "ldr %[r0], [%[r1], %[r6]] \n\t" /* r0 = left[i] */

        "lsrs %[r2], %[r0], #16 \n\t" /* r2 = a1 */
        "uxth %[r0], %[r0] \n\t"      /* r0 = a0 */

        "lsrs %[r4], %[r3], #16 \n\t" /* r4 = b1 */
        "uxth %[r3], %[r3] \n\t"      /* r3 = b0 */

        "movs %[r5], %[r2] \n\t"        /* r5 = a1 */
        "muls %[r5], %[r4], %[r5] \n\t" /* r5 = a1 * b1 */
        "muls %[r2], %[r3], %[r2] \n\t" /* r2 = b0 * a1 */
        "muls %[r4], %[r0], %[r4] \n\t" /* r4 = a0 * b1 */
        "muls %[r0], %[r3], %[r0] \n\t" /* r0 = a0 * b0 */

        /* Add middle terms */
        "lsls %[r3], %[r2], #16 \n\t"
        "lsrs %[r2], %[r2], #16 \n\t"
        "adds %[r0], %[r3] \n\t"
        "adcs %[r5], %[r2] \n\t"

        "lsls %[r3], %[r4], #16 \n\t"
        "lsrs %[r4], %[r4], #16 \n\t"
        "adds %[r0], %[r3] \n\t"
        "adcs %[r5], %[r4] \n\t"

        /* Add to acc, doubling if necessary */
        "mov %[r2], r10\n\t"
        "mov %[r3], r11\n\t"
        "mov %[r4], r12\n\t"

        "cmp %[r6], %[r7] \n\t"    /* (i < k - i) ? */
        "bge 4f \n\t"            /*   if i >= k - i, skip */
        "movs %[r7], #0 \n\t"    /* r7 = 0 */
        "adds %[r2], %[r0] \n\t" /* add low word to c0 */
        "adcs %[r3], %[r5] \n\t" /* add high word to c1, including carry */
        "adcs %[r4], %[r7] \n\t" /* add carry to c2 */
        "4: \n\t"
        "movs %[r7], #0 \n\t"    /* r7 = 0 */
        "adds %[r2], %[r0] \n\t" /* add low word to c0 */
        "adcs %[r3], %[r5] \n\t" /* add high word to c1, including carry */
        "adcs %[r4], %[r7] \n\t" /* add carry to c2 */

        "mov %[r5], r14\n\t" /* r5 = k */

        "adds %[r6], #4 \n\t"           /* i += 4 */
        "cmp %[r6], %[r5] \n\t"         /* i >= k? */
        "bge 5f \n\t"                   /*   if so, exit the loop */
        "subs %[r7], %[r5], %[r6] \n\t" /* r7 = k - i */
        "cmp %[r6], %[r7] \n\t"         /* i <= k - i? */
        "ble 3b \n\t"                   /*   if so, continue looping */

        "5: \n\t" /* end inner loop */

        "ldr %[r0], [sp, #0] \n\t" /* r0 = result */

        "str %[r2], [%[r0], %[r5]] \n\t" /* result[k] = c0 */
        "mov %[r2], %[r3] \n\t"          /* c0 = c1 */
        "mov %[r3], %[r4] \n\t"          /* c1 = c2 */
        "movs %[r4], #0 \n\t"            /* c2 = 0 */
        "adds %[r5], #4 \n\t"            /* k += 4 */
        "cmp %[r5], r8 \n\t"             /* k <= (num_words - 1) (times 4) ? */
        "ble 1b \n\t"                    /*   if so, loop back, start with i = 0 */
        "cmp %[r5], r9 \n\t"             /* k <= (num_words * 2 - 2) (times 4) ? */
        "ble 2b \n\t"                    /*   if so, loop back, with i = (k + 1) - num_words */
        /* end outer loop */

        "str %[r2], [%[r0], %[r5]] \n\t" /* result[num_words * 2 - 1] = c0 */
        "pop {%[r0]} \n\t"               /* pop result off the stack */

        RESUME_SYNTAX
        : [r0] "+&l" (result), [r2] "+&l" (num_words), [r3] "=&l" (r3),
          [r4] "=&l" (r4), [r5] "=&l" (r5), [r6] "=&l" (r6), [r7] "=&l" (r7)
        : [r1] "l" (left)
        : "r8", "r9", "r10", "r11", "r12", "r14", "cc", "memory"
    );
    }
#endif
}
#if !defined(asm_square)
#define asm_square 1
#endif
#endif
#endif /* uECC_SQUARE_FUNC */

/* Assembly matrix updates for the safegcd inversion (Thumb-2 / ARM). */
#if (uECC_SAFEGCD == 1) && (uECC_PLATFORM != uECC_arm_thumb)
#include "asm_arm_safegcd.inc"
#endif

#if uECC_FIXED_BASE_COMB && (uECC_COMB_SELECT_FAST >= 2) && \
    (uECC_PLATFORM == uECC_arm_thumb2) && defined(__GNUC__)
/* Thumb-2 (Cortex-M3/M4): 4-word chunks of every entry are loaded with ldm and accumulated in
   registers (and/orr, or mul/mla when uECC_ARM_SELC_MLA is set). */
#define asm_ct_select_comb_point 1
#define uECC_COMB_SELECT_CONTIG 1
#define uECC_ARM_SC_LD(off) \
    "ldr %[mk], [%[ms], #" #off "] \n\t" \
    "ldm %[p], {r4, r5, r6, r8} \n\t" \
    "add %[p], %[p], %[st] \n\t"
#if uECC_ARM_SELC_MLA
#define uECC_ARM_SC_MASK(x) ((x) & 1u)
#define uECC_ARM_SC_ACC(a, w, mk) ((a) += (w) * (mk))
#define uECC_ARM_SC_FIRST \
    uECC_ARM_SC_LD(0) \
    "mul %[a0], r4, %[mk] \n\t" \
    "mul %[a1], r5, %[mk] \n\t" \
    "mul %[a2], r6, %[mk] \n\t" \
    "mul %[a3], r8, %[mk] \n\t"
#define uECC_ARM_SC_NEXT(off) \
    uECC_ARM_SC_LD(off) \
    "mla %[a0], r4, %[mk], %[a0] \n\t" \
    "mla %[a1], r5, %[mk], %[a1] \n\t" \
    "mla %[a2], r6, %[mk], %[a2] \n\t" \
    "mla %[a3], r8, %[mk], %[a3] \n\t"
#else
#define uECC_ARM_SC_MASK(x) (x)
#define uECC_ARM_SC_ACC(a, w, mk) ((a) |= (w) & (mk))
#define uECC_ARM_SC_FIRST \
    uECC_ARM_SC_LD(0) \
    "and %[a0], r4, %[mk] \n\t" \
    "and %[a1], r5, %[mk] \n\t" \
    "and %[a2], r6, %[mk] \n\t" \
    "and %[a3], r8, %[mk] \n\t"
#define uECC_ARM_SC_NEXT(off) \
    uECC_ARM_SC_LD(off) \
    "and r4, r4, %[mk] \n\t" \
    "and r5, r5, %[mk] \n\t" \
    "and r6, r6, %[mk] \n\t" \
    "and r8, r8, %[mk] \n\t" \
    "orr %[a0], %[a0], r4 \n\t" \
    "orr %[a1], %[a1], r5 \n\t" \
    "orr %[a2], %[a2], r6 \n\t" \
    "orr %[a3], %[a3], r8 \n\t"
#endif
#if (uECC_COMB_PTS == 16)
#define uECC_ARM_SC_ALL \
    uECC_ARM_SC_FIRST uECC_ARM_SC_NEXT(4) uECC_ARM_SC_NEXT(8) uECC_ARM_SC_NEXT(12) \
    uECC_ARM_SC_NEXT(16) uECC_ARM_SC_NEXT(20) uECC_ARM_SC_NEXT(24) uECC_ARM_SC_NEXT(28) \
    uECC_ARM_SC_NEXT(32) uECC_ARM_SC_NEXT(36) uECC_ARM_SC_NEXT(40) uECC_ARM_SC_NEXT(44) \
    uECC_ARM_SC_NEXT(48) uECC_ARM_SC_NEXT(52) uECC_ARM_SC_NEXT(56) uECC_ARM_SC_NEXT(60)
#else
#define uECC_ARM_SC_ALL \
    uECC_ARM_SC_FIRST uECC_ARM_SC_NEXT(4) uECC_ARM_SC_NEXT(8) uECC_ARM_SC_NEXT(12) \
    uECC_ARM_SC_NEXT(16) uECC_ARM_SC_NEXT(20) uECC_ARM_SC_NEXT(24) uECC_ARM_SC_NEXT(28)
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
    uint32_t stride = (uint32_t)n2 * 4u;
    uECC_word_t *oy = out + nw_u;
    uint8_t m;

    for (m = 0; m < (uint8_t)uECC_COMB_PTS; ++m) {
        masks[m] = uECC_ARM_SC_MASK(ct_eq_mask(m, idx));
    }
    for (j = 0; j + 4u <= n2; j += 4u) {
        const uECC_word_t *p = tbl + j;
        uint32_t a0, a1, a2, a3, mk;
        __asm__ volatile (
            ".syntax unified \n\t"
            uECC_ARM_SC_ALL
            : [a0] "=&r" (a0), [a1] "=&r" (a1), [a2] "=&r" (a2), [a3] "=&r" (a3),
              [mk] "=&r" (mk), [p] "+r" (p)
            : [st] "r" (stride), [ms] "r" (masks)
            : "r4", "r5", "r6", "r8", "memory"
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
            uECC_ARM_SC_ACC(a0, p[0], masks[m]);
            uECC_ARM_SC_ACC(a1, p[1], masks[m]);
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
#undef uECC_ARM_SC_LD
#undef uECC_ARM_SC_MASK
#undef uECC_ARM_SC_ACC
#undef uECC_ARM_SC_FIRST
#undef uECC_ARM_SC_NEXT
#undef uECC_ARM_SC_ALL
#elif uECC_FIXED_BASE_COMB && (uECC_COMB_SELECT_FAST >= 2) && \
    (uECC_PLATFORM == uECC_arm_thumb) && defined(__GNUC__)
/* Thumb-1 (Cortex-M0/M0+): 2-word chunks of every entry (ldm + ands/orrs on low registers). */
#define asm_ct_select_comb_point 1
#define uECC_COMB_SELECT_CONTIG 1
#define uECC_T1_SC_ENT(off) \
    "ldr %[mk], [%[mp], #" #off "] \n\t" \
    "ldm %[p]!, {r4, r5} \n\t" \
    "add %[p], %[st] \n\t" \
    "ands r4, %[mk] \n\t" \
    "ands r5, %[mk] \n\t" \
    "orrs %[a0], r4 \n\t" \
    "orrs %[a1], r5 \n\t"
#if (uECC_COMB_PTS == 16)
#define uECC_T1_SC_ALL \
    uECC_T1_SC_ENT(0) uECC_T1_SC_ENT(4) uECC_T1_SC_ENT(8) uECC_T1_SC_ENT(12) \
    uECC_T1_SC_ENT(16) uECC_T1_SC_ENT(20) uECC_T1_SC_ENT(24) uECC_T1_SC_ENT(28) \
    uECC_T1_SC_ENT(32) uECC_T1_SC_ENT(36) uECC_T1_SC_ENT(40) uECC_T1_SC_ENT(44) \
    uECC_T1_SC_ENT(48) uECC_T1_SC_ENT(52) uECC_T1_SC_ENT(56) uECC_T1_SC_ENT(60)
#else
#define uECC_T1_SC_ALL \
    uECC_T1_SC_ENT(0) uECC_T1_SC_ENT(4) uECC_T1_SC_ENT(8) uECC_T1_SC_ENT(12) \
    uECC_T1_SC_ENT(16) uECC_T1_SC_ENT(20) uECC_T1_SC_ENT(24) uECC_T1_SC_ENT(28)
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
    uint32_t st = (uint32_t)n2 * 4u - 8u;
    uECC_word_t *oy = out + nw_u;
    uint8_t m;

    for (m = 0; m < (uint8_t)uECC_COMB_PTS; ++m) {
        masks[m] = ct_eq_mask(m, idx);
    }
    for (j = 0; j < n2; j += 2u) {
        const uECC_word_t *p = tbl + j;
        uint32_t a0 = 0, a1 = 0, mk;
        __asm__ volatile (
            ".syntax unified \n\t"
            uECC_T1_SC_ALL
            RESUME_SYNTAX
            : [a0] "+l" (a0), [a1] "+l" (a1), [mk] "=&l" (mk), [p] "+l" (p)
            : [st] "r" (st), [mp] "l" (masks)
            : "r4", "r5", "cc", "memory"
        );
        out[j] = a0;
        out[j + 1] = a1;
    }
    uECC_vli_sub(ny, curve->p, oy, nw);
    uECC_BARRIER_G(nmask);
    for (j = 0; j < nw_u; ++j) {
        oy[j] ^= (oy[j] ^ ny[j]) & nmask;
    }
}
#undef uECC_T1_SC_ENT
#undef uECC_T1_SC_ALL
#endif /* ct_select_comb_point */

#if uECC_USE_MONT_REDC
#include "asm_arm_mont.inc"
#endif

#if uECC_ARM_SECP256K1_FUSED && uECC_SUPPORTS_secp256k1 && uECC_IS_ARM32_OR_THUMB2 && uECC_ARM_USE_UMAAL
#include "asm_arm_secp256k1_fused.inc"
#endif

#endif /* _UECC_ASM_ARM_H_ */
