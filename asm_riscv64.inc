/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

#ifndef _UECC_ASM_RISCV64_H_
#define _UECC_ASM_RISCV64_H_

/* Assembly for 64-bit RISC-V with M extension (RV64IM / RV64IMC / RV64IMAC / RV64GC),
   as GCC/Clang extended inline assembly.

   Constant time: loop counts and branches depend only on num_words (never on operand values).
   RISC-V has no carry flag, so carries/borrows are computed branchlessly with SLTU.
   Fixed-register kernels avoid s0/fp, sp, ra, gp, and tp so they work safely under both
   GCC and Clang with or without -fomit-frame-pointer. */

#define uECC_RV64_DO_MULT_UNROLL uECC_ASM_MULT_UNROLL
#define uECC_RV64_MULT_4 (uECC_RV64_DO_MULT_UNROLL && \
    (uECC_SUPPORTS_224 || uECC_SUPPORTS_256 || uECC_ENABLE_VLI_API))
#define uECC_RV64_MULT_3 (uECC_RV64_DO_MULT_UNROLL && \
    (uECC_SUPPORTS_160 || uECC_SUPPORTS_192 || uECC_ENABLE_VLI_API))
#define uECC_RV64_MULT_6 (uECC_RV64_DO_MULT_UNROLL && (uECC_SUPPORTS_384 || uECC_ENABLE_VLI_API))
#define uECC_RV64_SQUARE_4 (uECC_SQUARE_FUNC && uECC_RV64_MULT_4)
#define uECC_RV64_SQUARE_3 (uECC_SQUARE_FUNC && uECC_RV64_MULT_3)
#define uECC_RV64_SQUARE_6 (uECC_SQUARE_FUNC && uECC_RV64_MULT_6)
#define uECC_RV64_HAS_FAST_MULT (uECC_RV64_MULT_4 || uECC_RV64_MULT_3 || uECC_RV64_MULT_6)

#if uECC_RV64_HAS_FAST_MULT
    #define uECC_RV64_MULT_LOOP static void vli_mult_loop
#else
    #define uECC_RV64_MULT_LOOP uECC_VLI_MAYBE_UNUSED uECC_VLI_API void uECC_vli_mult
#endif

/* ============================================================================
   Addition, subtraction, and right shift (constant-time, 2-way unrolled)
   ============================================================================ */

/* Computes result = left + right, returning carry. Can modify in place. */
uECC_NOINLINE
uECC_VLI_MAYBE_UNUSED uECC_VLI_API uECC_word_t uECC_vli_add(uECC_word_t *result,
                                                            const uECC_word_t *left,
                                                            const uECC_word_t *right,
                                                            wordcount_t num_words) {
    uECC_word_t carry = 0, a, b, a1, b1, t, end;
    if (num_words <= 0) {
        return 0;
    }
    __asm__ volatile (
        "andi %[t], %[n], 1 \n\t"
        "srli %[end], %[n], 1 \n\t"
        "beqz %[t], 2f \n\t"
        "ld   %[a], 0(%[l]) \n\t"
        "ld   %[b], 0(%[rt]) \n\t"
        "addi %[l], %[l], 8 \n\t"
        "addi %[rt], %[rt], 8 \n\t"
        "add  %[a], %[a], %[b] \n\t"
        "sltu %[c], %[a], %[b] \n\t"
        "sd   %[a], 0(%[r]) \n\t"
        "addi %[r], %[r], 8 \n\t"
        "2: \n\t"
        "beqz %[end], 9f \n\t"
        "slli %[end], %[end], 4 \n\t"
        "add  %[end], %[end], %[r] \n\t"
        "1: \n\t"
        "ld   %[a], 0(%[l]) \n\t"
        "ld   %[b], 0(%[rt]) \n\t"
        "ld   %[a1], 8(%[l]) \n\t"
        "ld   %[b1], 8(%[rt]) \n\t"
        "add  %[a], %[a], %[c] \n\t"
        "sltu %[c], %[a], %[c] \n\t"
        "add  %[a], %[a], %[b] \n\t"
        "sltu %[t], %[a], %[b] \n\t"
        "or   %[c], %[c], %[t] \n\t"
        "add  %[a1], %[a1], %[c] \n\t"
        "sltu %[c], %[a1], %[c] \n\t"
        "add  %[a1], %[a1], %[b1] \n\t"
        "sltu %[t], %[a1], %[b1] \n\t"
        "or   %[c], %[c], %[t] \n\t"
        "addi %[l], %[l], 16 \n\t"
        "addi %[rt], %[rt], 16 \n\t"
        "sd   %[a], 0(%[r]) \n\t"
        "sd   %[a1], 8(%[r]) \n\t"
        "addi %[r], %[r], 16 \n\t"
        "bne  %[r], %[end], 1b \n\t"
        "9: \n\t"
        : [c] "+&r" (carry), [a] "=&r" (a), [b] "=&r" (b), [a1] "=&r" (a1), [b1] "=&r" (b1),
          [t] "=&r" (t), [end] "=&r" (end), [r] "+&r" (result), [l] "+&r" (left), [rt] "+&r" (right)
        : [n] "r" ((uint64_t)(uint8_t)num_words)
        : "memory"
    );
    return carry;
}
#define asm_add 1

/* Computes result = left - right, returning borrow. Can modify in place. */
uECC_NOINLINE
uECC_VLI_MAYBE_UNUSED uECC_VLI_API uECC_word_t uECC_vli_sub(uECC_word_t *result,
                                                            const uECC_word_t *left,
                                                            const uECC_word_t *right,
                                                            wordcount_t num_words) {
    uECC_word_t borrow = 0, a, b, a1, b1, t, end;
    if (num_words <= 0) {
        return 0;
    }
    __asm__ volatile (
        "andi %[t], %[n], 1 \n\t"
        "srli %[end], %[n], 1 \n\t"
        "beqz %[t], 2f \n\t"
        "ld   %[a], 0(%[l]) \n\t"
        "ld   %[b], 0(%[rt]) \n\t"
        "addi %[l], %[l], 8 \n\t"
        "addi %[rt], %[rt], 8 \n\t"
        "sltu %[c], %[a], %[b] \n\t"
        "sub  %[a], %[a], %[b] \n\t"
        "sd   %[a], 0(%[r]) \n\t"
        "addi %[r], %[r], 8 \n\t"
        "2: \n\t"
        "beqz %[end], 9f \n\t"
        "slli %[end], %[end], 4 \n\t"
        "add  %[end], %[end], %[r] \n\t"
        "1: \n\t"
        "ld   %[a], 0(%[l]) \n\t"
        "ld   %[b], 0(%[rt]) \n\t"
        "ld   %[a1], 8(%[l]) \n\t"
        "ld   %[b1], 8(%[rt]) \n\t"
        "sltu %[t], %[a], %[b] \n\t"
        "sub  %[a], %[a], %[b] \n\t"
        "sltu %[b], %[a], %[c] \n\t"
        "sub  %[a], %[a], %[c] \n\t"
        "or   %[c], %[t], %[b] \n\t"
        "sltu %[t], %[a1], %[b1] \n\t"
        "sub  %[a1], %[a1], %[b1] \n\t"
        "sltu %[b1], %[a1], %[c] \n\t"
        "sub  %[a1], %[a1], %[c] \n\t"
        "or   %[c], %[t], %[b1] \n\t"
        "addi %[l], %[l], 16 \n\t"
        "addi %[rt], %[rt], 16 \n\t"
        "sd   %[a], 0(%[r]) \n\t"
        "sd   %[a1], 8(%[r]) \n\t"
        "addi %[r], %[r], 16 \n\t"
        "bne  %[r], %[end], 1b \n\t"
        "9: \n\t"
        : [c] "+&r" (borrow), [a] "=&r" (a), [b] "=&r" (b), [a1] "=&r" (a1), [b1] "=&r" (b1),
          [t] "=&r" (t), [end] "=&r" (end), [r] "+&r" (result), [l] "+&r" (left), [rt] "+&r" (right)
        : [n] "r" ((uint64_t)(uint8_t)num_words)
        : "memory"
    );
    return borrow;
}
#define asm_sub 1

/* Computes vli = vli >> 1, from the top word down. */
uECC_NOINLINE
uECC_VLI_MAYBE_UNUSED uECC_VLI_API void uECC_vli_rshift1(uECC_word_t *vli, wordcount_t num_words) {
    uECC_word_t carry = 0, a, t, p;
    if (num_words <= 0) {
        return;
    }
    __asm__ volatile (
        "slli %[p], %[n], 3 \n\t"
        "add  %[p], %[p], %[v] \n\t"
        "1: \n\t"
        "addi %[p], %[p], -8 \n\t"
        "ld   %[a], 0(%[p]) \n\t"
        "srli %[t], %[a], 1 \n\t"
        "or   %[t], %[t], %[c] \n\t"
        "slli %[c], %[a], 63 \n\t"
        "sd   %[t], 0(%[p]) \n\t"
        "bne  %[p], %[v], 1b \n\t"
        : [c] "+&r" (carry), [a] "=&r" (a), [t] "=&r" (t), [p] "=&r" (p)
        : [v] "r" (vli), [n] "r" ((uint64_t)(uint8_t)num_words)
        : "memory"
    );
}
#define asm_rshift1 1

/* ============================================================================
   Modular addition and subtraction (constant-time in-place when CT=1)
   ============================================================================ */

#if uECC_CONSTANT_TIME
uECC_NOINLINE
uECC_VLI_MAYBE_UNUSED uECC_VLI_API void uECC_vli_modAdd(uECC_word_t *result,
                                                        const uECC_word_t *left,
                                                        const uECC_word_t *right,
                                                        const uECC_word_t *mod,
                                                        wordcount_t num_words) {
    uECC_word_t c, br, a, m, t, p, q, end;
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
        "slli %[end], %[n], 3 \n\t"
        "add  %[end], %[end], %[r] \n\t"
        "mv   %[p], %[r] \n\t"
        "mv   %[q], %[mod] \n\t"
        "li   %[br], 0 \n\t"
        "1: \n\t"
        "ld   %[a], 0(%[p]) \n\t"
        "ld   %[m], 0(%[q]) \n\t"
        "addi %[p], %[p], 8 \n\t"
        "addi %[q], %[q], 8 \n\t"
        "sltu %[t], %[a], %[m] \n\t"
        "sub  %[a], %[a], %[m] \n\t"
        "sltu %[a], %[a], %[br] \n\t"
        "or   %[br], %[t], %[a] \n\t"
        "bne  %[p], %[end], 1b \n\t"
        "xori %[br], %[br], 1 \n\t"
        "or   %[br], %[br], %[c] \n\t"
        "sub  %[c], zero, %[br] \n\t"
        "mv   %[p], %[r] \n\t"
        "mv   %[q], %[mod] \n\t"
        "li   %[br], 0 \n\t"
        "2: \n\t"
        "ld   %[a], 0(%[p]) \n\t"
        "ld   %[m], 0(%[q]) \n\t"
        "addi %[q], %[q], 8 \n\t"
        "and  %[m], %[m], %[c] \n\t"
        "sltu %[t], %[a], %[m] \n\t"
        "sub  %[a], %[a], %[m] \n\t"
        "sltu %[m], %[a], %[br] \n\t"
        "sub  %[a], %[a], %[br] \n\t"
        "or   %[br], %[t], %[m] \n\t"
        "sd   %[a], 0(%[p]) \n\t"
        "addi %[p], %[p], 8 \n\t"
        "bne  %[p], %[end], 2b \n\t"
        : [c] "+&r" (c), [br] "=&r" (br), [a] "=&r" (a), [m] "=&r" (m), [t] "=&r" (t),
          [p] "=&r" (p), [q] "=&r" (q), [end] "=&r" (end)
        : [r] "r" (result), [mod] "r" (mod), [n] "r" ((uint64_t)(uint8_t)num_words)
        : "memory"
    );
}
#define asm_modAdd 1

uECC_NOINLINE
uECC_VLI_MAYBE_UNUSED uECC_VLI_API void uECC_vli_modSub(uECC_word_t *result,
                                                        const uECC_word_t *left,
                                                        const uECC_word_t *right,
                                                        const uECC_word_t *mod,
                                                        wordcount_t num_words) {
    uECC_word_t mask, c, a, m, t, p, q, end;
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
        "slli %[end], %[n], 3 \n\t"
        "add  %[end], %[end], %[r] \n\t"
        "sub  %[mask], zero, %[mask] \n\t"
        "mv   %[p], %[r] \n\t"
        "mv   %[q], %[mod] \n\t"
        "li   %[c], 0 \n\t"
        "1: \n\t"
        "ld   %[a], 0(%[p]) \n\t"
        "ld   %[m], 0(%[q]) \n\t"
        "addi %[q], %[q], 8 \n\t"
        "and  %[m], %[m], %[mask] \n\t"
        "add  %[a], %[a], %[c] \n\t"
        "sltu %[c], %[a], %[c] \n\t"
        "add  %[a], %[a], %[m] \n\t"
        "sltu %[t], %[a], %[m] \n\t"
        "or   %[c], %[c], %[t] \n\t"
        "sd   %[a], 0(%[p]) \n\t"
        "addi %[p], %[p], 8 \n\t"
        "bne  %[p], %[end], 1b \n\t"
        : [mask] "+&r" (mask), [c] "=&r" (c), [a] "=&r" (a), [m] "=&r" (m), [t] "=&r" (t),
          [p] "=&r" (p), [q] "=&r" (q), [end] "=&r" (end)
        : [r] "r" (result), [mod] "r" (mod), [n] "r" ((uint64_t)(uint8_t)num_words)
        : "memory"
    );
}
#define asm_modSub 1
#endif /* uECC_CONSTANT_TIME */

/* ============================================================================
   Multiplication and squaring (RV64IM mul / mulhu + branchless sltu carries)
   ============================================================================ */

/* Looped operand-scanning 64-bit multiplication for arbitrary num_words >= 1. */
uECC_NOINLINE
uECC_RV64_MULT_LOOP(uECC_word_t *result,
                    const uECC_word_t *left,
                    const uECC_word_t *right,
                    wordcount_t num_words) {
    uECC_word_t a, b, d, p0, p1, c, t, enda, endb;
    const uECC_word_t *pa = left, *pb;
    uECC_word_t *rbase = result, *pr;
    if (num_words <= 0) {
        return;
    }
    __asm__ volatile (
        "slli %[t], %[n], 3 \n\t"
        "add  %[enda], %[pa], %[t] \n\t"
        "add  %[endb], %[rt], %[t] \n\t"
        /* Row 0 */
        "ld   %[a], 0(%[pa]) \n\t"
        "addi %[pa], %[pa], 8 \n\t"
        "mv   %[pb], %[rt] \n\t"
        "mv   %[pr], %[rbase] \n\t"
        "addi %[rbase], %[rbase], 8 \n\t"
        "li   %[c], 0 \n\t"
        "1: \n\t"
        "ld   %[b], 0(%[pb]) \n\t"
        "addi %[pb], %[pb], 8 \n\t"
        "mul  %[p0], %[a], %[b] \n\t"
        "mulhu %[p1], %[a], %[b] \n\t"
        "add  %[p0], %[p0], %[c] \n\t"
        "sltu %[t], %[p0], %[c] \n\t"
        "add  %[c], %[p1], %[t] \n\t"
        "sd   %[p0], 0(%[pr]) \n\t"
        "addi %[pr], %[pr], 8 \n\t"
        "bne  %[pb], %[endb], 1b \n\t"
        "sd   %[c], 0(%[pr]) \n\t"
        /* Rows 1..n-1 */
        "beq  %[pa], %[enda], 9f \n\t"
        "2: \n\t"
        "ld   %[a], 0(%[pa]) \n\t"
        "addi %[pa], %[pa], 8 \n\t"
        "mv   %[pb], %[rt] \n\t"
        "mv   %[pr], %[rbase] \n\t"
        "addi %[rbase], %[rbase], 8 \n\t"
        "li   %[c], 0 \n\t"
        "3: \n\t"
        "ld   %[b], 0(%[pb]) \n\t"
        "ld   %[d], 0(%[pr]) \n\t"
        "addi %[pb], %[pb], 8 \n\t"
        "mul  %[p0], %[a], %[b] \n\t"
        "mulhu %[p1], %[a], %[b] \n\t"
        "add  %[p0], %[p0], %[c] \n\t"
        "sltu %[t], %[p0], %[c] \n\t"
        "add  %[p1], %[p1], %[t] \n\t"
        "add  %[d], %[d], %[p0] \n\t"
        "sltu %[t], %[d], %[p0] \n\t"
        "add  %[c], %[p1], %[t] \n\t"
        "sd   %[d], 0(%[pr]) \n\t"
        "addi %[pr], %[pr], 8 \n\t"
        "bne  %[pb], %[endb], 3b \n\t"
        "sd   %[c], 0(%[pr]) \n\t"
        "bne  %[pa], %[enda], 2b \n\t"
        "9: \n\t"
        : [pa] "+&r" (pa), [rbase] "+&r" (rbase),
          [pb] "=&r" (pb), [pr] "=&r" (pr),
          [a] "=&r" (a), [b] "=&r" (b), [d] "=&r" (d),
          [p0] "=&r" (p0), [p1] "=&r" (p1), [c] "=&r" (c),
          [t] "=&r" (t), [enda] "=&r" (enda), [endb] "=&r" (endb)
        : [rt] "r" (right), [n] "r" ((uint64_t)(uint8_t)num_words)
        : "memory"
    );
}

#if uECC_RV64_HAS_FAST_MULT
#define uECC_RV64_MUL0(dst, mreg, bj) \
    "mul   t2, " mreg ", " bj " \n\t" \
    "mulhu t3, " mreg ", " bj " \n\t" \
    "add   " dst ", t2, t1 \n\t" \
    "sltu  t4, " dst ", t1 \n\t" \
    "add   t1, t3, t4 \n\t"

#define uECC_RV64_MAC0(dst, mreg, bj, acc) \
    "mul   t2, " mreg ", " bj " \n\t" \
    "mulhu t1, " mreg ", " bj " \n\t" \
    "add   " dst ", t2, " acc " \n\t" \
    "sltu  t4, " dst ", " acc " \n\t" \
    "add   t1, t1, t4 \n\t"

#define uECC_RV64_MAC(dst, cout, mreg, bj, src_acc) \
    "mul   t2, " mreg ", " bj " \n\t" \
    "mulhu t3, " mreg ", " bj " \n\t" \
    "add   t2, t2, t1 \n\t" \
    "sltu  t4, t2, t1 \n\t" \
    "add   t3, t3, t4 \n\t" \
    "add   " dst ", " src_acc ", t2 \n\t" \
    "sltu  t4, " dst ", t2 \n\t" \
    "add   " cout ", t3, t4 \n\t"

/* Register-resident 4x4 (256-bit) multiply into registers (s5=p0, s6=p1, s7=p2, s8=p3,
   a3=p4, a4=p5, a5=p6, a6=p7), given a1 = left, a2 = right (clobbers a3..a6, t0..t4, s1..s8). */
#define uECC_RV64_MUL4_TO_REGS \
    "ld    s1, 0(a2) \n\t" \
    "ld    s2, 8(a2) \n\t" \
    "ld    s3, 16(a2) \n\t" \
    "ld    s4, 24(a2) \n\t" \
    /* Row 0: a[0] * b[0..3] -> (s5=p0, a3..a6) */ \
    "ld    t0, 0(a1) \n\t" \
    "mul   s5, t0, s1 \n\t" \
    "mulhu t1, t0, s1 \n\t" \
    uECC_RV64_MUL0("a3", "t0", "s2") \
    uECC_RV64_MUL0("a4", "t0", "s3") \
    uECC_RV64_MUL0("a5", "t0", "s4") \
    "mv    a6, t1 \n\t" \
    /* Row 1: += a[1] * b[0..3] -> (s6=p1, a3..a6) */ \
    "ld    t0, 8(a1) \n\t" \
    uECC_RV64_MAC0("s6", "t0", "s1", "a3") \
    uECC_RV64_MAC("a3", "t1", "t0", "s2", "a4") \
    uECC_RV64_MAC("a4", "t1", "t0", "s3", "a5") \
    uECC_RV64_MAC("a5", "a6", "t0", "s4", "a6") \
    /* Row 2: += a[2] * b[0..3] -> (s7=p2, a3..a6) */ \
    "ld    t0, 16(a1) \n\t" \
    uECC_RV64_MAC0("s7", "t0", "s1", "a3") \
    uECC_RV64_MAC("a3", "t1", "t0", "s2", "a4") \
    uECC_RV64_MAC("a4", "t1", "t0", "s3", "a5") \
    uECC_RV64_MAC("a5", "a6", "t0", "s4", "a6") \
    /* Row 3: += a[3] * b[0..3] -> (s8=p3, a3=p4, a4=p5, a5=p6, a6=p7) */ \
    "ld    t0, 24(a1) \n\t" \
    uECC_RV64_MAC0("s8", "t0", "s1", "a3") \
    uECC_RV64_MAC("a3", "t1", "t0", "s2", "a4") \
    uECC_RV64_MAC("a4", "t1", "t0", "s3", "a5") \
    uECC_RV64_MAC("a5", "a6", "t0", "s4", "a6")

/* Register-resident 4-word (256-bit) squaring into registers (s5=p0, s6=p1, s7=p2, s8=p3,
   a3=p4, a4=p5, a5=p6, a6=p7), given a1 = left (10 multiplies total, zero memory temps). */
#define uECC_RV64_SQR4_TO_REGS \
    "ld    s1, 0(a1) \n\t" \
    "ld    s2, 8(a1) \n\t" \
    "ld    s3, 16(a1) \n\t" \
    "ld    s4, 24(a1) \n\t" \
    /* Upper triangle cross products into (a2=c1, a3=c2, a4=c3, a5=c4, a6=c5, a7=c6) */ \
    "mul   a2, s1, s2 \n\t" \
    "mulhu t1, s1, s2 \n\t" \
    uECC_RV64_MUL0("a3", "s1", "s3") \
    uECC_RV64_MUL0("a4", "s1", "s4") \
    "mv    a5, t1 \n\t" \
    uECC_RV64_MAC0("t2", "s2", "s3", "a4") \
    "mv    a4, t2 \n\t" \
    uECC_RV64_MAC("a5", "a6", "s2", "s4", "a5") \
    uECC_RV64_MAC0("t2", "s3", "s4", "a6") \
    "mv    a6, t2 \n\t" \
    "mv    a7, t1 \n\t" \
    /* Double (a2..a7) -> (t5=top_bit, a7..a2) shifted left 1 */ \
    "srli  t5, a7, 63 \n\t" \
    "slli  a7, a7, 1 \n\t" \
    "srli  t4, a6, 63 \n\t" \
    "or    a7, a7, t4 \n\t" \
    "slli  a6, a6, 1 \n\t" \
    "srli  t4, a5, 63 \n\t" \
    "or    a6, a6, t4 \n\t" \
    "slli  a5, a5, 1 \n\t" \
    "srli  t4, a4, 63 \n\t" \
    "or    a5, a5, t4 \n\t" \
    "slli  a4, a4, 1 \n\t" \
    "srli  t4, a3, 63 \n\t" \
    "or    a4, a4, t4 \n\t" \
    "slli  a3, a3, 1 \n\t" \
    "srli  t4, a2, 63 \n\t" \
    "or    a3, a3, t4 \n\t" \
    "slli  a2, a2, 1 \n\t" \
    /* Add diagonal squares s1^2, s2^2, s3^2, s4^2 -> (s5=p0, s6=p1, s7=p2, s8=p3, a3=p4, a4=p5, a5=p6, a6=p7) */ \
    "mul   s5, s1, s1 \n\t" \
    "mulhu t1, s1, s1 \n\t" \
    "add   s6, a2, t1 \n\t" \
    "sltu  t0, s6, t1 \n\t" \
    "mul   t2, s2, s2 \n\t" \
    "mulhu t3, s2, s2 \n\t" \
    "add   s7, a3, t0 \n\t" \
    "sltu  t0, s7, t0 \n\t" \
    "add   s7, s7, t2 \n\t" \
    "sltu  t4, s7, t2 \n\t" \
    "or    t0, t0, t4 \n\t" \
    "add   s8, a4, t0 \n\t" \
    "sltu  t0, s8, t0 \n\t" \
    "add   s8, s8, t3 \n\t" \
    "sltu  t4, s8, t3 \n\t" \
    "or    t0, t0, t4 \n\t" \
    "mul   t2, s3, s3 \n\t" \
    "mulhu t3, s3, s3 \n\t" \
    "add   a3, a5, t0 \n\t" \
    "sltu  t0, a3, t0 \n\t" \
    "add   a3, a3, t2 \n\t" \
    "sltu  t4, a3, t2 \n\t" \
    "or    t0, t0, t4 \n\t" \
    "add   a4, a6, t0 \n\t" \
    "sltu  t0, a4, t0 \n\t" \
    "add   a4, a4, t3 \n\t" \
    "sltu  t4, a4, t3 \n\t" \
    "or    t0, t0, t4 \n\t" \
    "mul   t2, s4, s4 \n\t" \
    "mulhu t3, s4, s4 \n\t" \
    "add   a5, a7, t0 \n\t" \
    "sltu  t0, a5, t0 \n\t" \
    "add   a5, a5, t2 \n\t" \
    "sltu  t4, a5, t2 \n\t" \
    "or    t0, t0, t4 \n\t" \
    "add   a6, t5, t0 \n\t" \
    "add   a6, a6, t3 \n\t"

#if uECC_RV64_MULT_4
/* Fully register-resident 4x4 (256-bit) multiplication (only 4 callee-saved regs s1..s4). */
uECC_NOINLINE
static void vli_mult_4(uECC_word_t *result,
                       const uECC_word_t *left,
                       const uECC_word_t *right) {
    register uECC_word_t *a0 __asm__("a0") = result;
    register const uECC_word_t *a1 __asm__("a1") = left;
    register const uECC_word_t *a2 __asm__("a2") = right;
    __asm__ volatile (
        "ld    s1, 0(a2) \n\t"
        "ld    s2, 8(a2) \n\t"
        "ld    s3, 16(a2) \n\t"
        "ld    s4, 24(a2) \n\t"
        /* Row 0 */
        "ld    t0, 0(a1) \n\t"
        "mul   t2, t0, s1 \n\t"
        "mulhu t1, t0, s1 \n\t"
        "sd    t2, 0(a0) \n\t"
        uECC_RV64_MUL0("a3", "t0", "s2")
        uECC_RV64_MUL0("a4", "t0", "s3")
        uECC_RV64_MUL0("a5", "t0", "s4")
        "mv    a6, t1 \n\t"
        /* Row 1 */
        "ld    t0, 8(a1) \n\t"
        uECC_RV64_MAC0("t2", "t0", "s1", "a3")
        "sd    t2, 8(a0) \n\t"
        uECC_RV64_MAC("a3", "t1", "t0", "s2", "a4")
        uECC_RV64_MAC("a4", "t1", "t0", "s3", "a5")
        uECC_RV64_MAC("a5", "a6", "t0", "s4", "a6")
        /* Row 2 */
        "ld    t0, 16(a1) \n\t"
        uECC_RV64_MAC0("t2", "t0", "s1", "a3")
        "sd    t2, 16(a0) \n\t"
        uECC_RV64_MAC("a3", "t1", "t0", "s2", "a4")
        uECC_RV64_MAC("a4", "t1", "t0", "s3", "a5")
        uECC_RV64_MAC("a5", "a6", "t0", "s4", "a6")
        /* Row 3 */
        "ld    t0, 24(a1) \n\t"
        uECC_RV64_MAC0("t2", "t0", "s1", "a3")
        "sd    t2, 24(a0) \n\t"
        uECC_RV64_MAC("a3", "t1", "t0", "s2", "a4")
        uECC_RV64_MAC("a4", "t1", "t0", "s3", "a5")
        uECC_RV64_MAC("a5", "a6", "t0", "s4", "a6")
        "sd    a3, 32(a0) \n\t"
        "sd    a4, 40(a0) \n\t"
        "sd    a5, 48(a0) \n\t"
        "sd    a6, 56(a0) \n\t"
        : "+r" (a0), "+r" (a1), "+r" (a2)
        :
        : "a3", "a4", "a5", "a6",
          "t0", "t1", "t2", "t3", "t4",
          "s1", "s2", "s3", "s4",
          "memory"
    );
}
#endif /* uECC_RV64_MULT_4 */

#if uECC_RV64_MULT_3
/* Fully register-resident 3x3 (192-bit) multiplication (only 3 callee-saved regs s1..s3). */
uECC_NOINLINE
static void vli_mult_3(uECC_word_t *result,
                       const uECC_word_t *left,
                       const uECC_word_t *right) {
    register uECC_word_t *a0 __asm__("a0") = result;
    register const uECC_word_t *a1 __asm__("a1") = left;
    register const uECC_word_t *a2 __asm__("a2") = right;
    __asm__ volatile (
        "ld    s1, 0(a2) \n\t"
        "ld    s2, 8(a2) \n\t"
        "ld    s3, 16(a2) \n\t"
        /* Row 0 */
        "ld    t0, 0(a1) \n\t"
        "mul   t2, t0, s1 \n\t"
        "mulhu t1, t0, s1 \n\t"
        "sd    t2, 0(a0) \n\t"
        uECC_RV64_MUL0("a3", "t0", "s2")
        uECC_RV64_MUL0("a4", "t0", "s3")
        "mv    a5, t1 \n\t"
        /* Row 1 */
        "ld    t0, 8(a1) \n\t"
        uECC_RV64_MAC0("t2", "t0", "s1", "a3")
        "sd    t2, 8(a0) \n\t"
        uECC_RV64_MAC("a3", "t1", "t0", "s2", "a4")
        uECC_RV64_MAC("a4", "a5", "t0", "s3", "a5")
        /* Row 2 */
        "ld    t0, 16(a1) \n\t"
        uECC_RV64_MAC0("t2", "t0", "s1", "a3")
        "sd    t2, 16(a0) \n\t"
        uECC_RV64_MAC("a3", "t1", "t0", "s2", "a4")
        uECC_RV64_MAC("a4", "a5", "t0", "s3", "a5")
        "sd    a3, 24(a0) \n\t"
        "sd    a4, 32(a0) \n\t"
        "sd    a5, 40(a0) \n\t"
        : "+r" (a0), "+r" (a1), "+r" (a2)
        :
        : "a3", "a4", "a5",
          "t0", "t1", "t2", "t3", "t4",
          "s1", "s2", "s3",
          "memory"
    );
}
#endif /* uECC_RV64_MULT_3 */

#if uECC_RV64_MULT_6
/* Register-resident semi-unrolled 6x6 (384-bit) multiplication:
   keeps right[0..5] in s1..s6 and rolling accumulator in a3..a7, s7. */
uECC_NOINLINE
static void vli_mult_6(uECC_word_t *result,
                       const uECC_word_t *left,
                       const uECC_word_t *right) {
    register uECC_word_t *a0 __asm__("a0") = result;
    register const uECC_word_t *a1 __asm__("a1") = left;
    register const uECC_word_t *a2 __asm__("a2") = right;
    __asm__ volatile (
        "ld    s1, 0(a2) \n\t"
        "ld    s2, 8(a2) \n\t"
        "ld    s3, 16(a2) \n\t"
        "ld    s4, 24(a2) \n\t"
        "ld    s5, 32(a2) \n\t"
        "ld    s6, 40(a2) \n\t"
        "addi  a2, a1, 48 \n\t"
        /* Row 0 */
        "ld    t0, 0(a1) \n\t"
        "addi  a1, a1, 8 \n\t"
        "mul   t2, t0, s1 \n\t"
        "mulhu t1, t0, s1 \n\t"
        "sd    t2, 0(a0) \n\t"
        "addi  a0, a0, 8 \n\t"
        uECC_RV64_MUL0("a3", "t0", "s2")
        uECC_RV64_MUL0("a4", "t0", "s3")
        uECC_RV64_MUL0("a5", "t0", "s4")
        uECC_RV64_MUL0("a6", "t0", "s5")
        uECC_RV64_MUL0("a7", "t0", "s6")
        "mv    s7, t1 \n\t"
        /* Rows 1..5 */
        "1: \n\t"
        "ld    t0, 0(a1) \n\t"
        "addi  a1, a1, 8 \n\t"
        uECC_RV64_MAC0("t2", "t0", "s1", "a3")
        "sd    t2, 0(a0) \n\t"
        "addi  a0, a0, 8 \n\t"
        uECC_RV64_MAC("a3", "t1", "t0", "s2", "a4")
        uECC_RV64_MAC("a4", "t1", "t0", "s3", "a5")
        uECC_RV64_MAC("a5", "t1", "t0", "s4", "a6")
        uECC_RV64_MAC("a6", "t1", "t0", "s5", "a7")
        uECC_RV64_MAC("a7", "s7", "t0", "s6", "s7")
        "bne   a1, a2, 1b \n\t"
        /* Store high 6 words */
        "sd    a3, 0(a0) \n\t"
        "sd    a4, 8(a0) \n\t"
        "sd    a5, 16(a0) \n\t"
        "sd    a6, 24(a0) \n\t"
        "sd    a7, 32(a0) \n\t"
        "sd    s7, 40(a0) \n\t"
        : "+r" (a0), "+r" (a1), "+r" (a2)
        :
        : "a3", "a4", "a5", "a6", "a7",
          "t0", "t1", "t2", "t3", "t4",
          "s1", "s2", "s3", "s4", "s5", "s6", "s7",
          "memory"
    );
}
#endif /* uECC_RV64_MULT_6 */

uECC_VLI_MAYBE_UNUSED uECC_VLI_API void uECC_vli_mult(uECC_word_t *result,
                                                      const uECC_word_t *left,
                                                      const uECC_word_t *right,
                                                      wordcount_t num_words) {
#if uECC_RV64_MULT_4
    if (num_words == 4) { vli_mult_4(result, left, right); return; }
#endif
#if uECC_RV64_MULT_6
    if (num_words == 6) { vli_mult_6(result, left, right); return; }
#endif
#if uECC_RV64_MULT_3
    if (num_words == 3) { vli_mult_3(result, left, right); return; }
#endif
    vli_mult_loop(result, left, right, num_words);
}
#endif /* uECC_RV64_HAS_FAST_MULT */
#define asm_mult 1

#if uECC_SQUARE_FUNC
#if uECC_RV64_SQUARE_4
/* Fully register-resident 4-word (256-bit) squaring (10 multiplies, zero memory temps). */
uECC_NOINLINE
static void vli_square_4(uECC_word_t *result, const uECC_word_t *left) {
    register uECC_word_t *a0 __asm__("a0") = result;
    register const uECC_word_t *a1 __asm__("a1") = left;
    __asm__ volatile (
        uECC_RV64_SQR4_TO_REGS
        "sd    s5, 0(a0) \n\t"
        "sd    s6, 8(a0) \n\t"
        "sd    s7, 16(a0) \n\t"
        "sd    s8, 24(a0) \n\t"
        "sd    a3, 32(a0) \n\t"
        "sd    a4, 40(a0) \n\t"
        "sd    a5, 48(a0) \n\t"
        "sd    a6, 56(a0) \n\t"
        : "+r" (a0), "+r" (a1)
        :
        : "a2", "a3", "a4", "a5", "a6", "a7",
          "t0", "t1", "t2", "t3", "t4", "t5",
          "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8",
          "memory"
    );
}
#endif /* uECC_RV64_SQUARE_4 */

#if uECC_RV64_SQUARE_3
/* Fully register-resident 3-word (192-bit) squaring (6 multiplies, zero memory temps). */
uECC_NOINLINE
static void vli_square_3(uECC_word_t *result, const uECC_word_t *left) {
    register uECC_word_t *a0 __asm__("a0") = result;
    register const uECC_word_t *a1 __asm__("a1") = left;
    __asm__ volatile (
        "ld    s1, 0(a1) \n\t"
        "ld    s2, 8(a1) \n\t"
        "ld    s3, 16(a1) \n\t"
        /* Cross products: a0*a1, a0*a2, a1*a2 -> (a2=c1, a3=c2, a4=c3, a5=c4) */
        "mul   a2, s1, s2 \n\t"
        "mulhu t1, s1, s2 \n\t"
        uECC_RV64_MUL0("a3", "s1", "s3")
        "mv    a4, t1 \n\t"
        uECC_RV64_MAC0("t2", "s2", "s3", "a4")
        "mv    a4, t2 \n\t"
        "mv    a5, t1 \n\t"
        /* Double (a2..a5) -> (t5=top_bit, a5..a2) */
        "srli  t5, a5, 63 \n\t"
        "slli  a5, a5, 1 \n\t"
        "srli  t4, a4, 63 \n\t"
        "or    a5, a5, t4 \n\t"
        "slli  a4, a4, 1 \n\t"
        "srli  t4, a3, 63 \n\t"
        "or    a4, a4, t4 \n\t"
        "slli  a3, a3, 1 \n\t"
        "srli  t4, a2, 63 \n\t"
        "or    a3, a3, t4 \n\t"
        "slli  a2, a2, 1 \n\t"
        /* Add diagonals s1^2, s2^2, s3^2 and store */
        "mul   t2, s1, s1 \n\t"
        "mulhu t1, s1, s1 \n\t"
        "sd    t2, 0(a0) \n\t"
        "add   a2, a2, t1 \n\t"
        "sltu  t0, a2, t1 \n\t"
        "sd    a2, 8(a0) \n\t"
        "mul   t2, s2, s2 \n\t"
        "mulhu t3, s2, s2 \n\t"
        "add   a3, a3, t0 \n\t"
        "sltu  t0, a3, t0 \n\t"
        "add   a3, a3, t2 \n\t"
        "sltu  t4, a3, t2 \n\t"
        "or    t0, t0, t4 \n\t"
        "sd    a3, 16(a0) \n\t"
        "add   a4, a4, t0 \n\t"
        "sltu  t0, a4, t0 \n\t"
        "add   a4, a4, t3 \n\t"
        "sltu  t4, a4, t3 \n\t"
        "or    t0, t0, t4 \n\t"
        "sd    a4, 24(a0) \n\t"
        "mul   t2, s3, s3 \n\t"
        "mulhu t3, s3, s3 \n\t"
        "add   a5, a5, t0 \n\t"
        "sltu  t0, a5, t0 \n\t"
        "add   a5, a5, t2 \n\t"
        "sltu  t4, a5, t2 \n\t"
        "or    t0, t0, t4 \n\t"
        "sd    a5, 32(a0) \n\t"
        "add   t5, t5, t0 \n\t"
        "add   t5, t5, t3 \n\t"
        "sd    t5, 40(a0) \n\t"
        : "+r" (a0), "+r" (a1)
        :
        : "a2", "a3", "a4", "a5",
          "t0", "t1", "t2", "t3", "t4", "t5",
          "s1", "s2", "s3",
          "memory"
    );
}
#endif /* uECC_RV64_SQUARE_3 */

#if uECC_RV64_SQUARE_6
/* Register-resident 6-word (384-bit) squaring: 15 cross products + 6 diagonal squares. */
uECC_NOINLINE
static void vli_square_6(uECC_word_t *result, const uECC_word_t *left) {
    register uECC_word_t *a0 __asm__("a0") = result;
    register const uECC_word_t *a1 __asm__("a1") = left;
    __asm__ volatile (
        "ld    s1, 0(a1) \n\t"
        "ld    s2, 8(a1) \n\t"
        "ld    s3, 16(a1) \n\t"
        "ld    s4, 24(a1) \n\t"
        "ld    s5, 32(a1) \n\t"
        "ld    s6, 40(a1) \n\t"
        /* Row 0 */
        "mul   t2, s1, s2 \n\t"
        "mulhu t1, s1, s2 \n\t"
        "sd    t2, 8(a0) \n\t"
        uECC_RV64_MUL0("a2", "s1", "s3")
        "sd    a2, 16(a0) \n\t"
        uECC_RV64_MUL0("a3", "s1", "s4")
        uECC_RV64_MUL0("a4", "s1", "s5")
        uECC_RV64_MUL0("a5", "s1", "s6")
        "mv    s7, t1 \n\t"
        /* Row 1 */
        uECC_RV64_MAC0("t2", "s2", "s3", "a3")
        "sd    t2, 24(a0) \n\t"
        uECC_RV64_MAC("a4", "t1", "s2", "s4", "a4")
        "sd    a4, 32(a0) \n\t"
        uECC_RV64_MAC("a5", "t1", "s2", "s5", "a5")
        uECC_RV64_MAC("s7", "s8", "s2", "s6", "s7")
        /* Row 2 */
        uECC_RV64_MAC0("t2", "s3", "s4", "a5")
        "sd    t2, 40(a0) \n\t"
        uECC_RV64_MAC("s7", "t1", "s3", "s5", "s7")
        "sd    s7, 48(a0) \n\t"
        uECC_RV64_MAC("s8", "a2", "s3", "s6", "s8")
        /* Row 3 */
        uECC_RV64_MAC0("t2", "s4", "s5", "s8")
        "sd    t2, 56(a0) \n\t"
        uECC_RV64_MAC("a2", "a3", "s4", "s6", "a2")
        "sd    a2, 64(a0) \n\t"
        /* Row 4 */
        uECC_RV64_MAC0("t2", "s5", "s6", "a3")
        "sd    t2, 72(a0) \n\t"
        "sd    t1, 80(a0) \n\t"
        /* Final pass: double res[1..10] and add diagonal a[0..5]^2 */
        "sd    zero, 0(a0) \n\t"
        "sd    zero, 88(a0) \n\t"
        "addi  a5, a1, 48 \n\t"
        "li    a6, 0 \n\t"
        "li    a7, 0 \n\t"
        "1: \n\t"
        "ld    t0, 0(a1) \n\t"
        "addi  a1, a1, 8 \n\t"
        "ld    t2, 0(a0) \n\t"
        "ld    t3, 8(a0) \n\t"
        "slli  a2, t2, 1 \n\t"
        "or    a2, a2, a6 \n\t"
        "srli  a6, t2, 63 \n\t"
        "slli  a3, t3, 1 \n\t"
        "or    a3, a3, a6 \n\t"
        "srli  a6, t3, 63 \n\t"
        "mul   t2, t0, t0 \n\t"
        "mulhu t3, t0, t0 \n\t"
        "add   a2, a2, a7 \n\t"
        "sltu  a7, a2, a7 \n\t"
        "add   a2, a2, t2 \n\t"
        "sltu  t4, a2, t2 \n\t"
        "or    a7, a7, t4 \n\t"
        "add   a3, a3, a7 \n\t"
        "sltu  a7, a3, a7 \n\t"
        "add   a3, a3, t3 \n\t"
        "sltu  t4, a3, t3 \n\t"
        "or    a7, a7, t4 \n\t"
        "sd    a2, 0(a0) \n\t"
        "sd    a3, 8(a0) \n\t"
        "addi  a0, a0, 16 \n\t"
        "bne   a1, a5, 1b \n\t"
        : "+r" (a0), "+r" (a1)
        :
        : "a2", "a3", "a4", "a5", "a6", "a7",
          "t0", "t1", "t2", "t3", "t4",
          "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8",
          "memory"
    );
}
#endif /* uECC_RV64_SQUARE_6 */

uECC_VLI_MAYBE_UNUSED uECC_VLI_API void uECC_vli_square(uECC_word_t *result,
                                                        const uECC_word_t *left,
                                                        wordcount_t num_words) {
#if uECC_RV64_SQUARE_4
    if (num_words == 4) { vli_square_4(result, left); return; }
#endif
#if uECC_RV64_SQUARE_6
    if (num_words == 6) { vli_square_6(result, left); return; }
#endif
#if uECC_RV64_SQUARE_3
    if (num_words == 3) { vli_square_3(result, left); return; }
#endif
    uECC_vli_mult(result, left, left, num_words);
}
#define asm_square 1
#endif /* uECC_SQUARE_FUNC */

/* ============================================================================
   secp256r1 64-bit Montgomery reduction & fused mult / square (CT)
   ============================================================================ */

#if uECC_SUPPORTS_secp256r1 && uECC_USE_P256_MONT && uECC_ASM_MMOD

/* Single 64-bit P-256 Montgomery reduction step on 4 words (u0..u3) + carry out (cout),
   given m = mreg, p3 = 0xFFFFFFFF00000001 in p3reg, and optional prev carry cprev in {0,1}
   (folded into q1 = mulhu(m, p3) <= 2^64 - 2^32 with zero overflow). */
#define uECC_RV64_P256_MSTEP0(mreg, u0, u1, u2, u3, cout, p3reg) \
    "slli  t2, " mreg ", 32 \n\t" \
    "srli  t3, " mreg ", 32 \n\t" \
    "mul   t4, " mreg ", " p3reg " \n\t" \
    "mulhu t5, " mreg ", " p3reg " \n\t" \
    "add   " u0 ", " u0 ", t2 \n\t" \
    "sltu  t1, " u0 ", t2 \n\t" \
    "add   " u1 ", " u1 ", t1 \n\t" \
    "sltu  t1, " u1 ", t1 \n\t" \
    "add   " u1 ", " u1 ", t3 \n\t" \
    "sltu  t0, " u1 ", t3 \n\t" \
    "or    t1, t1, t0 \n\t" \
    "add   " u2 ", " u2 ", t1 \n\t" \
    "sltu  t1, " u2 ", t1 \n\t" \
    "add   " u2 ", " u2 ", t4 \n\t" \
    "sltu  t0, " u2 ", t4 \n\t" \
    "or    t1, t1, t0 \n\t" \
    "add   " u3 ", " u3 ", t1 \n\t" \
    "sltu  t1, " u3 ", t1 \n\t" \
    "add   " u3 ", " u3 ", t5 \n\t" \
    "sltu  t0, " u3 ", t5 \n\t" \
    "or    " cout ", t1, t0 \n\t"

#define uECC_RV64_P256_MSTEP(mreg, u0, u1, u2, u3, cprev, cout, p3reg) \
    "slli  t2, " mreg ", 32 \n\t" \
    "srli  t3, " mreg ", 32 \n\t" \
    "mul   t4, " mreg ", " p3reg " \n\t" \
    "mulhu t5, " mreg ", " p3reg " \n\t" \
    "add   t5, t5, " cprev " \n\t" \
    "add   " u0 ", " u0 ", t2 \n\t" \
    "sltu  t1, " u0 ", t2 \n\t" \
    "add   " u1 ", " u1 ", t1 \n\t" \
    "sltu  t1, " u1 ", t1 \n\t" \
    "add   " u1 ", " u1 ", t3 \n\t" \
    "sltu  t0, " u1 ", t3 \n\t" \
    "or    t1, t1, t0 \n\t" \
    "add   " u2 ", " u2 ", t1 \n\t" \
    "sltu  t1, " u2 ", t1 \n\t" \
    "add   " u2 ", " u2 ", t4 \n\t" \
    "sltu  t0, " u2 ", t4 \n\t" \
    "or    t1, t1, t0 \n\t" \
    "add   " u3 ", " u3 ", t1 \n\t" \
    "sltu  t1, " u3 ", t1 \n\t" \
    "add   " u3 ", " u3 ", t5 \n\t" \
    "sltu  t0, " u3 ", t5 \n\t" \
    "or    " cout ", t1, t0 \n\t"

/* Constant-time conditional subtraction of p = (p3, 0, p1, -1) from (top, u3, u2, u1, u0)
   and store to a0[0..3]. Expects p3 = 0xFFFFFFFF00000001 in p3reg. */
#define uECC_RV64_P256_SUB_SEL_STORE(u0, u1, u2, u3, top, p3reg) \
    "li    t0, -1 \n\t" \
    "srli  t0, t0, 32 \n\t" \
    "addi  t2, " u0 ", 1 \n\t" \
    "sltiu t1, t2, 1 \n\t" \
    "xori  t1, t1, 1 \n\t" \
    "sltu  t3, " u1 ", t0 \n\t" \
    "sub   t4, " u1 ", t0 \n\t" \
    "sltu  t5, t4, t1 \n\t" \
    "sub   t4, t4, t1 \n\t" \
    "or    t1, t3, t5 \n\t" \
    "sltu  t3, " u2 ", t1 \n\t" \
    "sub   t5, " u2 ", t1 \n\t" \
    "mv    t1, t3 \n\t" \
    "sltu  t3, " u3 ", " p3reg " \n\t" \
    "sub   t0, " u3 ", " p3reg " \n\t" \
    "sltu  t6, t0, t1 \n\t" \
    "sub   t0, t0, t1 \n\t" \
    "or    t1, t3, t6 \n\t" \
    "xori  t1, t1, 1 \n\t" \
    "or    t1, t1, " top " \n\t" \
    "sub   t1, zero, t1 \n\t" \
    "xor   t3, " u0 ", t2 \n\t" \
    "and   t3, t3, t1 \n\t" \
    "xor   t3, t3, " u0 " \n\t" \
    "sd    t3, 0(a0) \n\t" \
    "xor   t3, " u1 ", t4 \n\t" \
    "and   t3, t3, t1 \n\t" \
    "xor   t3, t3, " u1 " \n\t" \
    "sd    t3, 8(a0) \n\t" \
    "xor   t3, " u2 ", t5 \n\t" \
    "and   t3, t3, t1 \n\t" \
    "xor   t3, t3, " u2 " \n\t" \
    "sd    t3, 16(a0) \n\t" \
    "xor   t3, " u3 ", t0 \n\t" \
    "and   t3, t3, t1 \n\t" \
    "xor   t3, t3, " u3 " \n\t" \
    "sd    t3, 24(a0) \n\t"

/* Standalone 64-bit P-256 Montgomery reduction: result = product * 2^-256 mod p.
   Uses only 4 callee-saved registers (s1..s4). Alias-safe for result == product. */
uECC_NOINLINE
static void vli_mmod_fast_secp256r1(uECC_word_t *result, uECC_word_t *product) {
    register uECC_word_t *a0 __asm__("a0") = result;
    register uECC_word_t *a1 __asm__("a1") = product;
    __asm__ volatile (
        "ld    a2, 0(a1) \n\t"
        "ld    a3, 8(a1) \n\t"
        "ld    a4, 16(a1) \n\t"
        "ld    a5, 24(a1) \n\t"
        "ld    a6, 32(a1) \n\t"
        "ld    a7, 40(a1) \n\t"
        "ld    s1, 48(a1) \n\t"
        "ld    s2, 56(a1) \n\t"
        "li    s3, -1 \n\t"
        "slli  s3, s3, 32 \n\t"
        "addi  s3, s3, 1 \n\t"
        uECC_RV64_P256_MSTEP0("a2", "a3", "a4", "a5", "a6", "s4", "s3")
        uECC_RV64_P256_MSTEP("a3", "a4", "a5", "a6", "a7", "s4", "s4", "s3")
        uECC_RV64_P256_MSTEP("a4", "a5", "a6", "a7", "s1", "s4", "s4", "s3")
        uECC_RV64_P256_MSTEP("a5", "a6", "a7", "s1", "s2", "s4", "s4", "s3")
        uECC_RV64_P256_SUB_SEL_STORE("a6", "a7", "s1", "s2", "s4", "s3")
        : "+r" (a0), "+r" (a1)
        :
        : "a2", "a3", "a4", "a5", "a6", "a7",
          "t0", "t1", "t2", "t3", "t4", "t5", "t6",
          "s1", "s2", "s3", "s4",
          "memory"
    );
}
#define asm_mmod_fast_secp256r1 1

#if uECC_RV64_P256_FUSED && uECC_RV64_MULT_4
/* Zero-stack register-resident fused P-256 Montgomery multiply (16 + 4 = 20 muls).
   Alias-safe for any overlap between result, left, and right. */
uECC_NOINLINE
static void vli_field_mult_secp256r1(uECC_word_t *result,
                                     const uECC_word_t *left,
                                     const uECC_word_t *right) {
    register uECC_word_t *a0 __asm__("a0") = result;
    register const uECC_word_t *a1 __asm__("a1") = left;
    register const uECC_word_t *a2 __asm__("a2") = right;
    __asm__ volatile (
        uECC_RV64_MUL4_TO_REGS
        /* Product is in (s5=p0, s6=p1, s7=p2, s8=p3, a3=p4, a4=p5, a5=p6, a6=p7). */
        "li    s1, -1 \n\t"
        "slli  s1, s1, 32 \n\t"
        "addi  s1, s1, 1 \n\t"
        uECC_RV64_P256_MSTEP0("s5", "s6", "s7", "s8", "a3", "s2", "s1")
        uECC_RV64_P256_MSTEP("s6", "s7", "s8", "a3", "a4", "s2", "s2", "s1")
        uECC_RV64_P256_MSTEP("s7", "s8", "a3", "a4", "a5", "s2", "s2", "s1")
        uECC_RV64_P256_MSTEP("s8", "a3", "a4", "a5", "a6", "s2", "s2", "s1")
        uECC_RV64_P256_SUB_SEL_STORE("a3", "a4", "a5", "a6", "s2", "s1")
        : "+r" (a0), "+r" (a1), "+r" (a2)
        :
        : "a3", "a4", "a5", "a6",
          "t0", "t1", "t2", "t3", "t4", "t5", "t6",
          "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8",
          "memory"
    );
}
#define asm_field_mult_secp256r1 1

#if uECC_SQUARE_FUNC
/* Zero-stack register-resident fused P-256 Montgomery square (10 + 4 = 14 muls).
   Alias-safe for result == left. */
uECC_NOINLINE
static void vli_field_square_secp256r1(uECC_word_t *result, const uECC_word_t *left) {
    register uECC_word_t *a0 __asm__("a0") = result;
    register const uECC_word_t *a1 __asm__("a1") = left;
    __asm__ volatile (
        uECC_RV64_SQR4_TO_REGS
        /* Product is in (s5=p0, s6=p1, s7=p2, s8=p3, a3=p4, a4=p5, a5=p6, a6=p7). */
        "li    s1, -1 \n\t"
        "slli  s1, s1, 32 \n\t"
        "addi  s1, s1, 1 \n\t"
        uECC_RV64_P256_MSTEP0("s5", "s6", "s7", "s8", "a3", "s2", "s1")
        uECC_RV64_P256_MSTEP("s6", "s7", "s8", "a3", "a4", "s2", "s2", "s1")
        uECC_RV64_P256_MSTEP("s7", "s8", "a3", "a4", "a5", "s2", "s2", "s1")
        uECC_RV64_P256_MSTEP("s8", "a3", "a4", "a5", "a6", "s2", "s2", "s1")
        uECC_RV64_P256_SUB_SEL_STORE("a3", "a4", "a5", "a6", "s2", "s1")
        : "+r" (a0), "+r" (a1)
        :
        : "a2", "a3", "a4", "a5", "a6", "a7",
          "t0", "t1", "t2", "t3", "t4", "t5", "t6",
          "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8",
          "memory"
    );
}
#define asm_field_square_secp256r1 1
#endif /* uECC_SQUARE_FUNC */
#endif /* uECC_RV64_P256_FUSED && uECC_RV64_MULT_4 */

#undef uECC_RV64_P256_MSTEP0
#undef uECC_RV64_P256_MSTEP
#undef uECC_RV64_P256_SUB_SEL_STORE
#endif /* uECC_SUPPORTS_secp256r1 && uECC_USE_P256_MONT && uECC_ASM_MMOD */

/* ============================================================================
   secp256k1 64-bit Crandall reduction & fused field mult/square (p = 2^256 - C)
   ============================================================================ */

#if uECC_SUPPORTS_secp256k1 && uECC_ASM_MMOD
/* Reduces 512-bit product in (r0, r1, r2, r3, h0, h1, h2, h3) mod p = 2^256 - C
   (C = 0x1000003D1) and stores to a0[0..3]. Clobbers t0..t4, creg. */
#define uECC_RV64_K256_REDUCE_STORE(r0, r1, r2, r3, h0, h1, h2, h3, creg) \
    "li    " creg ", 1 \n\t" \
    "slli  " creg ", " creg ", 32 \n\t" \
    "addi  " creg ", " creg ", 977 \n\t" \
    /* (r0..r3) += C * (h0..h3), top carry in t1 (<= C) */ \
    "mul   t2, " h0 ", " creg " \n\t" \
    "mulhu t1, " h0 ", " creg " \n\t" \
    "add   " r0 ", " r0 ", t2 \n\t" \
    "sltu  t0, " r0 ", t2 \n\t" \
    "add   t1, t1, t0 \n\t" \
    "mul   t2, " h1 ", " creg " \n\t" \
    "mulhu t3, " h1 ", " creg " \n\t" \
    "add   t2, t2, t1 \n\t" \
    "sltu  t0, t2, t1 \n\t" \
    "add   t3, t3, t0 \n\t" \
    "add   " r1 ", " r1 ", t2 \n\t" \
    "sltu  t0, " r1 ", t2 \n\t" \
    "add   t1, t3, t0 \n\t" \
    "mul   t2, " h2 ", " creg " \n\t" \
    "mulhu t3, " h2 ", " creg " \n\t" \
    "add   t2, t2, t1 \n\t" \
    "sltu  t0, t2, t1 \n\t" \
    "add   t3, t3, t0 \n\t" \
    "add   " r2 ", " r2 ", t2 \n\t" \
    "sltu  t0, " r2 ", t2 \n\t" \
    "add   t1, t3, t0 \n\t" \
    "mul   t2, " h3 ", " creg " \n\t" \
    "mulhu t3, " h3 ", " creg " \n\t" \
    "add   t2, t2, t1 \n\t" \
    "sltu  t0, t2, t1 \n\t" \
    "add   t3, t3, t0 \n\t" \
    "add   " r3 ", " r3 ", t2 \n\t" \
    "sltu  t0, " r3 ", t2 \n\t" \
    "add   t1, t3, t0 \n\t" \
    /* Fold t1 * C (<= C^2 < 2^67) into (r0..r3) -> top carry in t0 (0 or 1) */ \
    "mul   t2, t1, " creg " \n\t" \
    "mulhu t3, t1, " creg " \n\t" \
    "add   " r0 ", " r0 ", t2 \n\t" \
    "sltu  t1, " r0 ", t2 \n\t" \
    "add   " r1 ", " r1 ", t1 \n\t" \
    "sltu  t1, " r1 ", t1 \n\t" \
    "add   " r1 ", " r1 ", t3 \n\t" \
    "sltu  t4, " r1 ", t3 \n\t" \
    "or    t1, t1, t4 \n\t" \
    "add   " r2 ", " r2 ", t1 \n\t" \
    "sltu  t1, " r2 ", t1 \n\t" \
    "add   " r3 ", " r3 ", t1 \n\t" \
    "sltu  t0, " r3 ", t1 \n\t" \
    /* Test r >= p via carry out of r + C: c_out iff (r0 + C wraps) && r1==r2==r3==-1 */ \
    "add   t2, " r0 ", " creg " \n\t" \
    "sltu  t1, t2, " creg " \n\t" \
    "and   t3, " r1 ", " r2 " \n\t" \
    "and   t3, t3, " r3 " \n\t" \
    "addi  t3, t3, 1 \n\t" \
    "sltiu t3, t3, 1 \n\t" \
    "and   t1, t1, t3 \n\t" \
    "or    t0, t0, t1 \n\t" \
    "sub   t1, zero, t0 \n\t" \
    "and   t2, " creg ", t1 \n\t" \
    "add   " r0 ", " r0 ", t2 \n\t" \
    "sltu  t1, " r0 ", t2 \n\t" \
    "sd    " r0 ", 0(a0) \n\t" \
    "add   " r1 ", " r1 ", t1 \n\t" \
    "sltu  t1, " r1 ", t1 \n\t" \
    "sd    " r1 ", 8(a0) \n\t" \
    "add   " r2 ", " r2 ", t1 \n\t" \
    "sltu  t1, " r2 ", t1 \n\t" \
    "sd    " r2 ", 16(a0) \n\t" \
    "add   " r3 ", " r3 ", t1 \n\t" \
    "sd    " r3 ", 24(a0) \n\t"

/* Standalone 64-bit secp256k1 Crandall reduction: result = product mod p.
   Uses only 2 callee-saved registers (s1..s2). Alias-safe for result == product. */
uECC_NOINLINE
static void vli_mmod_fast_secp256k1(uECC_word_t *result, uECC_word_t *product) {
    register uECC_word_t *a0 __asm__("a0") = result;
    register uECC_word_t *a1 __asm__("a1") = product;
    __asm__ volatile (
        "ld    a2, 0(a1) \n\t"
        "ld    a3, 8(a1) \n\t"
        "ld    a4, 16(a1) \n\t"
        "ld    a5, 24(a1) \n\t"
        "ld    a6, 32(a1) \n\t"
        "ld    a7, 40(a1) \n\t"
        "ld    s1, 48(a1) \n\t"
        "ld    s2, 56(a1) \n\t"
        uECC_RV64_K256_REDUCE_STORE("a2", "a3", "a4", "a5", "a6", "a7", "s1", "s2", "t5")
        : "+r" (a0), "+r" (a1)
        :
        : "a2", "a3", "a4", "a5", "a6", "a7",
          "t0", "t1", "t2", "t3", "t4", "t5",
          "s1", "s2",
          "memory"
    );
}
#define asm_mmod_fast_secp256k1 1

#if uECC_RV64_MULT_4 && (uECC_ONLY_SECP256K1 || (uECC_OPTIMIZATION_LEVEL >= 3))
/* Zero-stack register-resident fused secp256k1 multiply (16 + 5 = 21 muls).
   Alias-safe for any overlap between result, left, and right. */
uECC_NOINLINE
static void vli_field_mult_secp256k1(uECC_word_t *result,
                                     const uECC_word_t *left,
                                     const uECC_word_t *right) {
    register uECC_word_t *a0 __asm__("a0") = result;
    register const uECC_word_t *a1 __asm__("a1") = left;
    register const uECC_word_t *a2 __asm__("a2") = right;
    __asm__ volatile (
        uECC_RV64_MUL4_TO_REGS
        uECC_RV64_K256_REDUCE_STORE("s5", "s6", "s7", "s8", "a3", "a4", "a5", "a6", "t5")
        : "+r" (a0), "+r" (a1), "+r" (a2)
        :
        : "a3", "a4", "a5", "a6",
          "t0", "t1", "t2", "t3", "t4", "t5",
          "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8",
          "memory"
    );
}
#define asm_field_mult_secp256k1 1

#if uECC_SQUARE_FUNC
/* Zero-stack register-resident fused secp256k1 square (10 + 5 = 15 muls).
   Alias-safe for result == left. */
uECC_NOINLINE
static void vli_field_square_secp256k1(uECC_word_t *result, const uECC_word_t *left) {
    register uECC_word_t *a0 __asm__("a0") = result;
    register const uECC_word_t *a1 __asm__("a1") = left;
    __asm__ volatile (
        uECC_RV64_SQR4_TO_REGS
        uECC_RV64_K256_REDUCE_STORE("s5", "s6", "s7", "s8", "a3", "a4", "a5", "a6", "t5")
        : "+r" (a0), "+r" (a1)
        :
        : "a2", "a3", "a4", "a5", "a6", "a7",
          "t0", "t1", "t2", "t3", "t4", "t5",
          "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8",
          "memory"
    );
}
#define asm_field_square_secp256k1 1
#endif /* uECC_SQUARE_FUNC */
#endif /* uECC_RV64_MULT_4 && (uECC_ONLY_SECP256K1 || L >= 3) */

#undef uECC_RV64_K256_REDUCE_STORE
#endif /* uECC_SUPPORTS_secp256k1 && uECC_ASM_MMOD */

#if uECC_RV64_HAS_FAST_MULT
#undef uECC_RV64_MUL0
#undef uECC_RV64_MAC0
#undef uECC_RV64_MAC
#undef uECC_RV64_MUL4_TO_REGS
#undef uECC_RV64_SQR4_TO_REGS
#endif

/* ============================================================================
   Constant-time comb table selection (when uECC_COMB_SELECT_FAST >= 2)
   ============================================================================ */

#if uECC_FIXED_BASE_COMB && (uECC_COMB_SELECT_FAST >= 2)
#define asm_ct_select_comb_point 1
#define uECC_COMB_SELECT_CONTIG 1
uECC_NOINLINE
static void ct_select_comb_point(uECC_word_t *out,
                                 const uECC_word_t *tbl,
                                 uint8_t idx,
                                 uint8_t neg,
                                 uECC_Curve curve) {
    uECC_word_t ny[uECC_MAX_WORDS];
    uECC_word_t nmask = (uECC_word_t)0 - (uECC_word_t)neg;
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    unsigned nw_u = (unsigned)nw, n2 = 2u * nw_u, j;
    uint64_t st = (uint64_t)n2 * 8u;
    uECC_word_t *oy = out + nw_u;

    for (j = 0; j + 4u <= n2; j += 4u) {
        const uECC_word_t *p = tbl + j;
        uint64_t a0 = 0, a1 = 0, a2 = 0, a3 = 0, k = 0, mask, t0, t1, t2, t3;
        __asm__ volatile (
            "1: \n\t"
            "xor   %[mask], %[k], %[idx] \n\t"
            "sltiu %[mask], %[mask], 1 \n\t"
            "sub   %[mask], zero, %[mask] \n\t"
            "ld    %[t0], 0(%[p]) \n\t"
            "ld    %[t1], 8(%[p]) \n\t"
            "ld    %[t2], 16(%[p]) \n\t"
            "ld    %[t3], 24(%[p]) \n\t"
            "add   %[p], %[p], %[st] \n\t"
            "and   %[t0], %[t0], %[mask] \n\t"
            "and   %[t1], %[t1], %[mask] \n\t"
            "and   %[t2], %[t2], %[mask] \n\t"
            "and   %[t3], %[t3], %[mask] \n\t"
            "or    %[a0], %[a0], %[t0] \n\t"
            "or    %[a1], %[a1], %[t1] \n\t"
            "or    %[a2], %[a2], %[t2] \n\t"
            "or    %[a3], %[a3], %[t3] \n\t"
            "addi  %[k], %[k], 1 \n\t"
            "bne   %[k], %[pts], 1b \n\t"
            : [a0] "+&r" (a0), [a1] "+&r" (a1), [a2] "+&r" (a2), [a3] "+&r" (a3),
              [k] "+&r" (k), [p] "+&r" (p),
              [mask] "=&r" (mask), [t0] "=&r" (t0), [t1] "=&r" (t1),
              [t2] "=&r" (t2), [t3] "=&r" (t3)
            : [idx] "r" ((uint64_t)idx), [st] "r" (st), [pts] "r" ((uint64_t)uECC_COMB_PTS)
            : "memory"
        );
        out[j] = a0;
        out[j + 1] = a1;
        out[j + 2] = a2;
        out[j + 3] = a3;
    }
    if (j < n2) { /* 2 * num_words = 6 (secp160r1/secp192r1): last 2 words */
        const uECC_word_t *p = tbl + j;
        uint64_t a0 = 0, a1 = 0, k = 0, mask, t0, t1;
        __asm__ volatile (
            "1: \n\t"
            "xor   %[mask], %[k], %[idx] \n\t"
            "sltiu %[mask], %[mask], 1 \n\t"
            "sub   %[mask], zero, %[mask] \n\t"
            "ld    %[t0], 0(%[p]) \n\t"
            "ld    %[t1], 8(%[p]) \n\t"
            "add   %[p], %[p], %[st] \n\t"
            "and   %[t0], %[t0], %[mask] \n\t"
            "and   %[t1], %[t1], %[mask] \n\t"
            "or    %[a0], %[a0], %[t0] \n\t"
            "or    %[a1], %[a1], %[t1] \n\t"
            "addi  %[k], %[k], 1 \n\t"
            "bne   %[k], %[pts], 1b \n\t"
            : [a0] "+&r" (a0), [a1] "+&r" (a1), [k] "+&r" (k), [p] "+&r" (p),
              [mask] "=&r" (mask), [t0] "=&r" (t0), [t1] "=&r" (t1)
            : [idx] "r" ((uint64_t)idx), [st] "r" (st), [pts] "r" ((uint64_t)uECC_COMB_PTS)
            : "memory"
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
#endif /* uECC_FIXED_BASE_COMB && (uECC_COMB_SELECT_FAST >= 2) */

/* ============================================================================
   Constant-time generic 64-bit Montgomery reduction (Brainpool curves)
   ============================================================================ */

#if uECC_USE_MONT_REDC
uECC_MAYBE_UNUSED uECC_NOINLINE
static void uECC_vli_mont_redc(uECC_word_t *result,
                               uECC_word_t *product,
                               const uECC_word_t *mod,
                               uECC_mont_inv_t m0inv,
                               wordcount_t num_words) {
    uECC_word_t tmp[uECC_MAX_WORDS];
    uECC_word_t top_carry = 0;
    uECC_word_t borrow, mask;
    wordcount_t i;

    {
        uECC_word_t *p = product;
        uECC_word_t *endp = product + num_words;
        const uECC_word_t *endm = mod + num_words;
        uECC_word_t *pr;
        const uECC_word_t *pm;
        uECC_word_t m, c, d, b, p0, p1, t;
        __asm__ volatile (
            "1: \n\t"
            "ld    %[d], 0(%[p]) \n\t"
            "mul   %[m], %[d], %[inv] \n\t"
            "mv    %[pr], %[p] \n\t"
            "mv    %[pm], %[mod] \n\t"
            "li    %[c], 0 \n\t"
            "2: \n\t"
            "ld    %[b], 0(%[pm]) \n\t"
            "ld    %[d], 0(%[pr]) \n\t"
            "addi  %[pm], %[pm], 8 \n\t"
            "mul   %[p0], %[m], %[b] \n\t"
            "mulhu %[p1], %[m], %[b] \n\t"
            "add   %[p0], %[p0], %[c] \n\t"
            "sltu  %[t], %[p0], %[c] \n\t"
            "add   %[p1], %[p1], %[t] \n\t"
            "add   %[d], %[d], %[p0] \n\t"
            "sltu  %[t], %[d], %[p0] \n\t"
            "add   %[c], %[p1], %[t] \n\t"
            "sd    %[d], 0(%[pr]) \n\t"
            "addi  %[pr], %[pr], 8 \n\t"
            "bne   %[pm], %[endm], 2b \n\t"
            "ld    %[d], 0(%[pr]) \n\t"
            "add   %[d], %[d], %[c] \n\t"
            "sltu  %[t], %[d], %[c] \n\t"
            "add   %[d], %[d], %[tc] \n\t"
            "sltu  %[tc], %[d], %[tc] \n\t"
            "add   %[tc], %[tc], %[t] \n\t"
            "sd    %[d], 0(%[pr]) \n\t"
            "addi  %[p], %[p], 8 \n\t"
            "bne   %[p], %[endp], 1b \n\t"
            : [p] "+&r" (p), [tc] "+&r" (top_carry),
              [pr] "=&r" (pr), [pm] "=&r" (pm),
              [m] "=&r" (m), [c] "=&r" (c), [d] "=&r" (d), [b] "=&r" (b),
              [p0] "=&r" (p0), [p1] "=&r" (p1), [t] "=&r" (t)
            : [endp] "r" (endp), [mod] "r" (mod), [endm] "r" (endm), [inv] "r" ((uECC_word_t)m0inv)
            : "memory"
        );
    }

    borrow = uECC_vli_sub(tmp, product + num_words, mod, num_words);
    mask = (uECC_word_t)0 - (uECC_word_t)(borrow & (top_carry ^ 1u));
    uECC_BARRIER_R(mask);
    for (i = 0; i < num_words; ++i) {
        result[i] = (uECC_word_t)((product[num_words + i] & mask) |
                                  (tmp[i] & (uECC_word_t)~mask));
    }
}
#define asm_mont_redc 1
#endif /* uECC_USE_MONT_REDC */

#endif /* _UECC_ASM_RISCV64_H_ */
