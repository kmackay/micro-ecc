/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

#ifndef _UECC_ASM_RISCV32_H_
#define _UECC_ASM_RISCV32_H_

/* Assembly for 32-bit RISC-V with M extension and 32 registers (RV32IM / RV32IMC / RV32IMAC,
   excluding RV32E), as GCC/Clang extended inline assembly.

   Constant time: loop counts and branches depend only on num_words (never on operand values).
   RISC-V has no carry flag, so carries/borrows are computed branchlessly with SLTU.
   Fixed-register kernels avoid s0/fp, sp, ra, gp, and tp so they work safely under both
   GCC and Clang with or without -fomit-frame-pointer. */

#define uECC_RV32_DO_MULT_UNROLL uECC_ASM_MULT_UNROLL
#define uECC_RV32_MULT_8 (uECC_RV32_DO_MULT_UNROLL && (uECC_SUPPORTS_256 || uECC_ENABLE_VLI_API))
#define uECC_RV32_MULT_6 (uECC_RV32_DO_MULT_UNROLL && \
    (uECC_SUPPORTS_160 || uECC_SUPPORTS_192 || uECC_ENABLE_VLI_API))
#define uECC_RV32_MULT_12 (uECC_RV32_DO_MULT_UNROLL && (uECC_SUPPORTS_384 || uECC_ENABLE_VLI_API))
#define uECC_RV32_SQUARE_8 (uECC_SQUARE_FUNC && uECC_RV32_MULT_8)
#define uECC_RV32_SQUARE_6 (uECC_SQUARE_FUNC && uECC_RV32_MULT_6)
#define uECC_RV32_SQUARE_12 (uECC_SQUARE_FUNC && uECC_RV32_MULT_12)
#define uECC_RV32_HAS_FAST_MULT (uECC_RV32_MULT_8 || uECC_RV32_MULT_6 || uECC_RV32_MULT_12)

#if uECC_RV32_HAS_FAST_MULT
    #define uECC_RV32_MULT_LOOP static void vli_mult_loop
#else
    #define uECC_RV32_MULT_LOOP uECC_VLI_MAYBE_UNUSED uECC_VLI_API void uECC_vli_mult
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
        "lw   %[a], 0(%[l]) \n\t"
        "lw   %[b], 0(%[rt]) \n\t"
        "addi %[l], %[l], 4 \n\t"
        "addi %[rt], %[rt], 4 \n\t"
        "add  %[a], %[a], %[b] \n\t"
        "sltu %[c], %[a], %[b] \n\t"
        "sw   %[a], 0(%[r]) \n\t"
        "addi %[r], %[r], 4 \n\t"
        "2: \n\t"
        "beqz %[end], 9f \n\t"
        "slli %[end], %[end], 3 \n\t"
        "add  %[end], %[end], %[r] \n\t"
        "1: \n\t"
        "lw   %[a], 0(%[l]) \n\t"
        "lw   %[b], 0(%[rt]) \n\t"
        "lw   %[a1], 4(%[l]) \n\t"
        "lw   %[b1], 4(%[rt]) \n\t"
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
        "addi %[l], %[l], 8 \n\t"
        "addi %[rt], %[rt], 8 \n\t"
        "sw   %[a], 0(%[r]) \n\t"
        "sw   %[a1], 4(%[r]) \n\t"
        "addi %[r], %[r], 8 \n\t"
        "bne  %[r], %[end], 1b \n\t"
        "9: \n\t"
        : [c] "+&r" (carry), [a] "=&r" (a), [b] "=&r" (b), [a1] "=&r" (a1), [b1] "=&r" (b1),
          [t] "=&r" (t), [end] "=&r" (end), [r] "+&r" (result), [l] "+&r" (left), [rt] "+&r" (right)
        : [n] "r" ((uint32_t)(uint8_t)num_words)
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
        "lw   %[a], 0(%[l]) \n\t"
        "lw   %[b], 0(%[rt]) \n\t"
        "addi %[l], %[l], 4 \n\t"
        "addi %[rt], %[rt], 4 \n\t"
        "sltu %[c], %[a], %[b] \n\t"
        "sub  %[a], %[a], %[b] \n\t"
        "sw   %[a], 0(%[r]) \n\t"
        "addi %[r], %[r], 4 \n\t"
        "2: \n\t"
        "beqz %[end], 9f \n\t"
        "slli %[end], %[end], 3 \n\t"
        "add  %[end], %[end], %[r] \n\t"
        "1: \n\t"
        "lw   %[a], 0(%[l]) \n\t"
        "lw   %[b], 0(%[rt]) \n\t"
        "lw   %[a1], 4(%[l]) \n\t"
        "lw   %[b1], 4(%[rt]) \n\t"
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
        "addi %[l], %[l], 8 \n\t"
        "addi %[rt], %[rt], 8 \n\t"
        "sw   %[a], 0(%[r]) \n\t"
        "sw   %[a1], 4(%[r]) \n\t"
        "addi %[r], %[r], 8 \n\t"
        "bne  %[r], %[end], 1b \n\t"
        "9: \n\t"
        : [c] "+&r" (borrow), [a] "=&r" (a), [b] "=&r" (b), [a1] "=&r" (a1), [b1] "=&r" (b1),
          [t] "=&r" (t), [end] "=&r" (end), [r] "+&r" (result), [l] "+&r" (left), [rt] "+&r" (right)
        : [n] "r" ((uint32_t)(uint8_t)num_words)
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
        "slli %[p], %[n], 2 \n\t"
        "add  %[p], %[p], %[v] \n\t"
        "1: \n\t"
        "addi %[p], %[p], -4 \n\t"
        "lw   %[a], 0(%[p]) \n\t"
        "srli %[t], %[a], 1 \n\t"
        "or   %[t], %[t], %[c] \n\t"
        "slli %[c], %[a], 31 \n\t"
        "sw   %[t], 0(%[p]) \n\t"
        "bne  %[p], %[v], 1b \n\t"
        : [c] "+&r" (carry), [a] "=&r" (a), [t] "=&r" (t), [p] "=&r" (p)
        : [v] "r" (vli), [n] "r" ((uint32_t)(uint8_t)num_words)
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
        "slli %[end], %[n], 2 \n\t"
        "add  %[end], %[end], %[r] \n\t"
        "mv   %[p], %[r] \n\t"
        "mv   %[q], %[mod] \n\t"
        "li   %[br], 0 \n\t"
        "1: \n\t"
        "lw   %[a], 0(%[p]) \n\t"
        "lw   %[m], 0(%[q]) \n\t"
        "addi %[p], %[p], 4 \n\t"
        "addi %[q], %[q], 4 \n\t"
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
        "lw   %[a], 0(%[p]) \n\t"
        "lw   %[m], 0(%[q]) \n\t"
        "addi %[q], %[q], 4 \n\t"
        "and  %[m], %[m], %[c] \n\t"
        "sltu %[t], %[a], %[m] \n\t"
        "sub  %[a], %[a], %[m] \n\t"
        "sltu %[m], %[a], %[br] \n\t"
        "sub  %[a], %[a], %[br] \n\t"
        "or   %[br], %[t], %[m] \n\t"
        "sw   %[a], 0(%[p]) \n\t"
        "addi %[p], %[p], 4 \n\t"
        "bne  %[p], %[end], 2b \n\t"
        : [c] "+&r" (c), [br] "=&r" (br), [a] "=&r" (a), [m] "=&r" (m), [t] "=&r" (t),
          [p] "=&r" (p), [q] "=&r" (q), [end] "=&r" (end)
        : [r] "r" (result), [mod] "r" (mod), [n] "r" ((uint32_t)(uint8_t)num_words)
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
        "slli %[end], %[n], 2 \n\t"
        "add  %[end], %[end], %[r] \n\t"
        "sub  %[mask], zero, %[mask] \n\t"
        "mv   %[p], %[r] \n\t"
        "mv   %[q], %[mod] \n\t"
        "li   %[c], 0 \n\t"
        "1: \n\t"
        "lw   %[a], 0(%[p]) \n\t"
        "lw   %[m], 0(%[q]) \n\t"
        "addi %[q], %[q], 4 \n\t"
        "and  %[m], %[m], %[mask] \n\t"
        "add  %[a], %[a], %[c] \n\t"
        "sltu %[c], %[a], %[c] \n\t"
        "add  %[a], %[a], %[m] \n\t"
        "sltu %[t], %[a], %[m] \n\t"
        "or   %[c], %[c], %[t] \n\t"
        "sw   %[a], 0(%[p]) \n\t"
        "addi %[p], %[p], 4 \n\t"
        "bne  %[p], %[end], 1b \n\t"
        : [mask] "+&r" (mask), [c] "=&r" (c), [a] "=&r" (a), [m] "=&r" (m), [t] "=&r" (t),
          [p] "=&r" (p), [q] "=&r" (q), [end] "=&r" (end)
        : [r] "r" (result), [mod] "r" (mod), [n] "r" ((uint32_t)(uint8_t)num_words)
        : "memory"
    );
}
#define asm_modSub 1
#endif /* uECC_CONSTANT_TIME */

/* ============================================================================
   Multiplication and squaring (RV32IM mul / mulhu + branchless sltu carries)
   ============================================================================ */

/* Looped operand-scanning multiplication for arbitrary num_words >= 1.
   result must not overlap left or right. */
uECC_NOINLINE
uECC_RV32_MULT_LOOP(uECC_word_t *result,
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
        "slli %[t], %[n], 2 \n\t"
        "add  %[enda], %[pa], %[t] \n\t"
        "add  %[endb], %[rt], %[t] \n\t"
        /* Row 0: result[0..n] = left[0] * right[0..n-1] */
        "lw   %[a], 0(%[pa]) \n\t"
        "addi %[pa], %[pa], 4 \n\t"
        "mv   %[pb], %[rt] \n\t"
        "mv   %[pr], %[rbase] \n\t"
        "addi %[rbase], %[rbase], 4 \n\t"
        "li   %[c], 0 \n\t"
        "1: \n\t"
        "lw   %[b], 0(%[pb]) \n\t"
        "addi %[pb], %[pb], 4 \n\t"
        "mul  %[p0], %[a], %[b] \n\t"
        "mulhu %[p1], %[a], %[b] \n\t"
        "add  %[p0], %[p0], %[c] \n\t"
        "sltu %[t], %[p0], %[c] \n\t"
        "add  %[c], %[p1], %[t] \n\t"
        "sw   %[p0], 0(%[pr]) \n\t"
        "addi %[pr], %[pr], 4 \n\t"
        "bne  %[pb], %[endb], 1b \n\t"
        "sw   %[c], 0(%[pr]) \n\t"
        /* Rows 1..n-1: result[i..i+n] += left[i] * right[0..n-1] */
        "beq  %[pa], %[enda], 9f \n\t"
        "2: \n\t"
        "lw   %[a], 0(%[pa]) \n\t"
        "addi %[pa], %[pa], 4 \n\t"
        "mv   %[pb], %[rt] \n\t"
        "mv   %[pr], %[rbase] \n\t"
        "addi %[rbase], %[rbase], 4 \n\t"
        "li   %[c], 0 \n\t"
        "3: \n\t"
        "lw   %[b], 0(%[pb]) \n\t"
        "lw   %[d], 0(%[pr]) \n\t"
        "addi %[pb], %[pb], 4 \n\t"
        "mul  %[p0], %[a], %[b] \n\t"
        "mulhu %[p1], %[a], %[b] \n\t"
        "add  %[p0], %[p0], %[c] \n\t"
        "sltu %[t], %[p0], %[c] \n\t"
        "add  %[p1], %[p1], %[t] \n\t"
        "add  %[d], %[d], %[p0] \n\t"
        "sltu %[t], %[d], %[p0] \n\t"
        "add  %[c], %[p1], %[t] \n\t"
        "sw   %[d], 0(%[pr]) \n\t"
        "addi %[pr], %[pr], 4 \n\t"
        "bne  %[pb], %[endb], 3b \n\t"
        "sw   %[c], 0(%[pr]) \n\t"
        "bne  %[pa], %[enda], 2b \n\t"
        "9: \n\t"
        : [pa] "+&r" (pa), [rbase] "+&r" (rbase),
          [pb] "=&r" (pb), [pr] "=&r" (pr),
          [a] "=&r" (a), [b] "=&r" (b), [d] "=&r" (d),
          [p0] "=&r" (p0), [p1] "=&r" (p1), [c] "=&r" (c),
          [t] "=&r" (t), [enda] "=&r" (enda), [endb] "=&r" (endb)
        : [rt] "r" (right), [n] "r" ((uint32_t)(uint8_t)num_words)
        : "memory"
    );
}

#if uECC_RV32_HAS_FAST_MULT
/* Row-0 step: (t1, dst) = mul_reg * bj + t1 */
#define uECC_RV32_MUL0(dst, mreg, bj) \
    "mul   t2, " mreg ", " bj " \n\t" \
    "mulhu t3, " mreg ", " bj " \n\t" \
    "add   " dst ", t2, t1 \n\t" \
    "sltu  t4, " dst ", t1 \n\t" \
    "add   t1, t3, t4 \n\t"

/* First step of a row (no carry in): (t1, dst) = mreg * bj + acc */
#define uECC_RV32_MAC0(dst, mreg, bj, acc) \
    "mul   t2, " mreg ", " bj " \n\t" \
    "mulhu t1, " mreg ", " bj " \n\t" \
    "add   " dst ", t2, " acc " \n\t" \
    "sltu  t4, " dst ", " acc " \n\t" \
    "add   t1, t1, t4 \n\t"

/* Interior MAC step: (cout, dst) = mreg * bj + src_acc + t1 */
#define uECC_RV32_MAC(dst, cout, mreg, bj, src_acc) \
    "mul   t2, " mreg ", " bj " \n\t" \
    "mulhu t3, " mreg ", " bj " \n\t" \
    "add   t2, t2, t1 \n\t" \
    "sltu  t4, t2, t1 \n\t" \
    "add   t3, t3, t4 \n\t" \
    "add   " dst ", " src_acc ", t2 \n\t" \
    "sltu  t4, " dst ", t2 \n\t" \
    "add   " cout ", t3, t4 \n\t"

#if uECC_RV32_MULT_8
/* Register-resident semi-unrolled 8-word (256-bit) multiplication:
   keeps right[0..7] in s1..s8 and the 8-word rolling accumulator in a3..a7, s9..s11
   (zero inner-loop memory accesses). */
uECC_NOINLINE
static void vli_mult_8(uECC_word_t *result,
                       const uECC_word_t *left,
                       const uECC_word_t *right) {
    register uECC_word_t *a0 __asm__("a0") = result;
    register const uECC_word_t *a1 __asm__("a1") = left;
    register const uECC_word_t *a2 __asm__("a2") = right;
    __asm__ volatile (
        "lw    s1, 0(a2) \n\t"
        "lw    s2, 4(a2) \n\t"
        "lw    s3, 8(a2) \n\t"
        "lw    s4, 12(a2) \n\t"
        "lw    s5, 16(a2) \n\t"
        "lw    s6, 20(a2) \n\t"
        "lw    s7, 24(a2) \n\t"
        "lw    s8, 28(a2) \n\t"
        "addi  a2, a1, 32 \n\t"
        /* Row 0 */
        "lw    t0, 0(a1) \n\t"
        "addi  a1, a1, 4 \n\t"
        "mul   t2, t0, s1 \n\t"
        "mulhu t1, t0, s1 \n\t"
        "sw    t2, 0(a0) \n\t"
        "addi  a0, a0, 4 \n\t"
        uECC_RV32_MUL0("a3", "t0", "s2")
        uECC_RV32_MUL0("a4", "t0", "s3")
        uECC_RV32_MUL0("a5", "t0", "s4")
        uECC_RV32_MUL0("a6", "t0", "s5")
        uECC_RV32_MUL0("a7", "t0", "s6")
        uECC_RV32_MUL0("s9", "t0", "s7")
        uECC_RV32_MUL0("s10", "t0", "s8")
        "mv    s11, t1 \n\t"
        /* Rows 1..7 */
        "1: \n\t"
        "lw    t0, 0(a1) \n\t"
        "addi  a1, a1, 4 \n\t"
        uECC_RV32_MAC0("t2", "t0", "s1", "a3")
        "sw    t2, 0(a0) \n\t"
        "addi  a0, a0, 4 \n\t"
        uECC_RV32_MAC("a3", "t1", "t0", "s2", "a4")
        uECC_RV32_MAC("a4", "t1", "t0", "s3", "a5")
        uECC_RV32_MAC("a5", "t1", "t0", "s4", "a6")
        uECC_RV32_MAC("a6", "t1", "t0", "s5", "a7")
        uECC_RV32_MAC("a7", "t1", "t0", "s6", "s9")
        uECC_RV32_MAC("s9", "t1", "t0", "s7", "s10")
        uECC_RV32_MAC("s10", "s11", "t0", "s8", "s11")
        "bne   a1, a2, 1b \n\t"
        /* Store high 8 words */
        "sw    a3, 0(a0) \n\t"
        "sw    a4, 4(a0) \n\t"
        "sw    a5, 8(a0) \n\t"
        "sw    a6, 12(a0) \n\t"
        "sw    a7, 16(a0) \n\t"
        "sw    s9, 20(a0) \n\t"
        "sw    s10, 24(a0) \n\t"
        "sw    s11, 28(a0) \n\t"
        : "+r" (a0), "+r" (a1), "+r" (a2)
        :
        : "a3", "a4", "a5", "a6", "a7",
          "t0", "t1", "t2", "t3", "t4",
          "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11",
          "memory"
    );
}
#endif /* uECC_RV32_MULT_8 */

#if uECC_RV32_MULT_6 || uECC_RV32_SQUARE_12
/* Register-resident semi-unrolled 6-word (192-bit) multiplication:
   used directly for secp160r1 order-n / secp192r1 and as the cross-product block for vli_square_12. */
uECC_NOINLINE
static void vli_mult_6(uECC_word_t *result,
                       const uECC_word_t *left,
                       const uECC_word_t *right) {
    register uECC_word_t *a0 __asm__("a0") = result;
    register const uECC_word_t *a1 __asm__("a1") = left;
    register const uECC_word_t *a2 __asm__("a2") = right;
    __asm__ volatile (
        "lw    s1, 0(a2) \n\t"
        "lw    s2, 4(a2) \n\t"
        "lw    s3, 8(a2) \n\t"
        "lw    s4, 12(a2) \n\t"
        "lw    s5, 16(a2) \n\t"
        "lw    s6, 20(a2) \n\t"
        "addi  a2, a1, 24 \n\t"
        /* Row 0 */
        "lw    t0, 0(a1) \n\t"
        "addi  a1, a1, 4 \n\t"
        "mul   t2, t0, s1 \n\t"
        "mulhu t1, t0, s1 \n\t"
        "sw    t2, 0(a0) \n\t"
        "addi  a0, a0, 4 \n\t"
        uECC_RV32_MUL0("a3", "t0", "s2")
        uECC_RV32_MUL0("a4", "t0", "s3")
        uECC_RV32_MUL0("a5", "t0", "s4")
        uECC_RV32_MUL0("a6", "t0", "s5")
        uECC_RV32_MUL0("a7", "t0", "s6")
        "mv    s7, t1 \n\t"
        /* Rows 1..5 */
        "1: \n\t"
        "lw    t0, 0(a1) \n\t"
        "addi  a1, a1, 4 \n\t"
        uECC_RV32_MAC0("t2", "t0", "s1", "a3")
        "sw    t2, 0(a0) \n\t"
        "addi  a0, a0, 4 \n\t"
        uECC_RV32_MAC("a3", "t1", "t0", "s2", "a4")
        uECC_RV32_MAC("a4", "t1", "t0", "s3", "a5")
        uECC_RV32_MAC("a5", "t1", "t0", "s4", "a6")
        uECC_RV32_MAC("a6", "t1", "t0", "s5", "a7")
        uECC_RV32_MAC("a7", "s7", "t0", "s6", "s7")
        "bne   a1, a2, 1b \n\t"
        /* Store high 6 words */
        "sw    a3, 0(a0) \n\t"
        "sw    a4, 4(a0) \n\t"
        "sw    a5, 8(a0) \n\t"
        "sw    a6, 12(a0) \n\t"
        "sw    a7, 16(a0) \n\t"
        "sw    s7, 20(a0) \n\t"
        : "+r" (a0), "+r" (a1), "+r" (a2)
        :
        : "a3", "a4", "a5", "a6", "a7",
          "t0", "t1", "t2", "t3", "t4",
          "s1", "s2", "s3", "s4", "s5", "s6", "s7",
          "memory"
    );
}

#endif /* uECC_RV32_MULT_6 || uECC_RV32_SQUARE_12 */

#if uECC_RV32_MULT_12
/* Register-resident 2-pass (6+6) 12-word (384-bit) multiplication:
   Pass 1 computes left[0..11] * right[0..5] into result[0..17];
   Pass 2 accumulates left[0..11] * right[6..11] into result[6..23] with zero stack temps. */
uECC_NOINLINE
static void vli_mult_12(uECC_word_t *result,
                        const uECC_word_t *left,
                        const uECC_word_t *right) {
    register uECC_word_t *a0 __asm__("a0") = result;
    register const uECC_word_t *a1 __asm__("a1") = left;
    register const uECC_word_t *a2 __asm__("a2") = right;
    __asm__ volatile (
        /* Pass 1: right[0..5] in s1..s6, sweep left[0..11] */
        "lw    s1, 0(a2) \n\t"
        "lw    s2, 4(a2) \n\t"
        "lw    s3, 8(a2) \n\t"
        "lw    s4, 12(a2) \n\t"
        "lw    s5, 16(a2) \n\t"
        "lw    s6, 20(a2) \n\t"
        "mv    s9, a1 \n\t"         /* save left */
        "addi  s10, a1, 48 \n\t"    /* a_end = &left[12] */
        "mv    s11, a0 \n\t"        /* save result */
        /* Row 0 */
        "lw    t0, 0(a1) \n\t"
        "addi  a1, a1, 4 \n\t"
        "mul   t2, t0, s1 \n\t"
        "mulhu t1, t0, s1 \n\t"
        "sw    t2, 0(a0) \n\t"
        "addi  a0, a0, 4 \n\t"
        uECC_RV32_MUL0("a3", "t0", "s2")
        uECC_RV32_MUL0("a4", "t0", "s3")
        uECC_RV32_MUL0("a5", "t0", "s4")
        uECC_RV32_MUL0("a6", "t0", "s5")
        uECC_RV32_MUL0("a7", "t0", "s6")
        "mv    s7, t1 \n\t"
        /* Rows 1..11 */
        "1: \n\t"
        "lw    t0, 0(a1) \n\t"
        "addi  a1, a1, 4 \n\t"
        uECC_RV32_MAC0("t2", "t0", "s1", "a3")
        "sw    t2, 0(a0) \n\t"
        "addi  a0, a0, 4 \n\t"
        uECC_RV32_MAC("a3", "t1", "t0", "s2", "a4")
        uECC_RV32_MAC("a4", "t1", "t0", "s3", "a5")
        uECC_RV32_MAC("a5", "t1", "t0", "s4", "a6")
        uECC_RV32_MAC("a6", "t1", "t0", "s5", "a7")
        uECC_RV32_MAC("a7", "s7", "t0", "s6", "s7")
        "bne   a1, s10, 1b \n\t"
        /* Store Pass 1 top 6 words result[12..17] and clear result[18..23] */
        "sw    a3, 0(a0) \n\t"
        "sw    a4, 4(a0) \n\t"
        "sw    a5, 8(a0) \n\t"
        "sw    a6, 12(a0) \n\t"
        "sw    a7, 16(a0) \n\t"
        "sw    s7, 20(a0) \n\t"
        "sw    zero, 24(a0) \n\t"
        "sw    zero, 28(a0) \n\t"
        "sw    zero, 32(a0) \n\t"
        "sw    zero, 36(a0) \n\t"
        "sw    zero, 40(a0) \n\t"
        "sw    zero, 44(a0) \n\t"
        /* Pass 2: right[6..11] in s1..s6, sweep left[0..11], start at result[6] */
        "lw    s1, 24(a2) \n\t"
        "lw    s2, 28(a2) \n\t"
        "lw    s3, 32(a2) \n\t"
        "lw    s4, 36(a2) \n\t"
        "lw    s5, 40(a2) \n\t"
        "lw    s6, 44(a2) \n\t"
        "addi  a0, s11, 24 \n\t"    /* a0 = &result[6] */
        "mv    a1, s9 \n\t"         /* a1 = &left[0] */
        "lw    a3, 0(a0) \n\t"      /* load result[6..11] */
        "lw    a4, 4(a0) \n\t"
        "lw    a5, 8(a0) \n\t"
        "lw    a6, 12(a0) \n\t"
        "lw    a7, 16(a0) \n\t"
        "lw    s7, 20(a0) \n\t"
        "li    s8, 0 \n\t"          /* c_top (0 or 1) */
        "2: \n\t"
        "lw    t0, 0(a1) \n\t"
        "addi  a1, a1, 4 \n\t"
        uECC_RV32_MAC0("t2", "t0", "s1", "a3")
        "sw    t2, 0(a0) \n\t"
        uECC_RV32_MAC("a3", "t1", "t0", "s2", "a4")
        uECC_RV32_MAC("a4", "t1", "t0", "s3", "a5")
        uECC_RV32_MAC("a5", "t1", "t0", "s4", "a6")
        uECC_RV32_MAC("a6", "t1", "t0", "s5", "a7")
        uECC_RV32_MAC("a7", "t1", "t0", "s6", "s7")
        /* Fold result[12 + i] + c_top into new s7 */
        "lw    t2, 24(a0) \n\t"
        "addi  a0, a0, 4 \n\t"
        "add   s7, t1, s8 \n\t"
        "sltu  s8, s7, s8 \n\t"
        "add   s7, s7, t2 \n\t"
        "sltu  t4, s7, t2 \n\t"
        "or    s8, s8, t4 \n\t"
        "bne   a1, s10, 2b \n\t"
        /* Store final result[18..23] */
        "sw    a3, 0(a0) \n\t"
        "sw    a4, 4(a0) \n\t"
        "sw    a5, 8(a0) \n\t"
        "sw    a6, 12(a0) \n\t"
        "sw    a7, 16(a0) \n\t"
        "sw    s7, 20(a0) \n\t"
        : "+r" (a0), "+r" (a1), "+r" (a2)
        :
        : "a3", "a4", "a5", "a6", "a7",
          "t0", "t1", "t2", "t3", "t4",
          "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11",
          "memory"
    );
}
#endif /* uECC_RV32_MULT_12 */

uECC_VLI_MAYBE_UNUSED uECC_VLI_API void uECC_vli_mult(uECC_word_t *result,
                                                      const uECC_word_t *left,
                                                      const uECC_word_t *right,
                                                      wordcount_t num_words) {
#if uECC_RV32_MULT_12
    if (num_words == 12) { vli_mult_12(result, left, right); return; }
#endif
#if uECC_RV32_MULT_8
    if (num_words == 8) { vli_mult_8(result, left, right); return; }
#endif
#if uECC_RV32_MULT_6
    if (num_words == 6) { vli_mult_6(result, left, right); return; }
#endif
    vli_mult_loop(result, left, right, num_words);
}
#endif /* uECC_RV32_HAS_FAST_MULT */
#define asm_mult 1

#if uECC_SQUARE_FUNC
#if uECC_RV32_SQUARE_8
/* Register-resident 8-word (256-bit) squaring: 28 upper-triangle cross products +
   doubling & 8 diagonal squares (36 multiplies total vs 64 for vli_mult_8). */
uECC_NOINLINE
static void vli_square_8(uECC_word_t *result, const uECC_word_t *left) {
    register uECC_word_t *a0 __asm__("a0") = result;
    register const uECC_word_t *a1 __asm__("a1") = left;
    __asm__ volatile (
        "lw    s1, 0(a1) \n\t"
        "lw    s2, 4(a1) \n\t"
        "lw    s3, 8(a1) \n\t"
        "lw    s4, 12(a1) \n\t"
        "lw    s5, 16(a1) \n\t"
        "lw    s6, 20(a1) \n\t"
        "lw    s7, 24(a1) \n\t"
        "lw    s8, 28(a1) \n\t"
        /* Row 0: a0 * a[1..7] -> res[1..2], live a3..a7, s9 (cols 3..8) */
        "mul   t2, s1, s2 \n\t"
        "mulhu t1, s1, s2 \n\t"
        "sw    t2, 4(a0) \n\t"
        uECC_RV32_MUL0("a2", "s1", "s3")
        "sw    a2, 8(a0) \n\t"
        uECC_RV32_MUL0("a3", "s1", "s4")
        uECC_RV32_MUL0("a4", "s1", "s5")
        uECC_RV32_MUL0("a5", "s1", "s6")
        uECC_RV32_MUL0("a6", "s1", "s7")
        uECC_RV32_MUL0("a7", "s1", "s8")
        "mv    s9, t1 \n\t"
        /* Row 1: a1 * a[2..7] -> res[3..4], live a5..a7, s9..s10 (cols 5..9) */
        uECC_RV32_MAC0("t2", "s2", "s3", "a3")
        "sw    t2, 12(a0) \n\t"
        uECC_RV32_MAC("a4", "t1", "s2", "s4", "a4")
        "sw    a4, 16(a0) \n\t"
        uECC_RV32_MAC("a5", "t1", "s2", "s5", "a5")
        uECC_RV32_MAC("a6", "t1", "s2", "s6", "a6")
        uECC_RV32_MAC("a7", "t1", "s2", "s7", "a7")
        uECC_RV32_MAC("s9", "s10", "s2", "s8", "s9")
        /* Row 2: a2 * a[3..7] -> res[5..6], live a7, s9..s11 (cols 7..10) */
        uECC_RV32_MAC0("t2", "s3", "s4", "a5")
        "sw    t2, 20(a0) \n\t"
        uECC_RV32_MAC("a6", "t1", "s3", "s5", "a6")
        "sw    a6, 24(a0) \n\t"
        uECC_RV32_MAC("a7", "t1", "s3", "s6", "a7")
        uECC_RV32_MAC("s9", "t1", "s3", "s7", "s9")
        uECC_RV32_MAC("s10", "s11", "s3", "s8", "s10")
        /* Row 3: a3 * a[4..7] -> res[7..8], live s10..s11, a2 (cols 9..11) */
        uECC_RV32_MAC0("t2", "s4", "s5", "a7")
        "sw    t2, 28(a0) \n\t"
        uECC_RV32_MAC("s9", "t1", "s4", "s6", "s9")
        "sw    s9, 32(a0) \n\t"
        uECC_RV32_MAC("s10", "t1", "s4", "s7", "s10")
        uECC_RV32_MAC("s11", "a2", "s4", "s8", "s11")
        /* Row 4: a4 * a[5..7] -> res[9..10], live a2..a3 (cols 11..12) */
        uECC_RV32_MAC0("t2", "s5", "s6", "s10")
        "sw    t2, 36(a0) \n\t"
        uECC_RV32_MAC("s11", "t1", "s5", "s7", "s11")
        "sw    s11, 40(a0) \n\t"
        uECC_RV32_MAC("a2", "a3", "s5", "s8", "a2")
        /* Row 5: a5 * a[6..7] -> res[11..12], live a4 (col 13) */
        uECC_RV32_MAC0("t2", "s6", "s7", "a2")
        "sw    t2, 44(a0) \n\t"
        uECC_RV32_MAC("a3", "a4", "s6", "s8", "a3")
        "sw    a3, 48(a0) \n\t"
        /* Row 6: a6 * a7 -> res[13..14] */
        uECC_RV32_MAC0("t2", "s7", "s8", "a4")
        "sw    t2, 52(a0) \n\t"
        "sw    t1, 56(a0) \n\t"
        /* Final pass: double res[1..14] and add diagonal a[0..7]^2 */
        "sw    zero, 0(a0) \n\t"
        "sw    zero, 60(a0) \n\t"
        "addi  a5, a1, 32 \n\t"
        "li    a6, 0 \n\t"      /* dbl_c */
        "li    a7, 0 \n\t"      /* add_c */
        "1: \n\t"
        "lw    t0, 0(a1) \n\t"
        "addi  a1, a1, 4 \n\t"
        "lw    t2, 0(a0) \n\t"
        "lw    t3, 4(a0) \n\t"
        "slli  a2, t2, 1 \n\t"
        "or    a2, a2, a6 \n\t"
        "srli  a6, t2, 31 \n\t"
        "slli  a3, t3, 1 \n\t"
        "or    a3, a3, a6 \n\t"
        "srli  a6, t3, 31 \n\t"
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
        "sw    a2, 0(a0) \n\t"
        "sw    a3, 4(a0) \n\t"
        "addi  a0, a0, 8 \n\t"
        "bne   a1, a5, 1b \n\t"
        : "+r" (a0), "+r" (a1)
        :
        : "a2", "a3", "a4", "a5", "a6", "a7",
          "t0", "t1", "t2", "t3", "t4",
          "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11",
          "memory"
    );
}
#endif /* uECC_RV32_SQUARE_8 */

#if uECC_RV32_SQUARE_6 || uECC_RV32_SQUARE_12
/* Register-resident 6-word (192-bit) squaring: 15 cross products + 6 diagonal squares. */
uECC_NOINLINE
static void vli_square_6(uECC_word_t *result, const uECC_word_t *left) {
    register uECC_word_t *a0 __asm__("a0") = result;
    register const uECC_word_t *a1 __asm__("a1") = left;
    __asm__ volatile (
        "lw    s1, 0(a1) \n\t"
        "lw    s2, 4(a1) \n\t"
        "lw    s3, 8(a1) \n\t"
        "lw    s4, 12(a1) \n\t"
        "lw    s5, 16(a1) \n\t"
        "lw    s6, 20(a1) \n\t"
        /* Row 0: a0 * a[1..5] -> res[1..2], live a3..a5, s7 (cols 3..6) */
        "mul   t2, s1, s2 \n\t"
        "mulhu t1, s1, s2 \n\t"
        "sw    t2, 4(a0) \n\t"
        uECC_RV32_MUL0("a2", "s1", "s3")
        "sw    a2, 8(a0) \n\t"
        uECC_RV32_MUL0("a3", "s1", "s4")
        uECC_RV32_MUL0("a4", "s1", "s5")
        uECC_RV32_MUL0("a5", "s1", "s6")
        "mv    s7, t1 \n\t"
        /* Row 1: a1 * a[2..5] -> res[3..4], live a5, s7..s8 (cols 5..7) */
        uECC_RV32_MAC0("t2", "s2", "s3", "a3")
        "sw    t2, 12(a0) \n\t"
        uECC_RV32_MAC("a4", "t1", "s2", "s4", "a4")
        "sw    a4, 16(a0) \n\t"
        uECC_RV32_MAC("a5", "t1", "s2", "s5", "a5")
        uECC_RV32_MAC("s7", "s8", "s2", "s6", "s7")
        /* Row 2: a2 * a[3..5] -> res[5..6], live s8, a2 (cols 7..8) */
        uECC_RV32_MAC0("t2", "s3", "s4", "a5")
        "sw    t2, 20(a0) \n\t"
        uECC_RV32_MAC("s7", "t1", "s3", "s5", "s7")
        "sw    s7, 24(a0) \n\t"
        uECC_RV32_MAC("s8", "a2", "s3", "s6", "s8")
        /* Row 3: a3 * a[4..5] -> res[7..8], live a3 (col 9) */
        uECC_RV32_MAC0("t2", "s4", "s5", "s8")
        "sw    t2, 28(a0) \n\t"
        uECC_RV32_MAC("a2", "a3", "s4", "s6", "a2")
        "sw    a2, 32(a0) \n\t"
        /* Row 4: a4 * a5 -> res[9..10] */
        uECC_RV32_MAC0("t2", "s5", "s6", "a3")
        "sw    t2, 36(a0) \n\t"
        "sw    t1, 40(a0) \n\t"
        /* Final pass: double res[1..10] and add diagonal a[0..5]^2 */
        "sw    zero, 0(a0) \n\t"
        "sw    zero, 44(a0) \n\t"
        "addi  a5, a1, 24 \n\t"
        "li    a6, 0 \n\t"
        "li    a7, 0 \n\t"
        "1: \n\t"
        "lw    t0, 0(a1) \n\t"
        "addi  a1, a1, 4 \n\t"
        "lw    t2, 0(a0) \n\t"
        "lw    t3, 4(a0) \n\t"
        "slli  a2, t2, 1 \n\t"
        "or    a2, a2, a6 \n\t"
        "srli  a6, t2, 31 \n\t"
        "slli  a3, t3, 1 \n\t"
        "or    a3, a3, a6 \n\t"
        "srli  a6, t3, 31 \n\t"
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
        "sw    a2, 0(a0) \n\t"
        "sw    a3, 4(a0) \n\t"
        "addi  a0, a0, 8 \n\t"
        "bne   a1, a5, 1b \n\t"
        : "+r" (a0), "+r" (a1)
        :
        : "a2", "a3", "a4", "a5", "a6", "a7",
          "t0", "t1", "t2", "t3", "t4",
          "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8",
          "memory"
    );
}

#endif /* uECC_RV32_SQUARE_6 || uECC_RV32_SQUARE_12 */

#if uECC_RV32_SQUARE_12
/* 12-word (384-bit) squaring via 2-block decomposition:
   (A0 + 2^192 * A1)^2 = A0^2 + 2^384 * A1^2 + 2^193 * (A0 * A1).
   Uses 78 multiplies vs 144 for vli_mult_12 and avoids Karatsuba abs-diff overhead. */
uECC_NOINLINE
static void vli_square_12(uECC_word_t *result, const uECC_word_t *left) {
    uECC_word_t tmp[12];
    uECC_word_t *pr = result + 6;
    const uECC_word_t *pt = tmp;
    const uECC_word_t *end = tmp + 12;
    uECC_word_t *end2 = result + 24;
    uECC_word_t w, d, lo, dbl_c = 0, add_c = 0, t;

    vli_square_6(result, left);
    vli_square_6(result + 12, left + 6);
    vli_mult_6(tmp, left, left + 6);

    __asm__ volatile (
        "1: \n\t"
        "lw   %[w], 0(%[pt]) \n\t"
        "lw   %[d], 0(%[pr]) \n\t"
        "addi %[pt], %[pt], 4 \n\t"
        "slli %[lo], %[w], 1 \n\t"
        "or   %[lo], %[lo], %[dc] \n\t"
        "srli %[dc], %[w], 31 \n\t"
        "add  %[d], %[d], %[ac] \n\t"
        "sltu %[ac], %[d], %[ac] \n\t"
        "add  %[d], %[d], %[lo] \n\t"
        "sltu %[t], %[d], %[lo] \n\t"
        "or   %[ac], %[ac], %[t] \n\t"
        "sw   %[d], 0(%[pr]) \n\t"
        "addi %[pr], %[pr], 4 \n\t"
        "bne  %[pt], %[end], 1b \n\t"
        "add  %[ac], %[ac], %[dc] \n\t"
        "2: \n\t"
        "lw   %[d], 0(%[pr]) \n\t"
        "add  %[d], %[d], %[ac] \n\t"
        "sltu %[ac], %[d], %[ac] \n\t"
        "sw   %[d], 0(%[pr]) \n\t"
        "addi %[pr], %[pr], 4 \n\t"
        "bne  %[pr], %[end2], 2b \n\t"
        : [pr] "+&r" (pr), [pt] "+&r" (pt), [dc] "+&r" (dbl_c), [ac] "+&r" (add_c),
          [w] "=&r" (w), [d] "=&r" (d), [lo] "=&r" (lo), [t] "=&r" (t)
        : [end] "r" (end), [end2] "r" (end2)
        : "memory"
    );
}
#endif /* uECC_RV32_SQUARE_12 */

uECC_VLI_MAYBE_UNUSED uECC_VLI_API void uECC_vli_square(uECC_word_t *result,
                                                        const uECC_word_t *left,
                                                        wordcount_t num_words) {
#if uECC_RV32_SQUARE_12
    if (num_words == 12) { vli_square_12(result, left); return; }
#endif
#if uECC_RV32_SQUARE_8
    if (num_words == 8) { vli_square_8(result, left); return; }
#endif
#if uECC_RV32_SQUARE_6
    if (num_words == 6) { vli_square_6(result, left); return; }
#endif
    uECC_vli_mult(result, left, left, num_words);
}
#define asm_square 1
#endif /* uECC_SQUARE_FUNC */

/* ============================================================================
   secp256r1 Montgomery reduction & fused CIOS multiply (zero multiplies, CT)
   ============================================================================ */

#if uECC_SUPPORTS_secp256r1 && uECC_USE_P256_MONT && uECC_ASM_MMOD
/* Signed 64-bit accumulator (hi=t1, lo=t0) helpers for 32-bit unsigned addends/subtrahends. */
#define uECC_RV32_ACC_ADD(reg) \
    "add  t0, t0, " reg " \n\t" \
    "sltu t3, t0, " reg " \n\t" \
    "add  t1, t1, t3 \n\t"

#define uECC_RV32_ACC_SUB(reg) \
    "sltu t3, t0, " reg " \n\t" \
    "sub  t0, t0, " reg " \n\t" \
    "sub  t1, t1, t3 \n\t"

#define uECC_RV32_ACC_SHIFT(dst) \
    "mv   " dst ", t0 \n\t" \
    "mv   t0, t1 \n\t" \
    "srai t1, t1, 31 \n\t"

#define uECC_RV32_SUB_P_ZERO(dreg, rreg) \
    "sltu t3, " rreg ", t1 \n\t" \
    "sub  " dreg ", " rreg ", t1 \n\t" \
    "mv   t1, t3 \n\t"

#define uECC_RV32_SEL_STORE(rreg, dreg, off) \
    "xor  t3, " rreg ", " dreg " \n\t" \
    "and  t3, t3, t1 \n\t" \
    "xor  t3, t3, " rreg " \n\t" \
    "sw   t3, " #off "(a0) \n\t"

/* Constant-time conditional subtraction of p = (FF,FF,FF,0,0,0,1,FF) from
   (topreg, s11, s10, s9, a7, a6, a5, a4, a3) and store to a0[0..7].
   Exploits p_i = -1 => r_i - (2^32-1) - (1-c) = r_i + c - 2^32. */
#define uECC_RV32_P256_SUB_SEL_STORE(topreg) \
    "addi  s1, a3, 1 \n\t" \
    "sltiu t1, s1, 1 \n\t" \
    "add   s2, a4, t1 \n\t" \
    "sltu  t1, s2, t1 \n\t" \
    "add   s3, a5, t1 \n\t" \
    "sltu  t1, s3, t1 \n\t" \
    "xori  t1, t1, 1 \n\t" \
    uECC_RV32_SUB_P_ZERO("s4", "a6") \
    uECC_RV32_SUB_P_ZERO("s5", "a7") \
    uECC_RV32_SUB_P_ZERO("s6", "s9") \
    "addi  t3, t1, 1 \n\t" \
    "sltu  t1, s10, t3 \n\t" \
    "sub   s7, s10, t3 \n\t" \
    "xori  t1, t1, 1 \n\t" \
    "add   s8, s11, t1 \n\t" \
    "sltu  t1, s8, t1 \n\t" \
    "or    t1, t1, " topreg " \n\t" \
    "sub   t1, zero, t1 \n\t" \
    uECC_RV32_SEL_STORE("a3", "s1", 0) \
    uECC_RV32_SEL_STORE("a4", "s2", 4) \
    uECC_RV32_SEL_STORE("a5", "s3", 8) \
    uECC_RV32_SEL_STORE("a6", "s4", 12) \
    uECC_RV32_SEL_STORE("a7", "s5", 16) \
    uECC_RV32_SEL_STORE("s9", "s6", 20) \
    uECC_RV32_SEL_STORE("s10", "s7", 24) \
    uECC_RV32_SEL_STORE("s11", "s8", 28)

/* Computes result = product * 2^-256 mod p (secp256r1), zero multiplies, constant time. */
uECC_NOINLINE
static void vli_mmod_fast_secp256r1(uECC_word_t *result, uECC_word_t *product) {
    register uECC_word_t *a0 __asm__("a0") = result;
    register uECC_word_t *a1 __asm__("a1") = product;
    __asm__ volatile (
        /* m0..m2 = t[0..2] */
        "lw   s1, 0(a1) \n\t"
        "lw   s2, 4(a1) \n\t"
        "lw   s3, 8(a1) \n\t"
        /* (t0, m5, m4, m3) = t[3..5] + m[0..2] */
        "lw   t2, 12(a1) \n\t"
        "add  s4, t2, s1 \n\t"
        "sltu t0, s4, s1 \n\t"
        "lw   t2, 16(a1) \n\t"
        "add  s5, t2, t0 \n\t"
        "sltu t0, s5, t0 \n\t"
        "add  s5, s5, s2 \n\t"
        "sltu t3, s5, s2 \n\t"
        "or   t0, t0, t3 \n\t"
        "lw   t2, 20(a1) \n\t"
        "add  s6, t2, t0 \n\t"
        "sltu t0, s6, t0 \n\t"
        "add  s6, s6, s3 \n\t"
        "sltu t3, s6, s3 \n\t"
        "or   t0, t0, t3 \n\t"
        /* (t1:t0) = (0:u), then s6 = t[6] + u + m0 + m3 */
        "li   t1, 0 \n\t"
        "lw   t2, 24(a1) \n\t"
        uECC_RV32_ACC_ADD("t2")
        uECC_RV32_ACC_ADD("s1")
        uECC_RV32_ACC_ADD("s4")
        uECC_RV32_ACC_SHIFT("s7")   /* m6 = s7 */
        /* s7 = t[7] + c1 + m1 + m4 - m0 */
        "lw   t2, 28(a1) \n\t"
        uECC_RV32_ACC_ADD("t2")
        uECC_RV32_ACC_ADD("s2")
        uECC_RV32_ACC_ADD("s5")
        uECC_RV32_ACC_SUB("s1")
        uECC_RV32_ACC_SHIFT("s8")   /* m7 = s8 */
        /* r0 = t[8] + c2 + m0 + m2 + m5 - m1 */
        "lw   t2, 32(a1) \n\t"
        uECC_RV32_ACC_ADD("t2")
        uECC_RV32_ACC_ADD("s1")
        uECC_RV32_ACC_ADD("s3")
        uECC_RV32_ACC_ADD("s6")
        uECC_RV32_ACC_SUB("s2")
        uECC_RV32_ACC_SHIFT("a3")   /* r0 = a3 */
        /* r1 = t[9] + c + m1 + m3 + m6 - m2 */
        "lw   t2, 36(a1) \n\t"
        uECC_RV32_ACC_ADD("t2")
        uECC_RV32_ACC_ADD("s2")
        uECC_RV32_ACC_ADD("s4")
        uECC_RV32_ACC_ADD("s7")
        uECC_RV32_ACC_SUB("s3")
        uECC_RV32_ACC_SHIFT("a4")   /* r1 = a4 */
        /* r2 = t[10] + c + m2 + m4 + m7 - m3 */
        "lw   t2, 40(a1) \n\t"
        uECC_RV32_ACC_ADD("t2")
        uECC_RV32_ACC_ADD("s3")
        uECC_RV32_ACC_ADD("s5")
        uECC_RV32_ACC_ADD("s8")
        uECC_RV32_ACC_SUB("s4")
        uECC_RV32_ACC_SHIFT("a5")   /* r2 = a5 */
        /* r3 = t[11] + c + m3 + m5 - m4 */
        "lw   t2, 44(a1) \n\t"
        uECC_RV32_ACC_ADD("t2")
        uECC_RV32_ACC_ADD("s4")
        uECC_RV32_ACC_ADD("s6")
        uECC_RV32_ACC_SUB("s5")
        uECC_RV32_ACC_SHIFT("a6")   /* r3 = a6 */
        /* r4 = t[12] + c + m4 + m6 - m5 */
        "lw   t2, 48(a1) \n\t"
        uECC_RV32_ACC_ADD("t2")
        uECC_RV32_ACC_ADD("s5")
        uECC_RV32_ACC_ADD("s7")
        uECC_RV32_ACC_SUB("s6")
        uECC_RV32_ACC_SHIFT("a7")   /* r4 = a7 */
        /* r5 = t[13] + c + m5 + m7 - m6 */
        "lw   t2, 52(a1) \n\t"
        uECC_RV32_ACC_ADD("t2")
        uECC_RV32_ACC_ADD("s6")
        uECC_RV32_ACC_ADD("s8")
        uECC_RV32_ACC_SUB("s7")
        uECC_RV32_ACC_SHIFT("s9")   /* r5 = s9 */
        /* r6 = t[14] + c + m6 - m7 */
        "lw   t2, 56(a1) \n\t"
        uECC_RV32_ACC_ADD("t2")
        uECC_RV32_ACC_ADD("s7")
        uECC_RV32_ACC_SUB("s8")
        uECC_RV32_ACC_SHIFT("s10")  /* r6 = s10 */
        /* r7 = t[15] + c + m7; top = t1 (0 or 1) */
        "lw   t2, 60(a1) \n\t"
        uECC_RV32_ACC_ADD("t2")
        uECC_RV32_ACC_ADD("s8")
        "mv   s11, t0 \n\t"         /* r7 = s11 */
        "mv   t0, t1 \n\t"          /* top = t0 */
        uECC_RV32_P256_SUB_SEL_STORE("t0")
        : "+r" (a0), "+r" (a1)
        :
        : "a3", "a4", "a5", "a6", "a7",
          "t0", "t1", "t2", "t3",
          "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11",
          "memory"
    );
}
#define asm_mmod_fast_secp256r1 1

#if uECC_RV32_P256_FUSED && uECC_RV32_MULT_8
/* Zero-stack CIOS secp256r1 Montgomery multiply: result = left * right * 2^-256 mod p.
   Since p = 2^256 - 2^224 + 2^192 + 2^96 - 1 == -1 (mod 2^32), each CIOS step uses
   m = T[0] (held in t6) with zero extra multiplies, adding m * (2^224 - 2^192 + 2^160 + 2^64) after
   shifting right by 32 bits. Alias-safe for any overlap between result, left, and right. */
#define uECC_RV32_CIOS_P256_RED \
    "add   a5, a5, t6 \n\t" \
    "sltu  t1, a5, t6 \n\t" \
    "add   a6, a6, t1 \n\t" \
    "sltu  t1, a6, t1 \n\t" \
    "add   a7, a7, t1 \n\t" \
    "sltu  t1, a7, t1 \n\t" \
    "add   s9, s9, t1 \n\t" \
    "sltu  t1, s9, t1 \n\t" \
    "add   s9, s9, t6 \n\t" \
    "sltu  t4, s9, t6 \n\t" \
    "or    t1, t1, t4 \n\t" \
    "sltu  t4, s10, t6 \n\t" \
    "sub   s10, s10, t6 \n\t" \
    "add   s10, s10, t1 \n\t" \
    "sltu  t1, s10, t1 \n\t" \
    "sub   t6, t6, t4 \n\t" \
    "add   s11, s11, t6 \n\t" \
    "sltu  t4, s11, t6 \n\t" \
    "add   s11, s11, t1 \n\t" \
    "sltu  t1, s11, t1 \n\t" \
    "or    t1, t1, t4 \n\t" \
    "add   t5, t5, t1 \n\t"

uECC_NOINLINE
static void vli_field_mult_secp256r1(uECC_word_t *result,
                                     const uECC_word_t *left,
                                     const uECC_word_t *right) {
    register uECC_word_t *a0 __asm__("a0") = result;
    register const uECC_word_t *a1 __asm__("a1") = left;
    register const uECC_word_t *a2 __asm__("a2") = right;
    __asm__ volatile (
        "lw    s1, 0(a2) \n\t"
        "lw    s2, 4(a2) \n\t"
        "lw    s3, 8(a2) \n\t"
        "lw    s4, 12(a2) \n\t"
        "lw    s5, 16(a2) \n\t"
        "lw    s6, 20(a2) \n\t"
        "lw    s7, 24(a2) \n\t"
        "lw    s8, 28(a2) \n\t"
        "addi  a2, a1, 32 \n\t"
        /* Row 0 */
        "lw    t0, 0(a1) \n\t"
        "addi  a1, a1, 4 \n\t"
        "mul   t6, t0, s1 \n\t"
        "mulhu t1, t0, s1 \n\t"
        uECC_RV32_MUL0("a3", "t0", "s2")
        uECC_RV32_MUL0("a4", "t0", "s3")
        uECC_RV32_MUL0("a5", "t0", "s4")
        uECC_RV32_MUL0("a6", "t0", "s5")
        uECC_RV32_MUL0("a7", "t0", "s6")
        uECC_RV32_MUL0("s9", "t0", "s7")
        uECC_RV32_MUL0("s10", "t0", "s8")
        "mv    s11, t1 \n\t"
        "li    t5, 0 \n\t"
        uECC_RV32_CIOS_P256_RED
        /* Rows 1..7 */
        "1: \n\t"
        "lw    t0, 0(a1) \n\t"
        "addi  a1, a1, 4 \n\t"
        uECC_RV32_MAC0("t6", "t0", "s1", "a3")
        uECC_RV32_MAC("a3", "t1", "t0", "s2", "a4")
        uECC_RV32_MAC("a4", "t1", "t0", "s3", "a5")
        uECC_RV32_MAC("a5", "t1", "t0", "s4", "a6")
        uECC_RV32_MAC("a6", "t1", "t0", "s5", "a7")
        uECC_RV32_MAC("a7", "t1", "t0", "s6", "s9")
        uECC_RV32_MAC("s9", "t1", "t0", "s7", "s10")
        uECC_RV32_MAC("s10", "t1", "t0", "s8", "s11")
        "add   s11, t5, t1 \n\t"
        "sltu  t5, s11, t1 \n\t"
        uECC_RV32_CIOS_P256_RED
        "bne   a1, a2, 1b \n\t"
        uECC_RV32_P256_SUB_SEL_STORE("t5")
        : "+r" (a0), "+r" (a1), "+r" (a2)
        :
        : "a3", "a4", "a5", "a6", "a7",
          "t0", "t1", "t2", "t3", "t4", "t5", "t6",
          "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11",
          "memory"
    );
}
#define asm_field_mult_secp256r1 1
#undef uECC_RV32_CIOS_P256_RED
#endif /* uECC_RV32_P256_FUSED && uECC_RV32_MULT_8 */

#undef uECC_RV32_ACC_ADD
#undef uECC_RV32_ACC_SUB
#undef uECC_RV32_ACC_SHIFT
#undef uECC_RV32_SUB_P_ZERO
#undef uECC_RV32_SEL_STORE
#undef uECC_RV32_P256_SUB_SEL_STORE
#endif /* uECC_SUPPORTS_secp256r1 && uECC_USE_P256_MONT && uECC_ASM_MMOD */

#if uECC_RV32_HAS_FAST_MULT
#undef uECC_RV32_MUL0
#undef uECC_RV32_MAC0
#undef uECC_RV32_MAC
#endif

/* ============================================================================
   secp256k1 Crandall fast reduction (p = 2^256 - 2^32 - 977, constant-time)
   ============================================================================ */

#if uECC_SUPPORTS_secp256k1 && uECC_ASM_MMOD
#define uECC_RV32_K256_COL(dst, off_lo, off_hi) \
    "lw    t2, " #off_lo "(a1) \n\t" \
    "lw    t3, " #off_hi "(a1) \n\t" \
    "mul   t4, t3, s1 \n\t" \
    "mulhu t5, t3, s1 \n\t" \
    "add   t4, t4, t1 \n\t" \
    "sltu  t6, t4, t1 \n\t" \
    "add   t5, t5, t6 \n\t" \
    "add   t4, t4, t2 \n\t" \
    "sltu  t6, t4, t2 \n\t" \
    "add   t5, t5, t6 \n\t" \
    "add   " dst ", t4, t0 \n\t" \
    "sltu  t6, " dst ", t0 \n\t" \
    "add   t1, t5, t6 \n\t" \
    "mv    t0, t3 \n\t"

/* Computes result = product mod p (secp256k1) in registers using only 4 callee-saved regs
   (s1, s9..s11). Alias-safe for result == product. */
uECC_NOINLINE
static void vli_mmod_fast_secp256k1(uECC_word_t *result, uECC_word_t *product) {
    register uECC_word_t *a0 __asm__("a0") = result;
    register uECC_word_t *a1 __asm__("a1") = product;
    __asm__ volatile (
        "li    s1, 977 \n\t"
        /* Pass 1: (t1, a3..a7, s9..s11) = lo + hi * 977 + hi * 2^32 */
        "lw    t2, 0(a1) \n\t"
        "lw    t0, 32(a1) \n\t"
        "mul   t4, t0, s1 \n\t"
        "mulhu t1, t0, s1 \n\t"
        "add   a3, t4, t2 \n\t"
        "sltu  t6, a3, t2 \n\t"
        "add   t1, t1, t6 \n\t"
        uECC_RV32_K256_COL("a4",  4, 36)
        uECC_RV32_K256_COL("a5",  8, 40)
        uECC_RV32_K256_COL("a6", 12, 44)
        uECC_RV32_K256_COL("a7", 16, 48)
        uECC_RV32_K256_COL("s9", 20, 52)
        uECC_RV32_K256_COL("s10", 24, 56)
        uECC_RV32_K256_COL("s11", 28, 60)
        /* 33-bit carry (t2, t1) = t1 + hi[7](t0); fold (t2*2^32 + t1) * (2^32 + 977) */
        "add   t1, t1, t0 \n\t"
        "sltu  t2, t1, t0 \n\t"
        "mul   t3, t1, s1 \n\t"
        "mulhu t4, t1, s1 \n\t"
        "add   t4, t4, t1 \n\t"
        "sltu  t5, t4, t1 \n\t"
        "sub   t6, zero, t2 \n\t"
        "and   t6, t6, s1 \n\t"
        "add   t4, t4, t6 \n\t"
        "sltu  t6, t4, t6 \n\t"
        "add   t5, t5, t2 \n\t"
        "add   t5, t5, t6 \n\t"
        /* Pass 2: r += (t5, t4, t3) -> top carry in t0 (0 or 1) */
        "add   a3, a3, t3 \n\t"
        "sltu  t1, a3, t3 \n\t"
        "add   a4, a4, t1 \n\t"
        "sltu  t1, a4, t1 \n\t"
        "add   a4, a4, t4 \n\t"
        "sltu  t6, a4, t4 \n\t"
        "or    t1, t1, t6 \n\t"
        "add   a5, a5, t1 \n\t"
        "sltu  t1, a5, t1 \n\t"
        "add   a5, a5, t5 \n\t"
        "sltu  t6, a5, t5 \n\t"
        "or    t1, t1, t6 \n\t"
        "add   a6, a6, t1 \n\t"
        "sltu  t1, a6, t1 \n\t"
        "add   a7, a7, t1 \n\t"
        "sltu  t1, a7, t1 \n\t"
        "add   s9, s9, t1 \n\t"
        "sltu  t1, s9, t1 \n\t"
        "add   s10, s10, t1 \n\t"
        "sltu  t1, s10, t1 \n\t"
        "add   s11, s11, t1 \n\t"
        "sltu  t0, s11, t1 \n\t"
        /* Pass 3: test r >= p via carry out of r + (2^32 + 977) */
        "addi  t2, a3, 977 \n\t"
        "sltiu t1, t2, 977 \n\t"
        "addi  t1, t1, 1 \n\t"
        "add   t2, a4, t1 \n\t"
        "sltu  t1, t2, t1 \n\t"
        "and   t2, a5, a6 \n\t"
        "and   t2, t2, a7 \n\t"
        "and   t2, t2, s9 \n\t"
        "and   t2, t2, s10 \n\t"
        "and   t2, t2, s11 \n\t"
        "addi  t2, t2, 1 \n\t"
        "sltiu t2, t2, 1 \n\t"
        "and   t1, t1, t2 \n\t"
        /* take = t0 | t1 (0 or 1); conditionally add take * (2^32 + 977) and store */
        "or    t0, t0, t1 \n\t"
        "sub   t1, zero, t0 \n\t"
        "andi  t2, t1, 977 \n\t"
        "add   a3, a3, t2 \n\t"
        "sltu  t1, a3, t2 \n\t"
        "sw    a3, 0(a0) \n\t"
        "add   t1, t1, t0 \n\t"
        "add   a4, a4, t1 \n\t"
        "sltu  t1, a4, t1 \n\t"
        "sw    a4, 4(a0) \n\t"
        "add   a5, a5, t1 \n\t"
        "sltu  t1, a5, t1 \n\t"
        "sw    a5, 8(a0) \n\t"
        "add   a6, a6, t1 \n\t"
        "sltu  t1, a6, t1 \n\t"
        "sw    a6, 12(a0) \n\t"
        "add   a7, a7, t1 \n\t"
        "sltu  t1, a7, t1 \n\t"
        "sw    a7, 16(a0) \n\t"
        "add   s9, s9, t1 \n\t"
        "sltu  t1, s9, t1 \n\t"
        "sw    s9, 20(a0) \n\t"
        "add   s10, s10, t1 \n\t"
        "sltu  t1, s10, t1 \n\t"
        "sw    s10, 24(a0) \n\t"
        "add   s11, s11, t1 \n\t"
        "sw    s11, 28(a0) \n\t"
        : "+r" (a0), "+r" (a1)
        :
        : "a3", "a4", "a5", "a6", "a7",
          "t0", "t1", "t2", "t3", "t4", "t5", "t6",
          "s1", "s9", "s10", "s11",
          "memory"
    );
}
#define asm_mmod_fast_secp256k1 1
#undef uECC_RV32_K256_COL
#endif /* uECC_SUPPORTS_secp256k1 && uECC_ASM_MMOD */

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
    uint32_t st = (uint32_t)n2 * 4u;
    uECC_word_t *oy = out + nw_u;

    for (j = 0; j + 4u <= n2; j += 4u) {
        const uECC_word_t *p = tbl + j;
        uint32_t a0 = 0, a1 = 0, a2 = 0, a3 = 0, k = 0, mask, t0, t1, t2, t3;
        __asm__ volatile (
            "1: \n\t"
            "xor   %[mask], %[k], %[idx] \n\t"
            "sltiu %[mask], %[mask], 1 \n\t"
            "sub   %[mask], zero, %[mask] \n\t"
            "lw    %[t0], 0(%[p]) \n\t"
            "lw    %[t1], 4(%[p]) \n\t"
            "lw    %[t2], 8(%[p]) \n\t"
            "lw    %[t3], 12(%[p]) \n\t"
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
            : [idx] "r" ((uint32_t)idx), [st] "r" (st), [pts] "r" ((uint32_t)uECC_COMB_PTS)
            : "memory"
        );
        out[j] = a0;
        out[j + 1] = a1;
        out[j + 2] = a2;
        out[j + 3] = a3;
    }
    if (j < n2) { /* 2 * num_words = 10 or 14: last 2 words */
        const uECC_word_t *p = tbl + j;
        uint32_t a0 = 0, a1 = 0, k = 0, mask, t0, t1;
        __asm__ volatile (
            "1: \n\t"
            "xor   %[mask], %[k], %[idx] \n\t"
            "sltiu %[mask], %[mask], 1 \n\t"
            "sub   %[mask], zero, %[mask] \n\t"
            "lw    %[t0], 0(%[p]) \n\t"
            "lw    %[t1], 4(%[p]) \n\t"
            "add   %[p], %[p], %[st] \n\t"
            "and   %[t0], %[t0], %[mask] \n\t"
            "and   %[t1], %[t1], %[mask] \n\t"
            "or    %[a0], %[a0], %[t0] \n\t"
            "or    %[a1], %[a1], %[t1] \n\t"
            "addi  %[k], %[k], 1 \n\t"
            "bne   %[k], %[pts], 1b \n\t"
            : [a0] "+&r" (a0), [a1] "+&r" (a1), [k] "+&r" (k), [p] "+&r" (p),
              [mask] "=&r" (mask), [t0] "=&r" (t0), [t1] "=&r" (t1)
            : [idx] "r" ((uint32_t)idx), [st] "r" (st), [pts] "r" ((uint32_t)uECC_COMB_PTS)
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
   Constant-time generic Montgomery reduction (Brainpool curves)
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
            "lw    %[d], 0(%[p]) \n\t"
            "mul   %[m], %[d], %[inv] \n\t"
            "mv    %[pr], %[p] \n\t"
            "mv    %[pm], %[mod] \n\t"
            "li    %[c], 0 \n\t"
            "2: \n\t"
            "lw    %[b], 0(%[pm]) \n\t"
            "lw    %[d], 0(%[pr]) \n\t"
            "addi  %[pm], %[pm], 4 \n\t"
            "mul   %[p0], %[m], %[b] \n\t"
            "mulhu %[p1], %[m], %[b] \n\t"
            "add   %[p0], %[p0], %[c] \n\t"
            "sltu  %[t], %[p0], %[c] \n\t"
            "add   %[p1], %[p1], %[t] \n\t"
            "add   %[d], %[d], %[p0] \n\t"
            "sltu  %[t], %[d], %[p0] \n\t"
            "add   %[c], %[p1], %[t] \n\t"
            "sw    %[d], 0(%[pr]) \n\t"
            "addi  %[pr], %[pr], 4 \n\t"
            "bne   %[pm], %[endm], 2b \n\t"
            /* Add carry + top_carry into product[i + n] */
            "lw    %[d], 0(%[pr]) \n\t"
            "add   %[d], %[d], %[c] \n\t"
            "sltu  %[t], %[d], %[c] \n\t"
            "add   %[d], %[d], %[tc] \n\t"
            "sltu  %[tc], %[d], %[tc] \n\t"
            "add   %[tc], %[tc], %[t] \n\t"
            "sw    %[d], 0(%[pr]) \n\t"
            "addi  %[p], %[p], 4 \n\t"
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

#endif /* _UECC_ASM_RISCV32_H_ */
