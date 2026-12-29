/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

#ifndef _UECC_ASM_RISCV_NOMUL_H_
#define _UECC_ASM_RISCV_NOMUL_H_

/* Constant-time software multiplication for M-less RISC-V cores (RV32I, RV32E/RV32EC, RV64I,
   where __riscv_mul is not defined).

   Uses only base RV32I/RV64I instructions and at most 6 live registers, so it works on both
   32-register (RV32I/RV64I) and 16-register (RV32E/RV32EC) cores across -O0..-O3 without
   requiring -fomit-frame-pointer. Loop counts depend strictly on the fixed bit width (32 or 64)
   with zero operand-dependent branches, avoiding libgcc/compiler-rt's variable-time __mulsi3,
   __muldi3, and __multi3 helpers under uECC_CONSTANT_TIME=1 (and protecting unblinded
   Curve25519/Ed25519 even when uECC_CONSTANT_TIME=0). */

#if (__riscv_xlen == 32)

/* Branchless 32x32 -> 64-bit unsigned multiply (13 instructions/bit, 6 registers). */
uECC_NOINLINE uECC_MAYBE_UNUSED
static uint64_t uECC_rv32_mul_u32(uint32_t a, uint32_t b) {
    uint32_t hi = 0u, lo = b, cnt = 32u, tmp, c;
    __asm__ volatile (
        "1: \n\t"
        "andi %[tmp], %[lo], 1 \n\t"
        "neg  %[tmp], %[tmp] \n\t"
        "and  %[tmp], %[tmp], %[a] \n\t"
        "add  %[hi], %[hi], %[tmp] \n\t"
        "sltu %[c], %[hi], %[tmp] \n\t"
        "slli %[tmp], %[hi], 31 \n\t"
        "srli %[lo], %[lo], 1 \n\t"
        "or   %[lo], %[lo], %[tmp] \n\t"
        "srli %[hi], %[hi], 1 \n\t"
        "slli %[c], %[c], 31 \n\t"
        "or   %[hi], %[hi], %[c] \n\t"
        "addi %[cnt], %[cnt], -1 \n\t"
        "bnez %[cnt], 1b \n\t"
        : [hi] "+&r" (hi), [lo] "+&r" (lo), [cnt] "+&r" (cnt),
          [tmp] "=&r" (tmp), [c] "=&r" (c)
        : [a] "r" (a)
    );
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

/* Branchless 32x32 -> 32-bit low unsigned multiply (8 instructions/bit, 5 registers). */
uECC_NOINLINE uECC_MAYBE_UNUSED
static uint32_t uECC_rv32_mul_lo_u32(uint32_t a, uint32_t b) {
    uint32_t res = 0u, aa = a, bb = b, cnt = 32u, tmp;
    __asm__ volatile (
        "1: \n\t"
        "andi %[tmp], %[bb], 1 \n\t"
        "neg  %[tmp], %[tmp] \n\t"
        "and  %[tmp], %[tmp], %[aa] \n\t"
        "add  %[res], %[res], %[tmp] \n\t"
        "slli %[aa], %[aa], 1 \n\t"
        "srli %[bb], %[bb], 1 \n\t"
        "addi %[cnt], %[cnt], -1 \n\t"
        "bnez %[cnt], 1b \n\t"
        : [res] "+&r" (res), [aa] "+&r" (aa), [bb] "+&r" (bb),
          [cnt] "+&r" (cnt), [tmp] "=&r" (tmp)
    );
    return res;
}

#define uECC_MUL_U32_TO_U64(a, b) uECC_rv32_mul_u32((uint32_t)(a), (uint32_t)(b))
#define uECC_RV_MUL_LO_U32(a, b)  uECC_rv32_mul_lo_u32((uint32_t)(a), (uint32_t)(b))

#if (uECC_WORD_SIZE == 4)
    #define uECC_MUL_WORD(a, b)    uECC_rv32_mul_u32((uint32_t)(a), (uint32_t)(b))
    #define uECC_MUL_WORD_LO(a, b) uECC_rv32_mul_lo_u32((uint32_t)(a), (uint32_t)(b))
#else /* uECC_WORD_SIZE == 1 or 2 */
    #define uECC_MUL_WORD(a, b)    ((uECC_dword_t)uECC_rv32_mul_lo_u32((uint32_t)(a), (uint32_t)(b)))
    #define uECC_MUL_WORD_LO(a, b) ((uECC_word_t)uECC_rv32_mul_lo_u32((uint32_t)(a), (uint32_t)(b)))
#endif

#elif (__riscv_xlen == 64)

/* Branchless 32x32 -> 64-bit unsigned multiply in 64-bit registers (8 instructions/bit, 5 regs). */
uECC_NOINLINE uECC_MAYBE_UNUSED
static uint64_t uECC_rv64_mul_u32(uint32_t a, uint32_t b) {
    uint64_t res = 0u, aa = (uint64_t)a, bb = (uint64_t)b, cnt = 32u, tmp;
    __asm__ volatile (
        "1: \n\t"
        "andi %[tmp], %[bb], 1 \n\t"
        "neg  %[tmp], %[tmp] \n\t"
        "and  %[tmp], %[tmp], %[aa] \n\t"
        "add  %[res], %[res], %[tmp] \n\t"
        "slli %[aa], %[aa], 1 \n\t"
        "srli %[bb], %[bb], 1 \n\t"
        "addi %[cnt], %[cnt], -1 \n\t"
        "bnez %[cnt], 1b \n\t"
        : [res] "+&r" (res), [aa] "+&r" (aa), [bb] "+&r" (bb),
          [cnt] "+&r" (cnt), [tmp] "=&r" (tmp)
    );
    return res;
}

#if (uECC_WORD_SIZE == 8)

#if SUPPORTS_INT128
/* Branchless 64x64 -> 128-bit unsigned multiply (13 instructions/bit, 6 registers). */
uECC_NOINLINE uECC_MAYBE_UNUSED
static uECC_dword_t uECC_rv64_mul_u64(uint64_t a, uint64_t b) {
    uint64_t hi = 0u, lo = b, cnt = 64u, tmp, c;
    __asm__ volatile (
        "1: \n\t"
        "andi %[tmp], %[lo], 1 \n\t"
        "neg  %[tmp], %[tmp] \n\t"
        "and  %[tmp], %[tmp], %[a] \n\t"
        "add  %[hi], %[hi], %[tmp] \n\t"
        "sltu %[c], %[hi], %[tmp] \n\t"
        "slli %[tmp], %[hi], 63 \n\t"
        "srli %[lo], %[lo], 1 \n\t"
        "or   %[lo], %[lo], %[tmp] \n\t"
        "srli %[hi], %[hi], 1 \n\t"
        "slli %[c], %[c], 63 \n\t"
        "or   %[hi], %[hi], %[c] \n\t"
        "addi %[cnt], %[cnt], -1 \n\t"
        "bnez %[cnt], 1b \n\t"
        : [hi] "+&r" (hi), [lo] "+&r" (lo), [cnt] "+&r" (cnt),
          [tmp] "=&r" (tmp), [c] "=&r" (c)
        : [a] "r" (a)
    );
    return ((uECC_dword_t)hi << 64) | (uECC_dword_t)lo;
}
#define uECC_MUL_WORD(a, b) uECC_rv64_mul_u64((uint64_t)(a), (uint64_t)(b))
#endif /* SUPPORTS_INT128 */

/* Branchless 64x64 -> 64-bit low unsigned multiply (8 instructions/bit, 5 registers). */
uECC_NOINLINE uECC_MAYBE_UNUSED
static uint64_t uECC_rv64_mul_lo_u64(uint64_t a, uint64_t b) {
    uint64_t res = 0u, aa = a, bb = b, cnt = 64u, tmp;
    __asm__ volatile (
        "1: \n\t"
        "andi %[tmp], %[bb], 1 \n\t"
        "neg  %[tmp], %[tmp] \n\t"
        "and  %[tmp], %[tmp], %[aa] \n\t"
        "add  %[res], %[res], %[tmp] \n\t"
        "slli %[aa], %[aa], 1 \n\t"
        "srli %[bb], %[bb], 1 \n\t"
        "addi %[cnt], %[cnt], -1 \n\t"
        "bnez %[cnt], 1b \n\t"
        : [res] "+&r" (res), [aa] "+&r" (aa), [bb] "+&r" (bb),
          [cnt] "+&r" (cnt), [tmp] "=&r" (tmp)
    );
    return res;
}
#define uECC_MUL_WORD_LO(a, b) uECC_rv64_mul_lo_u64((uint64_t)(a), (uint64_t)(b))

#else /* uECC_WORD_SIZE == 1, 2, or 4 on RV64I */
    #define uECC_MUL_WORD(a, b)    ((uECC_dword_t)uECC_rv64_mul_u32((uint32_t)(a), (uint32_t)(b)))
    #define uECC_MUL_WORD_LO(a, b) ((uECC_word_t)uECC_rv64_mul_u32((uint32_t)(a), (uint32_t)(b)))
#endif /* uECC_WORD_SIZE == 8 */

#define uECC_MUL_U32_TO_U64(a, b) uECC_rv64_mul_u32((uint32_t)(a), (uint32_t)(b))
#define uECC_RV_MUL_LO_U32(a, b)  ((uint32_t)uECC_rv64_mul_u32((uint32_t)(a), (uint32_t)(b)))

#endif /* __riscv_xlen */

/* Branchless signed 32x32 -> 64-bit multiply for SafeGCD (s30_update_de / s30_update_fg):
   for two's-complement a, b in [-2^31, 2^31 - 1],
   a * b == ua * ub - ((s_a * ub + s_b * ua) << 32) (mod 2^64). */
uECC_NOINLINE uECC_MAYBE_UNUSED
static int64_t uECC_rv_mul_s32(int32_t a, int32_t b) {
    uint32_t ua = (uint32_t)a;
    uint32_t ub = (uint32_t)b;
    uint64_t prod = uECC_MUL_U32_TO_U64(ua, ub);
    uint32_t ma = (uint32_t)0u - (ua >> 31);
    uint32_t mb = (uint32_t)0u - (ub >> 31);
    uint32_t corr;
    uECC_BARRIER_R(ma);
    uECC_BARRIER_R(mb);
    corr = (uint32_t)((ma & ub) + (mb & ua));
    return (int64_t)(prod - ((uint64_t)corr << 32));
}

#define S30_MAC(acc, a, b) ((acc) += uECC_rv_mul_s32((int32_t)(a), (int32_t)(b)))
#define S30_MUL_LO(a, b)   uECC_RV_MUL_LO_U32((a), (b))
#define S14_MAC(acc, a, b) \
    ((acc) += (int32_t)uECC_RV_MUL_LO_U32((uint32_t)(int32_t)(a), (uint32_t)(int32_t)(b)))
#define S14_MUL_LO(a, b)   ((uint16_t)uECC_RV_MUL_LO_U32((uint32_t)(a), (uint32_t)(b)))

#endif /* _UECC_ASM_RISCV_NOMUL_H_ */
