/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

/* Stackless-hi ARM / Thumb-2 UMAAL fused secp256k1 field multiplication and
   squaring with inline Crandall reduction modulo p = 2^256 - 2^32 - 977.
   Included by asm_arm.inc when uECC_ARM_SECP256K1_FUSED != 0. */

#ifndef _UECC_ASM_ARM_SECP256K1_FUSED_H_
#define _UECC_ASM_ARM_SECP256K1_FUSED_H_

#if uECC_ARM_SECP256K1_FUSED && uECC_SUPPORTS_secp256k1 && uECC_IS_ARM32_OR_THUMB2 && uECC_ARM_USE_UMAAL

#if (__ARM_ARCH >= 5) || (uECC_PLATFORM == uECC_arm_thumb2)
#define uECC_K1_ARM_RET_POP "pop   {r4-r11, pc} \n\t"
#else
#define uECC_K1_ARM_RET_POP "pop   {r4-r11, lr} \n\t" "bx    lr \n\t"
#endif

#if (uECC_PLATFORM == uECC_arm_thumb2)
#define uECC_K1_STR2(ra, rb, off0, off4) "strd  " #ra ", " #rb ", [sp, #" #off0 "] \n\t"
#else
#define uECC_K1_STR2(ra, rb, off0, off4) \
    "str   " #ra ", [sp, #" #off0 "] \n\t" \
    "str   " #rb ", [sp, #" #off4 "] \n\t"
#endif

/* Shared tail for vli_field_mult_secp256k1 and vli_field_square_secp256k1.
   Entry contract:
     hi[0..7] = {r9, r3, r4, r8, r10, r11, r12, lr}
     [sp +  0..28] = lo[0..7]
     [sp + 32]     = scratch
     [sp + 36]     = result pointer
     [sp + 40]     = saved r2
     [sp + 44..76] = saved {r4-r11, lr}
   Computes result = (lo + 2^256 * hi) mod p, strictly canonical in [0, p - 1]. */
__attribute__((naked, noinline, used, visibility("hidden")))
void uECC_secp256k1_reduce_tail(void) __asm__("uECC_secp256k1_reduce_tail");
__attribute__((naked, noinline, used, visibility("hidden")))
void uECC_secp256k1_reduce_tail(void) {
    __asm__ volatile (
        ".syntax unified \n\t"
        /* r6 = 977 (1024 - 47), r7 = 0 (UMAAL carry). */
        "mov   r6, #1024 \n\t"
        "sub   r6, r6, #47 \n\t"
        "mov   r7, #0 \n\t"
        /* Lower half: pop lo[0..3] -> {r0, r1, r2, r5}; interleave UMAAL (*977)
           with adds/adcs (+hi * 2^32). UMAAL and POP do not modify CPSR flags. */
        "pop   {r0, r1, r2, r5} \n\t"
        "umaal r0, r7, r9, r6 \n\t"
        "adds  r1, r1, r9 \n\t"
        "umaal r1, r7, r3, r6 \n\t"
        "adcs  r2, r2, r3 \n\t"
        "umaal r2, r7, r4, r6 \n\t"
        "adcs  r5, r5, r4 \n\t"
        "umaal r5, r7, r8, r6 \n\t"
        "mov   r3, r5 \n\t"
        /* Upper half: pop lo[4..5] -> {r4, r5}, finish hi[3], then pop lo[6..7] -> {r8, r9}. */
        "pop   {r4, r5} \n\t"
        "adcs  r4, r4, r8 \n\t"
        "pop   {r8, r9} \n\t"
        "umaal r4, r7, r10, r6 \n\t"
        "adcs  r5, r5, r10 \n\t"
        "umaal r5, r7, r11, r6 \n\t"
        "adcs  r8, r8, r11 \n\t"
        "umaal r8, r7, r12, r6 \n\t"
        "adcs  r9, r9, r12 \n\t"
        "umaal r9, r7, lr, r6 \n\t"
        /* Top carry T = (r10 : r12) = hi[7] + r7 + C (< 2^32 + 978). */
        "mov   r10, #0 \n\t"
        "adcs  r12, lr, r7 \n\t"
        "adc   r10, r10, #0 \n\t"
        /* Fold T * (2^32 + 977) into acc[0..7] = {r0, r1, r2, r3, r4, r5, r8, r9}. */
        "mov   r11, #0 \n\t"
        "umaal r0, r11, r12, r6 \n\t"
        "mla   r11, r10, r6, r11 \n\t"
        "adds  r12, r12, r11 \n\t"
        "adc   r10, r10, #0 \n\t"
        "mov   r11, #0 \n\t"
        "adds  r1, r1, r12 \n\t"
        "adcs  r2, r2, r10 \n\t"
        "adcs  r3, r3, #0 \n\t"
        "adcs  r4, r4, #0 \n\t"
        "adcs  r5, r5, #0 \n\t"
        "adcs  r8, r8, #0 \n\t"
        "adcs  r9, r9, #0 \n\t"
        "adcs  r11, r11, #0 \n\t"
        /* Now (r11 * 2^256 + acc) < 2 * p, with r11 in {0, 1}.
           Reduce canonically mod p = 2^256 - (2^32 + 977). */
#if !uECC_CONSTANT_TIME
        "bne   1f \n\t"
        "cmn   r9, #1 \n\t"
        "bne   2f \n\t"
        "1: \n\t"
#endif
        /* Constant-time check (acc >= p): C=1 iff acc[2..7] == ~0 and (acc[1]:acc[0]) >= p[1:0]. */
        "and   r12, r2, r3 \n\t"
        "and   r12, r12, r4 \n\t"
        "and   r12, r12, r5 \n\t"
        "and   r12, r12, r8 \n\t"
        "and   r12, r12, r9 \n\t"
        "adds  r7, r0, r6 \n\t"
        "adcs  r7, r1, #1 \n\t"
        "adcs  r7, r12, #0 \n\t"
        /* Since value < 2*p, r11 and C cannot both be 1 -> r11 = (c2 | (acc >= p)) in {0, 1}. */
        "adc   r11, r11, #0 \n\t"
        "mul   r12, r11, r6 \n\t"
        "adds  r0, r0, r12 \n\t"
        "adcs  r1, r1, r11 \n\t"
        "adcs  r2, r2, #0 \n\t"
        "adcs  r3, r3, #0 \n\t"
        "adcs  r4, r4, #0 \n\t"
        "adcs  r5, r5, #0 \n\t"
        "adcs  r8, r8, #0 \n\t"
        "adc   r9, r9, #0 \n\t"
#if !uECC_CONSTANT_TIME
        "2: \n\t"
#endif
        /* Pop [scratch, result, saved_r2], store result[0..7], and return. */
        "pop   {r6, r10, r11} \n\t"
        "stm   r10, {r0, r1, r2, r3, r4, r5, r8, r9} \n\t"
        uECC_K1_ARM_RET_POP
        RESUME_SYNTAX
    );
}

/* Fused secp256k1 field multiplication: result = (left * right) mod p.
   5+3 UMAAL passes keeping hi[0..7] entirely in registers (zero 512-bit stack buffer). */
__attribute__((naked, noinline))
static void vli_field_mult_secp256k1(uint32_t *result uECC_MAYBE_UNUSED,
                                     const uint32_t *left uECC_MAYBE_UNUSED,
                                     const uint32_t *right uECC_MAYBE_UNUSED) {
    __asm__ volatile (
        ".syntax unified \n\t"
        "push  {r0, r2, r4-r11, lr} \n\t"
        "sub   sp, sp, #36 \n\t"
        /* Pass 1: b[0..4] in r3-r7; load a in pairs with ldmia r1!, {r0, r2}. */
        "ldmia r2, {r3, r4, r5, r6, r7} \n\t"
        "ldmia r1!, {r0, r2} \n\t"
        "umull r8, r9, r3, r0 \n\t"
        "str   r8, [sp, #0] \n\t"
        "mov   r10, #0 \n\t"
        "umaal r9, r10, r4, r0 \n\t"
        "mov   r11, #0 \n\t"
        "umaal r10, r11, r5, r0 \n\t"
        "mov   r12, #0 \n\t"
        "umaal r11, r12, r6, r0 \n\t"
        "mov   lr, #0 \n\t"
        "umaal r12, lr, r7, r0 \n\t"
        "mov   r8, #0 \n\t"
        "umaal r8, r9, r3, r2 \n\t"
        "str   r8, [sp, #4] \n\t"
        "umaal r9, r10, r4, r2 \n\t"
        "umaal r10, r11, r5, r2 \n\t"
        "umaal r11, r12, r6, r2 \n\t"
        "umaal r12, lr, r7, r2 \n\t"
        "ldmia r1!, {r0, r2} \n\t"
        "mov   r8, #0 \n\t"
        "umaal r8, r9, r3, r0 \n\t"
        "str   r8, [sp, #8] \n\t"
        "umaal r9, r10, r4, r0 \n\t"
        "umaal r10, r11, r5, r0 \n\t"
        "umaal r11, r12, r6, r0 \n\t"
        "umaal r12, lr, r7, r0 \n\t"
        "mov   r8, #0 \n\t"
        "umaal r8, r9, r3, r2 \n\t"
        "str   r8, [sp, #12] \n\t"
        "umaal r9, r10, r4, r2 \n\t"
        "umaal r10, r11, r5, r2 \n\t"
        "umaal r11, r12, r6, r2 \n\t"
        "umaal r12, lr, r7, r2 \n\t"
        "ldmia r1!, {r0, r2} \n\t"
        "mov   r8, #0 \n\t"
        "umaal r8, r9, r3, r0 \n\t"
        "str   r8, [sp, #16] \n\t"
        "umaal r9, r10, r4, r0 \n\t"
        "umaal r10, r11, r5, r0 \n\t"
        "umaal r11, r12, r6, r0 \n\t"
        "umaal r12, lr, r7, r0 \n\t"
        "mov   r8, #0 \n\t"
        "umaal r8, r9, r3, r2 \n\t"
        "str   r8, [sp, #20] \n\t"
        "umaal r9, r10, r4, r2 \n\t"
        "umaal r10, r11, r5, r2 \n\t"
        "umaal r11, r12, r6, r2 \n\t"
        "umaal r12, lr, r7, r2 \n\t"
        "ldmia r1, {r0, r2} \n\t"
        "mov   r8, #0 \n\t"
        "umaal r8, r9, r3, r0 \n\t"
        "str   r8, [sp, #24] \n\t"
        "umaal r9, r10, r4, r0 \n\t"
        "umaal r10, r11, r5, r0 \n\t"
        "umaal r11, r12, r6, r0 \n\t"
        "umaal r12, lr, r7, r0 \n\t"
        "mov   r8, #0 \n\t"
        "umaal r8, r9, r3, r2 \n\t"
        "str   r8, [sp, #28] \n\t"
        "umaal r9, r10, r4, r2 \n\t"
        "str   r9, [sp, #32] \n\t"
        "umaal r10, r11, r5, r2 \n\t"
        "umaal r11, r12, r6, r2 \n\t"
        "umaal r12, lr, r7, r2 \n\t"
        /* Pass 2: b[5..7] in r5-r7; finalize lo[5..7] and keep hi[0..7] in registers. */
        "ldr   r2, [sp, #40] \n\t"
        "add   r2, r2, #20 \n\t"
        "ldmia r2, {r5, r6, r7} \n\t"
        "sub   r1, r1, #24 \n\t"
        "add   r0, sp, #20 \n\t"
        "ldmia r0, {r3, r4, r8} \n\t"
        "ldmia r1!, {r0, r2} \n\t"
        "mov   r9, #0 \n\t"
        "umaal r3, r9, r5, r0 \n\t"
        "str   r3, [sp, #20] \n\t"
        "umaal r4, r9, r6, r0 \n\t"
        "umaal r8, r9, r7, r0 \n\t"
        "mov   r3, #0 \n\t"
        "umaal r4, r3, r5, r2 \n\t"
        "str   r4, [sp, #24] \n\t"
        "umaal r8, r3, r6, r2 \n\t"
        "umaal r9, r3, r7, r2 \n\t"
        "ldmia r1!, {r0, r2} \n\t"
        "mov   r4, #0 \n\t"
        "umaal r8, r4, r5, r0 \n\t"
        "str   r8, [sp, #28] \n\t"
        "umaal r9, r4, r6, r0 \n\t"
        "umaal r3, r4, r7, r0 \n\t"
        "ldr   r8, [sp, #32] \n\t"
        "umaal r9, r8, r5, r2 \n\t"
        "umaal r3, r8, r6, r2 \n\t"
        "umaal r4, r8, r7, r2 \n\t"
        "ldmia r1!, {r0, r2} \n\t"
        "umaal r3, r10, r5, r0 \n\t"
        "umaal r4, r10, r6, r0 \n\t"
        "umaal r8, r10, r7, r0 \n\t"
        "umaal r4, r11, r5, r2 \n\t"
        "umaal r8, r11, r6, r2 \n\t"
        "umaal r10, r11, r7, r2 \n\t"
        "ldmia r1, {r0, r2} \n\t"
        "umaal r8, r12, r5, r0 \n\t"
        "umaal r10, r12, r6, r0 \n\t"
        "umaal r11, r12, r7, r0 \n\t"
        "umaal r10, lr, r5, r2 \n\t"
        "umaal r11, lr, r6, r2 \n\t"
        "umaal r12, lr, r7, r2 \n\t"
        "b     uECC_secp256k1_reduce_tail \n\t"
        RESUME_SYNTAX
    );
}
#define asm_field_mult_secp256k1 1

#if uECC_SQUARE_FUNC
/* Fused secp256k1 field squaring: result = (left^2) mod p.
   Computes lo[0..7] on stack and keeps hi[0..7] directly in registers. */
__attribute__((naked, noinline))
static void vli_field_square_secp256k1(uint32_t *result uECC_MAYBE_UNUSED,
                                       const uint32_t *left uECC_MAYBE_UNUSED) {
    __asm__ volatile (
        ".syntax unified \n\t"
        "push  {r0, r2, r4-r11, lr} \n\t"
        "sub   sp, sp, #36 \n\t"
        "ldmia r1!, {r2-r6} \n\t"
        "mov   r0, #2 \n\t"
        "umull r7, r8, r2, r3 \n\t"
        "mov   r9, #0 \n\t"
        "umaal r9, r8, r2, r4 \n\t"
        "mov   r10, #0 \n\t"
        "umaal r10, r8, r2, r5 \n\t"
        "mov   r11, #0 \n\t"
        "umaal r11, r8, r2, r6 \n\t"
        "umull r12, lr, r2, r2 \n\t"
        "mov   r2, #0 \n\t"
        "umaal lr, r2, r7, r0 \n\t"
        uECC_K1_STR2(r12, lr, 0, 4)
        "mov   r7, #0 \n\t"
        "umaal r10, r7, r3, r4 \n\t"
        "umaal r11, r7, r3, r5 \n\t"
        "umaal r8, r7, r3, r6 \n\t"
        "umull r12, lr, r3, r3 \n\t"
        "umaal r12, r2, r9, r0 \n\t"
        "umaal lr, r2, r10, r0 \n\t"
        uECC_K1_STR2(r12, lr, 8, 12)
        "mov   r9, #0 \n\t"
        "umaal r8, r9, r4, r5 \n\t"
        "umaal r7, r9, r4, r6 \n\t"
        "mov   r10, #0 \n\t"
        "umaal r9, r10, r5, r6 \n\t"
        "ldmia r1, {r3, r4, r5} \n\t"
        "ldr   r6, [r1, #-20] \n\t"
        "mov   r12, #0 \n\t"
        "umaal r8, r12, r6, r3 \n\t"
        "umaal r7, r12, r6, r4 \n\t"
        "umaal r9, r12, r6, r5 \n\t"
        "ldr   r6, [r1, #-12] \n\t"
        "umull r6, lr, r6, r6 \n\t"
        "umaal r6, r2, r11, r0 \n\t"
        "umaal lr, r2, r8, r0 \n\t"
        uECC_K1_STR2(r6, lr, 16, 20)
        "ldr   r6, [r1, #-16] \n\t"
        "mov   r8, #0 \n\t"
        "umaal r7, r8, r6, r3 \n\t"
        "umaal r9, r8, r6, r4 \n\t"
        "umaal r12, r8, r6, r5 \n\t"
        "ldr   r6, [r1, #-12] \n\t"
        "mov   r11, #0 \n\t"
        "umaal r9, r11, r6, r3 \n\t"
        "umaal r12, r11, r6, r4 \n\t"
        "umaal r8, r11, r6, r5 \n\t"
        "ldr   r6, [r1, #-8] \n\t"
        "umaal r12, r10, r6, r3 \n\t"
        "umaal r8, r10, r6, r4 \n\t"
        "umaal r11, r10, r6, r5 \n\t"
        "umull r6, lr, r6, r6 \n\t"
        "umaal r6, r2, r7, r0 \n\t"
        "umaal lr, r2, r9, r0 \n\t"
        uECC_K1_STR2(r6, lr, 24, 28)
        /* Produce hi[0..7] directly in {r9, r3, r4, r8, r10, r11, r12, lr}. */
        "ldr   r6, [r1, #-4] \n\t"
        "mov   r7, #0 \n\t"
        "umaal r8, r7, r6, r3 \n\t"
        "umaal r11, r7, r6, r4 \n\t"
        "umaal r10, r7, r6, r5 \n\t"
        "umull r9, r1, r6, r6 \n\t"
        "umaal r9, r2, r12, r0 \n\t"
        "umaal r1, r2, r8, r0 \n\t"
        "mov   r6, #0 \n\t"
        "umaal r10, r6, r3, r4 \n\t"
        "umaal r7, r6, r3, r5 \n\t"
        "umull r12, r8, r3, r3 \n\t"
        "mov   r3, r1 \n\t"
        "umaal r12, r2, r11, r0 \n\t"
        "umaal r8, r2, r10, r0 \n\t"
        "mov   r1, #0 \n\t"
        "umaal r6, r1, r4, r5 \n\t"
        "umull r10, r11, r4, r4 \n\t"
        "mov   r4, r12 \n\t"
        "umaal r10, r2, r7, r0 \n\t"
        "umaal r11, r2, r6, r0 \n\t"
        "umull r12, lr, r5, r5 \n\t"
        "umaal r12, r2, r1, r0 \n\t"
        "add   lr, lr, r2 \n\t"
        "b     uECC_secp256k1_reduce_tail \n\t"
        RESUME_SYNTAX
    );
}
#define asm_field_square_secp256k1 1
#endif /* uECC_SQUARE_FUNC */

#undef uECC_K1_STR2
#undef uECC_K1_ARM_RET_POP

#endif /* uECC_ARM_SECP256K1_FUSED && uECC_SUPPORTS_secp256k1 && uECC_IS_ARM32_OR_THUMB2 && uECC_ARM_USE_UMAAL */

#endif /* _UECC_ASM_ARM_SECP256K1_FUSED_H_ */
