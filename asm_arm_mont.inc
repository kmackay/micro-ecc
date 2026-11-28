/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

/* Constant-time generic Montgomery reduction (uECC_vli_mont_redc) and fused
   8-word CIOS Montgomery multiplication (uECC_vli_mont_mult on UMAAL) for ARM,
   Thumb-2, and Thumb-1. Included by asm_arm.inc when uECC_USE_MONT_REDC != 0. */

#ifndef _UECC_ASM_ARM_MONT_H_
#define _UECC_ASM_ARM_MONT_H_

#if (uECC_PLATFORM != uECC_arm_thumb) && uECC_ARM_USE_UMAAL

#if uECC_ARM_NEED_8
/* Zero-spill 8-word (256-bit) UMAAL Montgomery reduction: result = product * R^-1 mod mod.
   Keeps the active 8-word window in r4..r11 and propagates the top carry in CPSR.C. */
__attribute__((noinline))
static void arm_mont_redc_8(uint32_t *result, uint32_t *product,
                            const uint32_t *mod, uint32_t m0inv) {
    register uint32_t *r0 __asm__("r0") = result;
    register uint32_t *r1 __asm__("r1") = product;
    register const uint32_t *r2 __asm__("r2") = mod;
    register uint32_t r3 __asm__("r3") = m0inv;
    __asm__ volatile (
        ".syntax unified \n\t"
        "push  {r0} \n\t"
        "ldmia r1!, {r4, r5, r6, r7, r8, r9, r10, r11} \n\t"
        "adds  r4, r4, #0 \n\t"
        /* Row 0: active window r4..r11. */
        "mul   r12, r4, r3 \n\t"
        "mov   lr, #0 \n\t"
        "ldr   r0, [r2, #0] \n\t"
        "umaal r4, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #4] \n\t"
        "umaal r5, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #8] \n\t"
        "umaal r6, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #12] \n\t"
        "umaal r7, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #16] \n\t"
        "umaal r8, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #20] \n\t"
        "umaal r9, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #24] \n\t"
        "umaal r10, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #28] \n\t"
        "umaal r11, lr, r12, r0 \n\t"
        "ldr   r0, [r1], #4 \n\t"
        "adcs  r4, r0, lr \n\t"
        /* Row 1: active window r5..r4. */
        "mul   r12, r5, r3 \n\t"
        "mov   lr, #0 \n\t"
        "ldr   r0, [r2, #0] \n\t"
        "umaal r5, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #4] \n\t"
        "umaal r6, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #8] \n\t"
        "umaal r7, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #12] \n\t"
        "umaal r8, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #16] \n\t"
        "umaal r9, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #20] \n\t"
        "umaal r10, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #24] \n\t"
        "umaal r11, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #28] \n\t"
        "umaal r4, lr, r12, r0 \n\t"
        "ldr   r0, [r1], #4 \n\t"
        "adcs  r5, r0, lr \n\t"
        /* Row 2: active window r6..r5. */
        "mul   r12, r6, r3 \n\t"
        "mov   lr, #0 \n\t"
        "ldr   r0, [r2, #0] \n\t"
        "umaal r6, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #4] \n\t"
        "umaal r7, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #8] \n\t"
        "umaal r8, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #12] \n\t"
        "umaal r9, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #16] \n\t"
        "umaal r10, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #20] \n\t"
        "umaal r11, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #24] \n\t"
        "umaal r4, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #28] \n\t"
        "umaal r5, lr, r12, r0 \n\t"
        "ldr   r0, [r1], #4 \n\t"
        "adcs  r6, r0, lr \n\t"
        /* Row 3: active window r7..r6. */
        "mul   r12, r7, r3 \n\t"
        "mov   lr, #0 \n\t"
        "ldr   r0, [r2, #0] \n\t"
        "umaal r7, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #4] \n\t"
        "umaal r8, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #8] \n\t"
        "umaal r9, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #12] \n\t"
        "umaal r10, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #16] \n\t"
        "umaal r11, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #20] \n\t"
        "umaal r4, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #24] \n\t"
        "umaal r5, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #28] \n\t"
        "umaal r6, lr, r12, r0 \n\t"
        "ldr   r0, [r1], #4 \n\t"
        "adcs  r7, r0, lr \n\t"
        /* Row 4: active window r8..r7. */
        "mul   r12, r8, r3 \n\t"
        "mov   lr, #0 \n\t"
        "ldr   r0, [r2, #0] \n\t"
        "umaal r8, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #4] \n\t"
        "umaal r9, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #8] \n\t"
        "umaal r10, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #12] \n\t"
        "umaal r11, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #16] \n\t"
        "umaal r4, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #20] \n\t"
        "umaal r5, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #24] \n\t"
        "umaal r6, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #28] \n\t"
        "umaal r7, lr, r12, r0 \n\t"
        "ldr   r0, [r1], #4 \n\t"
        "adcs  r8, r0, lr \n\t"
        /* Row 5: active window r9..r8. */
        "mul   r12, r9, r3 \n\t"
        "mov   lr, #0 \n\t"
        "ldr   r0, [r2, #0] \n\t"
        "umaal r9, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #4] \n\t"
        "umaal r10, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #8] \n\t"
        "umaal r11, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #12] \n\t"
        "umaal r4, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #16] \n\t"
        "umaal r5, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #20] \n\t"
        "umaal r6, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #24] \n\t"
        "umaal r7, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #28] \n\t"
        "umaal r8, lr, r12, r0 \n\t"
        "ldr   r0, [r1], #4 \n\t"
        "adcs  r9, r0, lr \n\t"
        /* Row 6: active window r10..r9. */
        "mul   r12, r10, r3 \n\t"
        "mov   lr, #0 \n\t"
        "ldr   r0, [r2, #0] \n\t"
        "umaal r10, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #4] \n\t"
        "umaal r11, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #8] \n\t"
        "umaal r4, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #12] \n\t"
        "umaal r5, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #16] \n\t"
        "umaal r6, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #20] \n\t"
        "umaal r7, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #24] \n\t"
        "umaal r8, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #28] \n\t"
        "umaal r9, lr, r12, r0 \n\t"
        "ldr   r0, [r1], #4 \n\t"
        "adcs  r10, r0, lr \n\t"
        /* Row 7: active window r11..r10. */
        "mul   r12, r11, r3 \n\t"
        "mov   lr, #0 \n\t"
        "ldr   r0, [r2, #0] \n\t"
        "umaal r11, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #4] \n\t"
        "umaal r4, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #8] \n\t"
        "umaal r5, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #12] \n\t"
        "umaal r6, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #16] \n\t"
        "umaal r7, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #20] \n\t"
        "umaal r8, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #24] \n\t"
        "umaal r9, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #28] \n\t"
        "umaal r10, lr, r12, r0 \n\t"
        "ldr   r0, [r1], #4 \n\t"
        "adcs  r11, r0, lr \n\t"
        /* Final constant-time reduction: t = C * 2^256 + (r11..r4) < 2 * mod. */
        "mov   r3, #0 \n\t"
        "adc   r3, r3, #0 \n\t"
        "pop   {r0} \n\t"
        "stmia r0, {r4, r5, r6, r7, r8, r9, r10, r11} \n\t"
        "ldmia r2!, {r1, r12} \n\t"
        "subs  r4, r4, r1 \n\t"
        "sbcs  r5, r5, r12 \n\t"
        "ldmia r2!, {r1, r12} \n\t"
        "sbcs  r6, r6, r1 \n\t"
        "sbcs  r7, r7, r12 \n\t"
        "ldmia r2!, {r1, r12} \n\t"
        "sbcs  r8, r8, r1 \n\t"
        "sbcs  r9, r9, r12 \n\t"
        "ldmia r2,  {r1, r12} \n\t"
        "sbcs  r10, r10, r1 \n\t"
        "sbcs  r11, r11, r12 \n\t"
        /* r3 = 0xFFFFFFFF iff carry_out == 0 && borrow == 1 (keep t), else 0 (keep t - mod). */
        "adc   r3, r3, #0 \n\t"
        "subs  r3, r3, #1 \n\t"
        "sbcs  r3, r3, r3 \n\t"
        "ldr   r1, [r0, #0] \n\t"
        "eor   r1, r1, r4 \n\t"
        "and   r1, r1, r3 \n\t"
        "eor   r4, r4, r1 \n\t"
        "ldr   r1, [r0, #4] \n\t"
        "eor   r1, r1, r5 \n\t"
        "and   r1, r1, r3 \n\t"
        "eor   r5, r5, r1 \n\t"
        "ldr   r1, [r0, #8] \n\t"
        "eor   r1, r1, r6 \n\t"
        "and   r1, r1, r3 \n\t"
        "eor   r6, r6, r1 \n\t"
        "ldr   r1, [r0, #12] \n\t"
        "eor   r1, r1, r7 \n\t"
        "and   r1, r1, r3 \n\t"
        "eor   r7, r7, r1 \n\t"
        "ldr   r1, [r0, #16] \n\t"
        "eor   r1, r1, r8 \n\t"
        "and   r1, r1, r3 \n\t"
        "eor   r8, r8, r1 \n\t"
        "ldr   r1, [r0, #20] \n\t"
        "eor   r1, r1, r9 \n\t"
        "and   r1, r1, r3 \n\t"
        "eor   r9, r9, r1 \n\t"
        "ldr   r1, [r0, #24] \n\t"
        "eor   r1, r1, r10 \n\t"
        "and   r1, r1, r3 \n\t"
        "eor   r10, r10, r1 \n\t"
        "ldr   r1, [r0, #28] \n\t"
        "eor   r1, r1, r11 \n\t"
        "and   r1, r1, r3 \n\t"
        "eor   r11, r11, r1 \n\t"
        "stmia r0, {r4, r5, r6, r7, r8, r9, r10, r11} \n\t"
        RESUME_SYNTAX
        : "+r" (r0), "+r" (r1), "+r" (r2), "+r" (r3)
        :
        : "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r14", "cc", "memory"
    );
}

/* Fused 8-word (256-bit) CIOS UMAAL Montgomery multiplication:
   result = left * right * R^-1 mod mod. result may alias left or right. */
__attribute__((noinline))
static void arm_mont_mult_8(uint32_t *result, const uint32_t *left,
                            const uint32_t *right, const uint32_t *mod,
                            uint32_t m0inv) {
    uint32_t args[3];
    args[0] = (uint32_t)(uintptr_t)left;
    args[1] = (uint32_t)(uintptr_t)result;
    args[2] = 0;
    register uint32_t *r0 __asm__("r0") = args;
    register const uint32_t *r1 __asm__("r1") = right;
    register const uint32_t *r2 __asm__("r2") = mod;
    register uint32_t r3 __asm__("r3") = m0inv;
    __asm__ volatile (
        ".syntax unified \n\t"
        /* Push [args_ptr, result_ptr, t8_slot] -> [sp,#0]=left, [sp,#4]=t8, [sp,#8]=result. */
        "ldr   r4, [r0, #0] \n\t"
        "mov   r5, #0 \n\t"
        "ldr   r6, [r0, #4] \n\t"
        "push  {r4, r5, r6} \n\t"
        "mov   r4, #0 \n\t"
        "mov   r5, #0 \n\t"
        "mov   r6, #0 \n\t"
        "mov   r7, #0 \n\t"
        "mov   r8, #0 \n\t"
        "mov   r9, #0 \n\t"
        "mov   r10, #0 \n\t"
        "mov   r11, #0 \n\t"
        "adds  r4, r4, #0 \n\t"
        /* CIOS Row 0: a += left[0] * right, then a = (a + q * mod) / 2^32. */
        "ldr   r0, [sp, #0] \n\t"
        "ldr   r12, [r0, #0] \n\t"
        "mov   lr, #0 \n\t"
        "ldr   r0, [r1, #0] \n\t"
        "umaal r4, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #4] \n\t"
        "umaal r5, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #8] \n\t"
        "umaal r6, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #12] \n\t"
        "umaal r7, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #16] \n\t"
        "umaal r8, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #20] \n\t"
        "umaal r9, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #24] \n\t"
        "umaal r10, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #28] \n\t"
        "umaal r11, lr, r12, r0 \n\t"
        "mov   r0, #0 \n\t"
        "adcs  r0, lr, r0 \n\t"
        "str   r0, [sp, #4] \n\t"
        "mul   r12, r4, r3 \n\t"
        "mov   lr, #0 \n\t"
        "ldr   r0, [r2, #0] \n\t"
        "umaal r4, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #4] \n\t"
        "umaal r5, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #8] \n\t"
        "umaal r6, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #12] \n\t"
        "umaal r7, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #16] \n\t"
        "umaal r8, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #20] \n\t"
        "umaal r9, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #24] \n\t"
        "umaal r10, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #28] \n\t"
        "umaal r11, lr, r12, r0 \n\t"
        "mov   r12, #0 \n\t"
        "adc   r12, r12, #0 \n\t"
        "ldr   r0, [sp, #4] \n\t"
        "adds  r4, r0, lr \n\t"
        "adc   r12, r12, #0 \n\t"
        "lsrs  r12, r12, #1 \n\t"
        /* CIOS Row 1: a += left[1] * right, then a = (a + q * mod) / 2^32. */
        "ldr   r0, [sp, #0] \n\t"
        "ldr   r12, [r0, #4] \n\t"
        "mov   lr, #0 \n\t"
        "ldr   r0, [r1, #0] \n\t"
        "umaal r5, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #4] \n\t"
        "umaal r6, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #8] \n\t"
        "umaal r7, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #12] \n\t"
        "umaal r8, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #16] \n\t"
        "umaal r9, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #20] \n\t"
        "umaal r10, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #24] \n\t"
        "umaal r11, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #28] \n\t"
        "umaal r4, lr, r12, r0 \n\t"
        "mov   r0, #0 \n\t"
        "adcs  r0, lr, r0 \n\t"
        "str   r0, [sp, #4] \n\t"
        "mul   r12, r5, r3 \n\t"
        "mov   lr, #0 \n\t"
        "ldr   r0, [r2, #0] \n\t"
        "umaal r5, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #4] \n\t"
        "umaal r6, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #8] \n\t"
        "umaal r7, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #12] \n\t"
        "umaal r8, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #16] \n\t"
        "umaal r9, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #20] \n\t"
        "umaal r10, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #24] \n\t"
        "umaal r11, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #28] \n\t"
        "umaal r4, lr, r12, r0 \n\t"
        "mov   r12, #0 \n\t"
        "adc   r12, r12, #0 \n\t"
        "ldr   r0, [sp, #4] \n\t"
        "adds  r5, r0, lr \n\t"
        "adc   r12, r12, #0 \n\t"
        "lsrs  r12, r12, #1 \n\t"
        /* CIOS Row 2: a += left[2] * right, then a = (a + q * mod) / 2^32. */
        "ldr   r0, [sp, #0] \n\t"
        "ldr   r12, [r0, #8] \n\t"
        "mov   lr, #0 \n\t"
        "ldr   r0, [r1, #0] \n\t"
        "umaal r6, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #4] \n\t"
        "umaal r7, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #8] \n\t"
        "umaal r8, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #12] \n\t"
        "umaal r9, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #16] \n\t"
        "umaal r10, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #20] \n\t"
        "umaal r11, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #24] \n\t"
        "umaal r4, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #28] \n\t"
        "umaal r5, lr, r12, r0 \n\t"
        "mov   r0, #0 \n\t"
        "adcs  r0, lr, r0 \n\t"
        "str   r0, [sp, #4] \n\t"
        "mul   r12, r6, r3 \n\t"
        "mov   lr, #0 \n\t"
        "ldr   r0, [r2, #0] \n\t"
        "umaal r6, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #4] \n\t"
        "umaal r7, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #8] \n\t"
        "umaal r8, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #12] \n\t"
        "umaal r9, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #16] \n\t"
        "umaal r10, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #20] \n\t"
        "umaal r11, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #24] \n\t"
        "umaal r4, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #28] \n\t"
        "umaal r5, lr, r12, r0 \n\t"
        "mov   r12, #0 \n\t"
        "adc   r12, r12, #0 \n\t"
        "ldr   r0, [sp, #4] \n\t"
        "adds  r6, r0, lr \n\t"
        "adc   r12, r12, #0 \n\t"
        "lsrs  r12, r12, #1 \n\t"
        /* CIOS Row 3: a += left[3] * right, then a = (a + q * mod) / 2^32. */
        "ldr   r0, [sp, #0] \n\t"
        "ldr   r12, [r0, #12] \n\t"
        "mov   lr, #0 \n\t"
        "ldr   r0, [r1, #0] \n\t"
        "umaal r7, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #4] \n\t"
        "umaal r8, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #8] \n\t"
        "umaal r9, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #12] \n\t"
        "umaal r10, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #16] \n\t"
        "umaal r11, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #20] \n\t"
        "umaal r4, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #24] \n\t"
        "umaal r5, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #28] \n\t"
        "umaal r6, lr, r12, r0 \n\t"
        "mov   r0, #0 \n\t"
        "adcs  r0, lr, r0 \n\t"
        "str   r0, [sp, #4] \n\t"
        "mul   r12, r7, r3 \n\t"
        "mov   lr, #0 \n\t"
        "ldr   r0, [r2, #0] \n\t"
        "umaal r7, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #4] \n\t"
        "umaal r8, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #8] \n\t"
        "umaal r9, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #12] \n\t"
        "umaal r10, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #16] \n\t"
        "umaal r11, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #20] \n\t"
        "umaal r4, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #24] \n\t"
        "umaal r5, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #28] \n\t"
        "umaal r6, lr, r12, r0 \n\t"
        "mov   r12, #0 \n\t"
        "adc   r12, r12, #0 \n\t"
        "ldr   r0, [sp, #4] \n\t"
        "adds  r7, r0, lr \n\t"
        "adc   r12, r12, #0 \n\t"
        "lsrs  r12, r12, #1 \n\t"
        /* CIOS Row 4: a += left[4] * right, then a = (a + q * mod) / 2^32. */
        "ldr   r0, [sp, #0] \n\t"
        "ldr   r12, [r0, #16] \n\t"
        "mov   lr, #0 \n\t"
        "ldr   r0, [r1, #0] \n\t"
        "umaal r8, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #4] \n\t"
        "umaal r9, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #8] \n\t"
        "umaal r10, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #12] \n\t"
        "umaal r11, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #16] \n\t"
        "umaal r4, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #20] \n\t"
        "umaal r5, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #24] \n\t"
        "umaal r6, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #28] \n\t"
        "umaal r7, lr, r12, r0 \n\t"
        "mov   r0, #0 \n\t"
        "adcs  r0, lr, r0 \n\t"
        "str   r0, [sp, #4] \n\t"
        "mul   r12, r8, r3 \n\t"
        "mov   lr, #0 \n\t"
        "ldr   r0, [r2, #0] \n\t"
        "umaal r8, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #4] \n\t"
        "umaal r9, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #8] \n\t"
        "umaal r10, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #12] \n\t"
        "umaal r11, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #16] \n\t"
        "umaal r4, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #20] \n\t"
        "umaal r5, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #24] \n\t"
        "umaal r6, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #28] \n\t"
        "umaal r7, lr, r12, r0 \n\t"
        "mov   r12, #0 \n\t"
        "adc   r12, r12, #0 \n\t"
        "ldr   r0, [sp, #4] \n\t"
        "adds  r8, r0, lr \n\t"
        "adc   r12, r12, #0 \n\t"
        "lsrs  r12, r12, #1 \n\t"
        /* CIOS Row 5: a += left[5] * right, then a = (a + q * mod) / 2^32. */
        "ldr   r0, [sp, #0] \n\t"
        "ldr   r12, [r0, #20] \n\t"
        "mov   lr, #0 \n\t"
        "ldr   r0, [r1, #0] \n\t"
        "umaal r9, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #4] \n\t"
        "umaal r10, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #8] \n\t"
        "umaal r11, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #12] \n\t"
        "umaal r4, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #16] \n\t"
        "umaal r5, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #20] \n\t"
        "umaal r6, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #24] \n\t"
        "umaal r7, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #28] \n\t"
        "umaal r8, lr, r12, r0 \n\t"
        "mov   r0, #0 \n\t"
        "adcs  r0, lr, r0 \n\t"
        "str   r0, [sp, #4] \n\t"
        "mul   r12, r9, r3 \n\t"
        "mov   lr, #0 \n\t"
        "ldr   r0, [r2, #0] \n\t"
        "umaal r9, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #4] \n\t"
        "umaal r10, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #8] \n\t"
        "umaal r11, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #12] \n\t"
        "umaal r4, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #16] \n\t"
        "umaal r5, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #20] \n\t"
        "umaal r6, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #24] \n\t"
        "umaal r7, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #28] \n\t"
        "umaal r8, lr, r12, r0 \n\t"
        "mov   r12, #0 \n\t"
        "adc   r12, r12, #0 \n\t"
        "ldr   r0, [sp, #4] \n\t"
        "adds  r9, r0, lr \n\t"
        "adc   r12, r12, #0 \n\t"
        "lsrs  r12, r12, #1 \n\t"
        /* CIOS Row 6: a += left[6] * right, then a = (a + q * mod) / 2^32. */
        "ldr   r0, [sp, #0] \n\t"
        "ldr   r12, [r0, #24] \n\t"
        "mov   lr, #0 \n\t"
        "ldr   r0, [r1, #0] \n\t"
        "umaal r10, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #4] \n\t"
        "umaal r11, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #8] \n\t"
        "umaal r4, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #12] \n\t"
        "umaal r5, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #16] \n\t"
        "umaal r6, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #20] \n\t"
        "umaal r7, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #24] \n\t"
        "umaal r8, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #28] \n\t"
        "umaal r9, lr, r12, r0 \n\t"
        "mov   r0, #0 \n\t"
        "adcs  r0, lr, r0 \n\t"
        "str   r0, [sp, #4] \n\t"
        "mul   r12, r10, r3 \n\t"
        "mov   lr, #0 \n\t"
        "ldr   r0, [r2, #0] \n\t"
        "umaal r10, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #4] \n\t"
        "umaal r11, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #8] \n\t"
        "umaal r4, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #12] \n\t"
        "umaal r5, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #16] \n\t"
        "umaal r6, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #20] \n\t"
        "umaal r7, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #24] \n\t"
        "umaal r8, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #28] \n\t"
        "umaal r9, lr, r12, r0 \n\t"
        "mov   r12, #0 \n\t"
        "adc   r12, r12, #0 \n\t"
        "ldr   r0, [sp, #4] \n\t"
        "adds  r10, r0, lr \n\t"
        "adc   r12, r12, #0 \n\t"
        "lsrs  r12, r12, #1 \n\t"
        /* CIOS Row 7: a += left[7] * right, then a = (a + q * mod) / 2^32. */
        "ldr   r0, [sp, #0] \n\t"
        "ldr   r12, [r0, #28] \n\t"
        "mov   lr, #0 \n\t"
        "ldr   r0, [r1, #0] \n\t"
        "umaal r11, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #4] \n\t"
        "umaal r4, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #8] \n\t"
        "umaal r5, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #12] \n\t"
        "umaal r6, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #16] \n\t"
        "umaal r7, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #20] \n\t"
        "umaal r8, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #24] \n\t"
        "umaal r9, lr, r12, r0 \n\t"
        "ldr   r0, [r1, #28] \n\t"
        "umaal r10, lr, r12, r0 \n\t"
        "mov   r0, #0 \n\t"
        "adcs  r0, lr, r0 \n\t"
        "str   r0, [sp, #4] \n\t"
        "mul   r12, r11, r3 \n\t"
        "mov   lr, #0 \n\t"
        "ldr   r0, [r2, #0] \n\t"
        "umaal r11, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #4] \n\t"
        "umaal r4, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #8] \n\t"
        "umaal r5, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #12] \n\t"
        "umaal r6, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #16] \n\t"
        "umaal r7, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #20] \n\t"
        "umaal r8, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #24] \n\t"
        "umaal r9, lr, r12, r0 \n\t"
        "ldr   r0, [r2, #28] \n\t"
        "umaal r10, lr, r12, r0 \n\t"
        "mov   r12, #0 \n\t"
        "adc   r12, r12, #0 \n\t"
        "ldr   r0, [sp, #4] \n\t"
        "adds  r11, r0, lr \n\t"
        "adc   r12, r12, #0 \n\t"
        "lsrs  r12, r12, #1 \n\t"
        "add   sp, sp, #8 \n\t"
        /* Final constant-time reduction: t = C * 2^256 + (r11..r4) < 2 * mod. */
        "mov   r3, #0 \n\t"
        "adc   r3, r3, #0 \n\t"
        "pop   {r0} \n\t"
        "stmia r0, {r4, r5, r6, r7, r8, r9, r10, r11} \n\t"
        "ldmia r2!, {r1, r12} \n\t"
        "subs  r4, r4, r1 \n\t"
        "sbcs  r5, r5, r12 \n\t"
        "ldmia r2!, {r1, r12} \n\t"
        "sbcs  r6, r6, r1 \n\t"
        "sbcs  r7, r7, r12 \n\t"
        "ldmia r2!, {r1, r12} \n\t"
        "sbcs  r8, r8, r1 \n\t"
        "sbcs  r9, r9, r12 \n\t"
        "ldmia r2,  {r1, r12} \n\t"
        "sbcs  r10, r10, r1 \n\t"
        "sbcs  r11, r11, r12 \n\t"
        /* r3 = 0xFFFFFFFF iff carry_out == 0 && borrow == 1 (keep t), else 0 (keep t - mod). */
        "adc   r3, r3, #0 \n\t"
        "subs  r3, r3, #1 \n\t"
        "sbcs  r3, r3, r3 \n\t"
        "ldr   r1, [r0, #0] \n\t"
        "eor   r1, r1, r4 \n\t"
        "and   r1, r1, r3 \n\t"
        "eor   r4, r4, r1 \n\t"
        "ldr   r1, [r0, #4] \n\t"
        "eor   r1, r1, r5 \n\t"
        "and   r1, r1, r3 \n\t"
        "eor   r5, r5, r1 \n\t"
        "ldr   r1, [r0, #8] \n\t"
        "eor   r1, r1, r6 \n\t"
        "and   r1, r1, r3 \n\t"
        "eor   r6, r6, r1 \n\t"
        "ldr   r1, [r0, #12] \n\t"
        "eor   r1, r1, r7 \n\t"
        "and   r1, r1, r3 \n\t"
        "eor   r7, r7, r1 \n\t"
        "ldr   r1, [r0, #16] \n\t"
        "eor   r1, r1, r8 \n\t"
        "and   r1, r1, r3 \n\t"
        "eor   r8, r8, r1 \n\t"
        "ldr   r1, [r0, #20] \n\t"
        "eor   r1, r1, r9 \n\t"
        "and   r1, r1, r3 \n\t"
        "eor   r9, r9, r1 \n\t"
        "ldr   r1, [r0, #24] \n\t"
        "eor   r1, r1, r10 \n\t"
        "and   r1, r1, r3 \n\t"
        "eor   r10, r10, r1 \n\t"
        "ldr   r1, [r0, #28] \n\t"
        "eor   r1, r1, r11 \n\t"
        "and   r1, r1, r3 \n\t"
        "eor   r11, r11, r1 \n\t"
        "stmia r0, {r4, r5, r6, r7, r8, r9, r10, r11} \n\t"
        RESUME_SYNTAX
        : "+r" (r0), "+r" (r1), "+r" (r2), "+r" (r3)
        :
        : "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r14", "cc", "memory"
    );
}
#endif /* uECC_ARM_NEED_8 */

#if uECC_ARM_NEED_12
/* 3-block 4-word-batched UMAAL 12-word (384-bit) Montgomery reduction.
   Each block computes 4 quotients q0..q3 against mod[0..3], sweeps q0..q3 across
   mod[4..11] using a 4-word sliding UMAAL window (7 insns per 4 products), and
   folds the 4-word carry + previous block top carry into T[12+4b..15+4b]. */
__attribute__((noinline))
static void arm_mont_redc_12(uint32_t *result, uint32_t *product,
                             const uint32_t *mod, uint32_t m0inv) {
    register uint32_t *r0 __asm__("r0") = product;
    register const uint32_t *r1 __asm__("r1") = mod;
    register uint32_t r2 __asm__("r2") = 3u;
    register uint32_t r3 __asm__("r3") = m0inv;
    uint32_t carry_out;
    __asm__ volatile (
        ".syntax unified \n\t"
        "mov   r4, #0 \n\t"
        "push  {r4} \n\t"
        "1: \n\t"
        /* Step A: 4x4 diagonal mini-reduction on T[4b..4b+3] with mod[0..3]. */
        "ldmia r1, {r8, r9, r10, r11} \n\t"
        "ldmia r0, {r4, r5, r6, r7} \n\t"
        "mul   r12, r4, r3 \n\t"
        "str   r12, [r0, #0] \n\t"
        "mov   lr, #0 \n\t"
        "umaal r4, lr, r12, r8 \n\t"
        "umaal r5, lr, r12, r9 \n\t"
        "umaal r6, lr, r12, r10 \n\t"
        "umaal r7, lr, r12, r11 \n\t"
        "mov   r4, lr \n\t"
        "mul   r12, r5, r3 \n\t"
        "str   r12, [r0, #4] \n\t"
        "mov   lr, #0 \n\t"
        "umaal r5, lr, r12, r8 \n\t"
        "umaal r6, lr, r12, r9 \n\t"
        "umaal r7, lr, r12, r10 \n\t"
        "umaal r4, lr, r12, r11 \n\t"
        "mov   r5, lr \n\t"
        "mul   r12, r6, r3 \n\t"
        "str   r12, [r0, #8] \n\t"
        "mov   lr, #0 \n\t"
        "umaal r6, lr, r12, r8 \n\t"
        "umaal r7, lr, r12, r9 \n\t"
        "umaal r4, lr, r12, r10 \n\t"
        "umaal r5, lr, r12, r11 \n\t"
        "mov   r6, lr \n\t"
        "mul   r12, r7, r3 \n\t"
        "str   r12, [r0, #12] \n\t"
        "mov   lr, #0 \n\t"
        "umaal r7, lr, r12, r8 \n\t"
        "umaal r4, lr, r12, r9 \n\t"
        "umaal r5, lr, r12, r10 \n\t"
        "umaal r6, lr, r12, r11 \n\t"
        "mov   r7, lr \n\t"
        /* Step B: sweep q0..q3 (r8..r11) across mod[4..11] with window r4..r7. */
        "ldmia r0, {r8, r9, r10, r11} \n\t"
        "ldr   r12, [r1, #16] \n\t"
        "ldr   lr,  [r0, #16] \n\t"
        "umaal r4, lr, r8, r12 \n\t"
        "str   r4, [r0, #16] \n\t"
        "umaal r5, lr, r9, r12 \n\t"
        "umaal r6, lr, r10, r12 \n\t"
        "umaal r7, lr, r11, r12 \n\t"
        "mov   r4, lr \n\t"
        "ldr   r12, [r1, #20] \n\t"
        "ldr   lr,  [r0, #20] \n\t"
        "umaal r5, lr, r8, r12 \n\t"
        "str   r5, [r0, #20] \n\t"
        "umaal r6, lr, r9, r12 \n\t"
        "umaal r7, lr, r10, r12 \n\t"
        "umaal r4, lr, r11, r12 \n\t"
        "mov   r5, lr \n\t"
        "ldr   r12, [r1, #24] \n\t"
        "ldr   lr,  [r0, #24] \n\t"
        "umaal r6, lr, r8, r12 \n\t"
        "str   r6, [r0, #24] \n\t"
        "umaal r7, lr, r9, r12 \n\t"
        "umaal r4, lr, r10, r12 \n\t"
        "umaal r5, lr, r11, r12 \n\t"
        "mov   r6, lr \n\t"
        "ldr   r12, [r1, #28] \n\t"
        "ldr   lr,  [r0, #28] \n\t"
        "umaal r7, lr, r8, r12 \n\t"
        "str   r7, [r0, #28] \n\t"
        "umaal r4, lr, r9, r12 \n\t"
        "umaal r5, lr, r10, r12 \n\t"
        "umaal r6, lr, r11, r12 \n\t"
        "mov   r7, lr \n\t"
        "ldr   r12, [r1, #32] \n\t"
        "ldr   lr,  [r0, #32] \n\t"
        "umaal r4, lr, r8, r12 \n\t"
        "str   r4, [r0, #32] \n\t"
        "umaal r5, lr, r9, r12 \n\t"
        "umaal r6, lr, r10, r12 \n\t"
        "umaal r7, lr, r11, r12 \n\t"
        "mov   r4, lr \n\t"
        "ldr   r12, [r1, #36] \n\t"
        "ldr   lr,  [r0, #36] \n\t"
        "umaal r5, lr, r8, r12 \n\t"
        "str   r5, [r0, #36] \n\t"
        "umaal r6, lr, r9, r12 \n\t"
        "umaal r7, lr, r10, r12 \n\t"
        "umaal r4, lr, r11, r12 \n\t"
        "mov   r5, lr \n\t"
        "ldr   r12, [r1, #40] \n\t"
        "ldr   lr,  [r0, #40] \n\t"
        "umaal r6, lr, r8, r12 \n\t"
        "str   r6, [r0, #40] \n\t"
        "umaal r7, lr, r9, r12 \n\t"
        "umaal r4, lr, r10, r12 \n\t"
        "umaal r5, lr, r11, r12 \n\t"
        "mov   r6, lr \n\t"
        "ldr   r12, [r1, #44] \n\t"
        "ldr   lr,  [r0, #44] \n\t"
        "umaal r7, lr, r8, r12 \n\t"
        "str   r7, [r0, #44] \n\t"
        "umaal r4, lr, r9, r12 \n\t"
        "umaal r5, lr, r10, r12 \n\t"
        "umaal r6, lr, r11, r12 \n\t"
        "mov   r7, lr \n\t"
        /* Step C: fold window r4..r7 + prev top_carry into T[4b+12..4b+15]. */
        "add   r12, r0, #48 \n\t"
        "ldmia r12, {r8, r9, r10, r11} \n\t"
        "ldr   lr, [sp, #0] \n\t"
        "lsrs  lr, lr, #1 \n\t"
        "adcs  r4, r4, r8 \n\t"
        "adcs  r5, r5, r9 \n\t"
        "adcs  r6, r6, r10 \n\t"
        "adcs  r7, r7, r11 \n\t"
        "mov   lr, #0 \n\t"
        "adc   lr, lr, #0 \n\t"
        "str   lr, [sp, #0] \n\t"
        "stmia r12, {r4, r5, r6, r7} \n\t"
        "add   r0, r0, #16 \n\t"
        "subs  r2, r2, #1 \n\t"
        "bne   1b \n\t"
        "pop   {r2} \n\t"
        RESUME_SYNTAX
        : "+r" (r0), "+r" (r1), "+r" (r2), "+r" (r3)
        :
        : "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r14", "cc", "memory"
    );
    carry_out = r2;
    /* Final constant-time reduction: result = T[12..23] - mod if (carry_out || !borrow). */
    {
        uint32_t tmp[12];
        uint32_t borrow = uECC_vli_sub(tmp, product + 12, mod, 12);
        uint32_t mask = (uint32_t)0 - (borrow & (carry_out ^ 1u));
        wordcount_t i;
        uECC_BARRIER_R(mask);
        for (i = 0; i < 12; ++i) {
            result[i] = (product[12 + i] & mask) | (tmp[i] & ~mask);
        }
    }
}
#endif /* uECC_ARM_NEED_12 */

#if uECC_ARM_NEED_8 || uECC_ARM_NEED_12
uECC_MAYBE_UNUSED static void uECC_vli_mont_redc(uECC_word_t *result,
                                                 uECC_word_t *product,
                                                 const uECC_word_t *mod,
                                                 uECC_mont_inv_t m0inv,
                                                 wordcount_t num_words) {
#if uECC_ARM_NEED_8
#if uECC_ARM_NEED_12
    if (num_words == 8)
#else
    (void)num_words;
#endif
    {
        arm_mont_redc_8(result, product, mod, m0inv);
        return;
    }
#endif
#if uECC_ARM_NEED_12
    (void)num_words;
    arm_mont_redc_12(result, product, mod, m0inv);
#endif
}
#define asm_mont_redc 1

#if uECC_ARM_NEED_8
uECC_MAYBE_UNUSED static void uECC_vli_mont_mult(uECC_word_t *result,
                                                 const uECC_word_t *left,
                                                 const uECC_word_t *right,
                                                 const uECC_word_t *mod,
                                                 uECC_mont_inv_t m0inv,
                                                 wordcount_t num_words) {
#if uECC_ARM_NEED_12
    if (num_words == 8) {
        arm_mont_mult_8(result, left, right, mod, m0inv);
        return;
    }
    {
        uECC_word_t product[24];
        uECC_vli_mult(product, left, right, 12);
        arm_mont_redc_12(result, product, mod, m0inv);
    }
#else
    (void)num_words;
    arm_mont_mult_8(result, left, right, mod, m0inv);
#endif
}
#define asm_mont_mult 1
#endif /* uECC_ARM_NEED_8 */
#endif /* uECC_ARM_NEED_8 || uECC_ARM_NEED_12 */

#elif (uECC_PLATFORM != uECC_arm_thumb)

/* 4-word-unrolled UMLAL operand-scanning Montgomery reduction for ARM/Thumb-2
   without UMAAL. Handles any num_words that is a multiple of 4 (e.g. 8, 12). */
uECC_MAYBE_UNUSED __attribute__((noinline))
static void uECC_vli_mont_redc(uECC_word_t *result,
                               uECC_word_t *product,
                               const uECC_word_t *mod,
                               uECC_mont_inv_t m0inv,
                               wordcount_t num_words) {
    uECC_word_t tmp[uECC_MAX_WORDS];
    uint32_t top_carry = 0;
    uint32_t chunks = (uint32_t)(uint8_t)num_words >> 2;
    uint32_t borrow, mask;
    wordcount_t i;
    for (i = 0; i < num_words; ++i) {
        uint32_t q = product[i] * m0inv;
        register uint32_t *r0 __asm__("r0") = product + i;
        register const uint32_t *r1 __asm__("r1") = mod;
        register uint32_t r2 __asm__("r2") = q;
        register uint32_t r3 __asm__("r3") = chunks;
        __asm__ volatile (
            ".syntax unified \n\t"
            "mov   r11, #0 \n\t"
            "1: \n\t"
            "ldmia r1!, {r8, r9, r10, r12} \n\t"
            "ldmia r0,  {r4, r5, r6, r7} \n\t"
            "mov   lr, #0 \n\t"
            "umlal r4, lr, r2, r8 \n\t"
            "adds  r4, r4, r11 \n\t"
            "adc   r11, lr, #0 \n\t"
            "mov   lr, #0 \n\t"
            "umlal r5, lr, r2, r9 \n\t"
            "adds  r5, r5, r11 \n\t"
            "adc   r11, lr, #0 \n\t"
            "mov   lr, #0 \n\t"
            "umlal r6, lr, r2, r10 \n\t"
            "adds  r6, r6, r11 \n\t"
            "adc   r11, lr, #0 \n\t"
            "mov   lr, #0 \n\t"
            "umlal r7, lr, r2, r12 \n\t"
            "adds  r7, r7, r11 \n\t"
            "adc   r11, lr, #0 \n\t"
            "stmia r0!, {r4, r5, r6, r7} \n\t"
            "subs  r3, r3, #1 \n\t"
            "bne   1b \n\t"
            "mov   r3, r11 \n\t"
            RESUME_SYNTAX
            : "+r" (r0), "+r" (r1), "+r" (r2), "+r" (r3)
            :
            : "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r14", "cc", "memory"
        );
        /* Fold carry (r3) + top_carry into product[i + num_words] branchlessly. */
        {
            uint32_t s = product[i + num_words];
            uint32_t c;
            __asm__ volatile (
                ".syntax unified \n\t"
                "mov  %[c], #0 \n\t"
                "adds %[s], %[s], %[k] \n\t"
                "adc  %[c], %[c], #0 \n\t"
                "adds %[s], %[s], %[tc] \n\t"
                "adc  %[tc], %[c], #0 \n\t"
                RESUME_SYNTAX
                : [s] "+r" (s), [tc] "+r" (top_carry), [c] "=&r" (c)
                : [k] "r" (r3)
                : "cc"
            );
            product[i + num_words] = s;
        }
    }
    borrow = uECC_vli_sub(tmp, product + num_words, mod, num_words);
    mask = (uint32_t)0 - (borrow & (top_carry ^ 1u));
    uECC_BARRIER_R(mask);
    for (i = 0; i < num_words; ++i) {
        result[i] = (product[num_words + i] & mask) | (tmp[i] & ~mask);
    }
}
#define asm_mont_redc 1

#else /* uECC_PLATFORM == uECC_arm_thumb */

/* Row-wise Thumb-1 (Cortex-M0) Montgomery reduction: splits q = product[i] * m0inv
   into 16-bit halves once per row and accumulates product[i + j] += q * mod[j]. */
uECC_MAYBE_UNUSED __attribute__((noinline))
static void uECC_vli_mont_redc(uECC_word_t *result,
                               uECC_word_t *product,
                               const uECC_word_t *mod,
                               uECC_mont_inv_t m0inv,
                               wordcount_t num_words) {
    uECC_word_t tmp[uECC_MAX_WORDS];
    uint32_t top_carry = 0;
    uint32_t borrow, mask;
    wordcount_t i;
    for (i = 0; i < num_words; ++i) {
        uint32_t *tp = product + i;
        const uint32_t *mp = mod;
        uint32_t q = product[i] * m0inv;
        uint32_t r4 = (uint32_t)(uintptr_t)(mod + num_words);
        uint32_t r5, r6, r7;
        __asm__ volatile (
            ".syntax unified \n\t"
            "mov  r10, %[r4] \n\t"
            "uxth %[r4], %[q] \n\t"
            "mov  r8, %[r4] \n\t"
            "lsrs %[r4], %[q], #16 \n\t"
            "mov  r9, %[r4] \n\t"
            "movs %[r4], #0 \n\t"
            "1: \n\t"
            "ldmia %[m]!, {%[r5]} \n\t"
            "ldr  %[q], [%[t]] \n\t"
            "uxth %[r6], %[r5] \n\t"
            "lsrs %[r5], %[r5], #16 \n\t"
            "adds %[q], %[q], %[r4] \n\t"
            "mov  %[r4], r9 \n\t"
            "muls %[r4], %[r5] \n\t"
            "movs %[r7], #0 \n\t"
            "adcs %[r4], %[r7] \n\t"
            "mov  %[r7], r8 \n\t"
            "muls %[r5], %[r7] \n\t"
            "muls %[r7], %[r6] \n\t"
            "adds %[q], %[q], %[r7] \n\t"
            "mov  %[r7], r9 \n\t"
            "muls %[r6], %[r7] \n\t"
            "movs %[r7], #0 \n\t"
            "adcs %[r4], %[r7] \n\t"
            "adds %[r5], %[r5], %[r6] \n\t"
            "adcs %[r7], %[r7] \n\t"
            "lsls %[r7], %[r7], #16 \n\t"
            "lsrs %[r6], %[r5], #16 \n\t"
            "lsls %[r5], %[r5], #16 \n\t"
            "adds %[q], %[q], %[r5] \n\t"
            "stmia %[t]!, {%[q]} \n\t"
            "adcs %[r4], %[r6] \n\t"
            "adds %[r4], %[r4], %[r7] \n\t"
            "cmp  %[m], r10 \n\t"
            "bne  1b \n\t"
            /* Fold carry (r4) + top_carry into product[i + num_words] branchlessly. */
            "ldr  %[q], [%[t]] \n\t"
            "movs %[r5], #0 \n\t"
            "adds %[q], %[q], %[r4] \n\t"
            "adcs %[r5], %[r5] \n\t"
            "adds %[q], %[q], %[tc] \n\t"
            "movs %[r6], #0 \n\t"
            "adcs %[r5], %[r6] \n\t"
            "str  %[q], [%[t]] \n\t"
            "movs %[tc], %[r5] \n\t"
            RESUME_SYNTAX
            : [t] "+l" (tp), [m] "+l" (mp), [q] "+l" (q), [tc] "+l" (top_carry),
              [r4] "+l" (r4), [r5] "=&l" (r5), [r6] "=&l" (r6), [r7] "=&l" (r7)
            :
            : "r8", "r9", "r10", "cc", "memory"
        );
    }
    borrow = uECC_vli_sub(tmp, product + num_words, mod, num_words);
    mask = (uint32_t)0 - (borrow & (top_carry ^ 1u));
    uECC_BARRIER_R(mask);
    for (i = 0; i < num_words; ++i) {
        result[i] = (product[num_words + i] & mask) | (tmp[i] & ~mask);
    }
}
#define asm_mont_redc 1

#endif /* ARM sub-architecture */
#endif /* _UECC_ASM_ARM_MONT_H_ */
