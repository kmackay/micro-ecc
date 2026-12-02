/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

#ifndef _UECC_ASM_MSP430_H_
#define _UECC_ASM_MSP430_H_

/* Hardware multiplier selection (see uECC_MSP430_HWMULT in platform-specific.inc): 32 uses the MPY32
   peripheral, 16 the MPY16 one (MPY32 has MPY16-compatible registers, so 32 implies 16),
   0 software multiplication. By default it is detected from the device header. */
/* uECC_MSP430_HWMULT and <msp430.h> (if present) are detected in platform-specific.inc. */

/* CPU variant: MSP430X (CPUX) instructions available, and the large memory model (20-bit
   pointers; data, stack and code may be above 64 KB). */
#if defined(__MSP430X__)
    #define uECC_MSP430_CPUX 1
#else
    #define uECC_MSP430_CPUX 0
#endif
#if defined(__MSP430X_LARGE__)
    #define uECC_MSP430_LARGE 1
#else
    #define uECC_MSP430_LARGE 0
#endif

/* Constant-time software multiplication (uECC_MSP430_HWMULT == 0). */

/* One step of the constant-time software 16x16 multiply: with C = the inverted multiplier
   bit, adds the multiplicand a to h if the bit is set, then shifts (C:h:l) right. Starting
   from l = ~b shifted right once (with rra) and h = h0, 16 steps give (h:l) = a * b + h0. */
#define uECC_MSP430_SW_STEP(m, a, h, l) \
    "subc " m ", " m " \n\t" /* m = C - 1: 0xFFFF if the bit is set. */ \
    "and " a ", " m " \n\t"  \
    "add " m ", " h " \n\t"  \
    "rrc " h " \n\t"         \
    "rrc " l " \n\t"         /* C = next inverted multiplier bit. */
#define uECC_MSP430_SW_STEP4(m, a, h, l) \
    uECC_MSP430_SW_STEP(m, a, h, l) uECC_MSP430_SW_STEP(m, a, h, l) \
    uECC_MSP430_SW_STEP(m, a, h, l) uECC_MSP430_SW_STEP(m, a, h, l)
/* (h:l) = a * l + h (l is the multiplier on input). */
#define uECC_MSP430_SW_MUL16(m, a, h, l) \
    "inv " l " \n\t"   \
    "rra " l " \n\t"   \
    uECC_MSP430_SW_STEP4(m, a, h, l) uECC_MSP430_SW_STEP4(m, a, h, l) \
    uECC_MSP430_SW_STEP4(m, a, h, l) uECC_MSP430_SW_STEP4(m, a, h, l)

#if (uECC_MSP430_HWMULT == 0)
/* Returns a * b. The C code's word multiplications use this instead of libgcc's software
   multiply, whose time depends on the operands. */
static inline uint32_t uECC_msp430_mul16(uint16_t a, uint16_t b) {
    uint16_t hi, m, lo = b;
    __asm__ (
        "clr %0 \n\t"
        uECC_MSP430_SW_MUL16("%1", "%3", "%0", "%2")
        : "=&r" (hi), "=&r" (m), "+&r" (lo)
        : "r" (a)
        : "cc"
    );
    return ((uint32_t)hi << 16) | lo;
}
#define uECC_MUL_WORD(a, b) uECC_msp430_mul16((a), (b))
#define uECC_MUL_WORD_LO(a, b) ((uECC_word_t)uECC_msp430_mul16((a), (b)))
#define S14_MUL_LO(a, b) ((uint16_t)uECC_msp430_mul16((a), (b)))
#endif

/* (a < b) as 0 or 1 for the C code (Montgomery multiplication), without a branch: the borrow of
   a - b. GCC compiles the C comparison to a jump over an instruction, which makes one path a cycle
   longer. */
static inline __attribute__((always_inline)) uint16_t uECC_msp430_lt(uint16_t a, uint16_t b) {
    uint16_t r;
    __asm__ (
        "cmp %2, %1 \n\t"              /* a - b: C = !borrow */
        "subc %0, %0 \n\t"             /* r = C - 1 = -borrow */
        "and #1, %0 \n\t"
        : "=&r" (r)
        : "r" (a), "r" (b)
        : "cc"
    );
    return r;
}
#define uECC_WORD_LT(a, b) uECC_msp430_lt((a), (b))

#define uECC_MSP430_STR2(a) #a
#define uECC_MSP430_STR(a) uECC_MSP430_STR2(a)

/* MPY16 register operands, as assembler expressions on uECC_MSP430_MPY_BASE (for example
   "&(0x0130+4)" for MAC). */
#define uECC_MSP430_MPY_REG(off) "&((" uECC_MSP430_STR(uECC_MSP430_MPY_BASE) ")+" #off ")"
#define uECC_MSP430_MPY        uECC_MSP430_MPY_REG(0)
#define uECC_MSP430_MPYS       uECC_MSP430_MPY_REG(2)
#define uECC_MSP430_MAC        uECC_MSP430_MPY_REG(4)
#define uECC_MSP430_MACS       uECC_MSP430_MPY_REG(6)
#define uECC_MSP430_OP2        uECC_MSP430_MPY_REG(8)
#define uECC_MSP430_RESLO      uECC_MSP430_MPY_REG(10)
#define uECC_MSP430_RESHI      uECC_MSP430_MPY_REG(12)
#define uECC_MSP430_SUMEXT     uECC_MSP430_MPY_REG(14)
/* Address of SUMEXT as an immediate, to load a pointer register. */
#define uECC_MSP430_SUMEXT_IMM "#((" uECC_MSP430_STR(uECC_MSP430_MPY_BASE) ")+14)"
/* MPY32 registers (uECC_MSP430_HWMULT == 32). */
#define uECC_MSP430_MPY32L     uECC_MSP430_MPY_REG(0x10)
#define uECC_MSP430_MPY32H     uECC_MSP430_MPY_REG(0x12)
#define uECC_MSP430_MPYS32L    uECC_MSP430_MPY_REG(0x14)
#define uECC_MSP430_MPYS32H    uECC_MSP430_MPY_REG(0x16)
#define uECC_MSP430_MAC32L     uECC_MSP430_MPY_REG(0x18)
#define uECC_MSP430_MAC32H     uECC_MSP430_MPY_REG(0x1A)
#define uECC_MSP430_MACS32L    uECC_MSP430_MPY_REG(0x1C)
#define uECC_MSP430_MACS32H    uECC_MSP430_MPY_REG(0x1E)
#define uECC_MSP430_OP2L       uECC_MSP430_MPY_REG(0x20)
#define uECC_MSP430_OP2H       uECC_MSP430_MPY_REG(0x22)
#define uECC_MSP430_RES0       uECC_MSP430_MPY_REG(0x24)
#define uECC_MSP430_RES1       uECC_MSP430_MPY_REG(0x26)
#define uECC_MSP430_RES2       uECC_MSP430_MPY_REG(0x28)
#define uECC_MSP430_RES3       uECC_MSP430_MPY_REG(0x2A)
#define uECC_MSP430_MPY32CTL0  uECC_MSP430_MPY_REG(0x2C)

/* On MPY32 hardware a 16x16 operation completes 4 cycles after the OP2 write (SLAU208 Table
   25-1), so the 16-bit multiplier code (uECC_MSP430_HWMULT == 16 on a CPUX device that is not
   known to have only MPY16) waits one more cycle before an operand write that would follow
   the OP2 write too soon. */
#if uECC_MSP430_CPUX && (uECC_MSP430_HWMULT == 16) && \
    !(defined(__MSP430_HAS_MPY__) && !defined(__MSP430_HAS_MPY32__))
    #define uECC_MSP430_MPY16_GAP "nop"
#else
    #define uECC_MSP430_MPY16_GAP ""
#endif

/* Large memory model: registers that hold pointers are copied/changed with the 20-bit
   address instructions (16-bit register writes clear bits 19:16), pointers and saved
   registers take 4 bytes on the stack, and internal subroutines use CALLA/RETA. Plain
   @Rn, @Rn+ and x(Rn) memory operands are fine for data above 64 KB, since no object
   straddles 0x10000 (the interrupt vectors are at 0xFF80-0xFFFF). */
#if uECC_MSP430_LARGE
    #define uECC_MSP430_MOVA "mova"
    #define uECC_MSP430_ADDA "adda"
    #define uECC_MSP430_SUBA "suba"
    #define uECC_MSP430_CMPA "cmpa"
    #define uECC_MSP430_CALL "calla"
    #define uECC_MSP430_RET  "reta"
    #define uECC_MSP430_BR   "bra"
    #define uECC_MSP430_PUSH(r) "pushm.a #1, " r " \n\t"
    #define uECC_MSP430_POP(r)  "popm.a #1, " r " \n\t"
    #define uECC_MSP430_PTR_SIZE 4
#else
    #define uECC_MSP430_MOVA "mov"
    #define uECC_MSP430_ADDA "add"
    #define uECC_MSP430_SUBA "sub"
    #define uECC_MSP430_CMPA "cmp"
    #define uECC_MSP430_CALL "call"
    #define uECC_MSP430_RET  "ret"
    #define uECC_MSP430_BR   "br"
    #define uECC_MSP430_PUSH(r) "push " r " \n\t"
    #define uECC_MSP430_POP(r)  "pop " r " \n\t"
    #define uECC_MSP430_PTR_SIZE 2
#endif
#define uECC_MSP430_PS uECC_MSP430_STR(uECC_MSP430_PTR_SIZE)

/* Brackets for asm that uses the hardware multiplier: save SR and disable interrupts (the
   nop covers the instruction after dint, which can still be interrupted), then restore SR,
   which returns GIE to its previous state. */
#if (uECC_MSP430_HWMULT != 0) && uECC_MSP430_DISABLE_INTERRUPTS
    #define uECC_MSP430_DINT "push r2 \n\t" "dint \n\t" "nop \n\t"
    #define uECC_MSP430_RINT "pop r2 \n\t"
#else
    #define uECC_MSP430_DINT
    #define uECC_MSP430_RINT
#endif

#if (uECC_MSP430_HWMULT != 0)
/* Direct 16x16 hardware-multiplier helpers so C word multiplications never fall back to
   libgcc's variable-time __mspabi_mpyl when compiled without a matching -mhwmult flag. */
static inline uint32_t uECC_msp430_mul16_hw(uint16_t a, uint16_t b) {
    uint16_t lo, hi;
    __asm__ volatile (
        uECC_MSP430_DINT
        "mov %2, " uECC_MSP430_MPY " \n\t"
        "mov %3, " uECC_MSP430_OP2 " \n\t"
        "mov " uECC_MSP430_RESLO ", %0 \n\t"
        "mov " uECC_MSP430_RESHI ", %1 \n\t"
        uECC_MSP430_RINT
        : "=&r" (lo), "=&r" (hi)
        : "r" (a), "r" (b)
        : "cc", "memory"
    );
    return ((uint32_t)hi << 16) | lo;
}

static inline uint16_t uECC_msp430_mul16_hw_lo(uint16_t a, uint16_t b) {
    uint16_t lo;
    __asm__ volatile (
        uECC_MSP430_DINT
        "mov %1, " uECC_MSP430_MPY " \n\t"
        "mov %2, " uECC_MSP430_OP2 " \n\t"
        "mov " uECC_MSP430_RESLO ", %0 \n\t"
        uECC_MSP430_RINT
        : "=&r" (lo)
        : "r" (a), "r" (b)
        : "cc", "memory"
    );
    return lo;
}
#define uECC_MUL_WORD(a, b)    uECC_msp430_mul16_hw((a), (b))
#define uECC_MUL_WORD_LO(a, b) uECC_msp430_mul16_hw_lo((a), (b))
#define S14_MUL_LO(a, b)       uECC_msp430_mul16_hw_lo((uint16_t)(a), (uint16_t)(b))
#endif /* uECC_MSP430_HWMULT != 0 */

/* Returns sign of left - right (variable time, from the top word down). */
uECC_MAYBE_UNUSED __attribute__((noinline))
static cmpresult_t uECC_vli_cmp_unsafe(const uECC_word_t *left,
                                       const uECC_word_t *right,
                                       wordcount_t num_words) {
    register const uECC_word_t *r12 __asm__("r12") = left;
    register const uECC_word_t *r13 __asm__("r13") = right;
    register uint16_t r14 __asm__("r14") = (uint16_t)num_words;
    register int16_t r15 __asm__("r15");
    __asm__ volatile (
        "clr r15 \n\t"
        "tst r14 \n\t"
        "jz 3f \n\t"
        "mov r14, r15 \n\t"
        "rla r15 \n\t"
        uECC_MSP430_ADDA " r15, r12 \n\t"
        uECC_MSP430_ADDA " r15, r13 \n\t"
        "1: \n\t"
        uECC_MSP430_SUBA " #2, r12 \n\t"
        uECC_MSP430_SUBA " #2, r13 \n\t"
        "mov @r12, r15 \n\t"
        "cmp @r13, r15 \n\t"                /* left - right */
        "jne 2f \n\t"
        "dec r14 \n\t"
        "jnz 1b \n\t"
        "clr r15 \n\t"
        "jmp 3f \n\t"
        "2: \n\t"
        "mov #1, r15 \n\t"
        "jhs 3f \n\t"
        "mov #-1, r15 \n\t"
        "3: \n\t"
        : "+r" (r12), "+r" (r13), "+r" (r14), "=r" (r15)
        :
        : "cc", "memory"
    );
    return (cmpresult_t)r15;
}
#define asm_cmp_unsafe 1

#if uECC_MSP430_ASM_SET
/* Sets dest = src: computed jump into 16 unrolled MOV @r13+, x(r12) (4 cycles per word). */
__attribute__((noinline))
uECC_VLI_API void uECC_vli_set(uECC_word_t *dest, const uECC_word_t *src, wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return;
    }
#endif
    {
    register uECC_word_t *r12 __asm__("r12") = dest;
    register const uECC_word_t *r13 __asm__("r13") = src;
    register uint16_t r14 __asm__("r14") = (uint16_t)num_words;
    __asm__ volatile (
        "cmp #17, r14 \n\t"
        "jlo 8f \n\t"
        "7: \n\t"                           /* more than 16 words (VLI API): plain loop */
        "mov @r13+, 0(r12) \n\t"
        uECC_MSP430_ADDA " #2, r12 \n\t"
        "dec r14 \n\t"
        "jnz 7b \n\t"
        "jmp 9f \n\t"
        "8: \n\t"
        "rla r14 \n\t"                      /* r14 = 2 * num_words */
        uECC_MSP430_ADDA " r14, r12 \n\t"
        uECC_MSP430_SUBA " #32, r12 \n\t"   /* word k of a 16-word copy goes to 2k(r12) */
        "rla r14 \n\t"                      /* 4 bytes of code per word */
        uECC_MSP430_MOVA " #9f, r15 \n\t"
        uECC_MSP430_SUBA " r14, r15 \n\t"
        uECC_MSP430_BR " r15 \n\t"
        "mov @r13+, 0(r12) \n\t"
        "mov @r13+, 2(r12) \n\t"
        "mov @r13+, 4(r12) \n\t"
        "mov @r13+, 6(r12) \n\t"
        "mov @r13+, 8(r12) \n\t"
        "mov @r13+, 10(r12) \n\t"
        "mov @r13+, 12(r12) \n\t"
        "mov @r13+, 14(r12) \n\t"
        "mov @r13+, 16(r12) \n\t"
        "mov @r13+, 18(r12) \n\t"
        "mov @r13+, 20(r12) \n\t"
        "mov @r13+, 22(r12) \n\t"
        "mov @r13+, 24(r12) \n\t"
        "mov @r13+, 26(r12) \n\t"
        "mov @r13+, 28(r12) \n\t"
        "mov @r13+, 30(r12) \n\t"
        "9: \n\t"
        : "+r" (r12), "+r" (r13), "+r" (r14)
        :
        : "r15", "cc", "memory"
    );
    }
}
#define asm_set 1
#endif /* uECC_MSP430_ASM_SET */

#if uECC_MSP430_ASM_ISZERO
/* Returns 1 if vli == 0, 0 otherwise (constant time). 5 cycles per word. */
__attribute__((noinline))
uECC_VLI_API uECC_word_t uECC_vli_isZero(const uECC_word_t *vli, wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return 1;
    }
#endif
    {
    register const uECC_word_t *r12 __asm__("r12") = vli;
    register uint16_t r13 __asm__("r13") = (uint16_t)num_words;
    register uint16_t r14 __asm__("r14");
    __asm__ volatile (
        "clr r14 \n\t"
        "tst r13 \n\t"
        "jz 2f \n\t"
        "1: \n\t"
        "bis @r12+, r14 \n\t"
        "dec r13 \n\t"
        "jnz 1b \n\t"
        "2: \n\t"
        "cmp #1, r14 \n\t"                  /* C = (bits != 0) */
        "subc r14, r14 \n\t"                /* r14 = C - 1 */
        "and #1, r14 \n\t"
        : "+r" (r12), "+r" (r13), "=r" (r14)
        :
        : "cc", "memory"
    );
    return r14;
    }
}
#define asm_isZero 1
#endif /* uECC_MSP430_ASM_ISZERO */

/* ---- Looped implementations ----
   Add/sub/rshift are used when !uECC_ASM_ADDSUB_UNROLL (L1 with HWMULT; L1-L3/L4 SW).
   Multiply/square are used when !uECC_MSP430_DO_MULT_UNROLL (L1-L3 single-curve, L1-L4
   multi-curve), and otherwise as the fallback for sizes without unrolled code (which only
   the uECC_ENABLE_VLI_API functions use, e.g. 11 words for the secp160r1 order). */

#define uECC_MSP430_DO_MULT_UNROLL \
    (uECC_ASM_MULT_UNROLL && !(uECC_ONLY_384 && (uECC_MSP430_HWMULT == 32) && !uECC_SQUARE_FUNC))

#if uECC_MSP430_DO_MULT_UNROLL
    #define uECC_MSP430_LOOPED(name) static void vli_##name##_loop
    #define uECC_MSP430_LOOPED_SQUARE uECC_ENABLE_VLI_API
#else
    #define uECC_MSP430_LOOPED(name) uECC_VLI_API void uECC_vli_##name
    #define uECC_MSP430_LOOPED_SQUARE 1
#endif
/* The mod-n Montgomery multiplication (uECC_MODN_MULT != 0) multiplies 11-word values for
   secp160r1 (whose order n has 161 bits). */
#define uECC_MSP430_MODN_ODD \
    (uECC_SUPPORTS_secp160r1 && (uECC_MODN_MULT != 0))
#if uECC_MSP430_DO_MULT_UNROLL
    #define uECC_MSP430_LOOPED_MULT \
        (uECC_ENABLE_VLI_API || \
         (uECC_SUPPORTS_384 && (uECC_MSP430_HWMULT == 32)) || \
         (uECC_MSP430_MODN_ODD && (uECC_MSP430_HWMULT != 32)))
    #define uECC_MSP430_LOOPED_MULT_NAME static void vli_mult_loop
#else
    #define uECC_MSP430_LOOPED_MULT 1
    #define uECC_MSP430_LOOPED_MULT_NAME uECC_VLI_API void uECC_vli_mult
#endif

/* Unrolled add/sub/rshift1 (uECC_ASM_ADDSUB_UNROLL) and, with them, unrolled modAdd/modSub
   (uECC_ASM_MODADDSUB). */
#define uECC_MSP430_UNROLLED_ASR uECC_ASM_ADDSUB_UNROLL
#define uECC_MSP430_ASM_MODADDSUB uECC_ASM_MODADDSUB

#if !uECC_MSP430_UNROLLED_ASR || uECC_ENABLE_VLI_API
#if uECC_MSP430_UNROLLED_ASR
    #define uECC_MSP430_ADD_LOOP_FN     static uECC_word_t vli_add_loop
    #define uECC_MSP430_SUB_LOOP_FN     static uECC_word_t vli_sub_loop
    #define uECC_MSP430_RSHIFT1_LOOP_FN static void vli_rshift1_loop
#else
    #define uECC_MSP430_ADD_LOOP_FN     uECC_VLI_API uECC_word_t uECC_vli_add
    #define uECC_MSP430_SUB_LOOP_FN     uECC_VLI_API uECC_word_t uECC_vli_sub
    #define uECC_MSP430_RSHIFT1_LOOP_FN uECC_VLI_MAYBE_UNUSED uECC_VLI_API void uECC_vli_rshift1
#endif
/* Computes result = left + right, returning carry. Can modify in place. The carry is
   kept in r11 across the loop control. */
__attribute__((noinline))
uECC_MSP430_ADD_LOOP_FN(uECC_word_t *result,
                                      const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return 0;
    }
#endif
    {
    register uECC_word_t *r12 __asm__("r12") = result;
    register const uECC_word_t *r13 __asm__("r13") = left;
    register const uECC_word_t *r14 __asm__("r14") = right;
    register uint16_t r15 __asm__("r15") = (uint16_t)num_words;
    __asm__ volatile (
        "clr r11 \n\t"
        "1: \n\t"
        "rra r11 \n\t"          /* C = carry, r11 = 0. */
        "mov @r13+, r10 \n\t"
        "addc @r14+, r10 \n\t"
        "mov r10, 0(r12) \n\t"
        "adc r11 \n\t"          /* Save carry. */
        uECC_MSP430_ADDA " #2, r12 \n\t"
        "dec r15 \n\t"
        "jnz 1b \n\t"
        "mov r11, r12 \n\t"
        : "+r" (r12), "+r" (r13), "+r" (r14), "+r" (r15)
        :
        : "r10", "r11", "cc", "memory"
    );
    return (uECC_word_t)(uintptr_t)r12; /* r12 = the carry/borrow */
    }
}
#if !uECC_MSP430_UNROLLED_ASR
#define asm_add 1
#endif

/* Computes result = left - right, returning borrow. Can modify in place. */
__attribute__((noinline))
uECC_MSP430_SUB_LOOP_FN(uECC_word_t *result,
                                      const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return 0;
    }
#endif
    {
    register uECC_word_t *r12 __asm__("r12") = result;
    register const uECC_word_t *r13 __asm__("r13") = left;
    register const uECC_word_t *r14 __asm__("r14") = right;
    register uint16_t r15 __asm__("r15") = (uint16_t)num_words;
    __asm__ volatile (
        "mov #1, r11 \n\t"      /* r11 = C (1 = no borrow). */
        "1: \n\t"
        "rra r11 \n\t"
        "mov @r13+, r10 \n\t"
        "subc @r14+, r10 \n\t"
        "mov r10, 0(r12) \n\t"
        "adc r11 \n\t"
        uECC_MSP430_ADDA " #2, r12 \n\t"
        "dec r15 \n\t"
        "jnz 1b \n\t"
        "mov #1, r12 \n\t"
        "xor r11, r12 \n\t"     /* borrow = !C */
        : "+r" (r12), "+r" (r13), "+r" (r14), "+r" (r15)
        :
        : "r10", "r11", "cc", "memory"
    );
    return (uECC_word_t)(uintptr_t)r12; /* r12 = the carry/borrow */
    }
}
#if !uECC_MSP430_UNROLLED_ASR
#define asm_sub 1
#endif

/* Computes vli = vli >> 1. From the bottom: each word is rotated right with C = the low
   bit of the next word (bit sets C when the result is nonzero), so no carry is kept
   across the loop control. */
__attribute__((noinline))
uECC_MSP430_RSHIFT1_LOOP_FN(uECC_word_t *vli, wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return;
    }
#endif
    {
    register uECC_word_t *r12 __asm__("r12") = vli;
    register uint16_t r13 __asm__("r13") = (uint16_t)num_words;
    __asm__ volatile (
        "jmp 2f \n\t"
        "1: \n\t"
        "bit #1, 2(r12) \n\t"
        "rrc @r12+ \n\t"
        "2: \n\t"
        "dec r13 \n\t"
        "jnz 1b \n\t"
        "clrc \n\t"
        "rrc @r12 \n\t"
        : "+r" (r12), "+r" (r13)
        :
        : "cc", "memory"
    );
    }
}
#if !uECC_MSP430_UNROLLED_ASR
#define asm_rshift1 1
#endif
#undef uECC_MSP430_ADD_LOOP_FN
#undef uECC_MSP430_SUB_LOOP_FN
#undef uECC_MSP430_RSHIFT1_LOOP_FN
#endif /* !uECC_MSP430_UNROLLED_ASR || uECC_ENABLE_VLI_API */

#if (uECC_MSP430_HWMULT != 0)

/* With MPY32 the 16-bit loops below are only used for an odd num_words (VLI API). */
#if (uECC_MSP430_HWMULT == 32)
    #define uECC_MSP430_LOOP16 \
        ((uECC_MSP430_LOOPED_MULT && uECC_ENABLE_VLI_API) || uECC_MSP430_MODN_ODD)
    #define uECC_MSP430_MULT16_NAME static void vli_mult16_loop
    #define uECC_MSP430_SQUARE16 (uECC_SQUARE_FUNC && uECC_ENABLE_VLI_API)
    #define uECC_MSP430_SQUARE16_NAME static void vli_square16_loop
#else
    #define uECC_MSP430_LOOP16 uECC_MSP430_LOOPED_MULT
    #define uECC_MSP430_MULT16_NAME uECC_MSP430_LOOPED_MULT_NAME
    #define uECC_MSP430_SQUARE16 (uECC_SQUARE_FUNC && uECC_MSP430_LOOPED_SQUARE)
    #define uECC_MSP430_SQUARE16_NAME uECC_MSP430_LOOPED(square)
#endif

#if uECC_MSP430_LOOP16
/* Computes result = left * right. Product scanning: column k accumulates the products
   left[i] * right[k - i] in RESHI:RESLO with MAC, and the carries (SUMEXT) in r11; then
   RESLO is stored and the window shifts down one word. r13/r8 are the first left/right
   words of the column, r14 its number of products. */
__attribute__((noinline))
uECC_MSP430_MULT16_NAME(uECC_word_t *result,
                        const uECC_word_t *left,
                        const uECC_word_t *right,
                        wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return;
    }
#endif
    {
    register uECC_word_t *r12 __asm__("r12") = result;
    register const uECC_word_t *r13 __asm__("r13") = left;
    register const uECC_word_t *r14 __asm__("r14") = right;
    register uint16_t r15 __asm__("r15") = (uint16_t)num_words;
    __asm__ volatile (
        uECC_MSP430_DINT
        "mov r15, r9 \n\t"
        "rla r9 \n\t"
        "mov r9, r10 \n\t"
        "dec r10 \n\t"          /* r10 = 2n - 1 columns */
        uECC_MSP430_ADDA " r14, r9 \n\t"
        uECC_MSP430_SUBA " #2, r9 \n\t"          /* r9 = &right[n - 1] */
        uECC_MSP430_MOVA " r14, r8 \n\t"
        "mov #1, r14 \n\t"
        "clr r11 \n\t"
        "mov " uECC_MSP430_SUMEXT_IMM ", r5 \n\t"
        "mov #0, " uECC_MSP430_RESLO " \n\t"
        "mov #0, " uECC_MSP430_RESHI " \n\t"
        "1: \n\t"
        uECC_MSP430_MOVA " r13, r7 \n\t"
        uECC_MSP430_MOVA " r8, r6 \n\t"
        "mov r14, r15 \n\t"
        "2: \n\t"
        "mov @r7+, " uECC_MSP430_MAC " \n\t"
        "mov @r6, " uECC_MSP430_OP2 " \n\t"
        uECC_MSP430_SUBA " #2, r6 \n\t"        /* (not @r5 right after the OP2 write) */
        "add @r5, r11 \n\t"
        "dec r15 \n\t"
        "jnz 2b \n\t"
        "mov " uECC_MSP430_RESLO ", 0(r12) \n\t"
        uECC_MSP430_ADDA " #2, r12 \n\t"
        "mov " uECC_MSP430_RESHI ", " uECC_MSP430_RESLO " \n\t"
        "mov r11, " uECC_MSP430_RESHI " \n\t"
        "clr r11 \n\t"
        /* Next column: one more product until right[n - 1] is reached, then one fewer. */
        uECC_MSP430_CMPA " r9, r8 \n\t"
        "jeq 3f \n\t"
        uECC_MSP430_ADDA " #2, r8 \n\t"
        "inc r14 \n\t"
        "jmp 4f \n\t"
        "3: \n\t"
        uECC_MSP430_ADDA " #2, r13 \n\t"
        "dec r14 \n\t"
        "4: \n\t"
        "dec r10 \n\t"
        "jnz 1b \n\t"
        "mov " uECC_MSP430_RESLO ", 0(r12) \n\t"
        uECC_MSP430_RINT
        : "+r" (r12), "+r" (r13), "+r" (r14), "+r" (r15)
        :
        : "r5", "r6", "r7", "r8", "r9", "r10", "r11", "cc", "memory"
    );
    }
}
#endif /* uECC_MSP430_LOOP16 */

#if uECC_MSP430_SQUARE16
/* Computes result = left^2. Product scanning as in uECC_vli_mult; each cross product
   left[i] * left[j] (i < j) is accumulated twice by writing OP2 twice. */
__attribute__((noinline))
uECC_MSP430_SQUARE16_NAME(uECC_word_t *result,
                          const uECC_word_t *left,
                          wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return;
    }
#endif
    {
    register uECC_word_t *r12 __asm__("r12") = result;
    register const uECC_word_t *r13 __asm__("r13") = left;
    register uint16_t r14 __asm__("r14") = (uint16_t)num_words;
    __asm__ volatile (
        uECC_MSP430_DINT
        "mov r14, r9 \n\t"
        "rla r9 \n\t"
        "mov r9, r10 \n\t"
        "dec r10 \n\t"          /* r10 = 2n - 1 columns */
        uECC_MSP430_ADDA " r13, r9 \n\t"
        uECC_MSP430_SUBA " #2, r9 \n\t"          /* r9 = &left[n - 1] */
        uECC_MSP430_MOVA " r13, r8 \n\t"      /* r13/r8 = lowest/highest word of the column */
        "clr r11 \n\t"
        "mov " uECC_MSP430_SUMEXT_IMM ", r5 \n\t"
        "mov #0, " uECC_MSP430_RESLO " \n\t"
        "mov #0, " uECC_MSP430_RESHI " \n\t"
        "1: \n\t"
        uECC_MSP430_MOVA " r13, r7 \n\t"
        uECC_MSP430_MOVA " r8, r6 \n\t"
        uECC_MSP430_CMPA " r6, r7 \n\t"
        "jhs 3f \n\t"
        "2: \n\t"               /* Cross products, while r7 < r6. */
        "mov @r7+, " uECC_MSP430_MAC " \n\t"
        "mov @r6, r15 \n\t"
        "mov r15, " uECC_MSP430_OP2 " \n\t"
        uECC_MSP430_SUBA " #2, r6 \n\t"
        "add @r5, r11 \n\t"
        "mov r15, " uECC_MSP430_OP2 " \n\t"
        "add " uECC_MSP430_SUMEXT ", r11 \n\t"
        uECC_MSP430_CMPA " r6, r7 \n\t"
        "jlo 2b \n\t"
        "3: \n\t"
        "jne 4f \n\t"           /* Even column: add the square term. */
        "mov @r7, " uECC_MSP430_MAC " \n\t"
        "mov @r7, " uECC_MSP430_OP2 " \n\t"
        "add " uECC_MSP430_SUMEXT ", r11 \n\t"
        "4: \n\t"
        "mov " uECC_MSP430_RESLO ", 0(r12) \n\t"
        uECC_MSP430_ADDA " #2, r12 \n\t"
        "mov " uECC_MSP430_RESHI ", " uECC_MSP430_RESLO " \n\t"
        "mov r11, " uECC_MSP430_RESHI " \n\t"
        "clr r11 \n\t"
        uECC_MSP430_CMPA " r9, r8 \n\t"
        "jeq 5f \n\t"
        uECC_MSP430_ADDA " #2, r8 \n\t"
        "jmp 6f \n\t"
        "5: \n\t"
        uECC_MSP430_ADDA " #2, r13 \n\t"
        "6: \n\t"
        "dec r10 \n\t"
        "jnz 1b \n\t"
        "mov " uECC_MSP430_RESLO ", 0(r12) \n\t"
        uECC_MSP430_RINT
        : "+r" (r12), "+r" (r13), "+r" (r14)
        :
        : "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r15", "cc", "memory"
    );
    }
}
#endif /* uECC_MSP430_SQUARE16 */

#if (uECC_MSP430_HWMULT == 32) && uECC_MSP430_LOOPED_MULT
/* result = left * right for an even num_words, with MPY32: product scanning on 32-bit
   digits. RES3:RES0 accumulates column k (MAC32) on top of the carried-in window, r11
   counts the carries out of RES (SUMEXT); then RES1:RES0 is stored and RES shifts down
   32 bits. A 32x32 result and SUMEXT are complete 6 cycles after the OP2H write; SUMEXT
   is read in the 2nd cycle of the add, so 4 cycles are spent before it. */
__attribute__((noinline))
static void vli_mult32_loop(uECC_word_t *result,
                            const uECC_word_t *left,
                            const uECC_word_t *right,
                            wordcount_t num_words) {
    register uECC_word_t *r12 __asm__("r12") = result;
    register const uECC_word_t *r13 __asm__("r13") = left;
    register const uECC_word_t *r14 __asm__("r14") = right;
    register uint16_t r15 __asm__("r15") = (uint16_t)num_words;
    __asm__ volatile (
        uECC_MSP430_DINT
        "mov r15, r9 \n\t"
        "rla r9 \n\t"
        "mov r15, r10 \n\t"
        "dec r10 \n\t"          /* r10 = 2d - 1 columns (d = n / 2 digits) */
        uECC_MSP430_ADDA " r14, r9 \n\t"
        uECC_MSP430_SUBA " #4, r9 \n\t"          /* r9 = &right digit d - 1 */
        uECC_MSP430_MOVA " r14, r8 \n\t"
        "mov #1, r14 \n\t"
        "clr r11 \n\t"
        "mov #0, " uECC_MSP430_RES0 " \n\t"
        "mov #0, " uECC_MSP430_RES1 " \n\t"
        "mov #0, " uECC_MSP430_RES2 " \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "1: \n\t"
        uECC_MSP430_MOVA " r13, r7 \n\t"
        uECC_MSP430_MOVA " r8, r6 \n\t"
        "mov r14, r15 \n\t"
        "2: \n\t"
        "mov @r7+, " uECC_MSP430_MAC32L " \n\t"
        "mov @r7+, " uECC_MSP430_MAC32H " \n\t"
        "mov 0(r6), " uECC_MSP430_OP2L " \n\t"
        "mov 2(r6), " uECC_MSP430_OP2H " \n\t"
        uECC_MSP430_SUBA " #4, r6 \n\t"
        "nop \n\t"
        "nop \n\t"
        "add " uECC_MSP430_SUMEXT ", r11 \n\t"
        "dec r15 \n\t"
        "jnz 2b \n\t"
        "mov " uECC_MSP430_RES0 ", 0(r12) \n\t"
        "mov " uECC_MSP430_RES1 ", 2(r12) \n\t"
        uECC_MSP430_ADDA " #4, r12 \n\t"
        "mov " uECC_MSP430_RES2 ", " uECC_MSP430_RES0 " \n\t"
        "mov " uECC_MSP430_RES3 ", " uECC_MSP430_RES1 " \n\t"
        "mov r11, " uECC_MSP430_RES2 " \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "clr r11 \n\t"
        /* Next column: one more product until right digit d - 1 is reached, then one
           fewer. */
        uECC_MSP430_CMPA " r9, r8 \n\t"
        "jeq 3f \n\t"
        uECC_MSP430_ADDA " #4, r8 \n\t"
        "inc r14 \n\t"
        "jmp 4f \n\t"
        "3: \n\t"
        uECC_MSP430_ADDA " #4, r13 \n\t"
        "dec r14 \n\t"
        "4: \n\t"
        "dec r10 \n\t"
        "jnz 1b \n\t"
        "mov " uECC_MSP430_RES0 ", 0(r12) \n\t"
        "mov " uECC_MSP430_RES1 ", 2(r12) \n\t"
        uECC_MSP430_RINT
        : "+r" (r12), "+r" (r13), "+r" (r14), "+r" (r15)
        :
        : "r6", "r7", "r8", "r9", "r10", "r11", "cc", "memory"
    );
}

/* Computes result = left * right (32-bit digits; an odd size uses the 16-bit loop). */
uECC_MSP430_LOOPED_MULT_NAME(uECC_word_t *result,
                             const uECC_word_t *left,
                             const uECC_word_t *right,
                             wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return;
    }
#endif
#if uECC_ENABLE_VLI_API || uECC_MSP430_MODN_ODD
    if (num_words & 1) {
        vli_mult16_loop(result, left, right, num_words);
        return;
    }
#endif
    vli_mult32_loop(result, left, right, num_words);
}

#if uECC_SQUARE_FUNC && uECC_MSP430_LOOPED_SQUARE
/* Computes result = left^2, as left * left. */
uECC_MSP430_LOOPED(square)(uECC_word_t *result,
                           const uECC_word_t *left,
                           wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return;
    }
    if (num_words & 1) {
        vli_square16_loop(result, left, num_words);
        return;
    }
#endif
    vli_mult32_loop(result, left, left, num_words);
}
#endif
#endif /* (uECC_MSP430_HWMULT == 32) && uECC_MSP430_LOOPED_MULT */

#else /* uECC_MSP430_HWMULT == 0 */

#if uECC_MSP430_LOOPED_MULT
/* Computes result = left * right with software 16x16 multiplies. Operand scanning: row i
   adds left[i] * right to result[i..i+n]; the row carry stays in the high product word r8,
   which is also the addend h0 of the next multiply. The row count is kept on the stack. */
__attribute__((noinline))
uECC_MSP430_LOOPED_MULT_NAME(uECC_word_t *result,
                             const uECC_word_t *left,
                             const uECC_word_t *right,
                             wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return;
    }
#endif
    {
    register uECC_word_t *r12 __asm__("r12") = result;
    register const uECC_word_t *r13 __asm__("r13") = left;
    register const uECC_word_t *r14 __asm__("r14") = right;
    register uint16_t r15 __asm__("r15") = (uint16_t)num_words;
    __asm__ volatile (
        "push r15 \n\t"         /* row count */
        uECC_MSP430_MOVA " r12, r11 \n\t"     /* Clear result[0..n-1]. */
        "mov r15, r10 \n\t"
        "1: \n\t"
        "mov #0, 0(r11) \n\t"
        uECC_MSP430_ADDA " #2, r11 \n\t"
        "dec r10 \n\t"
        "jnz 1b \n\t"
        "rla r15 \n\t"
        uECC_MSP430_ADDA " r14, r15 \n\t"     /* r15 = end of right */
        "2: \n\t"
        "mov @r13+, r6 \n\t"    /* a = left[i] */
        uECC_MSP430_MOVA " r14, r10 \n\t"
        uECC_MSP430_MOVA " r12, r11 \n\t"
        "clr r8 \n\t"
        "3: \n\t"
        "mov @r10+, r7 \n\t"
        uECC_MSP430_SW_MUL16("r9", "r6", "r8", "r7")
        "add 0(r11), r7 \n\t"
        "adc r8 \n\t"
        "mov r7, 0(r11) \n\t"
        uECC_MSP430_ADDA " #2, r11 \n\t"
        uECC_MSP430_CMPA " r15, r10 \n\t"
        "jne 3b \n\t"
        "mov r8, 0(r11) \n\t"
        uECC_MSP430_ADDA " #2, r12 \n\t"
        "dec 0(r1) \n\t"
        "jnz 2b \n\t"
        uECC_MSP430_ADDA " #2, r1 \n\t"
        : "+r" (r12), "+r" (r13), "+r" (r14), "+r" (r15)
        :
        : "r6", "r7", "r8", "r9", "r10", "r11", "cc", "memory"
    );
    }
}
#endif /* uECC_MSP430_LOOPED_MULT */

#if uECC_SQUARE_FUNC && uECC_MSP430_LOOPED_SQUARE
/* Computes result = left^2 with software multiplies: the cross products left[i] * left[j]
   (i < j) by operand scanning, then result = 2 * result + the square terms, with the
   doubling carry in r12 and the addition carry in r14. */
__attribute__((noinline))
uECC_MSP430_LOOPED(square)(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return;
    }
#endif
    {
    register uECC_word_t *r12 __asm__("r12") = result;
    register const uECC_word_t *r13 __asm__("r13") = left;
    register uint16_t r14 __asm__("r14") = (uint16_t)num_words;
    __asm__ volatile (
        uECC_MSP430_MOVA " r12, r11 \n\t"     /* Clear result. */
        uECC_MSP430_MOVA " r14, r10 \n\t"
        "rla r10 \n\t"
        "1: \n\t"
        "mov #0, 0(r11) \n\t"
        uECC_MSP430_ADDA " #2, r11 \n\t"
        "dec r10 \n\t"
        "jnz 1b \n\t"
        "mov r14, r15 \n\t"
        "rla r15 \n\t"
        uECC_MSP430_ADDA " r13, r15 \n\t"     /* r15 = end of left */
        uECC_MSP430_PUSH("r13")
        uECC_MSP430_PUSH("r12")
        uECC_MSP430_ADDA " #2, r12 \n\t"         /* row i starts at result[2i + 1] */
        uECC_MSP430_MOVA " r13, r9 \n\t"
        uECC_MSP430_ADDA " #2, r9 \n\t"
        uECC_MSP430_CMPA " r15, r9 \n\t"
        "jeq 4f \n\t"           /* n == 1: no cross products */
        "2: \n\t"
        "mov @r13+, r6 \n\t"    /* a = left[i] */
        uECC_MSP430_MOVA " r13, r10 \n\t"
        uECC_MSP430_MOVA " r12, r11 \n\t"
        "clr r8 \n\t"
        "3: \n\t"
        "mov @r10+, r7 \n\t"
        uECC_MSP430_SW_MUL16("r9", "r6", "r8", "r7")
        "add 0(r11), r7 \n\t"
        "adc r8 \n\t"
        "mov r7, 0(r11) \n\t"
        uECC_MSP430_ADDA " #2, r11 \n\t"
        uECC_MSP430_CMPA " r15, r10 \n\t"
        "jne 3b \n\t"
        "mov r8, 0(r11) \n\t"
        uECC_MSP430_ADDA " #4, r12 \n\t"
        uECC_MSP430_MOVA " r13, r9 \n\t"
        uECC_MSP430_ADDA " #2, r9 \n\t"
        uECC_MSP430_CMPA " r15, r9 \n\t"
        "jne 2b \n\t"
        "4: \n\t"
        uECC_MSP430_POP("r11")   /* result */
        uECC_MSP430_POP("r13")   /* left */
        "clr r12 \n\t"
        "clr r14 \n\t"
        "5: \n\t"
        "mov @r13+, r6 \n\t"
        "mov r6, r7 \n\t"
        "clr r8 \n\t"
        uECC_MSP430_SW_MUL16("r9", "r6", "r8", "r7")
        "mov 0(r11), r10 \n\t"
        "mov 2(r11), r5 \n\t"
        "rra r12 \n\t"          /* Double, with the doubling carry. */
        "rlc r10 \n\t"
        "rlc r5 \n\t"
        "adc r12 \n\t"
        "rra r14 \n\t"          /* Add the square, with the addition carry. */
        "addc r7, r10 \n\t"
        "addc r8, r5 \n\t"
        "adc r14 \n\t"
        "mov r10, 0(r11) \n\t"
        "mov r5, 2(r11) \n\t"
        uECC_MSP430_ADDA " #4, r11 \n\t"
        uECC_MSP430_CMPA " r15, r13 \n\t"
        "jne 5b \n\t"
        : "+r" (r12), "+r" (r13), "+r" (r14)
        :
        : "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r15", "cc", "memory"
    );
    }
}
#endif /* uECC_SQUARE_FUNC && uECC_MSP430_LOOPED_SQUARE */

#endif /* uECC_MSP430_HWMULT */

#if !uECC_MSP430_DO_MULT_UNROLL
    #define asm_mult 1
    #if uECC_SQUARE_FUNC
        #define asm_square 1
    #endif
#endif


/* ---- Unrolled add/sub/rshift ---- */

#if uECC_MSP430_UNROLLED_ASR

#if uECC_SUPPORTS_384
    #define uECC_MIN_WORDS 24
#endif
#if uECC_SUPPORTS_256
    #undef uECC_MIN_WORDS
    #define uECC_MIN_WORDS 16
#endif
#if uECC_SUPPORTS_224
    #undef uECC_MIN_WORDS
    #define uECC_MIN_WORDS 14
#endif
#if uECC_SUPPORTS_192 || (uECC_SUPPORTS_384 && uECC_MSP430_DO_MULT_UNROLL)
    #undef uECC_MIN_WORDS
    #define uECC_MIN_WORDS 12
#endif
#if uECC_SUPPORTS_160
    #undef uECC_MIN_WORDS
    #define uECC_MIN_WORDS 10
#endif

/* The chains below have uECC_MAX_WORDS elements. With several sizes (always with
   secp160r1, whose order n has 11 words), they are entered at the element for num_words
   by a computed branch. */
#if (uECC_MIN_WORDS == uECC_MAX_WORDS) && !uECC_ENABLE_VLI_API
    #define uECC_MSP430_ONE_SIZE 1
#else
    #define uECC_MSP430_ONE_SIZE 0
#endif

#if !uECC_MSP430_LARGE
/* result[i] = left[i] op right[i] for every word: 8 bytes, 8 cycles per element. The
   result offsets are fixed, so for num_words < uECC_MAX_WORDS r12 is moved down by
   2 * (uECC_MAX_WORDS - num_words). */
#define uECC_MSP430_ADDSUB_CHAIN(op) \
    ".set .Luecc_off, 0 \n\t" \
    ".rept " uECC_MSP430_STR(uECC_MAX_WORDS) " \n\t" \
    "mov @r13+, r11 \n\t" \
    op " @r14+, r11 \n\t" \
    "mov r11, .Luecc_off(r12) \n\t" \
    ".set .Luecc_off, .Luecc_off + 2 \n\t" \
    ".endr \n\t"

#if uECC_MSP430_ONE_SIZE
    #define uECC_MSP430_ADDSUB_ENTER(flag) flag " \n\t"
#else
    /* r12 -= 2 * (MAX - num_words), then branch to element MAX - num_words. */
    #define uECC_MSP430_ADDSUB_ENTER(flag) \
        "mov #" uECC_MSP430_STR(uECC_MAX_WORDS) ", r11 \n\t" \
        "sub r15, r11 \n\t" \
        "rla r11 \n\t" \
        "sub r11, r12 \n\t" \
        "rla r11 \n\t" \
        "rla r11 \n\t" \
        "add #2f, r11 \n\t" \
        flag " \n\t" \
        "br r11 \n\t" \
        "2: \n\t"
#endif

#else /* uECC_MSP430_LARGE */
/* As above, but the result offsets are negative, from r12 = &result[num_words] (moving
   r12 below result could cross 0x10000 and wrap). */
#define uECC_MSP430_ADDSUB_CHAIN(op) \
    ".set .Luecc_off, -2 * " uECC_MSP430_STR(uECC_MAX_WORDS) " \n\t" \
    ".rept " uECC_MSP430_STR(uECC_MAX_WORDS) " \n\t" \
    "mov @r13+, r11 \n\t" \
    op " @r14+, r11 \n\t" \
    "mov r11, .Luecc_off(r12) \n\t" \
    ".set .Luecc_off, .Luecc_off + 2 \n\t" \
    ".endr \n\t"

#if uECC_MSP430_ONE_SIZE
    #define uECC_MSP430_ADDSUB_ENTER(flag) \
        "adda #2 * " uECC_MSP430_STR(uECC_MAX_WORDS) ", r12 \n\t" \
        flag " \n\t"
#else
    #define uECC_MSP430_ADDSUB_ENTER(flag) \
        "mov r15, r11 \n\t" \
        "rla r11 \n\t" \
        "adda r11, r12 \n\t" \
        "mov #" uECC_MSP430_STR(uECC_MAX_WORDS) ", r11 \n\t" \
        "sub r15, r11 \n\t" \
        "rla r11 \n\t" \
        "rla r11 \n\t" \
        "rla r11 \n\t" \
        "adda #2f, r11 \n\t" \
        flag " \n\t" \
        "bra r11 \n\t" \
        "2: \n\t"
#endif
#endif /* uECC_MSP430_LARGE */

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
    if (num_words > uECC_MAX_WORDS) {
        return vli_add_loop(result, left, right, num_words);
    }
#endif
    {
    register uECC_word_t *r12 __asm__("r12") = result;
    register const uECC_word_t *r13 __asm__("r13") = left;
    register const uECC_word_t *r14 __asm__("r14") = right;
    register uint16_t r15 __asm__("r15") = (uint16_t)num_words;
    __asm__ volatile (
        uECC_MSP430_ADDSUB_ENTER("clrc")
        uECC_MSP430_ADDSUB_CHAIN("addc")
        "mov #0, r12 \n\t"
        "adc r12 \n\t"
        : "+r" (r12), "+r" (r13), "+r" (r14), "+r" (r15)
        :
        : "r11", "cc", "memory"
    );
    return (uECC_word_t)(uintptr_t)r12; /* r12 = the carry/borrow */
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
    if (num_words > uECC_MAX_WORDS) {
        return vli_sub_loop(result, left, right, num_words);
    }
#endif
    {
    register uECC_word_t *r12 __asm__("r12") = result;
    register const uECC_word_t *r13 __asm__("r13") = left;
    register const uECC_word_t *r14 __asm__("r14") = right;
    register uint16_t r15 __asm__("r15") = (uint16_t)num_words;
    __asm__ volatile (
        uECC_MSP430_ADDSUB_ENTER("setc")    /* C = 1: no borrow */
        uECC_MSP430_ADDSUB_CHAIN("subc")
        "subc r12, r12 \n\t"                /* r12 = C - 1 */
        "and #1, r12 \n\t"                  /* borrow = !C */
        : "+r" (r12), "+r" (r13), "+r" (r14), "+r" (r15)
        :
        : "r11", "cc", "memory"
    );
    return (uECC_word_t)(uintptr_t)r12; /* r12 = the carry/borrow */
    }
}
#define asm_sub 1

/* Computes vli = vli >> 1, from the top word down (rrc of each word in memory, 4 cycles
   per element). The chain is entered at the element for word num_words - 1 (all elements
   are 4 bytes except the last, rrc @r12). */
__attribute__((noinline))
uECC_VLI_MAYBE_UNUSED uECC_VLI_API void uECC_vli_rshift1(uECC_word_t *vli, wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return;
    }
    if (num_words > uECC_MAX_WORDS) {
        vli_rshift1_loop(vli, num_words);
        return;
    }
#endif
    {
    register uECC_word_t *r12 __asm__("r12") = vli;
    register uint16_t r13 __asm__("r13") = (uint16_t)num_words;
    __asm__ volatile (
    /* The target is computed from label 3 itself: an address past the chain (3f + 4 * MAX)
       can be shifted by linker relaxation, which shortens the last element (0(r12)) to
       @r12. */
    #if !uECC_MSP430_ONE_SIZE && uECC_MSP430_LARGE
        "mov #" uECC_MSP430_STR(uECC_MAX_WORDS) ", r14 \n\t"
        "sub r13, r14 \n\t"
        "rla r14 \n\t"
        "rla r14 \n\t"
        "mova #3f, r13 \n\t"
        "adda r14, r13 \n\t" /* r13 = 3: + 4 * (MAX - num_words) */
        "clrc \n\t"
        "bra r13 \n\t"
    #elif !uECC_MSP430_ONE_SIZE
        "mov #" uECC_MSP430_STR(uECC_MAX_WORDS) ", r14 \n\t"
        "sub r13, r14 \n\t"
        "rla r14 \n\t"
        "rla r14 \n\t"
        "add #3f, r14 \n\t" /* r14 = 3: + 4 * (MAX - num_words) */
        "clrc \n\t"
        "br r14 \n\t"
    #else
        "clrc \n\t"
    #endif
        "3: \n\t"
        ".set .Luecc_off, " uECC_MSP430_STR(uECC_MAX_WORDS) " * 2 - 2 \n\t"
        ".rept " uECC_MSP430_STR(uECC_MAX_WORDS) " \n\t"
        "rrc .Luecc_off(r12) \n\t"
        ".set .Luecc_off, .Luecc_off - 2 \n\t"
        ".endr \n\t"
        "2: \n\t"
        : "+r" (r12), "+r" (r13)
        :
        : "r14", "cc", "memory"
    );
    }
}
#define asm_rshift1 1

#if uECC_MSP430_ASM_MODADDSUB
#if uECC_CONSTANT_TIME
/* Constant-time unrolled modAdd and modSub (uECC_ASM_MODADDSUB: L2+ HWMULT, L5/L6 SW) using bic (which preserves the carry
   flag C, so masked addc/subc needs zero carry save/restore). Uses the same computed-entry
   .rept chains as uECC_vli_add / uECC_vli_sub, in both small and large memory models. */
#if !uECC_MSP430_LARGE
#define uECC_MSP430_MOD_BIC_CHAIN(op, mreg) \
    ".set .Luecc_off, 0 \n\t" \
    ".rept " uECC_MSP430_STR(uECC_MAX_WORDS) " \n\t" \
    "mov @r15+, r11 \n\t" \
    "bic " mreg ", r11 \n\t" \
    op " r11, .Luecc_off(r12) \n\t" \
    ".set .Luecc_off, .Luecc_off + 2 \n\t" \
    ".endr \n\t"
#else
#define uECC_MSP430_MOD_BIC_CHAIN(op, mreg) \
    ".set .Luecc_off, -2 * " uECC_MSP430_STR(uECC_MAX_WORDS) " \n\t" \
    ".rept " uECC_MSP430_STR(uECC_MAX_WORDS) " \n\t" \
    "mov @r15+, r11 \n\t" \
    "bic " mreg ", r11 \n\t" \
    op " r11, .Luecc_off(r12) \n\t" \
    ".set .Luecc_off, .Luecc_off + 2 \n\t" \
    ".endr \n\t"
#endif

/* Computes result = (left + right) % mod, constant time (left, right < mod; result may alias
   left and/or right but not mod). */
__attribute__((noinline))
uECC_VLI_API void uECC_vli_modAdd(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  const uECC_word_t *right,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
#if uECC_MSP430_ONE_SIZE
    register uECC_word_t *r12 __asm__("r12") = result;
    register const uECC_word_t *r13 __asm__("r13") = left;
    register const uECC_word_t *r14 __asm__("r14") = right;
    register const uECC_word_t *r15 __asm__("r15") = mod;
    (void)num_words;
    __asm__ volatile (
#if uECC_MSP430_LARGE
        "adda #2 * " uECC_MSP430_STR(uECC_MAX_WORDS) ", r12 \n\t"
#endif
        "clrc \n\t"
        uECC_MSP430_ADDSUB_CHAIN("addc")
        "clr r11 \n\t"
        "adc r11 \n\t"                    /* r11 = carry from left + right */
        /* Pass 2: read-only result - mod (4 bytes / 4 cycles per word). */
        uECC_MSP430_MOVA " r12, r13 \n\t"
#if uECC_MSP430_LARGE
        "suba #2 * " uECC_MSP430_STR(uECC_MAX_WORDS) ", r13 \n\t"
#endif
        uECC_MSP430_MOVA " r15, r14 \n\t"
        "setc \n\t"
        ".rept " uECC_MSP430_STR(uECC_MAX_WORDS) " \n\t"
        "mov @r13+, r10 \n\t"
        "subc @r14+, r10 \n\t"
        ".endr \n\t"
        "clr r13 \n\t"
        "adc r13 \n\t"                    /* r13 = !borrow */
        "bis r11, r13 \n\t"               /* r13 = c | !borrow */
        "sub #1, r13 \n\t"                /* r13 = M_inv (0 if subtract mod, 0xFFFF if keep) */
        /* Pass 3: result -= mod & ~M_inv. */
        "setc \n\t"
        uECC_MSP430_MOD_BIC_CHAIN("subc", "r13")
        : "+r" (r12), "+r" (r13), "+r" (r14), "+r" (r15)
        :
        : "r10", "r11", "cc", "memory"
    );
#else
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
#endif
    {
    register uECC_word_t *r12 __asm__("r12") = result;
    register const uECC_word_t *r13 __asm__("r13") = left;
    register const uECC_word_t *r14 __asm__("r14") = right;
    register const uECC_word_t *r15 __asm__("r15") = mod;
    uint16_t skip = (uint16_t)(uECC_MAX_WORDS - (uint8_t)num_words);
    __asm__ volatile (
        /* r9 = skip = MAX - num_words; r8 = &result[0] for Pass 2; adjust r12 for chains. */
        "mov %[sk], r9 \n\t"
        uECC_MSP430_MOVA " r12, r8 \n\t"
#if !uECC_MSP430_LARGE
        "mov r9, r11 \n\t"
        "rla r11 \n\t"
        "sub r11, r12 \n\t"               /* r12 = result - 2 * skip */
        "rla r11 \n\t"
        "rla r11 \n\t"                    /* r11 = 8 * skip */
        "add #1f, r11 \n\t"
        "clrc \n\t"
        "br r11 \n\t"
#else
        "mov #" uECC_MSP430_STR(uECC_MAX_WORDS) ", r11 \n\t"
        "sub r9, r11 \n\t"                /* r11 = num_words */
        "rla r11 \n\t"
        "adda r11, r12 \n\t"              /* r12 = &result[num_words] */
        "mov r9, r11 \n\t"
        "rla r11 \n\t"
        "rla r11 \n\t"
        "rla r11 \n\t"
        "adda #1f, r11 \n\t"
        "clrc \n\t"
        "bra r11 \n\t"
#endif
        "1: \n\t"
        uECC_MSP430_ADDSUB_CHAIN("addc")
        "clr r10 \n\t"
        "adc r10 \n\t"                    /* r10 = carry from left + right */
        /* Pass 2: read-only result - mod (4 bytes per element). */
        uECC_MSP430_MOVA " r8, r13 \n\t"
        uECC_MSP430_MOVA " r15, r14 \n\t"
        "mov r9, r11 \n\t"
        "rla r11 \n\t"
        "rla r11 \n\t"                    /* 4 * skip */
        uECC_MSP430_ADDA " #2f, r11 \n\t"
        "setc \n\t"
        uECC_MSP430_BR " r11 \n\t"
        "2: \n\t"
        ".rept " uECC_MSP430_STR(uECC_MAX_WORDS) " \n\t"
        "mov @r13+, r11 \n\t"
        "subc @r14+, r11 \n\t"
        ".endr \n\t"
        "clr r13 \n\t"
        "adc r13 \n\t"
        "bis r10, r13 \n\t"
        "sub #1, r13 \n\t"                /* r13 = M_inv */
        /* Pass 3: result -= mod & ~M_inv (8 bytes per element). */
        "mov r9, r11 \n\t"
        "rla r11 \n\t"
        "rla r11 \n\t"
        "rla r11 \n\t"                    /* 8 * skip */
        uECC_MSP430_ADDA " #3f, r11 \n\t"
        "setc \n\t"
        uECC_MSP430_BR " r11 \n\t"
        "3: \n\t"
        uECC_MSP430_MOD_BIC_CHAIN("subc", "r13")
        : "+r" (r12), "+r" (r13), "+r" (r14), "+r" (r15)
        : [sk] "r" (skip)
        : "r8", "r9", "r10", "r11", "cc", "memory"
    );
    }
#endif
}
#define asm_modAdd 1

/* Computes result = (left - right) % mod, constant time (left, right < mod; result may alias
   left and/or right but not mod). */
__attribute__((noinline))
uECC_VLI_API void uECC_vli_modSub(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  const uECC_word_t *right,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
#if uECC_MSP430_ONE_SIZE
    register uECC_word_t *r12 __asm__("r12") = result;
    register const uECC_word_t *r13 __asm__("r13") = left;
    register const uECC_word_t *r14 __asm__("r14") = right;
    register const uECC_word_t *r15 __asm__("r15") = mod;
    (void)num_words;
    __asm__ volatile (
#if uECC_MSP430_LARGE
        "adda #2 * " uECC_MSP430_STR(uECC_MAX_WORDS) ", r12 \n\t"
#endif
        "setc \n\t"
        uECC_MSP430_ADDSUB_CHAIN("subc")
        "clr r13 \n\t"
        "subc r13, r13 \n\t"              /* r13 = C - 1 = 0 if no borrow, 0xFFFF if borrow */
        "inv r13 \n\t"                    /* r13 = M_inv = 0 if borrow, 0xFFFF if no borrow */
        "clrc \n\t"
        uECC_MSP430_MOD_BIC_CHAIN("addc", "r13")
        : "+r" (r12), "+r" (r13), "+r" (r14), "+r" (r15)
        :
        : "r11", "cc", "memory"
    );
#else
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
#endif
    {
    register uECC_word_t *r12 __asm__("r12") = result;
    register const uECC_word_t *r13 __asm__("r13") = left;
    register const uECC_word_t *r14 __asm__("r14") = right;
    register const uECC_word_t *r15 __asm__("r15") = mod;
    uint16_t skip = (uint16_t)(uECC_MAX_WORDS - (uint8_t)num_words);
    __asm__ volatile (
        "mov %[sk], r10 \n\t"             /* r10 = skip */
#if !uECC_MSP430_LARGE
        "mov r10, r11 \n\t"
        "rla r11 \n\t"
        "sub r11, r12 \n\t"
        "rla r11 \n\t"
        "rla r11 \n\t"
        "add #1f, r11 \n\t"
        "setc \n\t"
        "br r11 \n\t"
#else
        "mov #" uECC_MSP430_STR(uECC_MAX_WORDS) ", r11 \n\t"
        "sub r10, r11 \n\t"
        "rla r11 \n\t"
        "adda r11, r12 \n\t"
        "mov r10, r11 \n\t"
        "rla r11 \n\t"
        "rla r11 \n\t"
        "rla r11 \n\t"
        "adda #1f, r11 \n\t"
        "setc \n\t"
        "bra r11 \n\t"
#endif
        "1: \n\t"
        uECC_MSP430_ADDSUB_CHAIN("subc")
        "clr r13 \n\t"
        "subc r13, r13 \n\t"
        "inv r13 \n\t"                    /* r13 = M_inv */
        "mov r10, r11 \n\t"
        "rla r11 \n\t"
        "rla r11 \n\t"
        "rla r11 \n\t"
        uECC_MSP430_ADDA " #2f, r11 \n\t"
        "clrc \n\t"
        uECC_MSP430_BR " r11 \n\t"
        "2: \n\t"
        uECC_MSP430_MOD_BIC_CHAIN("addc", "r13")
        : "+r" (r12), "+r" (r13), "+r" (r14), "+r" (r15)
        : [sk] "r" (skip)
        : "r10", "r11", "cc", "memory"
    );
    }
#endif
}
#define asm_modSub 1
#else /* !uECC_CONSTANT_TIME */
/* Fast early-branching unrolled modAdd and modSub (uECC_ASM_MODADDSUB: L2+ HWMULT, L5/L6 SW): Pass 2 is 4 bytes / 5 cycles
   per word (direct @r15+ -> X(r12)) and skipped entirely when no reduction is needed. */
#if !uECC_MSP430_LARGE
#define uECC_MSP430_MOD_VT_CHAIN(op) \
    ".set .Luecc_off, 0 \n\t" \
    ".rept " uECC_MSP430_STR(uECC_MAX_WORDS) " \n\t" \
    op " @r15+, .Luecc_off(r12) \n\t" \
    ".set .Luecc_off, .Luecc_off + 2 \n\t" \
    ".endr \n\t"
#else
#define uECC_MSP430_MOD_VT_CHAIN(op) \
    ".set .Luecc_off, -2 * " uECC_MSP430_STR(uECC_MAX_WORDS) " \n\t" \
    ".rept " uECC_MSP430_STR(uECC_MAX_WORDS) " \n\t" \
    op " @r15+, .Luecc_off(r12) \n\t" \
    ".set .Luecc_off, .Luecc_off + 2 \n\t" \
    ".endr \n\t"
#endif

__attribute__((noinline))
uECC_VLI_API void uECC_vli_modAdd(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  const uECC_word_t *right,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
#if uECC_MSP430_ONE_SIZE
    register uECC_word_t *r12 __asm__("r12") = result;
    register const uECC_word_t *r13 __asm__("r13") = left;
    register const uECC_word_t *r14 __asm__("r14") = right;
    register const uECC_word_t *r15 __asm__("r15") = mod;
    (void)num_words;
    __asm__ volatile (
#if uECC_MSP430_LARGE
        "adda #2 * " uECC_MSP430_STR(uECC_MAX_WORDS) ", r12 \n\t"
#endif
        "clrc \n\t"
        uECC_MSP430_ADDSUB_CHAIN("addc")
        "jc 3f \n\t"                      /* carry -> subtract mod */
        uECC_MSP430_MOVA " r12, r13 \n\t"
#if !uECC_MSP430_LARGE
        "add #2 * " uECC_MSP430_STR(uECC_MAX_WORDS) ", r13 \n\t"
#endif
        uECC_MSP430_MOVA " r15, r14 \n\t"
        uECC_MSP430_ADDA " #2 * " uECC_MSP430_STR(uECC_MAX_WORDS) ", r14 \n\t"
        "mov #" uECC_MSP430_STR(uECC_MAX_WORDS) ", r11 \n\t"
        "2: \n\t"
#if !uECC_MSP430_LARGE
        "decd r13 \n\t"
        "decd r14 \n\t"
#else
        "suba #2, r13 \n\t"
        "suba #2, r14 \n\t"
#endif
        "cmp @r14, 0(r13) \n\t"           /* result[i] - mod[i] */
        "jlo 4f \n\t"                     /* result < mod -> done */
        "jne 3f \n\t"                     /* result > mod -> subtract mod */
        "dec r11 \n\t"
        "jnz 2b \n\t"
        "3: \n\t"
        "setc \n\t"
        uECC_MSP430_MOD_VT_CHAIN("subc")
        "4: \n\t"
        : "+r" (r12), "+r" (r13), "+r" (r14), "+r" (r15)
        :
        : "r11", "cc", "memory"
    );
#else
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
#endif
    {
    register uECC_word_t *r12 __asm__("r12") = result;
    register const uECC_word_t *r13 __asm__("r13") = left;
    register const uECC_word_t *r14 __asm__("r14") = right;
    register const uECC_word_t *r15 __asm__("r15") = mod;
    uint16_t skip = (uint16_t)(uECC_MAX_WORDS - (uint8_t)num_words);
    __asm__ volatile (
        "mov %[sk], r10 \n\t"             /* r10 = skip */
#if !uECC_MSP430_LARGE
        "mov r10, r11 \n\t"
        "rla r11 \n\t"
        "sub r11, r12 \n\t"               /* r12 = result - 2 * skip */
        "rla r11 \n\t"
        "rla r11 \n\t"                    /* 8 * skip */
        "add #1f, r11 \n\t"
        "clrc \n\t"
        "br r11 \n\t"
#else
        "mov #" uECC_MSP430_STR(uECC_MAX_WORDS) ", r11 \n\t"
        "sub r10, r11 \n\t"               /* r11 = num_words */
        "rla r11 \n\t"
        "adda r11, r12 \n\t"              /* r12 = &result[num_words] */
        "mov r10, r11 \n\t"
        "rla r11 \n\t"
        "rla r11 \n\t"
        "rla r11 \n\t"                    /* 8 * skip */
        "adda #1f, r11 \n\t"
        "clrc \n\t"
        "bra r11 \n\t"
#endif
        "1: \n\t"
        uECC_MSP430_ADDSUB_CHAIN("addc")
        "jc 3f \n\t"                      /* carry -> subtract mod */
        uECC_MSP430_MOVA " r12, r13 \n\t"
#if !uECC_MSP430_LARGE
        "add #2 * " uECC_MSP430_STR(uECC_MAX_WORDS) ", r13 \n\t"
#endif
        "mov #" uECC_MSP430_STR(uECC_MAX_WORDS) ", r11 \n\t"
        "sub r10, r11 \n\t"               /* r11 = num_words */
        "mov r11, r14 \n\t"
        "rla r14 \n\t"                    /* r14 = 2 * num_words (zero-extended in 20-bit) */
        uECC_MSP430_ADDA " r15, r14 \n\t" /* r14 = &mod[num_words] */
        "2: \n\t"
#if !uECC_MSP430_LARGE
        "decd r13 \n\t"
        "decd r14 \n\t"
#else
        "suba #2, r13 \n\t"
        "suba #2, r14 \n\t"
#endif
        "cmp @r14, 0(r13) \n\t"           /* result[i] - mod[i] */
        "jlo 5f \n\t"                     /* result < mod -> done */
        "jne 3f \n\t"                     /* result > mod -> subtract mod */
        "dec r11 \n\t"
        "jnz 2b \n\t"
        "3: \n\t"
        "mov r10, r11 \n\t"
        "rla r11 \n\t"
        "rla r11 \n\t"                    /* 4 * skip */
        uECC_MSP430_ADDA " #4f, r11 \n\t"
        "setc \n\t"
        uECC_MSP430_BR " r11 \n\t"
        "4: \n\t"
        uECC_MSP430_MOD_VT_CHAIN("subc")
        "5: \n\t"
        : "+r" (r12), "+r" (r13), "+r" (r14), "+r" (r15)
        : [sk] "r" (skip)
        : "r10", "r11", "cc", "memory"
    );
    }
#endif
}
#define asm_modAdd 1

__attribute__((noinline))
uECC_VLI_API void uECC_vli_modSub(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  const uECC_word_t *right,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
#if uECC_MSP430_ONE_SIZE
    register uECC_word_t *r12 __asm__("r12") = result;
    register const uECC_word_t *r13 __asm__("r13") = left;
    register const uECC_word_t *r14 __asm__("r14") = right;
    register const uECC_word_t *r15 __asm__("r15") = mod;
    (void)num_words;
    __asm__ volatile (
#if uECC_MSP430_LARGE
        "adda #2 * " uECC_MSP430_STR(uECC_MAX_WORDS) ", r12 \n\t"
#endif
        "setc \n\t"
        uECC_MSP430_ADDSUB_CHAIN("subc")
        "jc 2f \n\t"                      /* C=1 -> no borrow, done */
        "clrc \n\t"
        uECC_MSP430_MOD_VT_CHAIN("addc")
        "2: \n\t"
        : "+r" (r12), "+r" (r13), "+r" (r14), "+r" (r15)
        :
        : "r11", "cc", "memory"
    );
#else
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
#endif
    {
    register uECC_word_t *r12 __asm__("r12") = result;
    register const uECC_word_t *r13 __asm__("r13") = left;
    register const uECC_word_t *r14 __asm__("r14") = right;
    register const uECC_word_t *r15 __asm__("r15") = mod;
    uint16_t skip = (uint16_t)(uECC_MAX_WORDS - (uint8_t)num_words);
    __asm__ volatile (
        "mov %[sk], r10 \n\t"             /* r10 = skip */
#if !uECC_MSP430_LARGE
        "mov r10, r11 \n\t"
        "rla r11 \n\t"
        "sub r11, r12 \n\t"
        "rla r11 \n\t"
        "rla r11 \n\t"
        "add #1f, r11 \n\t"
        "setc \n\t"
        "br r11 \n\t"
#else
        "mov #" uECC_MSP430_STR(uECC_MAX_WORDS) ", r11 \n\t"
        "sub r10, r11 \n\t"
        "rla r11 \n\t"
        "adda r11, r12 \n\t"
        "mov r10, r11 \n\t"
        "rla r11 \n\t"
        "rla r11 \n\t"
        "rla r11 \n\t"
        "adda #1f, r11 \n\t"
        "setc \n\t"
        "bra r11 \n\t"
#endif
        "1: \n\t"
        uECC_MSP430_ADDSUB_CHAIN("subc")
        "jc 3f \n\t"                      /* C=1 -> no borrow, done */
        "mov r10, r11 \n\t"
        "rla r11 \n\t"
        "rla r11 \n\t"                    /* 4 * skip */
        uECC_MSP430_ADDA " #2f, r11 \n\t"
        "clrc \n\t"
        uECC_MSP430_BR " r11 \n\t"
        "2: \n\t"
        uECC_MSP430_MOD_VT_CHAIN("addc")
        "3: \n\t"
        : "+r" (r12), "+r" (r13), "+r" (r14), "+r" (r15)
        : [sk] "r" (skip)
        : "r10", "r11", "cc", "memory"
    );
    }
#endif
}
#define asm_modSub 1
#endif /* uECC_CONSTANT_TIME */
#endif /* uECC_MSP430_ASM_MODADDSUB */

#endif /* uECC_MSP430_UNROLLED_ASR */

/* ---- Unrolled multiplication and squaring (uECC_ASM_MULT_UNROLL) ---- */

#if uECC_MSP430_DO_MULT_UNROLL

/* Hardware multiplier: product scanning, unrolled for each curve size.
   Software multiplication & squaring: Karatsuba down to 2..4-word leaves (see
   asm_msp430_mult_square.inc). */
#include "asm_msp430_mult_square.inc"

#if (uECC_MSP430_HWMULT == 32)
    #define uECC_MSP430_MULT(N) uECC_MSP430_MULT32_##N
    /* Symmetric squaring (about half the 32x32 products). */
    #define uECC_MSP430_SQUARE(N) uECC_MSP430_SQUARE32_##N
#elif (uECC_MSP430_HWMULT != 0)
    #define uECC_MSP430_MULT(N) uECC_MSP430_MULT_##N
    #define uECC_MSP430_SQUARE(N) uECC_MSP430_SQUARE_##N
#else
    #define uECC_MSP430_MULT(N) uECC_MSP430_SWMULT_UNROLLED_##N
    #define uECC_MSP430_SQUARE(N) uECC_MSP430_SWSQUARE_UNROLLED_##N
#endif

/* r4 is saved by hand, since GCC may use it as the frame pointer. */
#define uECC_MSP430_MULT_FN(N) \
__attribute__((noinline)) \
static void vli_mult_##N(uECC_word_t *result, const uECC_word_t *left, \
                         const uECC_word_t *right) { \
    register uECC_word_t *r12 __asm__("r12") = result; \
    register const uECC_word_t *r13 __asm__("r13") = left; \
    register const uECC_word_t *r14 __asm__("r14") = right; \
    __asm__ volatile ( \
        uECC_MSP430_PUSH("r4") \
        uECC_MSP430_DINT \
        uECC_MSP430_MULT(N) \
        uECC_MSP430_RINT \
        uECC_MSP430_POP("r4") \
        : "+r" (r12), "+r" (r13), "+r" (r14) \
        : \
        : "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r15", "cc", "memory" \
    ); \
}

#define uECC_MSP430_SQUARE_FN(N) \
__attribute__((noinline)) \
static void vli_square_##N(uECC_word_t *result, const uECC_word_t *left) { \
    register uECC_word_t *r12 __asm__("r12") = result; \
    register const uECC_word_t *r13 __asm__("r13") = left; \
    __asm__ volatile ( \
        uECC_MSP430_PUSH("r4") \
        uECC_MSP430_DINT \
        uECC_MSP430_SQUARE(N) \
        uECC_MSP430_RINT \
        uECC_MSP430_POP("r4") \
        : "+r" (r12), "+r" (r13) \
        : \
        : "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r14", "r15", "cc", "memory" \
    ); \
}

#if uECC_SUPPORTS_160
uECC_MSP430_MULT_FN(10)
#endif
#if uECC_SUPPORTS_192 || (uECC_SUPPORTS_384 && (uECC_MSP430_HWMULT != 32))
uECC_MSP430_MULT_FN(12)
#endif
#if uECC_SUPPORTS_224
uECC_MSP430_MULT_FN(14)
#endif
#if uECC_SUPPORTS_256
uECC_MSP430_MULT_FN(16)
#endif
#if uECC_SUPPORTS_384 && (uECC_MSP430_HWMULT != 32)
static void vli_mult_192(uECC_word_t *result,
                         const uECC_word_t *left,
                         const uECC_word_t *right) {
    vli_mult_12(result, left, right);
}
#define asm_mult_192 1
static void vli_mult_karatsuba_384(uECC_word_t *result, const uECC_word_t *left, const uECC_word_t *right);
#endif

/* Computes result = left * right, with the fixed-size code for num_words. */
uECC_VLI_API void uECC_vli_mult(uECC_word_t *result,
                                const uECC_word_t *left,
                                const uECC_word_t *right,
                                wordcount_t num_words) {
#if uECC_SUPPORTS_384 && (uECC_MSP430_HWMULT != 32)
    if (num_words == 24) {
        vli_mult_karatsuba_384(result, left, right);
        return;
    }
#endif
#if uECC_SUPPORTS_160
    if (num_words == 10) {
        vli_mult_10(result, left, right);
        return;
    }
#endif
#if uECC_SUPPORTS_192
    if (num_words == 12) {
        vli_mult_12(result, left, right);
        return;
    }
#endif
#if uECC_SUPPORTS_224
    if (num_words == 14) {
        vli_mult_14(result, left, right);
        return;
    }
#endif
#if uECC_SUPPORTS_256
    if (num_words == 16) {
        vli_mult_16(result, left, right);
        return;
    }
#endif
#if uECC_MSP430_LOOPED_MULT
    vli_mult_loop(result, left, right, num_words);
#elif uECC_MSP430_MODN_ODD
    vli_mult16_loop(result, left, right, num_words); /* 11 words (secp160r1 order) */
#endif
}
#define asm_mult 1

#if uECC_SQUARE_FUNC
#if uECC_SUPPORTS_160
uECC_MSP430_SQUARE_FN(10)
#endif
#if uECC_SUPPORTS_192 || uECC_SUPPORTS_384
uECC_MSP430_SQUARE_FN(12)
#endif
#if uECC_SUPPORTS_224
uECC_MSP430_SQUARE_FN(14)
#endif
#if uECC_SUPPORTS_256
uECC_MSP430_SQUARE_FN(16)
#endif
#if uECC_SUPPORTS_384
static void vli_square_192(uECC_word_t *result, const uECC_word_t *left) {
    vli_square_12(result, left);
}
#define asm_square_192 1
static void vli_square_karatsuba_384(uECC_word_t *result, const uECC_word_t *left);
#endif

/* Computes result = left^2, with the fixed-size code for num_words. */
uECC_VLI_API void uECC_vli_square(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  wordcount_t num_words) {
#if uECC_SUPPORTS_384
    if (num_words == 24) {
        vli_square_karatsuba_384(result, left);
        return;
    }
#endif
#if uECC_SUPPORTS_160
    if (num_words == 10) {
        vli_square_10(result, left);
        return;
    }
#endif
#if uECC_SUPPORTS_192
    if (num_words == 12) {
        vli_square_12(result, left);
        return;
    }
#endif
#if uECC_SUPPORTS_224
    if (num_words == 14) {
        vli_square_14(result, left);
        return;
    }
#endif
#if uECC_SUPPORTS_256
    if (num_words == 16) {
        vli_square_16(result, left);
        return;
    }
#endif
#if uECC_MSP430_LOOPED_SQUARE
    vli_square_loop(result, left, num_words);
#endif
}
#define asm_square 1
#endif /* uECC_SQUARE_FUNC */

#endif /* uECC_MSP430_DO_MULT_UNROLL */

/* ---- safegcd helpers (from msp_mmod; used from level 1) ---- */

/* S14_MAC / S14_SHR for the safegcd inversion (uECC_SAFEGCD == 2; see modinv.inc):
   the C versions call slow libgcc helpers (and, without a multiplier, a
   variable-time software multiply). */
#if (uECC_SAFEGCD == 2) && !defined(S14_MAC)
/* acc >>= 14 (arithmetic, exact): (sign:hi:lo) << 2, then take the top two words. */
#define S14_SHR(acc) \
    do { \
        uint16_t lo_ = (uint16_t)(acc), hi_ = (uint16_t)((uint32_t)(acc) >> 16), s_; \
        __asm__ ( \
            "mov %1, %2 \n\t" \
            "rla %2 \n\t" \
            "subc %2, %2 \n\t" \
            "inv %2 \n\t"          /* s_ = sign of acc */ \
            "rla %0 \n\t" \
            "rlc %1 \n\t" \
            "rlc %2 \n\t" \
            "rla %0 \n\t" \
            "rlc %1 \n\t" \
            "rlc %2 \n\t" \
            : "+r" (lo_), "+r" (hi_), "=&r" (s_) \
            : \
            : "cc"); \
        (acc) = (int32_t)(((uint32_t)s_ << 16) | hi_); \
    } while (0)

#if (uECC_MSP430_HWMULT != 0)
#include "asm_msp430_safegcd.inc"
#else
/* a * b (signed 16x16 -> 32 bits) in software, constant time: for each bit i
   of b, adds (a << i) & -bit to the product; bit 15 has weight -2^15. */
__attribute__((noinline))
static int32_t s14_mul_msp430(int16_t a, int16_t b) {
    register uint16_t r12 __asm__("r12") = (uint16_t)a;
    register uint16_t r13 __asm__("r13") = (uint16_t)b;
    register uint16_t r14 __asm__("r14");
    register uint16_t r15 __asm__("r15");
    __asm__ (
        uECC_MSP430_PUSH("r9")
        uECC_MSP430_PUSH("r10")
        /* r11 = sign of a; product = 0. */
        "mov r12, r11 \n\t"
        "rla r11 \n\t"
        "subc r11, r11 \n\t"
        "inv r11 \n\t"
        "mov #0, r14 \n\t"
        "mov #0, r15 \n\t"
        /* Bit 0: product += (a << 0) & -(b bit 0). */
        "rra r13 \n\t"
        "subc r10, r10 \n\t"
        "inv r10 \n\t"
        "mov r10, r9 \n\t"
        "and r12, r9 \n\t"
        "and r11, r10 \n\t"
        "add r9, r14 \n\t"
        "addc r10, r15 \n\t"
        "rla r12 \n\t"
        "rlc r11 \n\t"
        /* Bit 1: product += (a << 1) & -(b bit 1). */
        "rra r13 \n\t"
        "subc r10, r10 \n\t"
        "inv r10 \n\t"
        "mov r10, r9 \n\t"
        "and r12, r9 \n\t"
        "and r11, r10 \n\t"
        "add r9, r14 \n\t"
        "addc r10, r15 \n\t"
        "rla r12 \n\t"
        "rlc r11 \n\t"
        /* Bit 2: product += (a << 2) & -(b bit 2). */
        "rra r13 \n\t"
        "subc r10, r10 \n\t"
        "inv r10 \n\t"
        "mov r10, r9 \n\t"
        "and r12, r9 \n\t"
        "and r11, r10 \n\t"
        "add r9, r14 \n\t"
        "addc r10, r15 \n\t"
        "rla r12 \n\t"
        "rlc r11 \n\t"
        /* Bit 3: product += (a << 3) & -(b bit 3). */
        "rra r13 \n\t"
        "subc r10, r10 \n\t"
        "inv r10 \n\t"
        "mov r10, r9 \n\t"
        "and r12, r9 \n\t"
        "and r11, r10 \n\t"
        "add r9, r14 \n\t"
        "addc r10, r15 \n\t"
        "rla r12 \n\t"
        "rlc r11 \n\t"
        /* Bit 4: product += (a << 4) & -(b bit 4). */
        "rra r13 \n\t"
        "subc r10, r10 \n\t"
        "inv r10 \n\t"
        "mov r10, r9 \n\t"
        "and r12, r9 \n\t"
        "and r11, r10 \n\t"
        "add r9, r14 \n\t"
        "addc r10, r15 \n\t"
        "rla r12 \n\t"
        "rlc r11 \n\t"
        /* Bit 5: product += (a << 5) & -(b bit 5). */
        "rra r13 \n\t"
        "subc r10, r10 \n\t"
        "inv r10 \n\t"
        "mov r10, r9 \n\t"
        "and r12, r9 \n\t"
        "and r11, r10 \n\t"
        "add r9, r14 \n\t"
        "addc r10, r15 \n\t"
        "rla r12 \n\t"
        "rlc r11 \n\t"
        /* Bit 6: product += (a << 6) & -(b bit 6). */
        "rra r13 \n\t"
        "subc r10, r10 \n\t"
        "inv r10 \n\t"
        "mov r10, r9 \n\t"
        "and r12, r9 \n\t"
        "and r11, r10 \n\t"
        "add r9, r14 \n\t"
        "addc r10, r15 \n\t"
        "rla r12 \n\t"
        "rlc r11 \n\t"
        /* Bit 7: product += (a << 7) & -(b bit 7). */
        "rra r13 \n\t"
        "subc r10, r10 \n\t"
        "inv r10 \n\t"
        "mov r10, r9 \n\t"
        "and r12, r9 \n\t"
        "and r11, r10 \n\t"
        "add r9, r14 \n\t"
        "addc r10, r15 \n\t"
        "rla r12 \n\t"
        "rlc r11 \n\t"
        /* Bit 8: product += (a << 8) & -(b bit 8). */
        "rra r13 \n\t"
        "subc r10, r10 \n\t"
        "inv r10 \n\t"
        "mov r10, r9 \n\t"
        "and r12, r9 \n\t"
        "and r11, r10 \n\t"
        "add r9, r14 \n\t"
        "addc r10, r15 \n\t"
        "rla r12 \n\t"
        "rlc r11 \n\t"
        /* Bit 9: product += (a << 9) & -(b bit 9). */
        "rra r13 \n\t"
        "subc r10, r10 \n\t"
        "inv r10 \n\t"
        "mov r10, r9 \n\t"
        "and r12, r9 \n\t"
        "and r11, r10 \n\t"
        "add r9, r14 \n\t"
        "addc r10, r15 \n\t"
        "rla r12 \n\t"
        "rlc r11 \n\t"
        /* Bit 10: product += (a << 10) & -(b bit 10). */
        "rra r13 \n\t"
        "subc r10, r10 \n\t"
        "inv r10 \n\t"
        "mov r10, r9 \n\t"
        "and r12, r9 \n\t"
        "and r11, r10 \n\t"
        "add r9, r14 \n\t"
        "addc r10, r15 \n\t"
        "rla r12 \n\t"
        "rlc r11 \n\t"
        /* Bit 11: product += (a << 11) & -(b bit 11). */
        "rra r13 \n\t"
        "subc r10, r10 \n\t"
        "inv r10 \n\t"
        "mov r10, r9 \n\t"
        "and r12, r9 \n\t"
        "and r11, r10 \n\t"
        "add r9, r14 \n\t"
        "addc r10, r15 \n\t"
        "rla r12 \n\t"
        "rlc r11 \n\t"
        /* Bit 12: product += (a << 12) & -(b bit 12). */
        "rra r13 \n\t"
        "subc r10, r10 \n\t"
        "inv r10 \n\t"
        "mov r10, r9 \n\t"
        "and r12, r9 \n\t"
        "and r11, r10 \n\t"
        "add r9, r14 \n\t"
        "addc r10, r15 \n\t"
        "rla r12 \n\t"
        "rlc r11 \n\t"
        /* Bit 13: product += (a << 13) & -(b bit 13). */
        "rra r13 \n\t"
        "subc r10, r10 \n\t"
        "inv r10 \n\t"
        "mov r10, r9 \n\t"
        "and r12, r9 \n\t"
        "and r11, r10 \n\t"
        "add r9, r14 \n\t"
        "addc r10, r15 \n\t"
        "rla r12 \n\t"
        "rlc r11 \n\t"
        /* Bit 14: product += (a << 14) & -(b bit 14). */
        "rra r13 \n\t"
        "subc r10, r10 \n\t"
        "inv r10 \n\t"
        "mov r10, r9 \n\t"
        "and r12, r9 \n\t"
        "and r11, r10 \n\t"
        "add r9, r14 \n\t"
        "addc r10, r15 \n\t"
        "rla r12 \n\t"
        "rlc r11 \n\t"
        /* Bit 15: product -= (a << 15) & -(b bit 15). */
        "rra r13 \n\t"
        "subc r10, r10 \n\t"
        "inv r10 \n\t"
        "mov r10, r9 \n\t"
        "and r12, r9 \n\t"
        "and r11, r10 \n\t"
        "sub r9, r14 \n\t"
        "subc r10, r15 \n\t"
        uECC_MSP430_POP("r10")
        uECC_MSP430_POP("r9")
        : "+r" (r12), "+r" (r13), "=&r" (r14), "=&r" (r15)
        :
        : "r11", "cc"
    );
    return (int32_t)(((uint32_t)r15 << 16) | r14);
}
#define S14_MAC(acc, a, b) ((acc) += s14_mul_msp430((int16_t)(a), (int16_t)(b)))
#endif
#endif /* (uECC_SAFEGCD == 2) && !defined(S14_MAC) */

#if uECC_FIXED_BASE_COMB && (uECC_COMB_SELECT_FAST >= 2) && \
    defined(__GNUC__) && defined(uECC_MSP430_ADDA)
/* Constant-time comb table selection: 4-word chunks of every entry accumulated in registers
   (large-model safe). */
#define asm_ct_select_comb_point 1
#define uECC_COMB_SELECT_CONTIG 1
#define uECC_MSP_SC_FIRST \
    "mov @%[mp]+, %[mk] \n\t" \
    "mov @%[p]+, %[a0] \n\t" "and %[mk], %[a0] \n\t" \
    "mov @%[p]+, %[a1] \n\t" "and %[mk], %[a1] \n\t" \
    "mov @%[p]+, %[a2] \n\t" "and %[mk], %[a2] \n\t" \
    "mov @%[p]+, %[a3] \n\t" "and %[mk], %[a3] \n\t" \
    uECC_MSP430_ADDA " %[st], %[p] \n\t"
#define uECC_MSP_SC_NEXT \
    "mov @%[mp]+, %[mk] \n\t" \
    "mov @%[p]+, %[t] \n\t" "and %[mk], %[t] \n\t" "bis %[t], %[a0] \n\t" \
    "mov @%[p]+, %[t] \n\t" "and %[mk], %[t] \n\t" "bis %[t], %[a1] \n\t" \
    "mov @%[p]+, %[t] \n\t" "and %[mk], %[t] \n\t" "bis %[t], %[a2] \n\t" \
    "mov @%[p]+, %[t] \n\t" "and %[mk], %[t] \n\t" "bis %[t], %[a3] \n\t" \
    uECC_MSP430_ADDA " %[st], %[p] \n\t"
#if (uECC_COMB_PTS == 16)
#define uECC_MSP_SC_ALL uECC_MSP_SC_FIRST \
    uECC_MSP_SC_NEXT uECC_MSP_SC_NEXT uECC_MSP_SC_NEXT uECC_MSP_SC_NEXT uECC_MSP_SC_NEXT \
    uECC_MSP_SC_NEXT uECC_MSP_SC_NEXT uECC_MSP_SC_NEXT uECC_MSP_SC_NEXT uECC_MSP_SC_NEXT \
    uECC_MSP_SC_NEXT uECC_MSP_SC_NEXT uECC_MSP_SC_NEXT uECC_MSP_SC_NEXT uECC_MSP_SC_NEXT
#else
#define uECC_MSP_SC_ALL uECC_MSP_SC_FIRST \
    uECC_MSP_SC_NEXT uECC_MSP_SC_NEXT uECC_MSP_SC_NEXT uECC_MSP_SC_NEXT uECC_MSP_SC_NEXT \
    uECC_MSP_SC_NEXT uECC_MSP_SC_NEXT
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
    wordcount_t nw = curve->num_words;
    unsigned nw_u = (unsigned)nw, n2 = 2u * nw_u, j;
    unsigned st = n2 * 2u - 8u;
    uECC_word_t *oy = out + nw_u;
    uint8_t m;

    for (m = 0; m < (uint8_t)uECC_COMB_PTS; ++m) {
        masks[m] = ct_eq_mask(m, idx);
    }
    for (j = 0; j < n2; j += 4u) {
        const uECC_word_t *p = tbl + j;
        const uECC_word_t *mp = masks;
        uECC_word_t a0, a1, a2, a3, mk, t;
        __asm__ volatile (
            uECC_MSP_SC_ALL
            : [a0] "=&r" (a0), [a1] "=&r" (a1), [a2] "=&r" (a2), [a3] "=&r" (a3),
              [mk] "=&r" (mk), [t] "=&r" (t), [p] "+&r" (p), [mp] "+&r" (mp)
            : [st] "r" (st)
            : "cc", "memory"
        );
        out[j] = a0;
        out[j + 1] = a1;
        out[j + 2] = a2;
        out[j + 3] = a3;
    }
    uECC_vli_sub(ny, curve->p, oy, nw);
    uECC_BARRIER_G(nmask);
    for (j = 0; j < nw_u; ++j) {
        oy[j] ^= (oy[j] ^ ny[j]) & nmask;
    }
}
#undef uECC_MSP_SC_FIRST
#undef uECC_MSP_SC_NEXT
#undef uECC_MSP_SC_ALL
#endif /* ct_select_comb_point */

#if uECC_USE_MONT_REDC

#if (uECC_MSP430_HWMULT == 32)
/* Constant-time 32-bit digit FIPS product-scanning Montgomery reduction for MSP430 MPY32:
   result = product * R^-1 mod mod (num_words must be even, e.g. 16 or 24).
   Stores q[0..d-1] in place in product[0..2d-1]; result may alias product. */
uECC_MAYBE_UNUSED __attribute__((noinline))
static void uECC_vli_mont_redc(uECC_word_t *result,
                               uECC_word_t *product,
                               const uECC_word_t *mod,
                               uECC_mont_inv_t m0inv,
                               wordcount_t num_words) {
    uint16_t inv_pair[2];
    uECC_word_t tmp[uECC_MAX_WORDS];
    uECC_word_t top_carry, borrow, mask;
    wordcount_t i;

    inv_pair[0] = (uint16_t)(m0inv & 0xFFFFu);
    inv_pair[1] = (uint16_t)(m0inv >> 16);

    {
        register uECC_word_t *r12 __asm__("r12") = result;
        register uECC_word_t *r13 __asm__("r13") = product;
        register const uECC_word_t *r14 __asm__("r14") = mod;
        register uint16_t r15 __asm__("r15") = (uint16_t)((uint8_t)num_words >> 1);
        register const uint16_t *r5 __asm__("r5") = inv_pair;
        __asm__ volatile (
            uECC_MSP430_DINT
            uECC_MSP430_PUSH("r12")         /* save result ptr for Phase 2 */
            uECC_MSP430_MOVA " r14, r9 \n\t"  /* r9 = &mod[0] (for mod[0] in Phase 1) */
            uECC_MSP430_MOVA " r14, r8 \n\t"  /* r8 = m_cur = &mod[0] */
            uECC_MSP430_MOVA " r13, r12 \n\t" /* r12 = tk_ptr = &product[0] */
            "mov r15, r10 \n\t"             /* r10 = kcnt = d */
            "clr r14 \n\t"                  /* r14 = len = 0 */
            "clr r11 \n\t"                  /* r11 = c2 = 0 */
            "mov #0, " uECC_MSP430_RES0 " \n\t"
            "mov #0, " uECC_MSP430_RES1 " \n\t"
            "mov #0, " uECC_MSP430_RES2 " \n\t"
            "mov #0, " uECC_MSP430_RES3 " \n\t"

            /* Phase 1: k = 0 .. d - 1. */
            "1: \n\t"
            "tst r14 \n\t"
            "jz 3f \n\t"
            uECC_MSP430_MOVA " r13, r7 \n\t"
            uECC_MSP430_MOVA " r8, r6 \n\t"
            "mov r14, r15 \n\t"
            "2: \n\t"
            "mov @r7+, " uECC_MSP430_MAC32L " \n\t"
            "mov @r7+, " uECC_MSP430_MAC32H " \n\t"
            "mov 0(r6), " uECC_MSP430_OP2L " \n\t"
            "mov 2(r6), " uECC_MSP430_OP2H " \n\t"
            uECC_MSP430_SUBA " #4, r6 \n\t"
            "nop \n\t"
            "nop \n\t"
            "add " uECC_MSP430_SUMEXT ", r11 \n\t"
            "dec r15 \n\t"
            "jnz 2b \n\t"
            "3: \n\t"
            /* acc += product[k] (0(r12), 2(r12)). */
            "add 0(r12), " uECC_MSP430_RES0 " \n\t"
            "addc 2(r12), " uECC_MSP430_RES1 " \n\t"
            "adc " uECC_MSP430_RES2 " \n\t"
            "adc " uECC_MSP430_RES3 " \n\t"
            "adc r11 \n\t"
            /* Save RES0..RES3, compute q_k = (RES1:RES0) * m0inv mod 2^32. */
            "mov " uECC_MSP430_RES0 ", r6 \n\t"
            "mov " uECC_MSP430_RES1 ", r7 \n\t"
            "mov " uECC_MSP430_RES2 ", r15 \n\t"
            "push " uECC_MSP430_RES3 " \n\t"
            "mov r6, " uECC_MSP430_MPY32L " \n\t"
            "mov r7, " uECC_MSP430_MPY32H " \n\t"
            "mov 0(r5), " uECC_MSP430_OP2L " \n\t"
            "mov 2(r5), " uECC_MSP430_OP2H " \n\t"
            "nop \n\t"
            "nop \n\t"
            "nop \n\t"
            "nop \n\t"
            "mov " uECC_MSP430_RES0 ", 0(r12) \n\t"
            "mov " uECC_MSP430_RES1 ", 2(r12) \n\t"
            /* Restore RES0..RES3 and accumulate q_k * mod[0]. */
            "mov r6, " uECC_MSP430_RES0 " \n\t"
            "mov r7, " uECC_MSP430_RES1 " \n\t"
            "mov r15, " uECC_MSP430_RES2 " \n\t"
            "pop " uECC_MSP430_RES3 " \n\t"
            "mov 0(r12), " uECC_MSP430_MAC32L " \n\t"
            "mov 2(r12), " uECC_MSP430_MAC32H " \n\t"
            "mov 0(r9), " uECC_MSP430_OP2L " \n\t"
            "mov 2(r9), " uECC_MSP430_OP2H " \n\t"
            uECC_MSP430_ADDA " #4, r12 \n\t"
            "nop \n\t"
            "nop \n\t"
            "nop \n\t"
            "add " uECC_MSP430_SUMEXT ", r11 \n\t"
            /* Shift accumulator down 32 bits (RES1:RES0 == 0). */
            "mov " uECC_MSP430_RES2 ", " uECC_MSP430_RES0 " \n\t"
            "mov " uECC_MSP430_RES3 ", " uECC_MSP430_RES1 " \n\t"
            "mov r11, " uECC_MSP430_RES2 " \n\t"
            "mov #0, " uECC_MSP430_RES3 " \n\t"
            "clr r11 \n\t"
            uECC_MSP430_ADDA " #4, r8 \n\t"
            "inc r14 \n\t"
            "dec r10 \n\t"
            "jnz 1b \n\t"

            /* Transition to Phase 2 (k = d .. 2d - 1): r14 == d here. */
            uECC_MSP430_MOVA " r12, r9 \n\t"    /* r9 = tk_ptr = &product[2d] */
            uECC_MSP430_POP("r12")              /* r12 = result */
            uECC_MSP430_SUBA " #4, r8 \n\t"     /* r8 = &mod[2(d-1)] */
            uECC_MSP430_ADDA " #4, r13 \n\t"    /* r13 = &product[2] */
            "mov r14, r10 \n\t"                 /* r10 = kcnt = d */
            "dec r14 \n\t"                      /* r14 = len = d - 1 */

            "4: \n\t"
            "add @r9+, " uECC_MSP430_RES0 " \n\t"
            "addc @r9+, " uECC_MSP430_RES1 " \n\t"
            "adc " uECC_MSP430_RES2 " \n\t"
            "adc " uECC_MSP430_RES3 " \n\t"
            "adc r11 \n\t"
            "tst r14 \n\t"
            "jz 6f \n\t"
            uECC_MSP430_MOVA " r13, r7 \n\t"
            uECC_MSP430_MOVA " r8, r6 \n\t"
            "mov r14, r15 \n\t"
            "5: \n\t"
            "mov @r7+, " uECC_MSP430_MAC32L " \n\t"
            "mov @r7+, " uECC_MSP430_MAC32H " \n\t"
            "mov 0(r6), " uECC_MSP430_OP2L " \n\t"
            "mov 2(r6), " uECC_MSP430_OP2H " \n\t"
            uECC_MSP430_SUBA " #4, r6 \n\t"
            "nop \n\t"
            "nop \n\t"
            "add " uECC_MSP430_SUMEXT ", r11 \n\t"
            "dec r15 \n\t"
            "jnz 5b \n\t"
            "6: \n\t"
            "mov " uECC_MSP430_RES0 ", 0(r12) \n\t"
            "mov " uECC_MSP430_RES1 ", 2(r12) \n\t"
            uECC_MSP430_ADDA " #4, r12 \n\t"
            "mov " uECC_MSP430_RES2 ", " uECC_MSP430_RES0 " \n\t"
            "mov " uECC_MSP430_RES3 ", " uECC_MSP430_RES1 " \n\t"
            "mov r11, " uECC_MSP430_RES2 " \n\t"
            "mov #0, " uECC_MSP430_RES3 " \n\t"
            "clr r11 \n\t"
            uECC_MSP430_ADDA " #4, r13 \n\t"
            "dec r14 \n\t"
            "dec r10 \n\t"
            "jnz 4b \n\t"

            "mov " uECC_MSP430_RES0 ", r15 \n\t"
            uECC_MSP430_RINT
            : "+r" (r12), "+r" (r13), "+r" (r14), "+r" (r15), "+r" (r5)
            :
            : "r6", "r7", "r8", "r9", "r10", "r11", "cc", "memory"
        );
        top_carry = r15;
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

#elif (uECC_MSP430_HWMULT == 16)
/* Constant-time 16-bit FIPS product-scanning Montgomery reduction for MSP430 MPY16:
   result = product * R^-1 mod mod. result may alias product. */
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
        register uECC_word_t *r12 __asm__("r12") = result;
        register uECC_word_t *r13 __asm__("r13") = product;
        register const uECC_word_t *r14 __asm__("r14") = mod;
        register uint16_t r15 __asm__("r15") = (uint16_t)(uint8_t)num_words;
        register uint16_t r5 __asm__("r5") = (uint16_t)m0inv;
        __asm__ volatile (
            uECC_MSP430_DINT
            uECC_MSP430_PUSH("r12")
            uECC_MSP430_MOVA " r14, r9 \n\t"  /* r9 = &mod[0] */
            uECC_MSP430_MOVA " r14, r8 \n\t"  /* r8 = m_cur = &mod[0] */
            uECC_MSP430_MOVA " r13, r12 \n\t" /* r12 = tk_ptr = &product[0] */
            "mov r15, r10 \n\t"             /* r10 = kcnt = n */
            "clr r14 \n\t"                  /* r14 = len = 0 */
            "clr r11 \n\t"                  /* r11 = c2 = 0 */
            "mov #0, " uECC_MSP430_RESLO " \n\t"
            "mov #0, " uECC_MSP430_RESHI " \n\t"

            /* Phase 1: k = 0 .. n - 1. */
            "1: \n\t"
            "tst r14 \n\t"
            "jz 3f \n\t"
            uECC_MSP430_MOVA " r13, r7 \n\t"
            uECC_MSP430_MOVA " r8, r6 \n\t"
            "mov r14, r15 \n\t"
            "2: \n\t"
            "mov @r7+, " uECC_MSP430_MAC " \n\t"
            "mov @r6, " uECC_MSP430_OP2 " \n\t"
            uECC_MSP430_SUBA " #2, r6 \n\t"
            "add " uECC_MSP430_SUMEXT ", r11 \n\t"
            "dec r15 \n\t"
            "jnz 2b \n\t"
            "3: \n\t"
            "add 0(r12), " uECC_MSP430_RESLO " \n\t"
            "adc " uECC_MSP430_RESHI " \n\t"
            "adc r11 \n\t"
            /* Save RESLO/RESHI, compute q_k = (RESLO * m0inv) & 0xFFFF. */
            "mov " uECC_MSP430_RESLO ", r6 \n\t"
            "mov " uECC_MSP430_RESHI ", r7 \n\t"
            "mov r6, " uECC_MSP430_MPY " \n\t"
            "mov r5, " uECC_MSP430_OP2 " \n\t"
            uECC_MSP430_MPY16_GAP "\n\t"
            "mov " uECC_MSP430_RESLO ", 0(r12) \n\t"
            /* Restore RESLO/RESHI and accumulate q_k * mod[0]. */
            "mov r6, " uECC_MSP430_RESLO " \n\t"
            "mov r7, " uECC_MSP430_RESHI " \n\t"
            "mov 0(r12), " uECC_MSP430_MAC " \n\t"
            "mov 0(r9), " uECC_MSP430_OP2 " \n\t"
            uECC_MSP430_ADDA " #2, r12 \n\t"
            uECC_MSP430_MPY16_GAP "\n\t"
            "add " uECC_MSP430_SUMEXT ", r11 \n\t"
            "mov " uECC_MSP430_RESHI ", " uECC_MSP430_RESLO " \n\t"
            "mov r11, " uECC_MSP430_RESHI " \n\t"
            "clr r11 \n\t"
            uECC_MSP430_ADDA " #2, r8 \n\t"
            "inc r14 \n\t"
            "dec r10 \n\t"
            "jnz 1b \n\t"

            /* Transition to Phase 2 (k = n .. 2n - 1). */
            uECC_MSP430_MOVA " r12, r9 \n\t"
            uECC_MSP430_POP("r12")
            uECC_MSP430_SUBA " #2, r8 \n\t"
            uECC_MSP430_ADDA " #2, r13 \n\t"
            "mov r14, r10 \n\t"
            "dec r14 \n\t"

            "4: \n\t"
            "add @r9+, " uECC_MSP430_RESLO " \n\t"
            "adc " uECC_MSP430_RESHI " \n\t"
            "adc r11 \n\t"
            "tst r14 \n\t"
            "jz 6f \n\t"
            uECC_MSP430_MOVA " r13, r7 \n\t"
            uECC_MSP430_MOVA " r8, r6 \n\t"
            "mov r14, r15 \n\t"
            "5: \n\t"
            "mov @r7+, " uECC_MSP430_MAC " \n\t"
            "mov @r6, " uECC_MSP430_OP2 " \n\t"
            uECC_MSP430_SUBA " #2, r6 \n\t"
            "add " uECC_MSP430_SUMEXT ", r11 \n\t"
            "dec r15 \n\t"
            "jnz 5b \n\t"
            "6: \n\t"
            "mov " uECC_MSP430_RESLO ", 0(r12) \n\t"
            uECC_MSP430_ADDA " #2, r12 \n\t"
            "mov " uECC_MSP430_RESHI ", " uECC_MSP430_RESLO " \n\t"
            "mov r11, " uECC_MSP430_RESHI " \n\t"
            "clr r11 \n\t"
            uECC_MSP430_ADDA " #2, r13 \n\t"
            "dec r14 \n\t"
            "dec r10 \n\t"
            "jnz 4b \n\t"

            "mov " uECC_MSP430_RESLO ", r15 \n\t"
            uECC_MSP430_RINT
            : "+r" (r12), "+r" (r13), "+r" (r14), "+r" (r15), "+r" (r5)
            :
            : "r6", "r7", "r8", "r9", "r10", "r11", "cc", "memory"
        );
        top_carry = r15;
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

#else /* uECC_MSP430_HWMULT == 0 */
/* Constant-time software-multiply operand-scanning Montgomery reduction for MSP430
   without a hardware multiplier (reuses uECC_MSP430_SW_MUL16). */
uECC_MAYBE_UNUSED __attribute__((noinline))
static void uECC_vli_mont_redc(uECC_word_t *result,
                               uECC_word_t *product,
                               const uECC_word_t *mod,
                               uECC_mont_inv_t m0inv,
                               wordcount_t num_words) {
    uECC_word_t tmp[uECC_MAX_WORDS];
    uECC_word_t top_carry = 0;
    uECC_word_t borrow, mask;
    uint16_t inv16 = (uint16_t)m0inv;
    wordcount_t i;

    for (i = 0; i < num_words; ++i) {
        uint16_t q = (uint16_t)uECC_msp430_mul16(product[i], inv16);
        register uECC_word_t *r12 __asm__("r12") = product + i;
        register const uECC_word_t *r13 __asm__("r13") = mod;
        register uint16_t r14 __asm__("r14") = q;
        register uint16_t r15 __asm__("r15") = (uint16_t)(uint8_t)num_words;
        register uint16_t r5 __asm__("r5") = top_carry;
        __asm__ volatile (
            "clr r8 \n\t"
            "1: \n\t"
            "mov @r13+, r7 \n\t"
            uECC_MSP430_SW_MUL16("r9", "r14", "r8", "r7")
            "add 0(r12), r7 \n\t"
            "adc r8 \n\t"
            "mov r7, 0(r12) \n\t"
            uECC_MSP430_ADDA " #2, r12 \n\t"
            "dec r15 \n\t"
            "jnz 1b \n\t"
            /* Fold carry (r8) + top_carry (r5) into product[i + num_words] (*r12). */
            "clr r7 \n\t"
            "add 0(r12), r8 \n\t"
            "adc r7 \n\t"
            "add r5, r8 \n\t"
            "adc r7 \n\t"
            "mov r8, 0(r12) \n\t"
            "mov r7, r5 \n\t"
            : "+r" (r12), "+r" (r13), "+r" (r14), "+r" (r15), "+r" (r5)
            :
            : "r7", "r8", "r9", "cc", "memory"
        );
        top_carry = r5;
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
#endif /* uECC_MSP430_HWMULT */

#endif /* uECC_USE_MONT_REDC */

#if uECC_ASM_MMOD
    #include "asm_msp430_mmod.inc"
#endif

#endif /* _UECC_ASM_MSP430_H_ */
