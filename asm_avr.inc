/* Copyright 2015, Kenneth MacKay. Licensed under the BSD 2-clause license. */

#ifndef _UECC_ASM_AVR_H_
#define _UECC_ASM_AVR_H_

#if (defined(__GNUC__) && ((__GNUC__ > 4) || (__GNUC__ == 4 && __GNUC_MINOR__ >= 6))) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Woverlength-strings"
#elif defined(__GNUC__) && ((__GNUC__ > 4) || (__GNUC__ == 4 && __GNUC_MINOR__ >= 2))
#pragma GCC diagnostic ignored "-Woverlength-strings"
#endif

#define CONCATX(a, ...) a ## __VA_ARGS__
#define CONCAT(a, ...) CONCATX(a, __VA_ARGS__)

#define STRX(a) #a
#define STR(a) STRX(a)

#define EVAL(...)  EVAL1(EVAL1(EVAL1(EVAL1(__VA_ARGS__))))
#define EVAL1(...) EVAL2(EVAL2(EVAL2(EVAL2(__VA_ARGS__))))
#define EVAL2(...) EVAL3(EVAL3(EVAL3(EVAL3(__VA_ARGS__))))
#define EVAL3(...) EVAL4(EVAL4(EVAL4(EVAL4(__VA_ARGS__))))
#define EVAL4(...) __VA_ARGS__

#define DEC_1  0
#define DEC_2  1
#define DEC_3  2
#define DEC_4  3
#define DEC_5  4
#define DEC_6  5
#define DEC_7  6
#define DEC_8  7
#define DEC_9  8
#define DEC_10 9
#define DEC_11 10
#define DEC_12 11
#define DEC_13 12
#define DEC_14 13
#define DEC_15 14
#define DEC_16 15
#define DEC_17 16
#define DEC_18 17
#define DEC_19 18
#define DEC_20 19
#define DEC_21 20
#define DEC_22 21
#define DEC_23 22
#define DEC_24 23
#define DEC_25 24
#define DEC_26 25
#define DEC_27 26
#define DEC_28 27
#define DEC_29 28
#define DEC_30 29
#define DEC_31 30
#define DEC_32 31
#define DEC_33 32
#define DEC_34 33
#define DEC_35 34
#define DEC_36 35
#define DEC_37 36
#define DEC_38 37
#define DEC_39 38
#define DEC_40 39
#define DEC_41 40
#define DEC_42 41
#define DEC_43 42
#define DEC_44 43
#define DEC_45 44
#define DEC_46 45
#define DEC_47 46
#define DEC_48 47

#define DEC(N) CONCAT(DEC_, N)

#define SECOND_ARG(_, val, ...) val
#define SOME_CHECK_0 ~, 0
#define GET_SECOND_ARG(...) SECOND_ARG(__VA_ARGS__, SOME,)
#define SOME_OR_0(N) GET_SECOND_ARG(CONCAT(SOME_CHECK_, N))

#define EMPTY(...)
#define DEFER(...) __VA_ARGS__ EMPTY()

#define REPEAT_NAME_0() REPEAT_0
#define REPEAT_NAME_SOME() REPEAT_SOME
#define REPEAT_0(...)
#define REPEAT_SOME(N, stuff) DEFER(CONCAT(REPEAT_NAME_, SOME_OR_0(DEC(N))))()(DEC(N), stuff) stuff
#define REPEAT(N, stuff) EVAL(REPEAT_SOME(N, stuff))

/* (a < b) as 0 or 1 for the C code (Montgomery multiplication), without a branch: the borrow of
   a - b. avr-gcc compiles the C comparison to a branch over an instruction (both paths take the
   same time, but the executed path depends on the data). */
static inline __attribute__((always_inline)) uint8_t uECC_avr_lt(uint8_t a, uint8_t b) {
    uint8_t r;
    __asm__ (
        "cp %1, %2 \n\t"               /* C = borrow of a - b */
        "sbc %0, %0 \n\t"              /* r = -borrow */
        "neg %0 \n\t"
        : "=&r" (r)
        : "r" (a), "r" (b)
        : "cc"
    );
    return r;
}
#define uECC_WORD_LT(a, b) uECC_avr_lt((a), (b))

#if !defined(__AVR_HAVE_MUL__) && uECC_CONSTANT_TIME
/* Constant-time 8x8->16-bit unsigned multiply for MUL-less AVR cores (e.g. ATtiny).
   Avoids libgcc's __mulhi3 / __mulqi3, which exit early on leading zeros. */
__attribute__((noinline, unused))
static uint16_t uECC_avr_mul8(uint8_t a, uint8_t b) {
    uint8_t hi = 0, lo = b, cnt = 8, tmp;
    __asm__ volatile (
        "1: \n\t"
        "mov  %[tmp], %[lo] \n\t"
        "andi %[tmp], 1 \n\t"
        "neg  %[tmp] \n\t"
        "and  %[tmp], %[a] \n\t"
        "add  %[hi], %[tmp] \n\t"
        "ror  %[hi] \n\t"
        "ror  %[lo] \n\t"
        "dec  %[cnt] \n\t"
        "brne 1b \n\t"
        : [hi] "+&r" (hi), [lo] "+&r" (lo), [cnt] "+&d" (cnt), [tmp] "=&d" (tmp)
        : [a] "r" (a)
        : "cc"
    );
    return (uint16_t)(((uint16_t)hi << 8) | lo);
}
#define uECC_MUL_WORD(a, b)    uECC_avr_mul8((uint8_t)(a), (uint8_t)(b))
#define uECC_MUL_WORD_LO(a, b) ((uint8_t)uECC_avr_mul8((uint8_t)(a), (uint8_t)(b)))

#if (uECC_SAFEGCD == 2) && !defined(S14_MAC)
/* Signed 16x16->32-bit product using constant-time 8x8 products (no __mulhisi3). */
__attribute__((noinline, unused))
static int32_t uECC_avr_s14_mul(int16_t a, int16_t b) {
    uint16_t ua = (uint16_t)a, ub = (uint16_t)b;
    uint8_t a0 = (uint8_t)ua, a1 = (uint8_t)(ua >> 8);
    uint8_t b0 = (uint8_t)ub, b1 = (uint8_t)(ub >> 8);
    uint16_t ma = (uint16_t)(0u - (ua >> 15));
    uint16_t mb = (uint16_t)(0u - (ub >> 15));
    uint32_t p = uECC_avr_mul8(a0, b0);
    uECC_BARRIER_R(ma);
    uECC_BARRIER_R(mb);
    p += ((uint32_t)uECC_avr_mul8(a1, b0) + uECC_avr_mul8(a0, b1)) << 8;
    p += (uint32_t)uECC_avr_mul8(a1, b1) << 16;
    p -= (uint32_t)(uint16_t)((ub & ma) + (ua & mb)) << 16;
    return (int32_t)p;
}

__attribute__((noinline, unused))
static uint16_t uECC_avr_s14_mul_lo(uint16_t a, uint16_t b) {
    uint8_t a0 = (uint8_t)a, a1 = (uint8_t)(a >> 8);
    uint8_t b0 = (uint8_t)b, b1 = (uint8_t)(b >> 8);
    uint8_t mid = (uint8_t)(uECC_avr_mul8(a1, b0) + uECC_avr_mul8(a0, b1));
    return (uint16_t)(uECC_avr_mul8(a0, b0) + ((uint16_t)mid << 8));
}

#define S14_MAC(acc, a, b) ((acc) += uECC_avr_s14_mul((int16_t)(a), (int16_t)(b)))
#define S14_MUL_LO(a, b)   uECC_avr_s14_mul_lo((uint16_t)(a), (uint16_t)(b))
#endif
#endif /* !defined(__AVR_HAVE_MUL__) && uECC_CONSTANT_TIME */

#if uECC_SUPPORTS_384
    #define uECC_MIN_WORDS 48
#endif
#if uECC_SUPPORTS_256
    #undef uECC_MIN_WORDS
    #define uECC_MIN_WORDS 32
#endif
#if uECC_SUPPORTS_224
    #undef uECC_MIN_WORDS
    #define uECC_MIN_WORDS 28
#endif
/* Karatsuba 384-bit mult/square (both asm and C at L >= 2) calls uECC_vli_add/sub(..., 24). */
#if uECC_SUPPORTS_192 || (uECC_SUPPORTS_384 && ((uECC_OPTIMIZATION_LEVEL >= 2) || uECC_ASM_MULT_UNROLL))
    #undef uECC_MIN_WORDS
    #define uECC_MIN_WORDS 24
#endif
#if uECC_SUPPORTS_160
    #undef uECC_MIN_WORDS
    #define uECC_MIN_WORDS 20
#endif

/* Multi-curve builds at optimization level >= 3 exceed rjmp's +/-4 KB reach
   across curve blocks; use 4-byte jmp when supported by the target MCU. */
#if defined(__AVR_HAVE_JMP_CALL__) && __AVR_HAVE_JMP_CALL__
    #define uECC_JMP "jmp "
#else
    #define uECC_JMP "rjmp "
#endif

#if uECC_AVR_UNROLL_MISC

/* With uECC_ENABLE_VLI_API or uECC_MODN_GENERIC, clear/set/rshift1 may be called with arbitrary
   lengths (including 0 or 2 * curve_words in uECC_point_add() / uECC_vli_mmod()), so always
   use dynamic dispatch and a loop fallback when num_words > uECC_MAX_WORDS. */
#define uECC_AVR_MISC_DYN ((uECC_MAX_WORDS != uECC_MIN_WORDS) || uECC_ENABLE_VLI_API || uECC_MODN_GENERIC)
#define uECC_AVR_MISC_ARB (uECC_ENABLE_VLI_API || uECC_MODN_GENERIC)

/* On >128 KB flash devices (__AVR_HAVE_EIJMP_EICALL__), computed eijmp using 16-bit
   pm_lo8/pm_hi8 jumps into the wrong 128 KB flash half whenever code is linked at or
   across 0x20000 because the AVR-GCC ABI keeps EIND == 0 (and modifying EIND is unsafe
   with interrupts). Use PC-relative sbrs/rjmp binary chunks instead (preserves SREG/C). */
#if uECC_AVR_MISC_DYN && defined(__AVR_HAVE_EIJMP_EICALL__) && __AVR_HAVE_EIJMP_EICALL__
    #define uECC_AVR_MISC_CHUNKS 1
    #if uECC_AVR_MISC_ARB
        #define uECC_AVR_MISC_MAXREM   uECC_MAX_WORDS
        #define uECC_AVR_RSHIFT_MAXREM (uECC_MAX_WORDS - 1)
    #else
        #define uECC_AVR_MISC_MAXREM   (uECC_MAX_WORDS - uECC_MIN_WORDS)
        #define uECC_AVR_RSHIFT_MAXREM (uECC_MAX_WORDS - uECC_MIN_WORDS)
    #endif
    #define AVR_MISC_CHUNK(bit, tag, n, body) \
        "sbrs %[rem], " #bit " \n\t"         \
        "rjmp " tag "_%= \n\t"              \
        REPEAT(n, body)                       \
        tag "_%=: \n\t"
#else
    #define uECC_AVR_MISC_CHUNKS 0
#endif

#define AVR_CLEAR_BYTE "st x+, __zero_reg__ \n\t"
#define AVR_SET_BYTE   "ld r0, y+ \n\t" "st x+, r0 \n\t"
#define AVR_RSHIFT1_BYTE "ld r0, -x \n\t" "ror r0 \n\t" "st x, r0 \n\t"

uECC_VLI_API void uECC_vli_clear(uECC_word_t *vli, wordcount_t num_words) {
#if uECC_AVR_MISC_ARB
    if (num_words <= 0) {
        return;
    }
    if ((uint8_t)num_words > (uint8_t)uECC_MAX_WORDS) {
        uECC_word_t zero = 0;
        uint8_t i = (uint8_t)num_words;
        uECC_BARRIER_R(zero);
        while (i--) {
            *vli++ = zero;
        }
        return;
    }
#endif
#if uECC_AVR_MISC_CHUNKS
    {
    #if uECC_AVR_MISC_ARB
        uint8_t rem = (uint8_t)num_words;
    #else
        uint8_t rem = (uint8_t)((uint8_t)num_words - (uint8_t)uECC_MIN_WORDS);
    #endif
        __asm__ volatile (
        #if !uECC_AVR_MISC_ARB
            REPEAT(uECC_MIN_WORDS, AVR_CLEAR_BYTE)
        #endif
        #if uECC_AVR_MISC_MAXREM >= 32
            AVR_MISC_CHUNK(5, "clr32", 32, AVR_CLEAR_BYTE)
        #endif
        #if uECC_AVR_MISC_MAXREM >= 16
            AVR_MISC_CHUNK(4, "clr16", 16, AVR_CLEAR_BYTE)
        #endif
        #if uECC_AVR_MISC_MAXREM >= 8
            AVR_MISC_CHUNK(3, "clr8", 8, AVR_CLEAR_BYTE)
        #endif
        #if uECC_AVR_MISC_MAXREM >= 4
            AVR_MISC_CHUNK(2, "clr4", 4, AVR_CLEAR_BYTE)
        #endif
        #if uECC_AVR_MISC_MAXREM >= 2
            AVR_MISC_CHUNK(1, "clr2", 2, AVR_CLEAR_BYTE)
        #endif
        #if uECC_AVR_MISC_MAXREM >= 1
            AVR_MISC_CHUNK(0, "clr1", 1, AVR_CLEAR_BYTE)
        #endif
            : "+x" (vli)
            : [rem] "r" (rem)
            : "memory"
        );
    }
#else
    __asm__ volatile (
    #if uECC_AVR_MISC_DYN
        "ldi r30, pm_lo8(1f) \n\t"
        "ldi r31, pm_hi8(1f) \n\t"
        "sub r30, %[num] \n\t"
        "sbc r31, __zero_reg__ \n\t"
        "ijmp \n\t"
    #endif

        REPEAT(uECC_MAX_WORDS, AVR_CLEAR_BYTE)
        "1: \n\t"
        : "+x" (vli)
    #if uECC_AVR_MISC_DYN
        : [num] "r" ((uint8_t)num_words)
        : "memory", "r30", "r31", "cc"
    #else
        :
        : "memory"
    #endif
    );
#if !uECC_AVR_MISC_DYN
    (void)num_words;
#endif
#endif /* uECC_AVR_MISC_CHUNKS */
}
#define asm_clear 1

/* noinline: Y (r28:r29) is used as a pointer register, which a caller with a
   stack frame uses as its frame pointer, so inlining can fail to allocate it. */
__attribute__((noinline))
uECC_VLI_API void uECC_vli_set(uECC_word_t *dest, const uECC_word_t *src, wordcount_t num_words) {
#if uECC_AVR_MISC_ARB
    if (num_words <= 0) {
        return;
    }
    if ((uint8_t)num_words > (uint8_t)uECC_MAX_WORDS) {
        uint8_t i = (uint8_t)num_words;
        while (i--) {
            uint8_t b = *src++;
            uECC_BARRIER_R(b);
            *dest++ = b;
        }
        return;
    }
#endif
    {
        register const uECC_word_t *y_ptr __asm__("r28") = src;
    #if uECC_AVR_MISC_CHUNKS
        #if uECC_AVR_MISC_ARB
        uint8_t rem = (uint8_t)num_words;
        #else
        uint8_t rem = (uint8_t)((uint8_t)num_words - (uint8_t)uECC_MIN_WORDS);
        #endif
        __asm__ volatile (
        #if !uECC_AVR_MISC_ARB
            REPEAT(uECC_MIN_WORDS, AVR_SET_BYTE)
        #endif
        #if uECC_AVR_MISC_MAXREM >= 32
            AVR_MISC_CHUNK(5, "set32", 32, AVR_SET_BYTE)
        #endif
        #if uECC_AVR_MISC_MAXREM >= 16
            AVR_MISC_CHUNK(4, "set16", 16, AVR_SET_BYTE)
        #endif
        #if uECC_AVR_MISC_MAXREM >= 8
            AVR_MISC_CHUNK(3, "set8", 8, AVR_SET_BYTE)
        #endif
        #if uECC_AVR_MISC_MAXREM >= 4
            AVR_MISC_CHUNK(2, "set4", 4, AVR_SET_BYTE)
        #endif
        #if uECC_AVR_MISC_MAXREM >= 2
            AVR_MISC_CHUNK(1, "set2", 2, AVR_SET_BYTE)
        #endif
        #if uECC_AVR_MISC_MAXREM >= 1
            AVR_MISC_CHUNK(0, "set1", 1, AVR_SET_BYTE)
        #endif
            : "+x" (dest), "+r" (y_ptr)
            : [rem] "r" (rem)
            : "r0", "memory"
        );
    #else
        __asm__ volatile (
        #if uECC_AVR_MISC_DYN
            "ldi r30, pm_lo8(1f) \n\t"
            "ldi r31, pm_hi8(1f) \n\t"
            "sub r30, %[num] \n\t"
            "sbc r31, __zero_reg__ \n\t"
            "ijmp \n\t"
        #endif

            REPEAT(uECC_MAX_WORDS, AVR_SET_BYTE)
            "1: \n\t"
            : "+x" (dest), "+r" (y_ptr)
        #if uECC_AVR_MISC_DYN
            : [num] "r" ((uint8_t)(num_words * 2))
            : "r0", "memory", "r30", "r31", "cc"
        #else
            :
            : "r0", "memory"
        #endif
        );
    #endif /* uECC_AVR_MISC_CHUNKS */
    }
#if !uECC_AVR_MISC_DYN
    (void)num_words;
#endif
}
#define asm_set 1

uECC_VLI_MAYBE_UNUSED uECC_VLI_API void uECC_vli_rshift1(uECC_word_t *vli, wordcount_t num_words) {
#if uECC_AVR_MISC_ARB
    if (num_words <= 0) {
        return;
    }
    if ((uint8_t)num_words > (uint8_t)uECC_MAX_WORDS) {
        uECC_word_t *end = vli;
        uECC_word_t carry = 0;
        vli += num_words;
        while (vli-- > end) {
            uECC_word_t temp = *vli;
            *vli = (uECC_word_t)((temp >> 1) | carry);
            carry = (uECC_word_t)(temp << 7);
        }
        return;
    }
#endif
#if uECC_AVR_MISC_CHUNKS
    {
    #if uECC_AVR_MISC_ARB
        uint8_t rem = (uint8_t)((uint8_t)num_words - 1u);
    #else
        uint8_t rem = (uint8_t)((uint8_t)num_words - (uint8_t)uECC_MIN_WORDS);
    #endif
        __asm__ volatile (
            "add r26, %[num] \n\t"
            "adc r27, __zero_reg__ \n\t"
            "ld r0, -x \n\t"
            "lsr r0 \n\t"
            "st x, r0 \n\t"
        #if !uECC_AVR_MISC_ARB
            REPEAT(DEC(uECC_MIN_WORDS), AVR_RSHIFT1_BYTE)
        #endif
        #if uECC_AVR_RSHIFT_MAXREM >= 32
            AVR_MISC_CHUNK(5, "rs32", 32, AVR_RSHIFT1_BYTE)
        #endif
        #if uECC_AVR_RSHIFT_MAXREM >= 16
            AVR_MISC_CHUNK(4, "rs16", 16, AVR_RSHIFT1_BYTE)
        #endif
        #if uECC_AVR_RSHIFT_MAXREM >= 8
            AVR_MISC_CHUNK(3, "rs8", 8, AVR_RSHIFT1_BYTE)
        #endif
        #if uECC_AVR_RSHIFT_MAXREM >= 4
            AVR_MISC_CHUNK(2, "rs4", 4, AVR_RSHIFT1_BYTE)
        #endif
        #if uECC_AVR_RSHIFT_MAXREM >= 2
            AVR_MISC_CHUNK(1, "rs2", 2, AVR_RSHIFT1_BYTE)
        #endif
        #if uECC_AVR_RSHIFT_MAXREM >= 1
            AVR_MISC_CHUNK(0, "rs1", 1, AVR_RSHIFT1_BYTE)
        #endif
            : "+x" (vli)
            : [num] "r" ((uint8_t)num_words), [rem] "r" (rem)
            : "r0", "cc", "memory"
        );
    }
#else
    __asm__ volatile (
    #if uECC_AVR_MISC_DYN
        "ldi r30, pm_lo8(1f) \n\t"
        "ldi r31, pm_hi8(1f) \n\t"
        "sub r30, %[jump] \n\t"
        "sbc r31, __zero_reg__ \n\t"
    #endif

        "add r26, %[num] \n\t"
        "adc r27, __zero_reg__ \n\t"
        "ld r0, -x \n\t"
        "lsr r0 \n\t"
        "st x, r0 \n\t"
    #if uECC_AVR_MISC_DYN
        "ijmp \n\t"
    #endif

        REPEAT(DEC(uECC_MAX_WORDS), AVR_RSHIFT1_BYTE)
        "1: \n\t"
        : "+x" (vli)
    #if uECC_AVR_MISC_DYN
        : [num] "r" ((uint8_t)num_words), [jump] "r" ((uint8_t)(3 * (num_words - 1)))
        : "r0", "r30", "r31", "cc", "memory"
    #else
        : [num] "r" ((uint8_t)num_words)
        : "r0", "cc", "memory"
    #endif
    );
#endif /* uECC_AVR_MISC_CHUNKS */
}
#define asm_rshift1 1

#endif /* uECC_AVR_UNROLL_MISC */

#if uECC_ASM_ADDSUB_UNROLL

#if uECC_ENABLE_VLI_API
static uECC_word_t avr_vli_add_loop(uECC_word_t *result,
                                    const uECC_word_t *left,
                                    const uECC_word_t *right,
                                    wordcount_t num_words);
static uECC_word_t avr_vli_sub_loop(uECC_word_t *result,
                                    const uECC_word_t *left,
                                    const uECC_word_t *right,
                                    wordcount_t num_words);
#if (uECC_MAX_WORDS == uECC_MIN_WORDS)
    #define uECC_AVR_ADDSUB_IN_RANGE(n) ((n) == uECC_MAX_WORDS)
#elif (uECC_MIN_WORDS == 20) && (uECC_MAX_WORDS == 21)
    #define uECC_AVR_ADDSUB_IN_RANGE(n) (((n) == 20) || ((n) == 21))
#elif (uECC_MIN_WORDS == 20) && (uECC_MAX_WORDS == 32)
    #define uECC_AVR_ADDSUB_IN_RANGE(n)         (((n) == 20) || ((n) == 21) || ((n) == 24) || ((n) == 28) || ((n) == 32))
#else
    #define uECC_AVR_ADDSUB_IN_RANGE(n) (((n) >= uECC_MIN_WORDS) && ((n) <= uECC_MAX_WORDS))
#endif
#endif /* uECC_ENABLE_VLI_API */

/* One byte of result = left + right (first byte uses add, the rest adc). */
#define AVR_ADD_FIRST_BYTE \
    "ld %[clb], x+ \n\t"   \
    "ld %[rb], y+ \n\t"    \
    "add %[clb], %[rb] \n\t" \
    "st z+, %[clb] \n\t"

#define AVR_ADC_BYTE \
    "ld %[clb], x+ \n\t"   \
    "ld %[rb], y+ \n\t"    \
    "adc %[clb], %[rb] \n\t" \
    "st z+, %[clb] \n\t"

/* Computes result = left + right, returning carry. Can modify in place.
   Unrolled; when several sizes are supported, the first uECC_MIN_WORDS bytes are
   always added and the tail is selected by testing bits of num_words with
   sbrs/sbrc + rjmp, which do not affect the carry flag. */
__attribute__((noinline))
uECC_VLI_MAYBE_UNUSED uECC_VLI_API uECC_word_t uECC_vli_add(uECC_word_t *result,
                                      const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (!uECC_AVR_ADDSUB_IN_RANGE(num_words)) {
        return avr_vli_add_loop(result, left, right, num_words);
    }
#endif
    {
    register const uECC_word_t *y_ptr __asm__("r28") = right;
    uint8_t carry;
    uint8_t right_byte;

    __asm__ volatile (
    #if (uECC_MAX_WORDS == uECC_MIN_WORDS)
        AVR_ADD_FIRST_BYTE
        REPEAT(DEC(uECC_MAX_WORDS), AVR_ADC_BYTE)
    #elif (uECC_MIN_WORDS == 20) && (uECC_MAX_WORDS == 21)
        /* secp160r1 only: 20 bytes, plus 1 more if num_words == 21. */
        AVR_ADD_FIRST_BYTE
        REPEAT(19, AVR_ADC_BYTE)
        "sbrs %[num], 0 \n\t"
        "rjmp done_%= \n\t"
        AVR_ADC_BYTE
        "done_%=: \n\t"
    #elif (uECC_MIN_WORDS == 20) && (uECC_MAX_WORDS == 32)
        /* All curves: num_words is 20, 21, 24, 28 or 32. Label at_K enters a
           32-byte chain at byte K (so 32 - K more bytes are added): 32 -> at_20,
           28 -> at_24, 24 -> at_28, 21 -> at_31. */
        AVR_ADD_FIRST_BYTE
        REPEAT(19, AVR_ADC_BYTE)
        "sbrc %[num], 5 \n\t"
        "rjmp at_20_%= \n\t"
        "sbrs %[num], 3 \n\t"
        "rjmp disp_20_21_%= \n\t"
        "sbrc %[num], 2 \n\t"
        "rjmp at_24_%= \n\t"
        "rjmp at_28_%= \n\t"
        "disp_20_21_%=: \n\t"
        "sbrs %[num], 0 \n\t"
        "rjmp done_%= \n\t"
        "rjmp at_31_%= \n\t"
        "at_20_%=: \n\t"
        REPEAT(4, AVR_ADC_BYTE)
        "at_24_%=: \n\t"
        REPEAT(4, AVR_ADC_BYTE)
        "at_28_%=: \n\t"
        REPEAT(3, AVR_ADC_BYTE)
        "at_31_%=: \n\t"
        AVR_ADC_BYTE
        "done_%=: \n\t"
    #else
        /* Other size sets: add the remaining num_words - uECC_MIN_WORDS bytes
           in chunks of 16/8/4/2/1 selected by its bits. */
        "subi %[num], " STR(uECC_MIN_WORDS) " \n\t"
        AVR_ADD_FIRST_BYTE
        REPEAT(DEC(uECC_MIN_WORDS), AVR_ADC_BYTE)
        #if (uECC_MAX_WORDS - uECC_MIN_WORDS) >= 16
        "sbrs %[num], 4 \n\t"
        "rjmp add_skip16_%= \n\t"
        REPEAT(16, AVR_ADC_BYTE)
        "add_skip16_%=: \n\t"
        #endif
        #if (uECC_MAX_WORDS - uECC_MIN_WORDS) >= 8
        "sbrs %[num], 3 \n\t"
        "rjmp add_skip8_%= \n\t"
        REPEAT(8, AVR_ADC_BYTE)
        "add_skip8_%=: \n\t"
        #endif
        #if (uECC_MAX_WORDS - uECC_MIN_WORDS) >= 4
        "sbrs %[num], 2 \n\t"
        "rjmp add_skip4_%= \n\t"
        REPEAT(4, AVR_ADC_BYTE)
        "add_skip4_%=: \n\t"
        #endif
        #if (uECC_MAX_WORDS - uECC_MIN_WORDS) >= 2
        "sbrs %[num], 1 \n\t"
        "rjmp add_skip2_%= \n\t"
        REPEAT(2, AVR_ADC_BYTE)
        "add_skip2_%=: \n\t"
        #endif
        #if (uECC_MAX_WORDS - uECC_MIN_WORDS) >= 1
        "sbrs %[num], 0 \n\t"
        "rjmp add_skip1_%= \n\t"
        AVR_ADC_BYTE
        "add_skip1_%=: \n\t"
        #endif
    #endif

        "mov %[clb], __zero_reg__ \n\t"
        "adc %[clb], %[clb] \n\t" /* Store carry bit. */

        : "+z" (result), "+x" (left), "+r" (y_ptr),
          [clb] "=&r" (carry), [rb] "=&r" (right_byte)
    #if (uECC_MAX_WORDS == uECC_MIN_WORDS) || \
        ((uECC_MIN_WORDS == 20) && ((uECC_MAX_WORDS == 21) || (uECC_MAX_WORDS == 32)))
        : [num] "r" (num_words)
    #else
        , [num] "+d" (num_words)
        :
    #endif
        : "cc", "memory"
    );
    return carry;
    }
}
#define asm_add 1

/* One byte of result = left - right (first byte uses sub, the rest sbc). */
#define AVR_SUB_FIRST_BYTE \
    "ld %[clb], x+ \n\t"   \
    "ld %[rb], y+ \n\t"    \
    "sub %[clb], %[rb] \n\t" \
    "st z+, %[clb] \n\t"

#define AVR_SBC_BYTE \
    "ld %[clb], x+ \n\t"   \
    "ld %[rb], y+ \n\t"    \
    "sbc %[clb], %[rb] \n\t" \
    "st z+, %[clb] \n\t"

/* Computes result = left - right, returning borrow. Can modify in place.
   Same size dispatch as uECC_vli_add. */
__attribute__((noinline))
uECC_VLI_MAYBE_UNUSED uECC_VLI_API uECC_word_t uECC_vli_sub(uECC_word_t *result,
                                      const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (!uECC_AVR_ADDSUB_IN_RANGE(num_words)) {
        return avr_vli_sub_loop(result, left, right, num_words);
    }
#endif
    {
    register const uECC_word_t *y_ptr __asm__("r28") = right;
    uint8_t carry;
    uint8_t right_byte;

    __asm__ volatile (
    #if (uECC_MAX_WORDS == uECC_MIN_WORDS)
        AVR_SUB_FIRST_BYTE
        REPEAT(DEC(uECC_MAX_WORDS), AVR_SBC_BYTE)
    #elif (uECC_MIN_WORDS == 20) && (uECC_MAX_WORDS == 21)
        AVR_SUB_FIRST_BYTE
        REPEAT(19, AVR_SBC_BYTE)
        "sbrs %[num], 0 \n\t"
        "rjmp done_%= \n\t"
        AVR_SBC_BYTE
        "done_%=: \n\t"
    #elif (uECC_MIN_WORDS == 20) && (uECC_MAX_WORDS == 32)
        AVR_SUB_FIRST_BYTE
        REPEAT(19, AVR_SBC_BYTE)
        "sbrc %[num], 5 \n\t"
        "rjmp at_20_%= \n\t"
        "sbrs %[num], 3 \n\t"
        "rjmp disp_20_21_%= \n\t"
        "sbrc %[num], 2 \n\t"
        "rjmp at_24_%= \n\t"
        "rjmp at_28_%= \n\t"
        "disp_20_21_%=: \n\t"
        "sbrs %[num], 0 \n\t"
        "rjmp done_%= \n\t"
        "rjmp at_31_%= \n\t"
        "at_20_%=: \n\t"
        REPEAT(4, AVR_SBC_BYTE)
        "at_24_%=: \n\t"
        REPEAT(4, AVR_SBC_BYTE)
        "at_28_%=: \n\t"
        REPEAT(3, AVR_SBC_BYTE)
        "at_31_%=: \n\t"
        AVR_SBC_BYTE
        "done_%=: \n\t"
    #else
        "subi %[num], " STR(uECC_MIN_WORDS) " \n\t"
        AVR_SUB_FIRST_BYTE
        REPEAT(DEC(uECC_MIN_WORDS), AVR_SBC_BYTE)
        #if (uECC_MAX_WORDS - uECC_MIN_WORDS) >= 16
        "sbrs %[num], 4 \n\t"
        "rjmp sub_skip16_%= \n\t"
        REPEAT(16, AVR_SBC_BYTE)
        "sub_skip16_%=: \n\t"
        #endif
        #if (uECC_MAX_WORDS - uECC_MIN_WORDS) >= 8
        "sbrs %[num], 3 \n\t"
        "rjmp sub_skip8_%= \n\t"
        REPEAT(8, AVR_SBC_BYTE)
        "sub_skip8_%=: \n\t"
        #endif
        #if (uECC_MAX_WORDS - uECC_MIN_WORDS) >= 4
        "sbrs %[num], 2 \n\t"
        "rjmp sub_skip4_%= \n\t"
        REPEAT(4, AVR_SBC_BYTE)
        "sub_skip4_%=: \n\t"
        #endif
        #if (uECC_MAX_WORDS - uECC_MIN_WORDS) >= 2
        "sbrs %[num], 1 \n\t"
        "rjmp sub_skip2_%= \n\t"
        REPEAT(2, AVR_SBC_BYTE)
        "sub_skip2_%=: \n\t"
        #endif
        #if (uECC_MAX_WORDS - uECC_MIN_WORDS) >= 1
        "sbrs %[num], 0 \n\t"
        "rjmp sub_skip1_%= \n\t"
        AVR_SBC_BYTE
        "sub_skip1_%=: \n\t"
        #endif
    #endif

        "mov %[clb], __zero_reg__ \n\t"
        "adc %[clb], %[clb] \n\t" /* Store carry bit. */

        : "+z" (result), "+x" (left), "+r" (y_ptr),
          [clb] "=&r" (carry), [rb] "=&r" (right_byte)
    #if (uECC_MAX_WORDS == uECC_MIN_WORDS) || \
        ((uECC_MIN_WORDS == 20) && ((uECC_MAX_WORDS == 21) || (uECC_MAX_WORDS == 32)))
        : [num] "r" (num_words)
    #else
        , [num] "+d" (num_words)
        :
    #endif
        : "cc", "memory"
    );
    return carry;
    }
}
#define asm_sub 1

#endif /* uECC_ASM_ADDSUB_UNROLL */

#if uECC_ASM_MODADDSUB && uECC_ASM_ADDSUB_UNROLL && defined(__AVR_HAVE_MOVW__)

/* Unrolled byte-chain size dispatch (preserves the carry flag across branches).
   Matches uECC_vli_add / uECC_vli_sub, using a read-only extra = num_words - MIN_WORDS
   register in the generic multi-size case so multi-pass functions can reuse it. */
#if (uECC_MAX_WORDS == uECC_MIN_WORDS)
#define AVR_MOD_CHAIN(first_op, cont_op, tag) \
    first_op \
    REPEAT(DEC(uECC_MAX_WORDS), cont_op)
#elif (uECC_MIN_WORDS == 20) && (uECC_MAX_WORDS == 21)
#define AVR_MOD_CHAIN(first_op, cont_op, tag) \
    first_op \
    REPEAT(19, cont_op) \
    "sbrs %[num], 0 \n\t" \
    "rjmp " tag "_done_%= \n\t" \
    cont_op \
    tag "_done_%=: \n\t"
#elif (uECC_MIN_WORDS == 20) && (uECC_MAX_WORDS == 32)
#define AVR_MOD_CHAIN(first_op, cont_op, tag) \
    first_op \
    REPEAT(19, cont_op) \
    "sbrc %[num], 5 \n\t" \
    "rjmp " tag "_at20_%= \n\t" \
    "sbrs %[num], 3 \n\t" \
    "rjmp " tag "_d2021_%= \n\t" \
    "sbrc %[num], 2 \n\t" \
    "rjmp " tag "_at24_%= \n\t" \
    "rjmp " tag "_at28_%= \n\t" \
    tag "_d2021_%=: \n\t" \
    "sbrs %[num], 0 \n\t" \
    "rjmp " tag "_done_%= \n\t" \
    "rjmp " tag "_at31_%= \n\t" \
    tag "_at20_%=: \n\t" \
    REPEAT(4, cont_op) \
    tag "_at24_%=: \n\t" \
    REPEAT(4, cont_op) \
    tag "_at28_%=: \n\t" \
    REPEAT(3, cont_op) \
    tag "_at31_%=: \n\t" \
    cont_op \
    tag "_done_%=: \n\t"
#else
#define AVR_MOD_NEEDS_EXTRA 1
#if (uECC_MAX_WORDS - uECC_MIN_WORDS) >= 16
#define AVR_MOD_TAIL16(cont_op, tag) \
    "sbrs %[extra], 4 \n\t" \
    "rjmp " tag "_s16_%= \n\t" \
    REPEAT(16, cont_op) \
    tag "_s16_%=: \n\t"
#else
#define AVR_MOD_TAIL16(cont_op, tag)
#endif
#if (uECC_MAX_WORDS - uECC_MIN_WORDS) >= 8
#define AVR_MOD_TAIL8(cont_op, tag) \
    "sbrs %[extra], 3 \n\t" \
    "rjmp " tag "_s8_%= \n\t" \
    REPEAT(8, cont_op) \
    tag "_s8_%=: \n\t"
#else
#define AVR_MOD_TAIL8(cont_op, tag)
#endif
#if (uECC_MAX_WORDS - uECC_MIN_WORDS) >= 4
#define AVR_MOD_TAIL4(cont_op, tag) \
    "sbrs %[extra], 2 \n\t" \
    "rjmp " tag "_s4_%= \n\t" \
    REPEAT(4, cont_op) \
    tag "_s4_%=: \n\t"
#else
#define AVR_MOD_TAIL4(cont_op, tag)
#endif
#if (uECC_MAX_WORDS - uECC_MIN_WORDS) >= 2
#define AVR_MOD_TAIL2(cont_op, tag) \
    "sbrs %[extra], 1 \n\t" \
    "rjmp " tag "_s2_%= \n\t" \
    REPEAT(2, cont_op) \
    tag "_s2_%=: \n\t"
#else
#define AVR_MOD_TAIL2(cont_op, tag)
#endif
#if (uECC_MAX_WORDS - uECC_MIN_WORDS) >= 1
#define AVR_MOD_TAIL1(cont_op, tag) \
    "sbrs %[extra], 0 \n\t" \
    "rjmp " tag "_s1_%= \n\t" \
    cont_op \
    tag "_s1_%=: \n\t"
#else
#define AVR_MOD_TAIL1(cont_op, tag)
#endif
#define AVR_MOD_CHAIN(first_op, cont_op, tag) \
    first_op \
    REPEAT(DEC(uECC_MIN_WORDS), cont_op) \
    AVR_MOD_TAIL16(cont_op, tag) \
    AVR_MOD_TAIL8(cont_op, tag) \
    AVR_MOD_TAIL4(cont_op, tag) \
    AVR_MOD_TAIL2(cont_op, tag) \
    AVR_MOD_TAIL1(cont_op, tag)
#endif

#if uECC_CONSTANT_TIME
#if uECC_ENABLE_VLI_API
__attribute__((noinline))
static void avr_vli_modAdd_fallback(uECC_word_t *result,
                                    const uECC_word_t *left,
                                    const uECC_word_t *right,
                                    const uECC_word_t *mod,
                                    wordcount_t num_words) {
    uECC_word_t tmp[uECC_MAX_WORDS];
    uECC_word_t carry = uECC_vli_add(result, left, right, num_words);
    uECC_word_t borrow = uECC_vli_sub(tmp, result, mod, num_words);
    uECC_word_t mask = (uECC_word_t)0 - (uECC_word_t)(carry | (borrow ^ 1u));
    wordcount_t i;
    uECC_BARRIER_R(mask);
    for (i = 0; i < num_words; ++i) {
        result[i] ^= (result[i] ^ tmp[i]) & mask;
    }
}

__attribute__((noinline))
static void avr_vli_modSub_fallback(uECC_word_t *result,
                                    const uECC_word_t *left,
                                    const uECC_word_t *right,
                                    const uECC_word_t *mod,
                                    wordcount_t num_words) {
    uECC_word_t tmp[uECC_MAX_WORDS];
    uECC_word_t borrow = uECC_vli_sub(result, left, right, num_words);
    uECC_word_t mask = (uECC_word_t)0 - borrow;
    wordcount_t i;
    uECC_vli_add(tmp, result, mod, num_words);
    uECC_BARRIER_R(mask);
    for (i = 0; i < num_words; ++i) {
        result[i] ^= (result[i] ^ tmp[i]) & mask;
    }
}
#endif
/* Constant-time unrolled modAdd and modSub (uECC_ASM_MODADDSUB, default L6 on AVR). AVR `and` preserves the
   carry flag C, so masked add/adc and sub/sbc chains need zero carry save/restore
   and zero stack space. */
#define AVR_MOD_P1_ADD_FIRST \
    "ld %[a], x+ \n\t" \
    "ld %[b], y+ \n\t" \
    "add %[a], %[b] \n\t" \
    "st z+, %[a] \n\t"
#define AVR_MOD_P1_ADC_BYTE \
    "ld %[a], x+ \n\t" \
    "ld %[b], y+ \n\t" \
    "adc %[a], %[b] \n\t" \
    "st z+, %[a] \n\t"
#define AVR_MOD_P1_SUB_FIRST \
    "ld %[a], x+ \n\t" \
    "ld %[b], y+ \n\t" \
    "sub %[a], %[b] \n\t" \
    "st z+, %[a] \n\t"
#define AVR_MOD_P1_SBC_BYTE \
    "ld %[a], x+ \n\t" \
    "ld %[b], y+ \n\t" \
    "sbc %[a], %[b] \n\t" \
    "st z+, %[a] \n\t"
#define AVR_MOD_CP_FIRST \
    "ld %[a], x+ \n\t" \
    "ld %[b], y+ \n\t" \
    "cp %[a], %[b] \n\t"
#define AVR_MOD_CPC_BYTE \
    "ld %[a], x+ \n\t" \
    "ld %[b], y+ \n\t" \
    "cpc %[a], %[b] \n\t"
#define AVR_MOD_CT_ADD_FIRST \
    "ld %[a], z \n\t" \
    "ld %[b], y+ \n\t" \
    "and %[b], %[mask] \n\t" \
    "add %[a], %[b] \n\t" \
    "st z+, %[a] \n\t"
#define AVR_MOD_CT_ADC_BYTE \
    "ld %[a], z \n\t" \
    "ld %[b], y+ \n\t" \
    "and %[b], %[mask] \n\t" \
    "adc %[a], %[b] \n\t" \
    "st z+, %[a] \n\t"
#define AVR_MOD_CT_SUB_FIRST \
    "ld %[a], z \n\t" \
    "ld %[b], y+ \n\t" \
    "and %[b], %[mask] \n\t" \
    "sub %[a], %[b] \n\t" \
    "st z+, %[a] \n\t"
#define AVR_MOD_CT_SBC_BYTE \
    "ld %[a], z \n\t" \
    "ld %[b], y+ \n\t" \
    "and %[b], %[mask] \n\t" \
    "sbc %[a], %[b] \n\t" \
    "st z+, %[a] \n\t"

__attribute__((noinline))
uECC_VLI_API void uECC_vli_modAdd(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  const uECC_word_t *right,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
    if (!uECC_AVR_ADDSUB_IN_RANGE(num_words)) {
        avr_vli_modAdd_fallback(result, left, right, mod, num_words);
        return;
    }
#endif
    {
    register const uECC_word_t *y_ptr __asm__("r28") = right;
    uint8_t a, b, mask, cmask;
#ifdef AVR_MOD_NEEDS_EXTRA
    uint8_t extra = (uint8_t)((uint8_t)num_words - uECC_MIN_WORDS);
#endif
    __asm__ volatile (
        AVR_MOD_CHAIN(AVR_MOD_P1_ADD_FIRST, AVR_MOD_P1_ADC_BYTE, "p1")
        "mov %[cmask], __zero_reg__ \n\t"
        "sbc %[cmask], __zero_reg__ \n\t" /* 0xFF if carry, 0x00 if no carry */
        "sub r30, %[num] \n\t"
        "sbc r31, __zero_reg__ \n\t"      /* Z = &result[0] */
        "movw r26, r30 \n\t"              /* X = &result[0] */
        "movw r28, %[mod] \n\t"           /* Y = &mod[0] */
        AVR_MOD_CHAIN(AVR_MOD_CP_FIRST, AVR_MOD_CPC_BYTE, "p2")
        "mov %[mask], __zero_reg__ \n\t"
        "sbc %[mask], __zero_reg__ \n\t"  /* 0xFF if result < mod, 0x00 if result >= mod */
        "com %[mask] \n\t"                /* 0xFF if result >= mod, 0x00 if result < mod */
        "or %[mask], %[cmask] \n\t"       /* 0xFF if subtract mod, 0x00 otherwise */
        "movw r28, %[mod] \n\t"           /* Y = &mod[0]; Z is still &result[0] */
        AVR_MOD_CHAIN(AVR_MOD_CT_SUB_FIRST, AVR_MOD_CT_SBC_BYTE, "p3")
        : "+z" (result), "+x" (left), "+r" (y_ptr),
          [a] "=&r" (a), [b] "=&r" (b), [mask] "=&r" (mask), [cmask] "=&r" (cmask)
        : [mod] "r" (mod), [num] "r" ((uint8_t)num_words)
#ifdef AVR_MOD_NEEDS_EXTRA
          , [extra] "r" (extra)
#endif
        : "cc", "memory"
    );
    }
}
#define asm_modAdd 1

__attribute__((noinline))
uECC_VLI_API void uECC_vli_modSub(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  const uECC_word_t *right,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
    if (!uECC_AVR_ADDSUB_IN_RANGE(num_words)) {
        avr_vli_modSub_fallback(result, left, right, mod, num_words);
        return;
    }
#endif
    {
    register const uECC_word_t *y_ptr __asm__("r28") = right;
    uint8_t a, b, mask;
#ifdef AVR_MOD_NEEDS_EXTRA
    uint8_t extra = (uint8_t)((uint8_t)num_words - uECC_MIN_WORDS);
#endif
    __asm__ volatile (
        AVR_MOD_CHAIN(AVR_MOD_P1_SUB_FIRST, AVR_MOD_P1_SBC_BYTE, "p1")
        "mov %[mask], __zero_reg__ \n\t"
        "sbc %[mask], __zero_reg__ \n\t"  /* 0xFF if borrow, 0x00 otherwise */
        "sub r30, %[num] \n\t"
        "sbc r31, __zero_reg__ \n\t"      /* Z = &result[0] */
        "movw r28, %[mod] \n\t"           /* Y = &mod[0] */
        AVR_MOD_CHAIN(AVR_MOD_CT_ADD_FIRST, AVR_MOD_CT_ADC_BYTE, "p2")
        : "+z" (result), "+x" (left), "+r" (y_ptr),
          [a] "=&r" (a), [b] "=&r" (b), [mask] "=&r" (mask)
        : [mod] "r" (mod), [num] "r" ((uint8_t)num_words)
#ifdef AVR_MOD_NEEDS_EXTRA
          , [extra] "r" (extra)
#endif
        : "cc", "memory"
    );
    }
}
#define asm_modSub 1

#else /* !uECC_CONSTANT_TIME */
#if uECC_ENABLE_VLI_API
__attribute__((noinline))
static void avr_vli_modAdd_fallback(uECC_word_t *result,
                                    const uECC_word_t *left,
                                    const uECC_word_t *right,
                                    const uECC_word_t *mod,
                                    wordcount_t num_words) {
    uECC_word_t carry = uECC_vli_add(result, left, right, num_words);
    if (!carry) {
        wordcount_t i;
        for (i = (wordcount_t)(num_words - 1); i >= 0; --i) {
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

__attribute__((noinline))
static void avr_vli_modSub_fallback(uECC_word_t *result,
                                    const uECC_word_t *left,
                                    const uECC_word_t *right,
                                    const uECC_word_t *mod,
                                    wordcount_t num_words) {
    if (uECC_vli_sub(result, left, right, num_words)) {
        uECC_vli_add(result, result, mod, num_words);
    }
}
#endif
/* Fast early-branching unrolled modAdd and modSub (uECC_ASM_MODADDSUB, default L6 on AVR): Pass 2 is skipped
   entirely when no reduction is needed, and modAdd compares MSB-down exiting on
   the first non-equal byte. */
#define AVR_MOD_P1_ADD_FIRST \
    "ld %[a], x+ \n\t" \
    "ld %[b], y+ \n\t" \
    "add %[a], %[b] \n\t" \
    "st z+, %[a] \n\t"
#define AVR_MOD_P1_ADC_BYTE \
    "ld %[a], x+ \n\t" \
    "ld %[b], y+ \n\t" \
    "adc %[a], %[b] \n\t" \
    "st z+, %[a] \n\t"
#define AVR_MOD_P1_SUB_FIRST \
    "ld %[a], x+ \n\t" \
    "ld %[b], y+ \n\t" \
    "sub %[a], %[b] \n\t" \
    "st z+, %[a] \n\t"
#define AVR_MOD_P1_SBC_BYTE \
    "ld %[a], x+ \n\t" \
    "ld %[b], y+ \n\t" \
    "sbc %[a], %[b] \n\t" \
    "st z+, %[a] \n\t"
#define AVR_MOD_VT_ADD_FIRST \
    "ld %[a], z \n\t" \
    "ld %[b], y+ \n\t" \
    "add %[a], %[b] \n\t" \
    "st z+, %[a] \n\t"
#define AVR_MOD_VT_ADC_BYTE \
    "ld %[a], z \n\t" \
    "ld %[b], y+ \n\t" \
    "adc %[a], %[b] \n\t" \
    "st z+, %[a] \n\t"
#define AVR_MOD_VT_SUB_FIRST \
    "ld %[a], z \n\t" \
    "ld %[b], y+ \n\t" \
    "sub %[a], %[b] \n\t" \
    "st z+, %[a] \n\t"
#define AVR_MOD_VT_SBC_BYTE \
    "ld %[a], z \n\t" \
    "ld %[b], y+ \n\t" \
    "sbc %[a], %[b] \n\t" \
    "st z+, %[a] \n\t"

__attribute__((noinline))
uECC_VLI_API void uECC_vli_modAdd(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  const uECC_word_t *right,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
    if (!uECC_AVR_ADDSUB_IN_RANGE(num_words)) {
        avr_vli_modAdd_fallback(result, left, right, mod, num_words);
        return;
    }
#endif
    {
    register const uECC_word_t *y_ptr __asm__("r28") = right;
    uint8_t a, b, cnt;
#ifdef AVR_MOD_NEEDS_EXTRA
    uint8_t extra = (uint8_t)((uint8_t)num_words - uECC_MIN_WORDS);
#endif
    __asm__ volatile (
        AVR_MOD_CHAIN(AVR_MOD_P1_ADD_FIRST, AVR_MOD_P1_ADC_BYTE, "p1")
        "brcs vt_sub_%= \n\t"             /* carry -> subtract mod */
        "movw r26, r30 \n\t"              /* X = &result[num_words] */
        "movw r28, %[mod] \n\t"
        "add r28, %[num] \n\t"
        "adc r29, __zero_reg__ \n\t"      /* Y = &mod[num_words] */
        "mov %[cnt], %[num] \n\t"
        "vt_cmp_%=: \n\t"
        "ld %[a], -x \n\t"
        "ld %[b], -y \n\t"
        "cp %[a], %[b] \n\t"              /* result[i] - mod[i] */
        "brlo vt_exit_%= \n\t"            /* result < mod -> done */
        "brne vt_sub_%= \n\t"             /* result > mod -> subtract mod */
        "dec %[cnt] \n\t"
        "brne vt_cmp_%= \n\t"
        "rjmp vt_sub_%= \n\t"             /* result == mod -> subtract mod */
        "vt_exit_%=: \n\t"
        "rjmp vt_done_%= \n\t"
        "vt_sub_%=: \n\t"
        "sub r30, %[num] \n\t"
        "sbc r31, __zero_reg__ \n\t"      /* Z = &result[0] */
        "movw r28, %[mod] \n\t"           /* Y = &mod[0] */
        AVR_MOD_CHAIN(AVR_MOD_VT_SUB_FIRST, AVR_MOD_VT_SBC_BYTE, "p2")
        "vt_done_%=: \n\t"
        : "+z" (result), "+x" (left), "+r" (y_ptr),
          [a] "=&r" (a), [b] "=&r" (b), [cnt] "=&r" (cnt)
        : [mod] "r" (mod), [num] "r" ((uint8_t)num_words)
#ifdef AVR_MOD_NEEDS_EXTRA
          , [extra] "r" (extra)
#endif
        : "cc", "memory"
    );
    }
}
#define asm_modAdd 1

__attribute__((noinline))
uECC_VLI_API void uECC_vli_modSub(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  const uECC_word_t *right,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
    if (!uECC_AVR_ADDSUB_IN_RANGE(num_words)) {
        avr_vli_modSub_fallback(result, left, right, mod, num_words);
        return;
    }
#endif
    {
    register const uECC_word_t *y_ptr __asm__("r28") = right;
    uint8_t a, b;
#ifdef AVR_MOD_NEEDS_EXTRA
    uint8_t extra = (uint8_t)((uint8_t)num_words - uECC_MIN_WORDS);
#endif
    __asm__ volatile (
        AVR_MOD_CHAIN(AVR_MOD_P1_SUB_FIRST, AVR_MOD_P1_SBC_BYTE, "p1")
        "brcs vt_add_%= \n\t"
        "rjmp vt_done_%= \n\t"
        "vt_add_%=: \n\t"
        "sub r30, %[num] \n\t"
        "sbc r31, __zero_reg__ \n\t"      /* Z = &result[0] */
        "movw r28, %[mod] \n\t"           /* Y = &mod[0] */
        AVR_MOD_CHAIN(AVR_MOD_VT_ADD_FIRST, AVR_MOD_VT_ADC_BYTE, "p2")
        "vt_done_%=: \n\t"
        : "+z" (result), "+x" (left), "+r" (y_ptr),
          [a] "=&r" (a), [b] "=&r" (b)
        : [mod] "r" (mod), [num] "r" ((uint8_t)num_words)
#ifdef AVR_MOD_NEEDS_EXTRA
          , [extra] "r" (extra)
#endif
        : "cc", "memory"
    );
    }
}
#define asm_modSub 1

#endif /* uECC_CONSTANT_TIME */
#endif /* uECC_ASM_MODADDSUB && uECC_ASM_ADDSUB_UNROLL */

#if uECC_ASM_MULT_UNROLL && \
    defined(__AVR_HAVE_MUL__) && defined(__AVR_HAVE_MOVW__)

#define uECC_AVR_UNROLL_24 (uECC_SUPPORTS_192 || uECC_SUPPORTS_384)
#if uECC_SUPPORTS_256
    #define uECC_AVR_MAX_UNROLL_WORDS 32
#elif uECC_SUPPORTS_224
    #define uECC_AVR_MAX_UNROLL_WORDS 28
#elif uECC_AVR_UNROLL_24
    #define uECC_AVR_MAX_UNROLL_WORDS 24
#else
    #define uECC_AVR_MAX_UNROLL_WORDS 21
#endif
#if uECC_SUPPORTS_160
    #define uECC_AVR_MIN_UNROLL_WORDS 20
#elif uECC_AVR_UNROLL_24
    #define uECC_AVR_MIN_UNROLL_WORDS 24
#elif uECC_SUPPORTS_224
    #define uECC_AVR_MIN_UNROLL_WORDS 28
#else
    #define uECC_AVR_MIN_UNROLL_WORDS 32
#endif

/* Constant-time multiply and square (asm_avr_mult_square.inc):
 *   mult 20:     2-level subtractive Karatsuba, fully unrolled; num_words == 21
 *                (secp160r1 order n) adds a border row/column (..._EXT_21).
 *   mult 24/28/32: 1-level subtractive Karatsuba with 3 rcalls to a shared
 *                half-size leaf.
 *   square 20/24: MOVW-windowed product scanning: cross products once, doubled,
 *                plus diagonal squares (20 also has an ..._EXT_21 border).
 *   square 28/32: 1-level Karatsuba, A^2 = L^2 + 2^8k (L^2 + H^2 - (L - H)^2)
 *                + 2^16k H^2, with 3 rcalls to a half-size leaf squarer.
 */
#include "asm_avr_mult_square.inc"

#if uECC_ENABLE_VLI_API
static void avr_vli_mult_loop(uECC_word_t *result,
                              const uECC_word_t *left,
                              const uECC_word_t *right,
                              wordcount_t num_words);
#if uECC_SQUARE_FUNC
static void avr_vli_square_loop(uECC_word_t *result,
                                const uECC_word_t *left,
                                wordcount_t num_words);
#endif
#endif

/* Computes result = left * right for <= 256-bit unrolled sizes.
   Each curve size uses a separate __asm__ block so multi-curve builds stay under
   AVR GCC 15's 32 KB string-literal limit, while sharing one prologue/epilogue. */
__attribute((noinline))
#if uECC_SUPPORTS_384
static void avr_vli_mult_unroll(
#else
uECC_VLI_API void uECC_vli_mult(
#endif
                                uECC_word_t *result,
                                const uECC_word_t *left,
                                const uECC_word_t *right,
                                wordcount_t num_words) {
    (void)num_words;
#if uECC_SUPPORTS_160
#if uECC_ENABLE_VLI_API
    if ((num_words == 20) || (num_words == 21))
#elif (uECC_AVR_MAX_UNROLL_WORDS > 21)
    if (num_words < 22)
#endif
    {
        register wordcount_t r18 __asm__("r18") = num_words;
        register const uECC_word_t *y_ptr __asm__("r28") = right;
        __asm__ volatile (
            /* num_words is 20 for field ops, 21 for ECDSA ops mod n (161 bits).
               For 21, save X/Y/Z (restored by _EXT_21), do the 20x20 product,
               then add the 21st border row/column. */
            "cpi r18, 21 \n\t"
            "brne 80f \n\t"
            "push r26 \n\t"
            "push r27 \n\t"
            "push r28 \n\t"
            "push r29 \n\t"
            "push r30 \n\t"
            "push r31 \n\t"
            "80: \n\t"
            "push r18 \n\t" /* FAST_MULT_ASM_20 clobbers r18. */
            FAST_MULT_ASM_20
            "pop r18 \n\t"
            "cpi r18, 21 \n\t"
            "breq 84f \n\t"
            uECC_JMP "99f \n\t"
            "84: \n\t"
            FAST_MULT_ASM_20_EXT_21
            "99: \n\t"
            "eor r1, r1 \n\t" /* Restore __zero_reg__. */
            : "+x" (left), "+r" (y_ptr), "+z" (result), "+r" (r18)
            :
            : "r0", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10",
              "r11", "r12", "r13", "r14", "r15", "r16", "r17", "r19", "r20",
              "r21", "r22", "r23", "r24", "r25", "cc", "memory"
        );
        return;
    }
#endif
#if uECC_AVR_UNROLL_24
#if (uECC_AVR_MAX_UNROLL_WORDS > 24) || uECC_ENABLE_VLI_API
    if (num_words == 24)
#endif
    {
        register const uECC_word_t *y_ptr __asm__("r28") = right;
        __asm__ volatile (
            FAST_MULT_ASM_24
            uECC_JMP "99f \n\t"
            FAST_MULT_LEAF_24
            "99: \n\t"
            "eor r1, r1 \n\t" /* Restore __zero_reg__. */
            : "+x" (left), "+r" (y_ptr), "+z" (result)
            :
            : "r0", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10",
              "r11", "r12", "r13", "r14", "r15", "r16", "r17", "r18", "r19", "r20",
              "r21", "r22", "r23", "r24", "r25", "cc", "memory"
        );
        return;
    }
#endif
#if uECC_SUPPORTS_224
#if (uECC_AVR_MAX_UNROLL_WORDS > 28) || uECC_ENABLE_VLI_API
    if (num_words == 28)
#endif
    {
        register const uECC_word_t *y_ptr __asm__("r28") = right;
        __asm__ volatile (
            FAST_MULT_ASM_28
            uECC_JMP "99f \n\t"
            FAST_MULT_LEAF_28
            "99: \n\t"
            "eor r1, r1 \n\t" /* Restore __zero_reg__. */
            : "+x" (left), "+r" (y_ptr), "+z" (result)
            :
            : "r0", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10",
              "r11", "r12", "r13", "r14", "r15", "r16", "r17", "r18", "r19", "r20",
              "r21", "r22", "r23", "r24", "r25", "cc", "memory"
        );
        return;
    }
#endif
#if uECC_SUPPORTS_256
#if uECC_ENABLE_VLI_API
    if (num_words == 32)
#endif
    {
        register const uECC_word_t *y_ptr __asm__("r28") = right;
        __asm__ volatile (
            FAST_MULT_ASM_32
            uECC_JMP "99f \n\t"
            FAST_MULT_LEAF_32
            "99: \n\t"
            "eor r1, r1 \n\t" /* Restore __zero_reg__. */
            : "+x" (left), "+r" (y_ptr), "+z" (result)
            :
            : "r0", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10",
              "r11", "r12", "r13", "r14", "r15", "r16", "r17", "r18", "r19", "r20",
              "r21", "r22", "r23", "r24", "r25", "cc", "memory"
        );
#if uECC_ENABLE_VLI_API
        return;
#endif
    }
#endif
#if uECC_ENABLE_VLI_API
    avr_vli_mult_loop(result, left, right, num_words);
#endif
}
#if uECC_SUPPORTS_384
static void vli_mult_192(uECC_word_t *result,
                         const uECC_word_t *left,
                         const uECC_word_t *right) {
    avr_vli_mult_unroll(result, left, right, 24);
}
#define asm_mult_192 1
static void vli_mult_karatsuba_384(uECC_word_t *result, const uECC_word_t *left, const uECC_word_t *right);

uECC_VLI_API void uECC_vli_mult(uECC_word_t *result,
                                const uECC_word_t *left,
                                const uECC_word_t *right,
                                wordcount_t num_words) {
#if !uECC_ONLY_384 || uECC_ENABLE_VLI_API
    if (num_words == 48)
#else
    (void)num_words;
#endif
    {
        vli_mult_karatsuba_384(result, left, right);
        return;
    }
#if !uECC_ONLY_384 || uECC_ENABLE_VLI_API
    avr_vli_mult_unroll(result, left, right, num_words);
#endif
}
#endif /* uECC_SUPPORTS_384 */
#define asm_mult 1

#if uECC_SQUARE_FUNC
/* Computes result = left^2 for <= 256-bit unrolled sizes.
   Each curve size uses a separate __asm__ block so multi-curve builds stay under
   AVR GCC 15's 32 KB string-literal limit, while sharing one prologue/epilogue. */
__attribute((noinline))
#if uECC_SUPPORTS_384
static void avr_vli_square_unroll(
#else
uECC_VLI_API void uECC_vli_square(
#endif
                                  uECC_word_t *result,
                                  const uECC_word_t *left,
                                  wordcount_t num_words) {
    (void)num_words;
#if uECC_SUPPORTS_160
#if uECC_ENABLE_VLI_API
    if ((num_words == 20) || (num_words == 21))
#elif (uECC_AVR_MAX_UNROLL_WORDS > 21)
    if (num_words < 22)
#endif
    {
        register wordcount_t r20 __asm__("r20") = num_words;
        __asm__ volatile (
            /* Same as mult: for 21 words, save X/Z, square 20 bytes, then add the
               21st border via FAST_SQUARE_ASM_20_EXT_21. */
            "cpi r20, 21 \n\t"
            "brne 80f \n\t"
            "push r26 \n\t"
            "push r27 \n\t"
            "push r30 \n\t"
            "push r31 \n\t"
            "80: \n\t"
            "push r20 \n\t" /* FAST_SQUARE_ASM_20 clobbers r20. */
            FAST_SQUARE_ASM_20
            "pop r20 \n\t"
            "cpi r20, 21 \n\t"
            "breq 84f \n\t"
            uECC_JMP "99f \n\t"
            "84: \n\t"
            FAST_SQUARE_ASM_20_EXT_21
            "99: \n\t"
            "eor r1, r1 \n\t" /* Restore __zero_reg__. */
            : "+x" (left), "+z" (result), "+r" (r20)
            :
            : "r0", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10",
              "r11", "r12", "r13", "r14", "r15", "r16", "r17",
              "r18", "r19", "r21", "r22", "r23", "r24", "r25", "r28", "r29", "cc", "memory"
        );
        return;
    }
#endif
#if uECC_AVR_UNROLL_24
#if (uECC_AVR_MAX_UNROLL_WORDS > 24) || uECC_ENABLE_VLI_API
    if (num_words == 24)
#endif
    {
        __asm__ volatile (
            FAST_SQUARE_ASM_24
            "eor r1, r1 \n\t" /* Restore __zero_reg__. */
            : "+x" (left), "+z" (result)
            :
            : "r0", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10",
              "r11", "r12", "r13", "r14", "r15", "r16", "r17",
              "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r28", "r29", "cc", "memory"
        );
        return;
    }
#endif
#if uECC_SUPPORTS_224
#if (uECC_AVR_MAX_UNROLL_WORDS > 28) || uECC_ENABLE_VLI_API
    if (num_words == 28)
#endif
    {
        __asm__ volatile (
            FAST_SQUARE_ASM_28
            uECC_JMP "99f \n\t"
            FAST_SQUARE_LEAF_28
            "99: \n\t"
            "eor r1, r1 \n\t" /* Restore __zero_reg__. */
            : "+x" (left), "+z" (result)
            :
            : "r0", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10",
              "r11", "r12", "r13", "r14", "r15",
              "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r28", "r29", "cc", "memory"
        );
        return;
    }
#endif
#if uECC_SUPPORTS_256
#if uECC_ENABLE_VLI_API
    if (num_words == 32)
#endif
    {
        __asm__ volatile (
            FAST_SQUARE_ASM_32
            uECC_JMP "99f \n\t"
            FAST_SQUARE_LEAF_32
            "99: \n\t"
            "eor r1, r1 \n\t" /* Restore __zero_reg__. */
            : "+x" (left), "+z" (result)
            :
            : "r0", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10",
              "r11", "r12", "r13", "r14", "r15", "r16", "r17",
              "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r28", "r29", "cc", "memory"
        );
#if uECC_ENABLE_VLI_API
        return;
#endif
    }
#endif
#if uECC_ENABLE_VLI_API
    avr_vli_square_loop(result, left, num_words);
#endif
}
#if uECC_SUPPORTS_384
static void vli_square_192(uECC_word_t *result, const uECC_word_t *left) {
    avr_vli_square_unroll(result, left, 24);
}
#define asm_square_192 1
static void vli_square_karatsuba_384(uECC_word_t *result, const uECC_word_t *left);

uECC_VLI_API void uECC_vli_square(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  wordcount_t num_words) {
#if !uECC_ONLY_384 || uECC_ENABLE_VLI_API
    if (num_words == 48)
#else
    (void)num_words;
#endif
    {
        vli_square_karatsuba_384(result, left);
        return;
    }
#if !uECC_ONLY_384 || uECC_ENABLE_VLI_API
    avr_vli_square_unroll(result, left, num_words);
#endif
}
#endif /* uECC_SUPPORTS_384 */
#define asm_square 1
#endif /* uECC_SQUARE_FUNC */

#endif /* uECC_ASM_MULT_UNROLL */

#if uECC_ASM_MMOD
#include "asm_avr_mmod.inc"
#endif /* uECC_ASM_MMOD */

/* ---- "Small" implementations ---- */

#if !defined(asm_add) || uECC_ENABLE_VLI_API
__attribute__((noinline))
#if defined(asm_add)
static uECC_word_t avr_vli_add_loop(uECC_word_t *result,
#else
uECC_VLI_MAYBE_UNUSED uECC_VLI_API uECC_word_t uECC_vli_add(uECC_word_t *result,
#endif
                                      const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return 0;
    }
#endif
    {
    register const uECC_word_t *y_ptr __asm__("r28") = right;
    uint8_t left_byte;
    uint8_t right_byte;

    __asm__ volatile (
        "clc \n\t"

        "1: \n\t"
        "ld %[left], x+ \n\t"  /* Load left byte. */
        "ld %[right], y+ \n\t" /* Load right byte. */
        "adc %[left], %[right] \n\t" /* Add. */
        "st z+, %[left] \n\t"  /* Store the result. */
        "dec %[i] \n\t"
        "brne 1b \n\t"

        "mov %[left], __zero_reg__ \n\t"
        "adc %[left], %[left] \n\t" /* Store carry bit. */

        : "+z" (result), "+x" (left), "+r" (y_ptr), [i] "+r" (num_words),
          [left] "=&r" (left_byte), [right] "=&r" (right_byte)
        :
        : "cc", "memory"
    );
    return left_byte;
    }
}
#if !defined(asm_add)
#define asm_add 1
#endif
#endif

#if !defined(asm_sub) || uECC_ENABLE_VLI_API
__attribute__((noinline))
#if defined(asm_sub)
static uECC_word_t avr_vli_sub_loop(uECC_word_t *result,
#else
uECC_VLI_MAYBE_UNUSED uECC_VLI_API uECC_word_t uECC_vli_sub(uECC_word_t *result,
#endif
                                      const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return 0;
    }
#endif
    {
    register const uECC_word_t *y_ptr __asm__("r28") = right;
    uint8_t left_byte;
    uint8_t right_byte;

    __asm__ volatile (
        "clc \n\t"

        "1: \n\t"
        "ld %[left], x+ \n\t"  /* Load left byte. */
        "ld %[right], y+ \n\t" /* Load right byte. */
        "sbc %[left], %[right] \n\t" /* Subtract. */
        "st z+, %[left] \n\t"  /* Store the result. */
        "dec %[i] \n\t"
        "brne 1b \n\t"

        "mov %[left], __zero_reg__ \n\t"
        "adc %[left], %[left] \n\t" /* Store carry bit in borrow. */

        : "+z" (result), "+x" (left), "+r" (y_ptr), [i] "+r" (num_words),
          [left] "=&r" (left_byte), [right] "=&r" (right_byte)
        :
        : "cc", "memory"
    );
    return left_byte;
    }
}
#if !defined(asm_sub)
#define asm_sub 1
#endif
#endif

#if !defined(asm_cmp_unsafe)
/* Returns sign of left - right (variable time: stops at the first differing byte from the
   top). 9 cycles per equal byte. */
uECC_MAYBE_UNUSED __attribute__((noinline))
static cmpresult_t uECC_vli_cmp_unsafe(const uECC_word_t *left,
                                       const uECC_word_t *right,
                                       wordcount_t num_words) {
    uint8_t a, b, res;
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return 0;
    }
#endif
    __asm__ volatile (
        "clr %[res] \n\t"
        "tst %[n] \n\t"
        "breq 3f \n\t"
        "add r26, %[n] \n\t"
        "adc r27, __zero_reg__ \n\t"
        "add r30, %[n] \n\t"
        "adc r31, __zero_reg__ \n\t"
        "1: \n\t"
        "ld %[a], -x \n\t"
        "ld %[b], -z \n\t"
        "cp %[a], %[b] \n\t"
        "brne 2f \n\t"
        "dec %[n] \n\t"
        "brne 1b \n\t"
        "rjmp 3f \n\t"
        "2: \n\t"
        "ldi %[res], 1 \n\t"
        "brsh 3f \n\t"
        "ldi %[res], 0xFF \n\t"
        "3: \n\t"
        : "+x" (left), "+z" (right), [n] "+r" (num_words),
          [a] "=&r" (a), [b] "=&r" (b), [res] "=&d" (res)
        :
        : "cc", "memory"
    );
    return (cmpresult_t)res;
}
#define asm_cmp_unsafe 1
#endif

#if (!defined(asm_mult) || uECC_ENABLE_VLI_API) && defined(__AVR_HAVE_MUL__)
__attribute((noinline))
#if defined(asm_mult)
static void avr_vli_mult_loop(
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
    {
    uint8_t r0 = 0;
    uint8_t r1 = 0;
    uint8_t r2 = 0;
    uint8_t zero = 0;
    uint8_t k, i;
    /* Explicit r28 binding works around GCC 15+ LRA POINTER_Y_REGS reload failure. */
    register const uECC_word_t *y_ptr __asm__("r28") = right;

    __asm__ volatile (
        "ldi %[k], 1 \n\t" /* k = 1; k < num_words; ++k */
#if uECC_ENABLE_VLI_API
        "cp %[k], %[num] \n\t"
        "brsh 3f \n\t"     /* num_words == 1: skip first half */
#endif

        "1: \n\t"
        "ldi %[i], 0 \n\t"  /* i = 0; i < k; ++i */

        "add r28, %[k] \n\t" /* pre-add right ptr */
        "adc r29, %[zero] \n\t"

        "2: \n\t"
        "ld r0, x+ \n\t"
        "ld r1, -y \n\t"
        "mul r0, r1 \n\t"

        "add %[r0], r0 \n\t"
        "adc %[r1], r1 \n\t"
        "adc %[r2], %[zero] \n\t"

        "inc %[i] \n\t"
        "cp %[i], %[k] \n\t"
        "brlo 2b \n\t" /* loop if i < k */

        "sub r26, %[k] \n\t" /* fix up left ptr */
        "sbc r27, %[zero] \n\t"

        "st z+, %[r0] \n\t"  /* Store the result. */
        "mov %[r0], %[r1] \n\t"
        "mov %[r1], %[r2] \n\t"
        "mov %[r2], %[zero] \n\t"

        "inc %[k] \n\t"
        "cp %[k], %[num] \n\t"
        "brlo 1b \n\t" /* loop if k < num_words */

        /* second half */
        "3: \n\t"
        "mov %[k], %[num] \n\t" /* k = num_words; k > 0; --k */
        "add r28, %[num] \n\t" /* move right ptr to point at the end of right */
        "adc r29, %[zero] \n\t"

        "1: \n\t"
        "ldi %[i], 0 \n\t" /* i = 0; i < k; ++i */

        "2: \n\t"
        "ld r0, x+ \n\t"
        "ld r1, -y \n\t"
        "mul r0, r1 \n\t"

        "add %[r0], r0 \n\t"
        "adc %[r1], r1 \n\t"
        "adc %[r2], %[zero] \n\t"

        "inc %[i] \n\t"
        "cp %[i], %[k] \n\t"
        "brlo 2b \n\t" /* loop if i < k */

        "add r28, %[k] \n\t" /* fix up right ptr */
        "adc r29, %[zero] \n\t"

        "st z+, %[r0] \n\t"  /* Store the result. */
        "mov %[r0], %[r1] \n\t"
        "mov %[r1], %[r2] \n\t"
        "mov %[r2], %[zero] \n\t"

        "dec %[k] \n\t"
        "sub r26, %[k] \n\t" /* fix up left ptr (after k is decremented, so next time
                                we start 1 higher) */
        "sbc r27, %[zero] \n\t"

        "cp %[k], %[zero] \n\t"
        "brne 1b \n\t" /* loop if k > 0 */

        "st z+, %[r0] \n\t"  /* Store last result byte. */
        "eor r1, r1 \n\t" /* fix r1 to be 0 again */

        : "+z" (result), "+x" (left), "+r" (y_ptr),
          [r0] "+r" (r0), [r1] "+r" (r1), [r2] "+r" (r2),
          [zero] "+r" (zero), [num] "+r" (num_words),
          [k] "=&d" (k), [i] "=&d" (i)
        :
        : "r0", "cc", "memory"
    );
    }
}
#if !defined(asm_mult)
#define asm_mult 1
#endif
#endif

#if (uECC_SQUARE_FUNC && (!defined(asm_square) || uECC_ENABLE_VLI_API) && defined(__AVR_HAVE_MUL__) && defined(__AVR_HAVE_MOVW__))
__attribute__((noinline))
#if defined(asm_square)
static void avr_vli_square_loop(
#else
uECC_VLI_API void uECC_vli_square(
#endif
                                  uECC_word_t *result,
                                  const uECC_word_t *left,
                                  wordcount_t num_words) {
    uint8_t r0 = 0;
    uint8_t r1 = 0;
    uint8_t r2 = 0;
    uint8_t zero = 0;
    uint8_t k;
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return;
    }
#endif

    __asm__ volatile (
        "ldi %[k], 1 \n\t" /* k = 1; k < num_words * 2; ++k */

        "1: \n\t"

        "movw r26, %[orig] \n\t"  /* copy orig ptr to 'left' ptr */
        "movw r30, %[orig] \n\t"  /* copy orig ptr to 'right' ptr */
        "cp %[k], %[num] \n\t"
        "brlo 2f \n\t"
        "breq 2f \n\t"

        /* when k > num_words, we start from (k - num_words) on the 'left' ptr */
        "add r26, %[k] \n\t"
        "adc r27, %[zero] \n\t"
        "sub r26, %[num] \n\t"
        "sbc r27, %[zero] \n\t"
        "add r30, %[num] \n\t" /* move right ptr to point at the end */
        "adc r31, %[zero] \n\t"
        "rjmp 3f \n\t"

        "2: \n\t" /* when k <= num_words, we add k to the 'right' ptr */
        "add r30, %[k] \n\t" /* pre-add 'right' ptr */
        "adc r31, %[zero] \n\t"

        "3: \n\t"
        "ld r0, x+ \n\t"
        "cp r26, r30 \n\t" /* if left == right here, then we are done after this mult
                              (and we don't need to double) */
        "breq 4f \n\t"
        "ld r1, -z \n\t"
        "mul r0, r1 \n\t"

        /* add twice since it costs the same as doubling */
        "add %[r0], r0 \n\t"
        "adc %[r1], r1 \n\t"
        "adc %[r2], %[zero] \n\t"
        "add %[r0], r0 \n\t"
        "adc %[r1], r1 \n\t"
        "adc %[r2], %[zero] \n\t"

        "cpse r26, r30 \n\t" /* if left == right here, then we are done */
        "rjmp 3b \n\t"
        "rjmp 5f \n\t" /* skip code for non-doubled mult */

        "4: \n\t"
        "ld r1, -z \n\t"
        "mul r0, r1 \n\t"
        "add %[r0], r0 \n\t"
        "adc %[r1], r1 \n\t"
        "adc %[r2], %[zero] \n\t"

        "5: \n\t"
        "movw r30, %[result] \n\t" /* make z point to result */
        "st z+, %[r0] \n\t"        /* Store the result. */
        "movw %[result], r30 \n\t" /* update result ptr*/
        "mov %[r0], %[r1] \n\t"
        "mov %[r1], %[r2] \n\t"
        "mov %[r2], %[zero] \n\t"

        "inc %[k] \n\t"
        "cp %[k], %[max] \n\t"
        "brlo 1b \n\t" /* loop if k < num_words * 2 */

        "st z+, %[r0] \n\t"  /* Store last result byte. */
        "eor r1, r1 \n\t" /* fix r1 to be 0 again */

        : [result] "+r" (result),
          [r0] "+r" (r0), [r1] "+r" (r1), [r2] "+r" (r2), [zero] "+r" (zero),
          [k] "=&a" (k)
        : [orig] "r" (left), [max] "r" ((uint8_t)(2 * num_words)),
          [num] "r" (num_words)
        : "r0", "r26", "r27", "r30", "r31", "cc", "memory"
    );
}
#if !defined(asm_square)
#define asm_square 1
#endif
#endif /* uECC_SQUARE_FUNC && (!defined(asm_square) || uECC_ENABLE_VLI_API) */


#if (uECC_SAFEGCD == 2) && defined(__AVR_HAVE_MUL__) && defined(__AVR_HAVE_MOVW__)
#include "asm_avr_safegcd.inc"
#endif /* (uECC_SAFEGCD == 2) && __AVR_HAVE_MUL__ && __AVR_HAVE_MOVW__ */

#if uECC_FIXED_BASE_COMB && defined(__GNUC__) && defined(__AVR_HAVE_LPMX__) && defined(__AVR_HAVE_MOVW__)
/* Constant-time comb table selection: chunks of 8 bytes are accumulated in r18-r25 over all
   entries (lpm Z+, 5 cycles/byte), then y = (y ^ nmask) + (p & nmask) + neg. Table must be in
   the low 64 KB of flash (same as pgm_read_byte()). */
#define asm_ct_select_comb_point 1
#define uECC_COMB_SELECT_CONTIG 1
#if (uECC_COMB_PTS == 16)
    #define uECC_AVR_SC_PTS "16"
#else
    #define uECC_AVR_SC_PTS "8"
#endif
#define uECC_AVR_SC_BYTE(r) "lpm %[t], Z+ \n\t" "and %[t], %[mask] \n\t" "or " #r ", %[t] \n\t"
uECC_NOINLINE
static void ct_select_comb_point(uECC_word_t *out,
                                 const uECC_word_t *tbl,
                                 uint8_t idx,
                                 uint8_t neg,
                                 uECC_Curve curve) {
    uint8_t nw = (uint8_t)uECC_CURVE_NUM_WORDS(curve);
    uint8_t stride = (uint8_t)(2u * nw - 8u);
    const uECC_word_t *pp = curve->p;
    uint8_t m, mask, t, cnt;
    __asm__ volatile (
        "mov %[cnt], %[nw] \n\t"
        "lsr %[cnt] \n\t"
        "lsr %[cnt] \n\t"                    /* chunks = 2 * nw / 8 */
        "1: \n\t"
        "clr r18 \n\t" "clr r19 \n\t" "clr r20 \n\t" "clr r21 \n\t"
        "clr r22 \n\t" "clr r23 \n\t" "clr r24 \n\t" "clr r25 \n\t"
        "push r30 \n\t"
        "push r31 \n\t"
        "clr %[m] \n\t"
        "2: \n\t"
        "mov %[t], %[m] \n\t"                /* mask = 0xFF if m == idx else 0 */
        "eor %[t], %[idx] \n\t"
        "neg %[t] \n\t"                      /* C = (m != idx) */
        "sbc %[mask], %[mask] \n\t"
        "com %[mask] \n\t"
        uECC_AVR_SC_BYTE(r18) uECC_AVR_SC_BYTE(r19) uECC_AVR_SC_BYTE(r20) uECC_AVR_SC_BYTE(r21)
        uECC_AVR_SC_BYTE(r22) uECC_AVR_SC_BYTE(r23) uECC_AVR_SC_BYTE(r24) uECC_AVR_SC_BYTE(r25)
        "add r30, %[stride] \n\t"
        "adc r31, __zero_reg__ \n\t"
        "inc %[m] \n\t"
        "cpi %[m], " uECC_AVR_SC_PTS " \n\t"
        "brne 2b \n\t"
        "st X+, r18 \n\t" "st X+, r19 \n\t" "st X+, r20 \n\t" "st X+, r21 \n\t"
        "st X+, r22 \n\t" "st X+, r23 \n\t" "st X+, r24 \n\t" "st X+, r25 \n\t"
        "pop r31 \n\t"
        "pop r30 \n\t"
        "adiw r30, 8 \n\t"
        "dec %[cnt] \n\t"
        "brne 1b \n\t"
        /* X = out + 2 * nw: point it at y = out + nw, Z at p. */
        "sub r26, %[nw] \n\t"
        "sbc r27, __zero_reg__ \n\t"
        "movw r30, %[pp] \n\t"
        "mov %[mask], %[neg] \n\t"
        "neg %[mask] \n\t"                   /* nmask */
        "mov %[cnt], %[nw] \n\t"
        "lsr %[cnt] \n\t"                    /* nw / 2 */
        "lsr %[neg] \n\t"                    /* C = neg */
        "3: \n\t"
        "ld %[t], Z+ \n\t" "and %[t], %[mask] \n\t" "ld r0, X \n\t" "eor r0, %[mask] \n\t" "adc r0, %[t] \n\t" "st X+, r0 \n\t"
        "ld %[t], Z+ \n\t" "and %[t], %[mask] \n\t" "ld r0, X \n\t" "eor r0, %[mask] \n\t" "adc r0, %[t] \n\t" "st X+, r0 \n\t"
        "dec %[cnt] \n\t"
        "brne 3b \n\t"
        : "+x" (out), "+z" (tbl), [neg] "+r" (neg),
          [m] "=&d" (m), [mask] "=&r" (mask), [t] "=&r" (t), [cnt] "=&r" (cnt)
        : [nw] "r" (nw), [stride] "r" (stride), [idx] "r" (idx), [pp] "r" (pp)
        : "r0", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "cc", "memory"
    );
}
#undef uECC_AVR_SC_BYTE
#undef uECC_AVR_SC_PTS
#endif /* uECC_FIXED_BASE_COMB */

#if uECC_USE_MONT_REDC && defined(__AVR_HAVE_MUL__) && defined(__AVR_HAVE_MOVW__)
/* One byte step of 4-byte-limb SOS Montgomery reduction on AVR:
   adds T[4*i + j] + mod[j] * (q3:q2:q1:q0) into 5-byte sliding window (c4:c3:c2:c1:c0),
   stores c0 to *Z++, and clears c0 for reuse as next c4.
   28 cycles for 4 byte-products (7 cycles/product). Registers:
   r2=zero, r16:r17=t0:t1, r18..r21=q0..q3, r22=m, r23=t, Y=mod_ptr, Z=t_ptr. */
#define AVR_MONT_STEP(c0, c1, c2, c3, c4) \
    "ld   r22, Y+ \n\t" \
    "ld   r23, Z \n\t" \
    "mul  r22, r20 \n\t" \
    "movw r16, r0 \n\t" \
    "mul  r22, r18 \n\t" \
    "add  r0, r23 \n\t" \
    "adc  r1, r2 \n\t" \
    "add  " c0 ", r0 \n\t" \
    "adc  " c1 ", r1 \n\t" \
    "adc  " c2 ", r16 \n\t" \
    "adc  " c3 ", r17 \n\t" \
    "adc  " c4 ", r2 \n\t" \
    "st   Z+, " c0 " \n\t" \
    "mul  r22, r21 \n\t" \
    "movw r16, r0 \n\t" \
    "mul  r22, r19 \n\t" \
    "add  " c1 ", r0 \n\t" \
    "adc  " c2 ", r1 \n\t" \
    "adc  " c3 ", r16 \n\t" \
    "adc  " c4 ", r17 \n\t" \
    "clr  " c0 " \n\t"

/* Constant-time 4-byte-limb SOS Montgomery reduction for AVR with MUL/MOVW.
   Handles any num_words that is a multiple of 4 (e.g. 32 for 256-bit, 48 for 384-bit). */
uECC_MAYBE_UNUSED __attribute__((noinline))
static void uECC_vli_mont_redc(uECC_word_t *result,
                               uECC_word_t *product,
                               const uECC_word_t *mod,
                               uECC_mont_inv_t m0inv,
                               wordcount_t num_words) {
    uint8_t args[9];
    uint8_t *ap = args;
    uECC_word_t top_carry;
    uECC_word_t tmp[uECC_MAX_WORDS];
    uECC_word_t borrow, mask;
    wordcount_t i;

    args[0] = (uint8_t)((uint16_t)(uintptr_t)product & 0xFFu);
    args[1] = (uint8_t)((uint16_t)(uintptr_t)product >> 8);
    args[2] = (uint8_t)((uint16_t)(uintptr_t)mod & 0xFFu);
    args[3] = (uint8_t)((uint16_t)(uintptr_t)mod >> 8);
    args[4] = (uint8_t)(m0inv & 0xFFu);
    args[5] = (uint8_t)((m0inv >> 8) & 0xFFu);
    args[6] = (uint8_t)((m0inv >> 16) & 0xFFu);
    args[7] = (uint8_t)((m0inv >> 24) & 0xFFu);
    args[8] = (uint8_t)((uint8_t)num_words >> 2);

    __asm__ volatile (
        "push r28 \n\t"
        "push r29 \n\t"
        "push r30 \n\t"
        "push r31 \n\t"
        "clr  r2 \n\t"
        "ld   r26, Z+ \n\t"
        "ld   r27, Z+ \n\t"         /* X = &product[0] */
        "ld   r4,  Z+ \n\t"
        "ld   r5,  Z+ \n\t"         /* r4:r5 = mod */
        "ld   r6,  Z+ \n\t"
        "ld   r7,  Z+ \n\t"
        "ld   r8,  Z+ \n\t"
        "ld   r9,  Z+ \n\t"         /* r6..r9 = m0inv */
        "ld   r25, Z \n\t"          /* r25 = num_words / 4 */
        "mov  r3,  r25 \n\t"        /* r3 = outer_cnt */
        "clr  r15 \n\t"             /* r15 = top_carry */

        "3: \n\t"                   /* Outer loop: 32-bit limb i = 0 .. n/4 - 1 */
        "movw r30, r26 \n\t"        /* Z = &T[4*i] */
        "ld   r10, Z+ \n\t"
        "ld   r11, Z+ \n\t"
        "ld   r12, Z+ \n\t"
        "ld   r13, Z \n\t"
        /* q[0..3] (r18..r21) = (T[4i..4i+3] * m0inv) mod 2^32 (10 muls). */
        "clr  r20 \n\t"
        "clr  r21 \n\t"
        "mul  r10, r6 \n\t"
        "movw r18, r0 \n\t"
        "mul  r10, r7 \n\t"
        "add  r19, r0 \n\t"
        "adc  r20, r1 \n\t"
        "adc  r21, r2 \n\t"
        "mul  r11, r6 \n\t"
        "add  r19, r0 \n\t"
        "adc  r20, r1 \n\t"
        "adc  r21, r2 \n\t"
        "mul  r10, r8 \n\t"
        "add  r20, r0 \n\t"
        "adc  r21, r1 \n\t"
        "mul  r11, r7 \n\t"
        "add  r20, r0 \n\t"
        "adc  r21, r1 \n\t"
        "mul  r12, r6 \n\t"
        "add  r20, r0 \n\t"
        "adc  r21, r1 \n\t"
        "mul  r10, r9 \n\t"
        "add  r21, r0 \n\t"
        "mul  r11, r8 \n\t"
        "add  r21, r0 \n\t"
        "mul  r12, r7 \n\t"
        "add  r21, r0 \n\t"
        "mul  r13, r6 \n\t"
        "add  r21, r0 \n\t"

        /* Inner loop: j = 0 .. num_words - 1 in 4-byte steps. */
        "movw r30, r26 \n\t"        /* Z = &T[4*i] */
        "movw r28, r4 \n\t"         /* Y = &mod[0] */
        "clr  r10 \n\t"
        "clr  r11 \n\t"
        "clr  r12 \n\t"
        "clr  r13 \n\t"
        "clr  r14 \n\t"
        "mov  r24, r25 \n\t"        /* j_cnt = num_words / 4 */
        "1: \n\t"
        AVR_MONT_STEP("r10", "r11", "r12", "r13", "r14")
        AVR_MONT_STEP("r11", "r12", "r13", "r14", "r10")
        AVR_MONT_STEP("r12", "r13", "r14", "r10", "r11")
        AVR_MONT_STEP("r13", "r14", "r10", "r11", "r12")
        "mov  r13, r12 \n\t"
        "mov  r12, r11 \n\t"
        "mov  r11, r10 \n\t"
        "mov  r10, r14 \n\t"
        "clr  r14 \n\t"
        "dec  r24 \n\t"
        "breq 2f \n\t"
        "rjmp 1b \n\t"
        "2: \n\t"

        /* Fold 4-byte window (r13:r12:r11:r10) + top_carry (r15) into Z[0..3]. */
        "lsr  r15 \n\t"             /* C = top_carry */
        "ld   r23, Z \n\t"
        "adc  r10, r23 \n\t"
        "st   Z+, r10 \n\t"
        "ld   r23, Z \n\t"
        "adc  r11, r23 \n\t"
        "st   Z+, r11 \n\t"
        "ld   r23, Z \n\t"
        "adc  r12, r23 \n\t"
        "st   Z+, r12 \n\t"
        "ld   r23, Z \n\t"
        "adc  r13, r23 \n\t"
        "st   Z+, r13 \n\t"
        "clr  r15 \n\t"
        "adc  r15, r2 \n\t"         /* r15 = new top_carry in {0, 1} */

        "adiw r26, 4 \n\t"          /* X += 4 */
        "dec  r3 \n\t"
        "breq 4f \n\t"
        "rjmp 3b \n\t"
        "4: \n\t"
        "pop  r31 \n\t"
        "pop  r30 \n\t"
        "st   Z, r15 \n\t"
        "pop  r29 \n\t"
        "pop  r28 \n\t"
        "clr  __zero_reg__ \n\t"
        : "+z" (ap)
        :
        : "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12",
          "r13", "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22",
          "r23", "r24", "r25", "r26", "r27", "cc", "memory"
    );
    top_carry = args[0];

    borrow = uECC_vli_sub(tmp, product + num_words, mod, num_words);
    mask = (uECC_word_t)0 - (uECC_word_t)(borrow & (top_carry ^ 1u));
    uECC_BARRIER_R(mask);
    for (i = 0; i < num_words; ++i) {
        result[i] = (uECC_word_t)((product[num_words + i] & mask) |
                                  (tmp[i] & (uECC_word_t)~mask));
    }
}
#undef AVR_MONT_STEP
#define asm_mont_redc 1
#endif /* uECC_USE_MONT_REDC && __AVR_HAVE_MUL__ && __AVR_HAVE_MOVW__ */

#if (defined(__GNUC__) && ((__GNUC__ > 4) || (__GNUC__ == 4 && __GNUC_MINOR__ >= 6))) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

#endif /* _UECC_ASM_AVR_H_ */
