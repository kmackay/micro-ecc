/* Copyright 2014, Kenneth MacKay. Licensed under the BSD 2-clause license. */

#include "uECC.h"
#include "uECC_vli.h"

#ifndef uECC_RNG_MAX_TRIES
    #define uECC_RNG_MAX_TRIES 64
#endif

#if uECC_ENABLE_VLI_API
    #define uECC_VLI_API
#else
    #define uECC_VLI_API static
#endif

#if (uECC_PLATFORM == uECC_avr)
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
#endif

#include "platform-specific.inc"

/* On MSP430, detect hardware multiplier availability before setting per-architecture defaults. */
#if (uECC_PLATFORM == uECC_msp430)
    #if !defined(uECC_MSP430_HWMULT) || !defined(uECC_MSP430_MPY_BASE)
        #if defined(__has_include) && !defined(__MSP430GENERIC__) && \
            !defined(__MSP430I2XXGENERIC__) && !defined(__MSP430i2XXGENERIC__)
            #if __has_include(<msp430.h>)
                #include <msp430.h>
                /* The device headers define short status-register bit names. */
                #undef C
                #undef Z
                #undef N
                #undef V
            #endif
        #endif
    #endif
    #ifndef uECC_MSP430_HWMULT
        #if defined(__MSP430_HAS_MPY32__)
            #define uECC_MSP430_HWMULT 32
        #elif defined(__MSP430_HAS_MPY__)
            #define uECC_MSP430_HWMULT 16
        #else
            #define uECC_MSP430_HWMULT 0
        #endif
    #endif
#endif

#define uECC_ONLY_SECP160R1 (uECC_SUPPORTS_secp160r1 && \
    !uECC_SUPPORTS_secp192r1 && !uECC_SUPPORTS_secp224r1 && \
    !uECC_SUPPORTS_secp256r1 && !uECC_SUPPORTS_secp256k1)
#define uECC_ONLY_SECP192R1 (uECC_SUPPORTS_secp192r1 && \
    !uECC_SUPPORTS_secp160r1 && !uECC_SUPPORTS_secp224r1 && \
    !uECC_SUPPORTS_secp256r1 && !uECC_SUPPORTS_secp256k1)
#define uECC_ONLY_SECP256R1 (uECC_SUPPORTS_secp256r1 && \
    !uECC_SUPPORTS_secp160r1 && !uECC_SUPPORTS_secp192r1 && \
    !uECC_SUPPORTS_secp224r1 && !uECC_SUPPORTS_secp256k1)
#define uECC_ONLY_SECP256K1 (uECC_SUPPORTS_secp256k1 && \
    !uECC_SUPPORTS_secp160r1 && !uECC_SUPPORTS_secp192r1 && \
    !uECC_SUPPORTS_secp224r1 && !uECC_SUPPORTS_secp256r1)
#define uECC_IS_ARM32_OR_THUMB2 \
    ((uECC_PLATFORM == uECC_arm) || (uECC_PLATFORM == uECC_arm_thumb2))
#define uECC_IS_GENERIC_C \
    ((uECC_PLATFORM == uECC_arch_other) || (uECC_PLATFORM == uECC_x86) || \
     (uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64))

/* Level 1 on ARM favors code size: it uses the smaller (variable-time) C fast
   reductions, the generic mod-n multiplication (uECC_vli_modMult) and the binary
   extended Euclidean inversion. Levels >= 2 use the constant-time assembly
   reductions and Montgomery multiplication mod n. */
#if (uECC_OPTIMIZATION_LEVEL == 1) && !uECC_CONSTANT_TIME && \
    (uECC_PLATFORM == uECC_arm || uECC_PLATFORM == uECC_arm_thumb || uECC_PLATFORM == uECC_arm_thumb2)
    #define uECC_ARM_COMPACT_L1 1
#else
    #define uECC_ARM_COMPACT_L1 0
#endif

/* ---- Per-architecture optimization defaults (see uECC.h and README.md) ---- */

#ifndef uECC_P256_MONTGOMERY
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_P256_MONTGOMERY 0
    #elif (uECC_PLATFORM == uECC_dspic33a) || uECC_IS_GENERIC_C
        #define uECC_P256_MONTGOMERY 1
    #elif (uECC_OPTIMIZATION_LEVEL >= 2)
        #define uECC_P256_MONTGOMERY 1
    #else
        #define uECC_P256_MONTGOMERY 0
    #endif
#endif

#ifndef uECC_SQUARE_FUNC
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_SQUARE_FUNC 0
    #elif uECC_IS_ARM32_OR_THUMB2
        #if (uECC_OPTIMIZATION_LEVEL >= 3) && !(uECC_ARM_USE_UMAAL && uECC_ONLY_SECP160R1)
            #define uECC_SQUARE_FUNC 1
        #else
            #define uECC_SQUARE_FUNC 0
        #endif
    #elif (uECC_PLATFORM == uECC_arm_thumb) || uECC_IS_GENERIC_C
        #define uECC_SQUARE_FUNC (uECC_OPTIMIZATION_LEVEL >= 2)
    #elif (uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18) || (uECC_PLATFORM == uECC_pic24)
        #define uECC_SQUARE_FUNC ((uECC_OPTIMIZATION_LEVEL == 2) || (uECC_OPTIMIZATION_LEVEL >= 4))
    #elif (uECC_PLATFORM == uECC_msp430)
        #if (uECC_MSP430_HWMULT != 0)
            #define uECC_SQUARE_FUNC (uECC_OPTIMIZATION_LEVEL >= 5)
        #else
            #define uECC_SQUARE_FUNC ((uECC_OPTIMIZATION_LEVEL == 2) || (uECC_OPTIMIZATION_LEVEL >= 5))
        #endif
    #elif (uECC_PLATFORM == uECC_dspic33a)
        #define uECC_SQUARE_FUNC (uECC_OPTIMIZATION_LEVEL >= 3)
    #elif (uECC_PLATFORM == uECC_mips)
        #define uECC_SQUARE_FUNC (uECC_OPTIMIZATION_LEVEL >= 4)
    #else
        #define uECC_SQUARE_FUNC (uECC_OPTIMIZATION_LEVEL >= 2)
    #endif
#endif

#ifndef uECC_SAFEGCD
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_SAFEGCD 0
    #elif uECC_CONSTANT_TIME
        #if (uECC_WORD_SIZE <= 2) || (uECC_PLATFORM == uECC_arm_thumb)
            #define uECC_SAFEGCD 2
        #else
            #define uECC_SAFEGCD 1
        #endif
    #else
        #if uECC_IS_ARM32_OR_THUMB2 || (uECC_PLATFORM == uECC_dspic33a)
            #define uECC_SAFEGCD ((uECC_OPTIMIZATION_LEVEL >= 4) ? 1 : 0)
        #elif (uECC_PLATFORM == uECC_mips) || (uECC_IS_GENERIC_C && (uECC_WORD_SIZE >= 4))
            #define uECC_SAFEGCD ((uECC_OPTIMIZATION_LEVEL >= 2) ? 1 : 0)
        #else
            #define uECC_SAFEGCD 0
        #endif
    #endif
#endif

#ifndef uECC_FIXED_BASE_COMB
    #if (uECC_OPTIMIZATION_LEVEL >= 5)
        #define uECC_FIXED_BASE_COMB 2
    #elif (uECC_OPTIMIZATION_LEVEL >= 4)
        #define uECC_FIXED_BASE_COMB 1
    #elif (uECC_OPTIMIZATION_LEVEL >= 3)
        #if uECC_IS_ARM32_OR_THUMB2 || \
            ((uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT != 0)) || \
            (uECC_PLATFORM == uECC_dspic33a) || (uECC_PLATFORM == uECC_mips) || uECC_IS_GENERIC_C
            #define uECC_FIXED_BASE_COMB 1
        #else
            #define uECC_FIXED_BASE_COMB 0
        #endif
    #else
        #define uECC_FIXED_BASE_COMB 0
    #endif
#endif

#ifndef uECC_MULT_WINDOW
    #if uECC_IS_ARM32_OR_THUMB2 && uECC_ARM_USE_UMAAL
        #if uECC_ONLY_SECP256K1
            #if (uECC_OPTIMIZATION_LEVEL >= 5)
                #define uECC_MULT_WINDOW 4
            #elif (uECC_OPTIMIZATION_LEVEL >= 4)
                #define uECC_MULT_WINDOW 3
            #else
                #define uECC_MULT_WINDOW 0
            #endif
        #else
            #define uECC_MULT_WINDOW 0
        #endif
    #elif uECC_IS_ARM32_OR_THUMB2
        #if uECC_ONLY_SECP256K1
            #if (uECC_OPTIMIZATION_LEVEL >= 5)
                #define uECC_MULT_WINDOW 4
            #elif (uECC_OPTIMIZATION_LEVEL >= 4)
                #define uECC_MULT_WINDOW 3
            #else
                #define uECC_MULT_WINDOW 0
            #endif
        #elif uECC_ONLY_SECP160R1
            #define uECC_MULT_WINDOW 0
        #elif (uECC_OPTIMIZATION_LEVEL >= 5)
            #define uECC_MULT_WINDOW 3
        #else
            #define uECC_MULT_WINDOW 0
        #endif
    #elif (uECC_PLATFORM == uECC_arm_thumb) || (uECC_PLATFORM == uECC_msp430) || uECC_IS_GENERIC_C
        #if (uECC_OPTIMIZATION_LEVEL >= 5)
            #define uECC_MULT_WINDOW 4
        #elif (uECC_OPTIMIZATION_LEVEL >= 4)
            #define uECC_MULT_WINDOW 3
        #else
            #define uECC_MULT_WINDOW 0
        #endif
    #else
        #if (uECC_OPTIMIZATION_LEVEL >= 5)
            #define uECC_MULT_WINDOW 4
        #else
            #define uECC_MULT_WINDOW 0
        #endif
    #endif
#endif

#ifndef uECC_VERIFY_METHOD
    #if (uECC_OPTIMIZATION_LEVEL >= 5)
        #if uECC_IS_GENERIC_C
            #define uECC_VERIFY_METHOD 2
        #else
            #define uECC_VERIFY_METHOD 1
        #endif
    #elif (uECC_OPTIMIZATION_LEVEL >= 4)
        #if (uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18) || (uECC_PLATFORM == uECC_pic24)
            #define uECC_VERIFY_METHOD 0
        #else
            #define uECC_VERIFY_METHOD 1
        #endif
    #else
        #define uECC_VERIFY_METHOD 0
    #endif
#endif

#if uECC_MULT_WINDOW && (uECC_MULT_WINDOW != 3) && (uECC_MULT_WINDOW != 4)
    #error "uECC_MULT_WINDOW must be 0, 3, or 4"
#endif

#define uECC_USE_P256_MONT \
    (uECC_SUPPORTS_secp256r1 && (uECC_OPTIMIZATION_LEVEL > 0) && uECC_P256_MONTGOMERY)

#define uECC_USE_SECP256K1_GLV (uECC_SECP256K1_GLV && uECC_SUPPORTS_secp256k1)
#define uECC_NEED_NON_GLV_VERIFY (!(uECC_USE_SECP256K1_GLV && uECC_ONLY_SECP256K1))

/* ---- Compile-time diagnostics for broken or strictly-lossy option combinations ---- */

#if (uECC_SAFEGCD == 1) && ((uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18))
    #error "uECC_SAFEGCD=1 (30-bit limbs) is not supported on 8-bit AVR/PIC18; use 0 or 2"
#endif

#if !defined(_MSC_VER)
    #if (uECC_SAFEGCD == 2) && (uECC_WORD_SIZE >= 4) && (uECC_PLATFORM != uECC_arm_thumb)
        #warning "uECC_SAFEGCD=2 (14-bit limbs) is slower and uses more RAM than uECC_SAFEGCD=1 on 32/64-bit targets"
    #endif
    #if (uECC_SAFEGCD == 1) && \
        ((uECC_PLATFORM == uECC_arm_thumb) || (uECC_PLATFORM == uECC_msp430) || (uECC_PLATFORM == uECC_pic24))
        #warning "uECC_SAFEGCD=1 (30-bit limbs) is larger and slower than uECC_SAFEGCD=2 (or 0) on this target"
    #endif
    #if (uECC_SAFEGCD == 2) && !uECC_CONSTANT_TIME && \
        ((uECC_PLATFORM == uECC_arm_thumb) || (uECC_PLATFORM == uECC_msp430) || (uECC_PLATFORM == uECC_pic18))
        #warning "uECC_SAFEGCD=2 is larger and slower than uECC_SAFEGCD=0 on this target when uECC_CONSTANT_TIME=0"
    #endif
    #if uECC_USE_P256_MONT && (uECC_OPTIMIZATION_LEVEL == 1) && \
        ((uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_msp430) || \
         (uECC_PLATFORM == uECC_pic18))
        #warning "uECC_P256_MONTGOMERY=1 at optimization level 1 (without asm mmod) is much larger and slower on this target; use optimization level >= 2"
    #endif
    #if uECC_USE_P256_MONT && (uECC_OPTIMIZATION_LEVEL == 1) && (uECC_PLATFORM == uECC_pic24)
        #warning "uECC_P256_MONTGOMERY=1 at optimization level 1 (without asm mmod) is larger, uses more RAM, and is slower than optimization level 2"
    #endif
    #if uECC_IS_ARM32_OR_THUMB2 && uECC_ARM_USE_UMAAL && (uECC_OPTIMIZATION_LEVEL >= 2)
        #if (uECC_MULT_WINDOW == 3) && !uECC_ONLY_SECP256K1
            #warning "uECC_MULT_WINDOW=3 is larger and slower than uECC_MULT_WINDOW=0 on ARM UMAAL for a=-3 curves"
        #endif
        #if (uECC_MULT_WINDOW == 4) && (uECC_ONLY_SECP160R1 || uECC_ONLY_SECP192R1 || uECC_ONLY_SECP256R1)
            #warning "uECC_MULT_WINDOW=4 is larger and slower than uECC_MULT_WINDOW=0 on ARM UMAAL for this curve"
        #endif
        #if uECC_SQUARE_FUNC && uECC_ONLY_SECP160R1
            #warning "uECC_SQUARE_FUNC=1 adds code with no speedup on ARM UMAAL for secp160r1"
        #endif
    #endif
    #if uECC_IS_ARM32_OR_THUMB2 && !uECC_ARM_USE_UMAAL && (uECC_OPTIMIZATION_LEVEL >= 2) && \
        (uECC_MULT_WINDOW == 3) && uECC_ONLY_SECP160R1
        #warning "uECC_MULT_WINDOW=3 is larger and slower than uECC_MULT_WINDOW=0 on ARM non-UMAAL for secp160r1"
    #endif
#endif

#if uECC_FIXED_BASE_COMB || uECC_USE_SECP256K1_GLV || uECC_USE_P256_MONT
    #if (uECC_PLATFORM == uECC_avr)
        #include <avr/pgmspace.h>
        #define uECC_COMB_PROGMEM PROGMEM
        #if (uECC_WORD_SIZE == 1)
            #define uECC_COMB_READ_WORD(p) ((uECC_word_t)pgm_read_byte(p))
        #elif (uECC_WORD_SIZE == 2)
            #define uECC_COMB_READ_WORD(p) ((uECC_word_t)pgm_read_word(p))
        #elif (uECC_WORD_SIZE == 4)
            #define uECC_COMB_READ_WORD(p) ((uECC_word_t)pgm_read_dword(p))
        #else
            static inline uECC_word_t uECC_comb_read_word(const uECC_word_t *p) {
                uint32_t lo = pgm_read_dword((const uint8_t *)p);
                uint32_t hi = pgm_read_dword((const uint8_t *)p + 4);
                return ((uECC_word_t)hi << 32) | lo;
            }
            #define uECC_COMB_READ_WORD(p) uECC_comb_read_word(p)
        #endif
    #else
        #define uECC_COMB_PROGMEM
        #define uECC_COMB_READ_WORD(p) (*(p))
    #endif
#endif

#if (uECC_WORD_SIZE == 1)
    #if uECC_SUPPORTS_secp160r1
        #define uECC_MAX_WORDS 21 /* Due to the size of curve_n. */
    #endif
    #if uECC_SUPPORTS_secp192r1
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 24
    #endif
    #if uECC_SUPPORTS_secp224r1
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 28
    #endif
    #if (uECC_SUPPORTS_secp256r1 || uECC_SUPPORTS_secp256k1)
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 32
    #endif
#elif (uECC_WORD_SIZE == 2)
    #if uECC_SUPPORTS_secp160r1
        #define uECC_MAX_WORDS 12 /* Due to the size of curve_n. */
    #endif
    #if uECC_SUPPORTS_secp192r1
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 12
    #endif
    #if uECC_SUPPORTS_secp224r1
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 14
    #endif
    #if (uECC_SUPPORTS_secp256r1 || uECC_SUPPORTS_secp256k1)
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 16
    #endif
#elif (uECC_WORD_SIZE == 4)
    #if uECC_SUPPORTS_secp160r1
        #define uECC_MAX_WORDS 6 /* Due to the size of curve_n. */
    #endif
    #if uECC_SUPPORTS_secp192r1
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 6
    #endif
    #if uECC_SUPPORTS_secp224r1
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 7
    #endif
    #if (uECC_SUPPORTS_secp256r1 || uECC_SUPPORTS_secp256k1)
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 8
    #endif
#elif (uECC_WORD_SIZE == 8)
    #if uECC_SUPPORTS_secp160r1
        #define uECC_MAX_WORDS 3
    #endif
    #if uECC_SUPPORTS_secp192r1
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 3
    #endif
    #if uECC_SUPPORTS_secp224r1
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 4
    #endif
    #if (uECC_SUPPORTS_secp256r1 || uECC_SUPPORTS_secp256k1)
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 4
    #endif
#endif /* uECC_WORD_SIZE */

#define BITS_TO_WORDS(num_bits) ((num_bits + ((uECC_WORD_SIZE * 8) - 1)) / (uECC_WORD_SIZE * 8))
#define BITS_TO_BYTES(num_bits) ((num_bits + 7) / 8)

struct uECC_Curve_t {
    wordcount_t num_words;
    wordcount_t num_bytes;
    bitcount_t num_n_bits;
    uECC_word_t p[uECC_MAX_WORDS];
    uECC_word_t n[uECC_MAX_WORDS];
    uECC_word_t G[uECC_MAX_WORDS * 2];
    uECC_word_t b[uECC_MAX_WORDS];
#if uECC_FIXED_BASE_COMB
    const uECC_word_t *comb_G;
    bitcount_t comb_d;
#endif
    void (*double_jacobian)(uECC_word_t * X1,
                            uECC_word_t * Y1,
                            uECC_word_t * Z1,
                            uECC_Curve curve);
#if uECC_SUPPORT_COMPRESSED_POINT
    void (*mod_sqrt)(uECC_word_t *a, uECC_Curve curve);
#endif
    void (*x_side)(uECC_word_t *result, const uECC_word_t *x, uECC_Curve curve);
#if (uECC_OPTIMIZATION_LEVEL > 0)
    void (*mmod_fast)(uECC_word_t *result, uECC_word_t *product);
#endif
};

#if (uECC_PLATFORM == uECC_pic18)
/* On PIC18, the curve parameters are const data in flash. XC8 reads through a pointer that might
   point to flash with a run-time address check on every access, and the assembly routines only
   handle RAM pointers. So each public function first copies the curve into this RAM copy (skipped
   if that curve is already loaded) and works from the copy. This is not reentrant, but neither is
   code using XC8's compiled stack. */
static struct uECC_Curve_t g_curve_ram;
static uECC_Curve g_curve_loaded;

static uECC_Curve load_curve(uECC_Curve curve) {
    if (curve != g_curve_loaded && curve != &g_curve_ram) {
        const uint8_t *src = (const uint8_t *)curve;
        uint8_t *dst = (uint8_t *)&g_curve_ram;
        unsigned i;
        for (i = 0; i < sizeof(g_curve_ram); ++i) {
            dst[i] = src[i];
        }
        g_curve_loaded = curve;
    }
    return &g_curve_ram;
}

#define uECC_LOAD_CURVE(curve) load_curve(curve)
#else
#define uECC_LOAD_CURVE(curve) (curve)
#endif

#if uECC_VLI_NATIVE_LITTLE_ENDIAN
static void uECC_bcopy(uint8_t *dst,
                  const uint8_t *src,
                  unsigned num_bytes) {
    while (0 != num_bytes) {
        num_bytes--;
        dst[num_bytes] = src[num_bytes];
    }
}
#endif

#if (uECC_PLATFORM == uECC_arm || uECC_PLATFORM == uECC_arm_thumb || \
        uECC_PLATFORM == uECC_arm_thumb2)
    #include "asm_arm.inc"
#endif

#if (uECC_PLATFORM == uECC_avr)
    #include "asm_avr.inc"
#endif

#if (uECC_PLATFORM == uECC_msp430)
    #include "asm_msp430.inc"
#endif

#if (uECC_PLATFORM == uECC_pic18)
    #include "asm_pic18.inc"
#endif

#if (uECC_PLATFORM == uECC_pic24)
    #include "asm_pic24.inc"
#endif

#if (uECC_PLATFORM == uECC_mips)
    #include "asm_mips.inc"
#endif

#if (uECC_PLATFORM == uECC_dspic33a)
    #include "asm_dspic33a.inc"
#endif

/* Word multiplication hooks (the platform asm may define them, e.g. as constant-time
   software multiplies on MSP430 without a hardware multiplier). */
#ifndef uECC_MUL_WORD
    #define uECC_MUL_WORD(a, b) ((uECC_dword_t)(a) * (b))       /* full product */
#endif
#ifndef uECC_MUL_WORD_LO
    #define uECC_MUL_WORD_LO(a, b) ((uECC_word_t)((0u + (a)) * (b))) /* low word */
#endif
/* (a < b) as 0 or 1 for words a, b (the platform asm may define it without a branch). */
#ifndef uECC_WORD_LT
    #define uECC_WORD_LT(a, b) ((a) < (b))
#endif

#if default_RNG_defined
static uECC_RNG_Function g_rng_function = &default_RNG;
#else
static uECC_RNG_Function g_rng_function = 0;
#endif

void uECC_set_rng(uECC_RNG_Function rng_function) {
    g_rng_function = rng_function;
}

uECC_RNG_Function uECC_get_rng(void) {
    return g_rng_function;
}

int uECC_curve_private_key_size(uECC_Curve curve) {
    return BITS_TO_BYTES(curve->num_n_bits);
}

int uECC_curve_public_key_size(uECC_Curve curve) {
    return 2 * curve->num_bytes;
}

#if !asm_clear
uECC_VLI_API void uECC_vli_clear(uECC_word_t *vli, wordcount_t num_words) {
    wordcount_t i;
    for (i = 0; i < num_words; ++i) {
        vli[i] = 0;
    }
}
#endif /* !asm_clear */

/* Constant-time comparison to zero - secure way to compare long integers */
/* Returns 1 if vli == 0, 0 otherwise. */
uECC_VLI_API uECC_word_t uECC_vli_isZero(const uECC_word_t *vli, wordcount_t num_words) {
    uECC_word_t bits = 0;
    wordcount_t i;
    for (i = 0; i < num_words; ++i) {
        bits |= vli[i];
    }
    return (bits == 0);
}

/* Returns nonzero if bit 'bit' of vli is set. */
uECC_VLI_API uECC_word_t uECC_vli_testBit(const uECC_word_t *vli, bitcount_t bit) {
    return (vli[bit >> uECC_WORD_BITS_SHIFT] & ((uECC_word_t)1 << (bit & uECC_WORD_BITS_MASK)));
}

/* Counts the number of words in vli. */
static wordcount_t vli_numDigits(const uECC_word_t *vli, const wordcount_t max_words) {
    wordcount_t i;
    /* Search from the end until we find a non-zero digit.
       We do it in reverse because we expect that most digits will be nonzero. */
    for (i = max_words - 1; i >= 0 && vli[i] == 0; --i) {
    }

    return (i + 1);
}

/* Counts the number of bits required to represent vli. */
uECC_VLI_API bitcount_t uECC_vli_numBits(const uECC_word_t *vli, const wordcount_t max_words) {
    uECC_word_t i;
    uECC_word_t digit;

    wordcount_t num_digits = vli_numDigits(vli, max_words);
    if (num_digits == 0) {
        return 0;
    }

    digit = vli[num_digits - 1];
    for (i = 0; digit; ++i) {
        digit >>= 1;
    }

    return (((bitcount_t)(num_digits - 1) << uECC_WORD_BITS_SHIFT) + i);
}

/* Sets dest = src. */
#if !asm_set
uECC_VLI_API void uECC_vli_set(uECC_word_t *dest, const uECC_word_t *src, wordcount_t num_words) {
    wordcount_t i;
    for (i = 0; i < num_words; ++i) {
        dest[i] = src[i];
    }
}
#endif /* !asm_set */

/* Returns sign of left - right. */
static cmpresult_t uECC_vli_cmp_unsafe(const uECC_word_t *left,
                                       const uECC_word_t *right,
                                       wordcount_t num_words) {
    wordcount_t i;
    for (i = num_words - 1; i >= 0; --i) {
        if (left[i] > right[i]) {
            return 1;
        } else if (left[i] < right[i]) {
            return -1;
        }
    }
    return 0;
}

/* Constant-time comparison function - secure way to compare long integers */
/* Returns one if left == right, zero otherwise. */
uECC_VLI_API uECC_word_t uECC_vli_equal(const uECC_word_t *left,
                                        const uECC_word_t *right,
                                        wordcount_t num_words) {
    uECC_word_t diff = 0;
    wordcount_t i;
    for (i = num_words - 1; i >= 0; --i) {
        diff |= (left[i] ^ right[i]);
    }
    return (diff == 0);
}

uECC_VLI_API uECC_word_t uECC_vli_sub(uECC_word_t *result,
                                      const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words);

/* Returns sign of left - right, in constant time. */
uECC_VLI_API cmpresult_t uECC_vli_cmp(const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words) {
    uECC_word_t tmp[uECC_MAX_WORDS];
    uECC_word_t neg = !!uECC_vli_sub(tmp, left, right, num_words);
    uECC_word_t equal = uECC_vli_isZero(tmp, num_words);
    return (!equal - 2 * neg);
}

/* Computes vli = vli >> 1. */
#if !asm_rshift1
uECC_VLI_API void uECC_vli_rshift1(uECC_word_t *vli, wordcount_t num_words) {
    uECC_word_t *end = vli;
    uECC_word_t carry = 0;

    vli += num_words;
    while (vli-- > end) {
        uECC_word_t temp = *vli;
        *vli = (temp >> 1) | carry;
        carry = (uECC_word_t)(temp << (uECC_WORD_BITS - 1));
    }
}
#endif /* !asm_rshift1 */

/* Computes result = left + right, returning carry. Can modify in place. */
#if !asm_add
uECC_VLI_API uECC_word_t uECC_vli_add(uECC_word_t *result,
                                      const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words) {
    uECC_word_t carry = 0;
    wordcount_t i;
    for (i = 0; i < num_words; ++i) {
        uECC_word_t sum = left[i] + right[i] + carry;
        if (sum != left[i]) {
            carry = (sum < left[i]);
        }
        result[i] = sum;
    }
    return carry;
}
#endif /* !asm_add */

/* Computes result = left - right, returning borrow. Can modify in place. */
#if !asm_sub
uECC_VLI_API uECC_word_t uECC_vli_sub(uECC_word_t *result,
                                      const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words) {
    uECC_word_t borrow = 0;
    wordcount_t i;
    for (i = 0; i < num_words; ++i) {
        uECC_word_t diff = left[i] - right[i] - borrow;
        if (diff != left[i]) {
            borrow = (diff > left[i]);
        }
        result[i] = diff;
    }
    return borrow;
}
#endif /* !asm_sub */

#if !asm_mult || (uECC_SQUARE_FUNC && !asm_square) || \
    (uECC_SUPPORTS_secp256k1 && (uECC_OPTIMIZATION_LEVEL > 0) && (uECC_WORD_SIZE == 8))
static void muladd(uECC_word_t a,
                   uECC_word_t b,
                   uECC_word_t *r0,
                   uECC_word_t *r1,
                   uECC_word_t *r2) {
#if uECC_WORD_SIZE == 8 && !SUPPORTS_INT128
    uint64_t a0 = a & 0xffffffffull;
    uint64_t a1 = a >> 32;
    uint64_t b0 = b & 0xffffffffull;
    uint64_t b1 = b >> 32;

    uint64_t i0 = a0 * b0;
    uint64_t i1 = a0 * b1;
    uint64_t i2 = a1 * b0;
    uint64_t i3 = a1 * b1;

    uint64_t p0, p1;

    i2 += (i0 >> 32);
    i2 += i1;
    if (i2 < i1) { /* overflow */
        i3 += 0x100000000ull;
    }

    p0 = (i0 & 0xffffffffull) | (i2 << 32);
    p1 = i3 + (i2 >> 32);

    *r0 += p0;
    *r1 += (p1 + (*r0 < p0));
    *r2 += ((*r1 < p1) || (*r1 == p1 && *r0 < p0));
#else
    uECC_dword_t p = uECC_MUL_WORD(a, b);
    uECC_dword_t r01 = ((uECC_dword_t)(*r1) << uECC_WORD_BITS) | *r0;
    r01 += p;
    *r2 += (r01 < p);
    *r1 = r01 >> uECC_WORD_BITS;
    *r0 = (uECC_word_t)r01;
#endif
}
#endif /* muladd needed */

#if !asm_mult
uECC_VLI_API void uECC_vli_mult(uECC_word_t *result,
                                const uECC_word_t *left,
                                const uECC_word_t *right,
                                wordcount_t num_words) {
    uECC_word_t r0 = 0;
    uECC_word_t r1 = 0;
    uECC_word_t r2 = 0;
    wordcount_t i, k;

    /* Compute each digit of result in sequence, maintaining the carries. */
    for (k = 0; k < num_words; ++k) {
        for (i = 0; i <= k; ++i) {
            muladd(left[i], right[k - i], &r0, &r1, &r2);
        }
        result[k] = r0;
        r0 = r1;
        r1 = r2;
        r2 = 0;
    }
    for (k = num_words; k < num_words * 2 - 1; ++k) {
        for (i = (k + 1) - num_words; i < num_words; ++i) {
            muladd(left[i], right[k - i], &r0, &r1, &r2);
        }
        result[k] = r0;
        r0 = r1;
        r1 = r2;
        r2 = 0;
    }
    result[num_words * 2 - 1] = r0;
}
#endif /* !asm_mult */

#if uECC_SQUARE_FUNC

#if !asm_square
static void mul2add(uECC_word_t a,
                    uECC_word_t b,
                    uECC_word_t *r0,
                    uECC_word_t *r1,
                    uECC_word_t *r2) {
#if uECC_WORD_SIZE == 8 && !SUPPORTS_INT128
    uint64_t a0 = a & 0xffffffffull;
    uint64_t a1 = a >> 32;
    uint64_t b0 = b & 0xffffffffull;
    uint64_t b1 = b >> 32;

    uint64_t i0 = a0 * b0;
    uint64_t i1 = a0 * b1;
    uint64_t i2 = a1 * b0;
    uint64_t i3 = a1 * b1;

    uint64_t p0, p1;

    i2 += (i0 >> 32);
    i2 += i1;
    if (i2 < i1)
    { /* overflow */
        i3 += 0x100000000ull;
    }

    p0 = (i0 & 0xffffffffull) | (i2 << 32);
    p1 = i3 + (i2 >> 32);

    *r2 += (p1 >> 63);
    p1 = (p1 << 1) | (p0 >> 63);
    p0 <<= 1;

    *r0 += p0;
    *r1 += (p1 + (*r0 < p0));
    *r2 += ((*r1 < p1) || (*r1 == p1 && *r0 < p0));
#else
    uECC_dword_t p = uECC_MUL_WORD(a, b);
    uECC_dword_t r01 = ((uECC_dword_t)(*r1) << uECC_WORD_BITS) | *r0;
    *r2 += (p >> (uECC_WORD_BITS * 2 - 1));
    p *= 2;
    r01 += p;
    *r2 += (r01 < p);
    *r1 = r01 >> uECC_WORD_BITS;
    *r0 = (uECC_word_t)r01;
#endif
}

uECC_VLI_API void uECC_vli_square(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  wordcount_t num_words) {
    uECC_word_t r0 = 0;
    uECC_word_t r1 = 0;
    uECC_word_t r2 = 0;

    wordcount_t i, k;

    for (k = 0; k < num_words * 2 - 1; ++k) {
        uECC_word_t min = (uECC_word_t)(k < num_words ? 0 : (k + 1) - num_words);
        for (i = (wordcount_t)min; i <= k && i <= k - i; ++i) {
            if (i < k-i) {
                mul2add(left[i], left[k - i], &r0, &r1, &r2);
            } else {
                muladd(left[i], left[k - i], &r0, &r1, &r2);
            }
        }
        result[k] = r0;
        r0 = r1;
        r1 = r2;
        r2 = 0;
    }

    result[num_words * 2 - 1] = r0;
}
#endif /* !asm_square */

#else /* uECC_SQUARE_FUNC */

#if uECC_ENABLE_VLI_API
uECC_VLI_API void uECC_vli_square(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  wordcount_t num_words) {
    uECC_vli_mult(result, left, left, num_words);
}
#endif /* uECC_ENABLE_VLI_API */

#endif /* uECC_SQUARE_FUNC */

/* Computes result = (left + right) % mod.
   Assumes that left < mod and right < mod, and that result does not overlap mod. */
#if !asm_modAdd
uECC_VLI_API void uECC_vli_modAdd(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  const uECC_word_t *right,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
#if uECC_CONSTANT_TIME && (uECC_OPTIMIZATION_LEVEL > 0)
    uECC_word_t tmp[uECC_MAX_WORDS];
    uECC_word_t carry = uECC_vli_add(result, left, right, num_words);
    uECC_word_t borrow = uECC_vli_sub(tmp, result, mod, num_words);
    uECC_word_t mask = (uECC_word_t)0 - (uECC_word_t)(carry | (borrow ^ 1));
    wordcount_t i;
#if defined(__GNUC__)
    __asm__ volatile ("" : "+r" (mask));
#endif
    for (i = 0; i < num_words; ++i) {
        result[i] ^= (result[i] ^ tmp[i]) & mask;
    }
#else
    uECC_word_t carry = uECC_vli_add(result, left, right, num_words);
    if (carry || uECC_vli_cmp_unsafe(mod, result, num_words) != 1) {
        /* result > mod (result = mod + remainder), so subtract mod to get remainder. */
        uECC_vli_sub(result, result, mod, num_words);
    }
#endif
}
#endif /* !asm_modAdd */

/* Computes result = (left - right) % mod.
   Assumes that left < mod and right < mod, and that result does not overlap mod. */
#if !asm_modSub
uECC_VLI_API void uECC_vli_modSub(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  const uECC_word_t *right,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
#if uECC_CONSTANT_TIME && (uECC_OPTIMIZATION_LEVEL > 0)
    uECC_word_t tmp[uECC_MAX_WORDS];
    uECC_word_t borrow = uECC_vli_sub(result, left, right, num_words);
    uECC_word_t mask = (uECC_word_t)0 - borrow;
    wordcount_t i;
    uECC_vli_add(tmp, result, mod, num_words);
#if defined(__GNUC__)
    __asm__ volatile ("" : "+r" (mask));
#endif
    for (i = 0; i < num_words; ++i) {
        result[i] ^= (result[i] ^ tmp[i]) & mask;
    }
#else
    uECC_word_t l_borrow = uECC_vli_sub(result, left, right, num_words);
    if (l_borrow) {
        /* In this case, result == -diff == (max int) - diff. Since -x % d == d - x,
           we can get the correct result from result + mod (with overflow). */
        uECC_vli_add(result, result, mod, num_words);
    }
#endif
}
#endif /* !asm_modSub */

/* The generic mod-n multiplication is only needed when Montgomery multiplication
   (below) is not used, or for the public VLI API. */
#if uECC_ENABLE_VLI_API || (uECC_OPTIMIZATION_LEVEL == 0) || uECC_ARM_COMPACT_L1
/* Computes result = product % mod, where product is 2N words long. */
/* Currently only designed to work for curve_p or curve_n. */
uECC_VLI_API void uECC_vli_mmod(uECC_word_t *result,
                                uECC_word_t *product,
                                const uECC_word_t *mod,
                                wordcount_t num_words) {
    uECC_word_t mod_multiple[2 * uECC_MAX_WORDS];
    uECC_word_t tmp[2 * uECC_MAX_WORDS];
    uECC_word_t *v[2] = {tmp, product};
    uECC_word_t index;

    /* Shift mod so its highest set bit is at the maximum position. */
    bitcount_t shift = (num_words * 2 * uECC_WORD_BITS) - uECC_vli_numBits(mod, num_words);
    wordcount_t word_shift = (wordcount_t)(shift / uECC_WORD_BITS);
    wordcount_t bit_shift = (wordcount_t)(shift % uECC_WORD_BITS);
    uECC_word_t carry = 0;
    uECC_vli_clear(mod_multiple, word_shift);
    if (bit_shift > 0) {
        for(index = 0; index < (uECC_word_t)num_words; ++index) {
            mod_multiple[word_shift + index] = (uECC_word_t)((mod[index] << bit_shift) | carry);
            carry = mod[index] >> (uECC_WORD_BITS - bit_shift);
        }
    } else {
        uECC_vli_set(mod_multiple + word_shift, mod, num_words);
    }

    for (index = 1; shift >= 0; --shift) {
        uECC_word_t borrow = 0;
        wordcount_t i;
        for (i = 0; i < num_words * 2; ++i) {
            uECC_word_t diff = v[index][i] - mod_multiple[i] - borrow;
            if (diff != v[index][i]) {
                borrow = (diff > v[index][i]);
            }
            v[1 - index][i] = diff;
        }
        index = !(index ^ borrow); /* Swap the index if there was no borrow */
        uECC_vli_rshift1(mod_multiple, num_words);
        mod_multiple[num_words - 1] |= mod_multiple[num_words] << (uECC_WORD_BITS - 1);
        uECC_vli_rshift1(mod_multiple + num_words, num_words);
    }
    uECC_vli_set(result, v[index], num_words);
}
#endif /* uECC_ENABLE_VLI_API || (uECC_OPTIMIZATION_LEVEL == 0) || uECC_ARM_COMPACT_L1 */

#if (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_ARM_COMPACT_L1
/* ---- Montgomery multiplication (used for the arithmetic mod n in ECDSA) ---- */

/* Returns the low word of a * b + c + *carry, and sets *carry to the high word. */
static uECC_word_t vli_mac(uECC_word_t a, uECC_word_t b, uECC_word_t c, uECC_word_t *carry) {
#if (uECC_WORD_SIZE == 8) && !SUPPORTS_INT128
    uECC_word_t r0 = c, r1 = 0, r2 = 0;
    muladd(a, b, &r0, &r1, &r2);
    r0 += *carry;
    *carry = r1 + (r0 < *carry);
    return r0;
#else
    uECC_dword_t p = uECC_MUL_WORD(a, b) + c + *carry;
    *carry = (uECC_word_t)(p >> uECC_WORD_BITS);
    return (uECC_word_t)p;
#endif
}

/* Returns -1 / mod[0] (mod 2^uECC_WORD_BITS), by Newton iteration (mod[0] is its own
   inverse mod 8, and each step doubles the number of correct bits). */
static uECC_word_t vli_montInv(const uECC_word_t *mod) {
    uECC_word_t inv = mod[0];
    uECC_word_t i;
    /* (0u + x) keeps the products unsigned when uECC_word_t would otherwise be
       promoted to (signed) int. */
    for (i = 0; i < 5; ++i) {
        inv = (uECC_word_t)((0u + inv) * (uECC_word_t)(2u - (0u + mod[0]) * inv));
    }
    return (uECC_word_t)(0u - inv);
}

/* t = (t + m * mod) / 2^uECC_WORD_BITS for t of num_words + 1 words, where
   m = t[0] * inv makes the division exact. */
static void vli_montStep(uECC_word_t *t,
                         const uECC_word_t *mod,
                         uECC_word_t inv,
                         wordcount_t num_words) {
    uECC_word_t m = uECC_MUL_WORD_LO(t[0], inv);
    uECC_word_t carry = 0;
    wordcount_t j;
    (void)vli_mac(m, mod[0], t[0], &carry);
    for (j = 1; j < num_words; ++j) {
        t[j - 1] = vli_mac(m, mod[j], t[j], &carry);
    }
    t[num_words - 1] = t[num_words] + carry;
    t[num_words] = uECC_WORD_LT(t[num_words - 1], carry);
}

/* result = t (num_words + 1 words, t < 2 * mod) reduced mod mod, in constant time. */
static void vli_montFinish(uECC_word_t *result,
                           const uECC_word_t *t,
                           const uECC_word_t *mod,
                           wordcount_t num_words) {
    uECC_word_t borrow = uECC_vli_sub(result, t, mod, num_words);
    uECC_word_t mask = (uECC_word_t)0 - (borrow & (t[num_words] ^ 1)); /* keep t if t < mod */
    wordcount_t i;
    for (i = 0; i < num_words; ++i) {
        result[i] = (t[i] & mask) | (result[i] & ~mask);
    }
}

/* Computes result = left * right / R % mod, with R = 2^(uECC_WORD_BITS * num_words),
   in constant time (word-serial Montgomery multiplication). mod must be odd, and
   left * right < mod * R (e.g. right < mod). result may alias left or right. */
static void vli_montMult(uECC_word_t *result,
                         const uECC_word_t *left,
                         const uECC_word_t *right,
                         const uECC_word_t *mod,
                         wordcount_t num_words) {
    uECC_word_t t[uECC_MAX_WORDS + 1];
    uECC_word_t inv = vli_montInv(mod);
    uECC_word_t carry, top;
    wordcount_t i, j;
    for (i = 0; i <= num_words; ++i) {
        t[i] = 0;
    }
    for (i = 0; i < num_words; ++i) {
        /* t += left[i] * right */
        carry = 0;
        for (j = 0; j < num_words; ++j) {
            t[j] = vli_mac(left[i], right[j], t[j], &carry);
        }
        t[num_words] += carry;
        top = uECC_WORD_LT(t[num_words], carry);
        /* t = (t + m * mod) / 2^w; the carry out of t[num_words] becomes the new
           top word. */
        vli_montStep(t, mod, inv, num_words);
        t[num_words] += top;
    }
    vli_montFinish(result, t, mod, num_words);
}

/* Computes result = left / R % mod (Montgomery reduction), in constant time. mod must
   be odd and left < R. result may alias left. */
static void vli_montReduce(uECC_word_t *result,
                           const uECC_word_t *left,
                           const uECC_word_t *mod,
                           wordcount_t num_words) {
    uECC_word_t t[uECC_MAX_WORDS + 1];
    uECC_word_t inv = vli_montInv(mod);
    wordcount_t i;
    uECC_vli_set(t, left, num_words);
    t[num_words] = 0;
    for (i = 0; i < num_words; ++i) {
        vli_montStep(t, mod, inv, num_words);
    }
    vli_montFinish(result, t, mod, num_words);
}
#endif /* (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_ARM_COMPACT_L1 */

#if uECC_ENABLE_VLI_API || (uECC_OPTIMIZATION_LEVEL == 0) || uECC_ARM_COMPACT_L1
/* Computes result = (left * right) % mod. */
uECC_VLI_API void uECC_vli_modMult(uECC_word_t *result,
                                   const uECC_word_t *left,
                                   const uECC_word_t *right,
                                   const uECC_word_t *mod,
                                   wordcount_t num_words) {
    uECC_word_t product[2 * uECC_MAX_WORDS];
    uECC_vli_mult(product, left, right, num_words);
    uECC_vli_mmod(result, product, mod, num_words);
}
#endif /* uECC_ENABLE_VLI_API || (uECC_OPTIMIZATION_LEVEL == 0) || uECC_ARM_COMPACT_L1 */

static void vli_field_mult(uECC_word_t *result,
                           const uECC_word_t *left,
                           const uECC_word_t *right,
                           uECC_Curve curve) {
#if asm_field_mult_secp256r1
    if (uECC_ONLY_SECP256R1 || curve->mmod_fast == vli_mmod_fast_secp256r1) {
        vli_field_mult_secp256r1(result, left, right);
        return;
    }
#endif
    {
        uECC_word_t product[2 * uECC_MAX_WORDS];
        uECC_vli_mult(product, left, right, curve->num_words);
#if (uECC_OPTIMIZATION_LEVEL > 0)
        curve->mmod_fast(result, product);
#else
        uECC_vli_mmod(result, product, curve->p, curve->num_words);
#endif
    }
}

#if uECC_SQUARE_FUNC

#if uECC_ENABLE_VLI_API
/* Computes result = left^2 % mod. */
uECC_VLI_API void uECC_vli_modSquare(uECC_word_t *result,
                                     const uECC_word_t *left,
                                     const uECC_word_t *mod,
                                     wordcount_t num_words) {
    uECC_word_t product[2 * uECC_MAX_WORDS];
    uECC_vli_square(product, left, num_words);
    uECC_vli_mmod(result, product, mod, num_words);
}
#endif /* uECC_ENABLE_VLI_API */

static void vli_field_square(uECC_word_t *result,
                             const uECC_word_t *left,
                             uECC_Curve curve) {
#if asm_field_square_secp256r1
    if (uECC_ONLY_SECP256R1 || curve->mmod_fast == vli_mmod_fast_secp256r1) {
        vli_field_square_secp256r1(result, left);
        return;
    }
#endif
    {
        uECC_word_t product[2 * uECC_MAX_WORDS];
        uECC_vli_square(product, left, curve->num_words);
#if (uECC_OPTIMIZATION_LEVEL > 0)
        curve->mmod_fast(result, product);
#else
        uECC_vli_mmod(result, product, curve->p, curve->num_words);
#endif
    }
}

#else /* uECC_SQUARE_FUNC */

#if uECC_ENABLE_VLI_API
uECC_VLI_API void uECC_vli_modSquare(uECC_word_t *result,
                                     const uECC_word_t *left,
                                     const uECC_word_t *mod,
                                     wordcount_t num_words) {
    uECC_vli_modMult(result, left, left, mod, num_words);
}
#endif /* uECC_ENABLE_VLI_API */

static void vli_field_square(uECC_word_t *result,
                             const uECC_word_t *left,
                             uECC_Curve curve) {
    vli_field_mult(result, left, left, curve);
}

#endif /* uECC_SQUARE_FUNC */

#if uECC_SAFEGCD
/* Byte k of a VLI (used by both safegcd implementations below). */
#define VLI_BYTE(vli, k) \
    ((uint8_t)((vli)[(k) / uECC_WORD_SIZE] >> (8 * ((k) % uECC_WORD_SIZE))))
#endif

#if (uECC_SAFEGCD == 1)

/* Constant-time modular inversion using the "safegcd" algorithm of Bernstein and
   Yang ("Fast constant-time gcd computation and modular inversion", 2019), in the
   form used by libsecp256k1 (signed 30-bit limbs, batches of 30 "half-delta"
   divsteps; see libsecp256k1's doc/safegcd_implementation.md). Works for any odd
   modulus of up to 256 bits. */

#define S30_LIMBS_MAX 9                        /* 9 * 30 = 270 >= 256 + 2 bits */
#define S30_MASK ((int32_t)0x3FFFFFFF)
#define S30_BATCHES 20                         /* 20 * 30 = 600 >= 590 divsteps,
                                                  enough for any input < 2^256 */

/* Transition matrix [u v; q r] for a batch of divsteps (scaled by 2^30). */
typedef struct {
    int32_t u, v, q, r;
} s30_trans;

/* Converts a (num_words words) to len unsigned 30-bit limbs in r. Works a byte
   at a time so it is independent of uECC_WORD_SIZE. */
static void vli_to_s30(int32_t *r,
                       const uECC_word_t *a,
                       wordcount_t num_words,
                       wordcount_t len) {
    uint64_t acc = 0;
    int nbits = 0;
    int k = 0;
    const int nbytes = num_words * uECC_WORD_SIZE;
    wordcount_t i;
    for (i = 0; i < len; ++i) {
        while (nbits < 30 && k < nbytes) {
            acc |= (uint64_t)VLI_BYTE(a, k) << nbits;
            nbits += 8;
            ++k;
        }
        r[i] = (int32_t)acc & S30_MASK;
        acc >>= 30;
        nbits = (nbits > 30) ? nbits - 30 : 0;
    }
}

/* Converts len 30-bit limbs in r back to a num_words-word VLI. r must be
   normalized (all limbs in [0, 2^30)). */
static void s30_to_vli(uECC_word_t *result,
                       const int32_t *r,
                       wordcount_t num_words,
                       wordcount_t len) {
    uint64_t acc = 0;
    int nbits = 0;
    wordcount_t i = 0;
    int k;
    const int nbytes = num_words * uECC_WORD_SIZE;
    uECC_vli_clear(result, num_words);
    for (k = 0; k < nbytes; ++k) {
        while (nbits < 8 && i < len) {
            acc |= (uint64_t)(uint32_t)r[i++] << nbits;
            nbits += 30;
        }
        result[k / uECC_WORD_SIZE] |= (uECC_word_t)(uint8_t)acc << (8 * (k % uECC_WORD_SIZE));
        acc >>= 8;
        nbits -= 8;
    }
}

/* Performs 30 half-delta divsteps on the low bits of f and g (f odd), returning
   the updated zeta (= -(delta + 1/2)) and the transition matrix, scaled by 2^30. */
__attribute__((noinline)) static int32_t s30_divsteps(int32_t zeta, uint32_t f, uint32_t g, s30_trans *t) {
    uint32_t u = 1, v = 0, q = 0, r = 1;
    uint32_t c1, c2, x, y, z;
    int i;
    for (i = 0; i < 30; ++i) {
        c1 = (uint32_t)(zeta >> 31);           /* -1 if zeta < 0 (delta > 0) */
        c2 = -(g & 1);                         /* -1 if g is odd */
        /* Conditionally negate f, u, v (if delta > 0) and add them to g, q, r
           (if g is odd). */
        x = (f ^ c1) - c1;
        y = (u ^ c1) - c1;
        z = (v ^ c1) - c1;
        g += x & c2;
        q += y & c2;
        r += z & c2;
        /* If both: swap (f, u, v) with (g, q, r) and negate delta. */
        c1 &= c2;
        zeta = (zeta ^ (int32_t)c1) - 1;
        f += g & c1;
        u += q & c1;
        v += r & c1;
        g >>= 1;
        u <<= 1;
        v <<= 1;
    }
    t->u = (int32_t)u;
    t->v = (int32_t)v;
    t->q = (int32_t)q;
    t->r = (int32_t)r;
    return zeta;
}

#if !asm_s30_update
/* (d, e) = t * (d, e) / 2^30 mod modulus, keeping d and e in (-2 * modulus, modulus). */
__attribute__((noinline)) static void s30_update_de(int32_t *d,
                          int32_t *e,
                          const s30_trans *t,
                          const int32_t *mod,
                          uint32_t mod_inv30,
                          wordcount_t len) {
    const int32_t u = t->u, v = t->v, q = t->q, r = t->r;
    int32_t di, ei, md, me, sd, se;
    int64_t cd, ce;
    wordcount_t i;
    /* Add (u & sd) + (v & se) multiples of the modulus to d (and likewise for e)
       so that the result stays in range when d or e is negative. */
    sd = d[len - 1] >> 31;
    se = e[len - 1] >> 31;
    md = (u & sd) + (v & se);
    me = (q & sd) + (r & se);
    di = d[0];
    ei = e[0];
    cd = (int64_t)u * di + (int64_t)v * ei;
    ce = (int64_t)q * di + (int64_t)r * ei;
    /* Adjust md and me so that the bottom 30 bits of the results are zero. */
    md -= (int32_t)((mod_inv30 * (uint32_t)cd + (uint32_t)md) & S30_MASK);
    me -= (int32_t)((mod_inv30 * (uint32_t)ce + (uint32_t)me) & S30_MASK);
    cd += (int64_t)mod[0] * md;
    ce += (int64_t)mod[0] * me;
    cd >>= 30;
    ce >>= 30;
    for (i = 1; i < len; ++i) {
        di = d[i];
        ei = e[i];
        cd += (int64_t)u * di + (int64_t)v * ei + (int64_t)mod[i] * md;
        ce += (int64_t)q * di + (int64_t)r * ei + (int64_t)mod[i] * me;
        d[i - 1] = (int32_t)cd & S30_MASK;
        e[i - 1] = (int32_t)ce & S30_MASK;
        cd >>= 30;
        ce >>= 30;
    }
    d[len - 1] = (int32_t)cd;
    e[len - 1] = (int32_t)ce;
}

/* (f, g) = t * (f, g) / 2^30 (exact). */
__attribute__((noinline)) static void s30_update_fg(int32_t *f, int32_t *g, const s30_trans *t, wordcount_t len) {
    const int32_t u = t->u, v = t->v, q = t->q, r = t->r;
    int32_t fi, gi;
    int64_t cf, cg;
    wordcount_t i;
    fi = f[0];
    gi = g[0];
    cf = (int64_t)u * fi + (int64_t)v * gi;
    cg = (int64_t)q * fi + (int64_t)r * gi;
    cf >>= 30;
    cg >>= 30;
    for (i = 1; i < len; ++i) {
        fi = f[i];
        gi = g[i];
        cf += (int64_t)u * fi + (int64_t)v * gi;
        cg += (int64_t)q * fi + (int64_t)r * gi;
        f[i - 1] = (int32_t)cf & S30_MASK;
        g[i - 1] = (int32_t)cg & S30_MASK;
        cf >>= 30;
        cg >>= 30;
    }
    f[len - 1] = (int32_t)cf;
    g[len - 1] = (int32_t)cg;
}
#endif /* !asm_s30_update */

/* Brings r from (-2 * modulus, modulus) to [0, modulus), negating it first if
   sign < 0. */
static void s30_normalize(int32_t *r, int32_t sign, const int32_t *mod, wordcount_t len) {
    int32_t cond;
    wordcount_t i;
    int pass;
    cond = r[len - 1] >> 31;
    for (i = 0; i < len; ++i) {
        r[i] += mod[i] & cond;
    }
    cond = sign >> 31;
    for (i = 0; i < len; ++i) {
        r[i] = (r[i] ^ cond) - cond;
    }
    for (pass = 0; pass < 2; ++pass) {
        /* Propagate carries so that all limbs but the top are in [0, 2^30). */
        for (i = 0; i < len - 1; ++i) {
            r[i + 1] += r[i] >> 30;
            r[i] &= S30_MASK;
        }
        if (pass == 0) {
            cond = r[len - 1] >> 31;
            for (i = 0; i < len; ++i) {
                r[i] += mod[i] & cond;
            }
        }
    }
}

/* Computes result = (1 / input) % mod, in constant time. mod must be odd and input
   must be < mod. Returns 0 if input is 0. */
uECC_VLI_API void uECC_vli_modInv(uECC_word_t *result,
                                  const uECC_word_t *input,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
    /* de = { d, e, modulus } and fg = { f, g }, each S30_LIMBS_MAX limbs (the
       assembly updates rely on this layout). */
    int32_t de[3 * S30_LIMBS_MAX], fg[2 * S30_LIMBS_MAX];
    int32_t *d = de, *e = de + S30_LIMBS_MAX, *m = de + 2 * S30_LIMBS_MAX;
    int32_t *f = fg, *g = fg + S30_LIMBS_MAX;
    s30_trans t;
    int32_t zeta = -1;                         /* delta = 1/2 */
    uint32_t inv;
    /* Enough 30-bit limbs for the modulus plus 2 bits of sign / range headroom. */
    const wordcount_t len = (wordcount_t)((num_words * uECC_WORD_BITS + 2 + 29) / 30);
    wordcount_t i;

    vli_to_s30(m, mod, num_words, len);
    /* inv = 1 / mod (mod 2^32), by Newton iteration (valid to 3 bits initially). */
    inv = (uint32_t)m[0] | ((uint32_t)m[1] << 30);
    {
        uint32_t m0 = inv;
        inv *= 2 - m0 * inv;
        inv *= 2 - m0 * inv;
        inv *= 2 - m0 * inv;
        inv *= 2 - m0 * inv;
    }
    for (i = 0; i < len; ++i) {
        d[i] = 0;
        e[i] = 0;
        f[i] = m[i];
    }
    e[0] = 1;
    vli_to_s30(g, input, num_words, len);

    for (i = 0; i < S30_BATCHES; ++i) {
        zeta = s30_divsteps(zeta, (uint32_t)f[0], (uint32_t)g[0], &t);
#if asm_s30_update
        s30_update_de_asm(de, &t.u, inv, (uint32_t)len);
        s30_update_fg_asm(fg, &t.u, (uint32_t)len);
#else
        s30_update_de(d, e, &t, m, inv, len);
        s30_update_fg(f, g, &t, len);
#endif
    }
    /* Now g == 0 and f == +/-1 (or +/-input, if input == 0, in which case d == 0). */
    s30_normalize(d, f[len - 1], m, len);
    s30_to_vli(result, d, num_words, len);
}

#elif (uECC_SAFEGCD == 2)

/* Constant-time modular inversion using safegcd (see above), with signed 14-bit
   limbs and batches of 14 divsteps, so that every product is 16x16->32 bits. For
   platforms without a fast 32x32->64-bit multiply (8-bit AVR, Cortex-M0). */

#define S14_LIMBS_MAX 19                       /* see uECC_vli_modInv */
#define S14_MASK 0x3FFF
#define S14_BATCHES 43                         /* 43 * 14 = 602 >= 590 divsteps,
                                                  enough for any input < 2^256 */
#define S14_SHRINK_FG ((uECC_OPTIMIZATION_LEVEL >= 3) && \
    ((uECC_PLATFORM == uECC_msp430) || (uECC_PLATFORM == uECC_pic24) || \
     (uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18)))

/* acc += a * b, for int32_t acc and int16_t a, b. */
#ifndef S14_MAC
    #define S14_MAC(acc, a, b) ((acc) += (int32_t)(a) * (b))
#endif
/* acc >>= 14 (arithmetic). */
#ifndef S14_MUL_LO
    #define S14_MUL_LO(a, b) ((0u + (a)) * (b))    /* low 16 bits are used */
#endif
#ifndef S14_SHR
    #define S14_SHR(acc) ((acc) >>= 14)
#endif

/* Limbs and matrix entries fit in 16 bits; use native-width integers where that is
   cheaper (on 32-bit platforms 16-bit types need extra sign / zero extensions). */
#if (uECC_WORD_SIZE <= 2)
typedef int16_t s14_t;
typedef uint16_t s14_ut;
#else
typedef int32_t s14_t;
typedef uint32_t s14_ut;
#endif
#define S14_SIGN_SHIFT (sizeof(s14_t) * 8 - 1)

typedef struct {
    s14_t u, v, q, r;
} s14_trans;

/* Converts a (num_words words) to len unsigned 14-bit limbs in r. */
static void vli_to_s14(s14_t *r,
                       const uECC_word_t *a,
                       wordcount_t num_words,
                       wordcount_t len) {
    uint32_t acc = 0;
    int nbits = 0;
    int k = 0;
    const int nbytes = num_words * uECC_WORD_SIZE;
    wordcount_t i;
    for (i = 0; i < len; ++i) {
        while (nbits < 14 && k < nbytes) {
            acc |= (uint32_t)VLI_BYTE(a, k) << nbits;
            nbits += 8;
            ++k;
        }
        r[i] = (s14_t)(acc & S14_MASK);
        acc >>= 14;
        nbits = (nbits > 14) ? nbits - 14 : 0;
    }
}

/* Converts len 14-bit limbs in r back to a num_words-word VLI. r must be
   normalized (all limbs in [0, 2^14)). */
static void s14_to_vli(uECC_word_t *result,
                       const s14_t *r,
                       wordcount_t num_words,
                       wordcount_t len) {
    uint32_t acc = 0;
    int nbits = 0;
    wordcount_t i = 0;
    int k;
    const int nbytes = num_words * uECC_WORD_SIZE;
    uECC_vli_clear(result, num_words);
    for (k = 0; k < nbytes; ++k) {
        while (nbits < 8 && i < len) {
            acc |= (uint32_t)(uint16_t)r[i++] << nbits;
            nbits += 14;
        }
        result[k / uECC_WORD_SIZE] |= (uECC_word_t)(uint8_t)acc << (8 * (k % uECC_WORD_SIZE));
        acc >>= 8;
        nbits -= 8;
    }
}

/* 14 half-delta divsteps on the low bits of f and g (f odd); see s30_divsteps. */
static s14_t s14_divsteps(s14_t zeta, s14_ut f, s14_ut g, s14_trans *t) {
    s14_ut u = 1, v = 0, q = 0, r = 1;
    s14_ut c1, c2, x, y, z;
    uint8_t i;
    for (i = 0; i < 14; ++i) {
        c1 = (s14_ut)(zeta >> S14_SIGN_SHIFT);
        c2 = (s14_ut)-(g & 1);
        x = (f ^ c1) - c1;
        y = (u ^ c1) - c1;
        z = (v ^ c1) - c1;
        g += x & c2;
        q += y & c2;
        r += z & c2;
        c1 &= c2;
        zeta = (s14_t)((zeta ^ (s14_t)c1) - 1);
        f += g & c1;
        u += q & c1;
        v += r & c1;
        g >>= 1;
        u <<= 1;
        v <<= 1;
    }
    /* Sign-extend from 16 bits (exact: |entries| <= 2^14). */
    t->u = (int16_t)u;
    t->v = (int16_t)v;
    t->q = (int16_t)q;
    t->r = (int16_t)r;
    return zeta;
}

#if !asm_s14_update
/* (d, e) = t * (d, e) / 2^14 mod modulus; see s30_update_de. */
static void s14_update_de(s14_t *d,
                          s14_t *e,
                          const s14_trans *t,
                          const s14_t *mod,
                          uint16_t mod_inv14,
                          wordcount_t len) {
    const s14_t u = t->u, v = t->v, q = t->q, r = t->r;
    s14_t di, ei, md, me, sd, se;
    int32_t cd = 0, ce = 0;
    wordcount_t i;
    sd = d[len - 1] >> S14_SIGN_SHIFT;
    se = e[len - 1] >> S14_SIGN_SHIFT;
    md = (u & sd) + (v & se);
    me = (q & sd) + (r & se);
    di = d[0];
    ei = e[0];
    S14_MAC(cd, u, di);
    S14_MAC(cd, v, ei);
    S14_MAC(ce, q, di);
    S14_MAC(ce, r, ei);
    md -= (s14_t)((uint16_t)(S14_MUL_LO(mod_inv14, (uint16_t)cd) + (uint16_t)md) & S14_MASK);
    me -= (s14_t)((uint16_t)(S14_MUL_LO(mod_inv14, (uint16_t)ce) + (uint16_t)me) & S14_MASK);
    S14_MAC(cd, mod[0], md);
    S14_MAC(ce, mod[0], me);
    S14_SHR(cd);
    S14_SHR(ce);
    for (i = 1; i < len; ++i) {
        di = d[i];
        ei = e[i];
        S14_MAC(cd, u, di);
        S14_MAC(cd, v, ei);
        S14_MAC(cd, mod[i], md);
        S14_MAC(ce, q, di);
        S14_MAC(ce, r, ei);
        S14_MAC(ce, mod[i], me);
        d[i - 1] = (s14_t)cd & S14_MASK;
        e[i - 1] = (s14_t)ce & S14_MASK;
        S14_SHR(cd);
        S14_SHR(ce);
    }
    d[len - 1] = (s14_t)cd;
    e[len - 1] = (s14_t)ce;
}

/* (f, g) = t * (f, g) / 2^14 (exact). */
static void s14_update_fg(s14_t *f, s14_t *g, const s14_trans *t, wordcount_t len) {
    const s14_t u = t->u, v = t->v, q = t->q, r = t->r;
    s14_t fi, gi;
    int32_t cf = 0, cg = 0;
    wordcount_t i;
    fi = f[0];
    gi = g[0];
    S14_MAC(cf, u, fi);
    S14_MAC(cf, v, gi);
    S14_MAC(cg, q, fi);
    S14_MAC(cg, r, gi);
    S14_SHR(cf);
    S14_SHR(cg);
    for (i = 1; i < len; ++i) {
        fi = f[i];
        gi = g[i];
        S14_MAC(cf, u, fi);
        S14_MAC(cf, v, gi);
        S14_MAC(cg, q, fi);
        S14_MAC(cg, r, gi);
        f[i - 1] = (s14_t)cf & S14_MASK;
        g[i - 1] = (s14_t)cg & S14_MASK;
        S14_SHR(cf);
        S14_SHR(cg);
    }
    f[len - 1] = (s14_t)cf;
    g[len - 1] = (s14_t)cg;
}
#endif /* !asm_s14_update */

/* Brings r from (-2 * modulus, modulus) to [0, modulus), negating it first if
   sign < 0. */
static void s14_normalize(s14_t *r, s14_t sign, const s14_t *mod, wordcount_t len) {
    s14_t cond;
    wordcount_t i;
    uint8_t pass;
    cond = r[len - 1] >> S14_SIGN_SHIFT;
    for (i = 0; i < len; ++i) {
        r[i] += mod[i] & cond;
    }
    cond = sign >> S14_SIGN_SHIFT;
    for (i = 0; i < len; ++i) {
        r[i] = (r[i] ^ cond) - cond;
    }
    for (pass = 0; pass < 2; ++pass) {
        for (i = 0; i < len - 1; ++i) {
            r[i + 1] += r[i] >> 14;
            r[i] &= S14_MASK;
        }
        if (pass == 0) {
            cond = r[len - 1] >> S14_SIGN_SHIFT;
            for (i = 0; i < len; ++i) {
                r[i] += mod[i] & cond;
            }
        }
    }
}

/* Computes result = (1 / input) % mod, in constant time. mod must be odd and input
   must be < mod. Returns 0 if input is 0. */
uECC_VLI_API void uECC_vli_modInv(uECC_word_t *result,
                                  const uECC_word_t *input,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
    /* de = { d, e, modulus } and fg = { f, g }, each S14_LIMBS_MAX limbs (the
       assembly updates rely on this layout). */
    s14_t de[3 * S14_LIMBS_MAX], fg[2 * S14_LIMBS_MAX];
    s14_t *d = de, *e = de + S14_LIMBS_MAX, *m = de + 2 * S14_LIMBS_MAX;
    s14_t *f = fg, *g = fg + S14_LIMBS_MAX;
    s14_trans t;
    s14_t zeta = -1;                         /* delta = 1/2 */
    uint16_t inv, m0;
    /* Enough limbs that values in (-2^(bits + 1), 2^(bits + 1)) keep the signed
       top limb within 15 bits. */
    const unsigned bits = (unsigned)num_words * uECC_WORD_BITS;
    const wordcount_t len = (wordcount_t)(bits / 14u + 1u);
#if S14_SHRINK_FG
    /* Worst-case half-delta divstep count for B-bit inputs is floor((45907*B + 26313)/19929)
       (590 for B = 256, 369 for B = 160); (37*B + 21) >> 4 is a tight upper bound for all
       B <= 256 (593 for B = 256). With rem divsteps remaining, |f|,|g| < 2^(14*L) whenever
       rem <= 18*L - 2 (>3 bits margin for all B in [8, 256]), so len_fg shrinks
       deterministically in constant time. */
    int len_fg = len;
    int rem = (int)((37u * bits + 21u) >> 4);
    int thresh = (len - 1) * 18 - 2;
#endif
    wordcount_t i;

    vli_to_s14(m, mod, num_words, len);
    /* inv = 1 / mod (mod 2^16), by Newton iteration (valid to 3 bits initially). */
    m0 = (uint16_t)(VLI_BYTE(mod, 0) | ((uint16_t)VLI_BYTE(mod, 1) << 8));
    inv = m0;
    /* (0u + x): unsigned products, even where uint16_t promotes to int. */
    inv = (uint16_t)((0u + inv) * (uint16_t)(2u - (0u + m0) * inv));
    inv = (uint16_t)((0u + inv) * (uint16_t)(2u - (0u + m0) * inv));
    inv = (uint16_t)((0u + inv) * (uint16_t)(2u - (0u + m0) * inv));
    for (i = 0; i < len; ++i) {
        d[i] = 0;
        e[i] = 0;
        f[i] = m[i];
    }
    e[0] = 1;
    vli_to_s14(g, input, num_words, len);

#if S14_SHRINK_FG
    for (;;) {
        zeta = s14_divsteps(zeta, (s14_ut)f[0], (s14_ut)g[0], &t);
#if asm_s14_update
        s14_update_de_asm(de, &t.u, inv, (uint16_t)len);
        s14_update_fg_asm(fg, &t.u, (uint16_t)len_fg);
#else
        s14_update_de(d, e, &t, m, inv, len);
        s14_update_fg(f, g, &t, (wordcount_t)len_fg);
#endif
        rem -= 14;
        if (rem <= 0) {
            break;
        }
        if (rem <= thresh) {
            --len_fg;
            f[len_fg - 1] |= (s14_t)((s14_ut)(f[len_fg] >> S14_SIGN_SHIFT) << 14);
            g[len_fg - 1] |= (s14_t)((s14_ut)(g[len_fg] >> S14_SIGN_SHIFT) << 14);
            thresh -= 18;
        }
    }
    s14_normalize(d, f[len_fg - 1], m, len);
#else
    for (i = 0; i < S14_BATCHES; ++i) {
        zeta = s14_divsteps(zeta, (s14_ut)f[0], (s14_ut)g[0], &t);
#if asm_s14_update
        s14_update_de_asm(de, &t.u, inv, (uint16_t)len);
        s14_update_fg_asm(fg, &t.u, (uint16_t)len);
#else
        s14_update_de(d, e, &t, m, inv, len);
        s14_update_fg(f, g, &t, len);
#endif
    }
    s14_normalize(d, f[len - 1], m, len);
#endif
    s14_to_vli(result, d, num_words, len);
}

#else /* !uECC_SAFEGCD */

#define EVEN(vli) (!(vli[0] & 1))
static void vli_modInv_update(uECC_word_t *uv,
                              const uECC_word_t *mod,
                              wordcount_t num_words) {
    uECC_word_t carry = 0;
    if (!EVEN(uv)) {
        carry = uECC_vli_add(uv, uv, mod, num_words);
    }
    uECC_vli_rshift1(uv, num_words);
    if (carry) {
        uv[num_words - 1] |= HIGH_BIT_SET;
    }
}

/* Computes result = (1 / input) % mod. All VLIs are the same size.
   See "From Euclid's GCD to Montgomery Multiplication to the Great Divide" */
uECC_VLI_API void uECC_vli_modInv(uECC_word_t *result,
                                  const uECC_word_t *input,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
    uECC_word_t a[uECC_MAX_WORDS], b[uECC_MAX_WORDS], u[uECC_MAX_WORDS], v[uECC_MAX_WORDS];
    cmpresult_t cmpResult;

    if (uECC_vli_isZero(input, num_words)) {
        uECC_vli_clear(result, num_words);
        return;
    }

    uECC_vli_set(a, input, num_words);
    uECC_vli_set(b, mod, num_words);
    uECC_vli_clear(u, num_words);
    u[0] = 1;
    uECC_vli_clear(v, num_words);
    while ((cmpResult = uECC_vli_cmp_unsafe(a, b, num_words)) != 0) {
        if (EVEN(a)) {
            uECC_vli_rshift1(a, num_words);
            vli_modInv_update(u, mod, num_words);
        } else if (EVEN(b)) {
            uECC_vli_rshift1(b, num_words);
            vli_modInv_update(v, mod, num_words);
        } else if (cmpResult > 0) {
            uECC_vli_sub(a, a, b, num_words);
            uECC_vli_rshift1(a, num_words);
            if (uECC_vli_cmp_unsafe(u, v, num_words) < 0) {
                uECC_vli_add(u, u, mod, num_words);
            }
            uECC_vli_sub(u, u, v, num_words);
            vli_modInv_update(u, mod, num_words);
        } else {
            uECC_vli_sub(b, b, a, num_words);
            uECC_vli_rshift1(b, num_words);
            if (uECC_vli_cmp_unsafe(v, u, num_words) < 0) {
                uECC_vli_add(v, v, mod, num_words);
            }
            uECC_vli_sub(v, v, u, num_words);
            vli_modInv_update(v, mod, num_words);
        }
    }
    uECC_vli_set(result, u, num_words);
}
#endif /* uECC_SAFEGCD */

/* ------ Point operations ------ */

#include "curve-specific.inc"

/* Returns 1 if 'point' is the point at infinity, 0 otherwise. */
#define EccPoint_isZero(point, curve) uECC_vli_isZero((point), (curve)->num_words * 2)

/* Point multiplication algorithm using Montgomery's ladder with co-Z coordinates.
From http://eprint.iacr.org/2011/338.pdf
*/

/* Modify (x1, y1) => (x1 * z^2, y1 * z^3) */
static void apply_z(uECC_word_t * X1,
                    uECC_word_t * Y1,
                    const uECC_word_t * const Z,
                    uECC_Curve curve) {
    uECC_word_t t1[uECC_MAX_WORDS];

    vli_field_square(t1, Z, curve);    /* z^2 */
    vli_field_mult(X1, X1, t1, curve); /* x1 * z^2 */
    vli_field_mult(t1, t1, Z, curve);  /* z^3 */
    vli_field_mult(Y1, Y1, t1, curve); /* y1 * z^3 */
}

#if !uECC_MULT_WINDOW
/* P = (x1, y1) => 2P, (x2, y2) => P' */
static void XYcZ_initial_double(uECC_word_t * X1,
                                uECC_word_t * Y1,
                                uECC_word_t * X2,
                                uECC_word_t * Y2,
                                const uECC_word_t * const initial_Z,
                                uECC_Curve curve) {
    uECC_word_t z[uECC_MAX_WORDS];
    wordcount_t num_words = curve->num_words;
    if (initial_Z) {
        uECC_vli_set(z, initial_Z, num_words);
    } else {
        vli_field_set_one(z, curve);
    }

    uECC_vli_set(X2, X1, num_words);
    uECC_vli_set(Y2, Y1, num_words);

    apply_z(X1, Y1, z, curve);
    curve->double_jacobian(X1, Y1, z, curve);
    apply_z(X2, Y2, z, curve);
}
#endif /* !uECC_MULT_WINDOW */

/* Input P = (x1, y1, Z), Q = (x2, y2, Z)
   Output P' = (x1', y1', Z3), P + Q = (x3, y3, Z3)
   or P => P', Q => P + Q
   sub = x1' - x3 (used for subsequent call to XYcZ_addC()).
*/
static void XYcZ_add(uECC_word_t * X1,
                     uECC_word_t * Y1,
                     uECC_word_t * X2,
                     uECC_word_t * Y2,
                     uECC_word_t * sub,
                     uECC_Curve curve) {
    /* t1 = X1, t2 = Y1, t3 = X2, t4 = Y2 */
    uECC_word_t t5[uECC_MAX_WORDS];
    wordcount_t num_words = curve->num_words;

    uECC_vli_modSub(t5, X2, X1, curve->p, num_words);  /* t5 = x2 - x1 */
    vli_field_square(t5, t5, curve);            /* t5 = (x2 - x1)^2 = A */
    vli_field_mult(X1, X1, t5, curve);          /* x1' = x1*A = B */
    vli_field_mult(X2, X2, t5, curve);          /* t3 = x2*A = C */
    uECC_vli_modSub(Y2, Y2, Y1, curve->p, num_words);  /* t4 = y2 - y1 */
    vli_field_square(t5, Y2, curve);            /* t5 = (y2 - y1)^2 = D */

    uECC_vli_modSub(t5, t5, X1, curve->p, num_words);  /* t5 = D - B */
    uECC_vli_modSub(t5, t5, X2, curve->p, num_words);  /* t5 = D - B - C = x3 */
    uECC_vli_modSub(X2, X2, X1, curve->p, num_words);  /* t3 = C - B */
    vli_field_mult(Y1, Y1, X2, curve);          /* y1' = y1*(C - B) */
    uECC_vli_modSub(sub, X1, t5, curve->p, num_words); /* s = B - x3 */
    vli_field_mult(Y2, Y2, sub, curve);         /* t4 = (y2 - y1)*(B - x3) */
    uECC_vli_modSub(Y2, Y2, Y1, curve->p, num_words);  /* t4 = y3 */

    uECC_vli_set(X2, t5, num_words);                   /* move x3 to output */
}

#if !uECC_MULT_WINDOW || ((uECC_VERIFY_METHOD == 1) && uECC_NEED_NON_GLV_VERIFY) || \
    (uECC_USE_SECP256K1_GLV && (uECC_VERIFY_METHOD != 2))
/* Input P = (x1, y1, Z), Q = (x2, y2, Z), sub = x1 - x2
   Output P - Q = (x3', y3', Z3), P + Q = (x3, y3, Z3)
   or P => P - Q, Q => P + Q
*/
static void XYcZ_addC(uECC_word_t * X1,
                      uECC_word_t * Y1,
                      uECC_word_t * X2,
                      uECC_word_t * Y2,
                      uECC_word_t * sub,
                      uECC_Curve curve) {
    /* t1 = X1, t2 = Y1, t3 = X2, t4 = Y2 */
    uECC_word_t t5[uECC_MAX_WORDS];
    uECC_word_t t6[uECC_MAX_WORDS];
    uECC_word_t t7[uECC_MAX_WORDS];
    wordcount_t num_words = curve->num_words;

    vli_field_square(t5, sub, curve);          /* t5 = (x2 - x1)^2 = A */
    vli_field_mult(X1, X1, t5, curve);         /* t1 = x1*A = B */
    vli_field_mult(X2, X2, t5, curve);         /* t3 = x2*A = C */
    uECC_vli_modAdd(t5, Y2, Y1, curve->p, num_words); /* t5 = y2 + y1 */
    uECC_vli_modSub(Y2, Y2, Y1, curve->p, num_words); /* t4 = y2 - y1 */

    uECC_vli_modSub(t6, X2, X1, curve->p, num_words); /* t6 = C - B */
    vli_field_mult(Y1, Y1, t6, curve);         /* t2 = y1 * (C - B) = E */
    uECC_vli_modAdd(t6, X1, X2, curve->p, num_words); /* t6 = B + C */
    vli_field_square(X2, Y2, curve);           /* t3 = (y2 - y1)^2 = D */
    uECC_vli_modSub(X2, X2, t6, curve->p, num_words); /* t3 = D - (B + C) = x3 */

    uECC_vli_modSub(t7, X1, X2, curve->p, num_words); /* t7 = B - x3 */
    vli_field_mult(Y2, Y2, t7, curve);         /* t4 = (y2 - y1)*(B - x3) */
    uECC_vli_modSub(Y2, Y2, Y1, curve->p, num_words); /* t4 = (y2 - y1)*(B - x3) - E = y3 */

    vli_field_square(t7, t5, curve);           /* t7 = (y2 + y1)^2 = F */
    uECC_vli_modSub(t7, t7, t6, curve->p, num_words); /* t7 = F - (B + C) = x3' */
    uECC_vli_modSub(t6, t7, X1, curve->p, num_words); /* t6 = x3' - B */
    vli_field_mult(t6, t6, t5, curve);         /* t6 = (y2+y1)*(x3' - B) */
    uECC_vli_modSub(Y1, t6, Y1, curve->p, num_words); /* t2 = (y2+y1)*(x3' - B) - E = y3' */

    uECC_vli_set(X1, t7, num_words);                  /* move x3' to output */
}
#endif /* XYcZ_addC */

/* Constant-time selection for the scalar multiplication. The compiler must not turn a
   secret-dependent choice into a branch or an indexed load, so bits are extracted with
   shifts and masks (no '!', comparisons or array indexing), and the mask passes through an
   empty asm statement so the optimizer cannot see that it is 0 or all ones. */

/* Returns bit 'bit' of vli (0 or 1). */
static uECC_word_t vli_bit(const uECC_word_t *vli, bitcount_t bit) {
    return (vli[bit >> uECC_WORD_BITS_SHIFT] >> (bit & uECC_WORD_BITS_MASK)) & 1;
}

#if !uECC_MULT_WINDOW
/* Sets *out0 = (condition ? val0 : val1) and *out1 to the other one. condition must be 0
   or 1. */
static void select_ptr(uECC_word_t condition,
                       uECC_word_t *val0,
                       uECC_word_t *val1,
                       uECC_word_t **out0,
                       uECC_word_t **out1) {
    uintptr_t mask = (uintptr_t)-(intptr_t)condition;
    uintptr_t a = (uintptr_t)val0;
    uintptr_t b = (uintptr_t)val1;
    uintptr_t x;
#if defined(__GNUC__)
    __asm__ volatile ("" : "+g" (mask));
#endif
    /* Written with temporaries because XC8 cannot compile the and/or form on pointer casts. */
    x = (a ^ b) & mask;
    *out0 = (uECC_word_t *)(b ^ x);
    *out1 = (uECC_word_t *)(a ^ x);
}

/* result may overlap point. */
static void EccPoint_mult(uECC_word_t * result,
                          const uECC_word_t * point,
                          const uECC_word_t * scalar,
                          const uECC_word_t * initial_Z,
                          bitcount_t num_bits,
                          uECC_Curve curve) {
    /* R0 and R1 */
    uECC_word_t Rx[2][uECC_MAX_WORDS];
    uECC_word_t Ry[2][uECC_MAX_WORDS];
    uECC_word_t z[uECC_MAX_WORDS];
    uECC_word_t sub[uECC_MAX_WORDS];
    bitcount_t i;
    uECC_word_t b;
    wordcount_t num_words = curve->num_words;
    uECC_word_t *x0, *x1, *y0, *y1;

#if uECC_USE_P256_MONT
    if (uECC_IS_MONT_CURVE(curve)) {
        p256_to_mont(Rx[1], point, curve);
        p256_to_mont(Ry[1], point + num_words, curve);
    } else
#endif
    {
        uECC_vli_set(Rx[1], point, num_words);
        uECC_vli_set(Ry[1], point + num_words, num_words);
    }

    XYcZ_initial_double(Rx[1], Ry[1], Rx[0], Ry[0], initial_Z, curve);
    uECC_vli_modSub(sub, Rx[0], Rx[1], curve->p, num_words);

    /* (x0, y0) = R[b] and (x1, y1) = R[1 - b], where b is the current scalar bit. */
    for (i = num_bits - 2; i > 0; --i) {
        b = vli_bit(scalar, i);
        select_ptr(b, Rx[1], Rx[0], &x0, &x1);
        select_ptr(b, Ry[1], Ry[0], &y0, &y1);
        XYcZ_addC(x0, y0, x1, y1, sub, curve);
        XYcZ_add(x1, y1, x0, y0, sub, curve);
    }

    b = vli_bit(scalar, 0);
    select_ptr(b, Rx[1], Rx[0], &x0, &x1);
    select_ptr(b, Ry[1], Ry[0], &y0, &y1);
    XYcZ_addC(x0, y0, x1, y1, sub, curve);

    /* Find final 1/Z value. */
    uECC_vli_modSub(z, Rx[1], Rx[0], curve->p, num_words); /* X1 - X0 */
    vli_field_mult(z, z, y0, curve);                /* Yb * (X1 - X0) */
    vli_field_mult(z, z, point, curve);             /* xP * Yb * (X1 - X0) */
    uECC_vli_modInv(z, z, curve->p, num_words);            /* 1 / (xP * Yb * (X1 - X0)) */
    vli_field_mult(z, z, point + num_words, curve); /* yP / (xP * Yb * (X1 - X0)) */
    vli_field_mult(z, z, x0, curve);                /* Xb * yP / (xP * Yb * (X1 - X0)) */
#if uECC_USE_P256_MONT
    if (uECC_IS_MONT_CURVE(curve)) {
        p256_to_mont(z, z, curve);
        p256_to_mont(z, z, curve);
    }
#endif
    /* End 1/Z calculation */

    XYcZ_add(x1, y1, x0, y0, sub, curve);
    apply_z(Rx[0], Ry[0], z, curve);

#if uECC_USE_P256_MONT
    if (uECC_IS_MONT_CURVE(curve)) {
        p256_from_mont(result, Rx[0]);
        p256_from_mont(result + num_words, Ry[0]);
    } else
#endif
    {
        uECC_vli_set(result, Rx[0], num_words);
        uECC_vli_set(result + num_words, Ry[0], num_words);
    }
}
#endif /* !uECC_MULT_WINDOW */

#if uECC_FIXED_BASE_COMB || uECC_MULT_WINDOW
/* Constant-time all-ones mask iff a == b (for small indices a, b in 0..7). */
static uECC_word_t ct_eq_mask(uint8_t a, uint8_t b) {
    uECC_word_t d = (uECC_word_t)(a ^ b);
    uECC_word_t mask = (uECC_word_t)0 - (uECC_word_t)((uECC_word_t)(d - 1) >> (uECC_WORD_BITS - 1));
#if defined(__GNUC__)
    __asm__ volatile ("" : "+g" (mask));
#endif
    return mask;
}
#endif /* uECC_FIXED_BASE_COMB || uECC_MULT_WINDOW */

#if uECC_MULT_WINDOW
/* Branchless constant-time Jacobian mixed addition (madd-2007-bl: 7M + 4S, 5 temporaries).
   Assumes Z1 != 0. Returns all-ones mask iff H == 0 && (S2 - Y1) == 0 (i.e. P == Q, doubling).
   When H == 0 && S2 != Y1 (P == -Q), computes Z1 = 0 automatically. */
#if defined(__GNUC__)
__attribute__((noinline))
#endif
static uECC_word_t jacobian_madd_fast(uECC_word_t *X1,
                                      uECC_word_t *Y1,
                                      uECC_word_t *Z1,
                                      const uECC_word_t *x2,
                                      const uECC_word_t *y2,
                                      uECC_Curve curve) {
    uECC_word_t t1[uECC_MAX_WORDS];
    uECC_word_t t2[uECC_MAX_WORDS];
    uECC_word_t t3[uECC_MAX_WORDS];
    uECC_word_t t4[uECC_MAX_WORDS];
    uECC_word_t t5[uECC_MAX_WORDS];
    wordcount_t nw = curve->num_words;
    const uECC_word_t *p = curve->p;
    uECC_word_t hs_or = 0;
    wordcount_t i;

    vli_field_square(t1, Z1, curve);          /* t1 = Z1^2 = Z1Z1 */
    vli_field_mult(t2, x2, t1, curve);        /* t2 = x2 * Z1Z1 = U2 */
    vli_field_mult(t3, y2, Z1, curve);        /* t3 = y2 * Z1 */
    vli_field_mult(t3, t3, t1, curve);        /* t3 = y2 * Z1^3 = S2 */
    uECC_vli_modSub(t2, t2, X1, p, nw);              /* t2 = U2 - X1 = H */
    uECC_vli_modSub(t3, t3, Y1, p, nw);              /* t3 = S2 - Y1 */
    for (i = 0; i < nw; ++i) {
        hs_or |= t2[i] | t3[i];
    }
    uECC_vli_modAdd(t3, t3, t3, p, nw);              /* t3 = 2 * (S2 - Y1) = r */
    vli_field_square(t4, t2, curve);          /* t4 = H^2 = HH */
    uECC_vli_modAdd(t5, t4, t4, p, nw);
    uECC_vli_modAdd(t5, t5, t5, p, nw);              /* t5 = 4 * HH = I */
    uECC_vli_modAdd(Z1, Z1, t2, p, nw);              /* Z1 + H */
    vli_field_square(Z1, Z1, curve);          /* (Z1 + H)^2 */
    uECC_vli_modSub(Z1, Z1, t1, p, nw);              /* (Z1 + H)^2 - Z1Z1 */
    uECC_vli_modSub(Z1, Z1, t4, p, nw);              /* Z3 = (Z1 + H)^2 - Z1Z1 - HH */
    vli_field_mult(t1, t2, t5, curve);        /* t1 = H * I = J */
    vli_field_mult(t2, X1, t5, curve);        /* t2 = X1 * I = V */
    vli_field_square(X1, t3, curve);          /* r^2 */
    uECC_vli_modSub(X1, X1, t1, p, nw);              /* r^2 - J */
    uECC_vli_modSub(X1, X1, t2, p, nw);
    uECC_vli_modSub(X1, X1, t2, p, nw);              /* X3 = r^2 - J - 2*V */
    uECC_vli_modSub(t2, t2, X1, p, nw);              /* V - X3 */
    vli_field_mult(t2, t3, t2, curve);        /* r * (V - X3) */
    vli_field_mult(Y1, Y1, t1, curve);        /* Y1 * J */
    uECC_vli_modAdd(Y1, Y1, Y1, p, nw);              /* 2 * Y1 * J */
    uECC_vli_modSub(Y1, t2, Y1, p, nw);              /* Y3 = r*(V - X3) - 2*Y1*J */

    /* All-ones mask iff H == 0 && (S2 - Y1) == 0. */
    hs_or = (uECC_word_t)((uECC_word_t)(hs_or | (uECC_word_t)(0 - hs_or)) >> (uECC_WORD_BITS - 1));
    hs_or = (uECC_word_t)0 - (uECC_word_t)(hs_or ^ 1);
#if defined(__GNUC__)
    __asm__ volatile ("" : "+g" (hs_or));
#endif
    return hs_or;
}

/* Post-madd branchless doubling fallback for the final window (j == 0): when dbl_mask is
   all-ones, the pre-madd accumulator equaled affine (x2, y2), so 2*(x2, y2, 1) is the exact
   result. Runs after jacobian_madd_fast() returns so their stack frames never overlap. */
#if defined(__GNUC__)
__attribute__((noinline))
#endif
static void ct_select_doubled_affine(uECC_word_t *X1,
                                     uECC_word_t *Y1,
                                     uECC_word_t *Z1,
                                     const uECC_word_t *x2,
                                     const uECC_word_t *y2,
                                     uECC_word_t dbl_mask,
                                     uECC_Curve curve) {
    uECC_word_t dx[uECC_MAX_WORDS];
    uECC_word_t dy[uECC_MAX_WORDS];
    uECC_word_t dz[uECC_MAX_WORDS];
    wordcount_t nw = curve->num_words;
    unsigned i, nw_u = (unsigned)nw;

    uECC_vli_set(dx, x2, nw);
    uECC_vli_set(dy, y2, nw);
    vli_field_set_one(dz, curve);
    curve->double_jacobian(dx, dy, dz, curve);
    for (i = 0; i < nw_u; ++i) {
        X1[i] ^= (X1[i] ^ dx[i]) & dbl_mask;
        Y1[i] ^= (Y1[i] ^ dy[i]) & dbl_mask;
        Z1[i] ^= (Z1[i] ^ dz[i]) & dbl_mask;
    }
}

#define uECC_MW_NUM_PTS ((1 << (uECC_MULT_WINDOW - 1)) - 1) /* 3 for w=3, 7 for w=4 */

/* Constant-time selection of entry idx (0 .. uECC_MW_NUM_PTS) from {point, tab_x/tab_y} in RAM,
   with constant-time conditional Y negation (neg = 0 or 1).
   Loops outer over words so ox[j]/oy[j] are accumulated in registers and stored once. */
static void ct_select_ram_point(uECC_word_t *ox,
                                uECC_word_t *oy,
                                const uECC_word_t *point,
                                const uECC_word_t *tab_x,
                                const uECC_word_t *tab_y,
                                uint8_t idx,
                                uint8_t neg,
                                uECC_Curve curve) {
    uECC_word_t ny[uECC_MAX_WORDS];
    uECC_word_t masks[uECC_MW_NUM_PTS + 1];
    uECC_word_t nmask = (uECC_word_t)0 - (uECC_word_t)neg;
    wordcount_t nw = curve->num_words;
    unsigned nw_u = (unsigned)nw;
    unsigned j;
    uint8_t m;

    for (m = 0; m <= (uint8_t)uECC_MW_NUM_PTS; ++m) {
        masks[m] = ct_eq_mask(m, idx);
    }
    for (j = 0; j < nw_u; ++j) {
        uECC_word_t ax = point[j] & masks[0];
        uECC_word_t ay = point[nw_u + j] & masks[0];
        ax |= tab_x[j] & masks[1];
        ay |= tab_y[j] & masks[1];
        ax |= tab_x[nw_u + j] & masks[2];
        ay |= tab_y[nw_u + j] & masks[2];
        ax |= tab_x[2u * nw_u + j] & masks[3];
        ay |= tab_y[2u * nw_u + j] & masks[3];
#if (uECC_MULT_WINDOW == 4)
        ax |= tab_x[3u * nw_u + j] & masks[4];
        ay |= tab_y[3u * nw_u + j] & masks[4];
        ax |= tab_x[4u * nw_u + j] & masks[5];
        ay |= tab_y[4u * nw_u + j] & masks[5];
        ax |= tab_x[5u * nw_u + j] & masks[6];
        ay |= tab_y[5u * nw_u + j] & masks[6];
        ax |= tab_x[6u * nw_u + j] & masks[7];
        ay |= tab_y[6u * nw_u + j] & masks[7];
#endif
        ox[j] = ax;
        oy[j] = ay;
    }
    uECC_vli_sub(ny, curve->p, oy, nw);
#if defined(__GNUC__)
    __asm__ volatile ("" : "+g" (nmask));
#endif
    for (j = 0; j < nw_u; ++j) {
        oy[j] ^= (oy[j] ^ ny[j]) & nmask;
    }
}

/* Build Co-Z odd multiples {3P, 5P, ..., (2^w-1)P} into tab_x[]/tab_y[], storing the
   intermediate Z-update deltas in dz[0 .. NUM_PTS-2] and final cumulative Z in z_out.
   Kept out-of-line so its temporaries do not overlap with uECC_vli_modInv() on the stack. */
#if defined(__GNUC__)
__attribute__((noinline))
#endif
static void precomp_windowed_coz(uECC_word_t *tab_x,
                                 uECC_word_t *tab_y,
                                 uECC_word_t *dz,
                                 uECC_word_t *z_out,
                                 const uECC_word_t *point,
                                 const uECC_word_t *initial_Z,
                                 uECC_Curve curve) {
    uECC_word_t x2[uECC_MAX_WORDS], y2[uECC_MAX_WORDS];
    uECC_word_t px[uECC_MAX_WORDS], py[uECC_MAX_WORDS], sub[uECC_MAX_WORDS];
    wordcount_t nw = curve->num_words;
    int i;

    uECC_vli_set(x2, point, nw);
    uECC_vli_set(y2, point + nw, nw);
    if (initial_Z) {
        uECC_vli_set(z_out, initial_Z, nw);
        apply_z(x2, y2, z_out, curve);
    } else {
        vli_field_set_one(z_out, curve);
    }
    curve->double_jacobian(x2, y2, z_out, curve); /* (x2, y2, z_out) = 2P */

    /* Scale 1P to share Z = z_out with 2P. */
    uECC_vli_set(px, point, nw);
    uECC_vli_set(py, point + nw, nw);
    apply_z(px, py, z_out, curve);

    for (i = 0; i < uECC_MW_NUM_PTS; ++i) {
        unsigned off = (unsigned)i * (unsigned)nw;
        uECC_vli_modSub(sub, px, x2, curve->p, nw);
        if (i > 0) {
            uECC_vli_set(dz + (unsigned)(i - 1) * (unsigned)nw, sub, nw);
        }
        vli_field_mult(z_out, z_out, sub, curve);
        XYcZ_add(x2, y2, px, py, sub, curve);
        uECC_vli_set(tab_x + off, px, nw);
        uECC_vli_set(tab_y + off, py, nw);
    }
}

/* Convert {3P, ..., (2^w-1)P} to affine coordinates using a single batch uECC_vli_modInv().
   Kept out-of-line so dz[] and uECC_vli_modInv() do not overlap with the main loop. */
#if defined(__GNUC__)
__attribute__((noinline))
#endif
static void precomp_windowed(uECC_word_t *tab_x,
                             uECC_word_t *tab_y,
                             const uECC_word_t *point,
                             const uECC_word_t *initial_Z,
                             uECC_Curve curve) {
    uECC_word_t dz[(uECC_MW_NUM_PTS - 1) * uECC_MAX_WORDS];
    uECC_word_t z_inv[uECC_MAX_WORDS];
    wordcount_t nw = curve->num_words;
    int i;

    precomp_windowed_coz(tab_x, tab_y, dz, z_inv, point, initial_Z, curve);
    vli_field_inv(z_inv, curve);
    for (i = uECC_MW_NUM_PTS - 1; i >= 0; --i) {
        unsigned off = (unsigned)i * (unsigned)nw;
        apply_z(tab_x + off, tab_y + off, z_inv, curve);
        if (i > 0) {
            vli_field_mult(z_inv, z_inv, dz + (unsigned)(i - 1) * (unsigned)nw, curve);
        }
    }
}

static uint8_t scalar_bit_pub(const uECC_word_t *k, bitcount_t pos, bitcount_t num_n_bits) {
    if (pos >= num_n_bits) {
        return 0;
    }
    return (uint8_t)vli_bit(k, pos);
}

#if defined(__GNUC__)
__attribute__((noinline))
#endif
static void EccPoint_mult_windowed_loop(uECC_word_t *result,
                                        uECC_word_t *rz_out,
                                        const uECC_word_t *point,
                                        const uECC_word_t *tab_x,
                                        const uECC_word_t *tab_y,
                                        const uECC_word_t *k_odd,
                                        const uECC_word_t *initial_Z,
                                        uECC_Curve curve) {
    uECC_word_t rx[uECC_MAX_WORDS], ry[uECC_MAX_WORDS], rz[uECC_MAX_WORDS];
    uECC_word_t tx[uECC_MAX_WORDS], ty[uECC_MAX_WORDS];
    wordcount_t nw = curve->num_words;
    bitcount_t num_n_bits = curve->num_n_bits;
    bitcount_t num_windows = (bitcount_t)((num_n_bits + uECC_MULT_WINDOW - 1) / uECC_MULT_WINDOW);
    const uint8_t idx_mask = (uint8_t)uECC_MW_NUM_PTS;
    bitcount_t j;

    for (j = (bitcount_t)(num_windows - 1); j >= 0; --j) {
        uint8_t c_next = (j == (bitcount_t)(num_windows - 1))
                             ? 1
                             : scalar_bit_pub(k_odd, (bitcount_t)((j + 1) * uECC_MULT_WINDOW), num_n_bits);
        uint8_t neg = (uint8_t)(c_next ^ 1);
        uint8_t raw = 0;
        uint8_t idx;
        int b;

        for (b = 1; b < uECC_MULT_WINDOW; ++b) {
            raw |= (uint8_t)(scalar_bit_pub(k_odd, (bitcount_t)(j * uECC_MULT_WINDOW + b), num_n_bits) << (b - 1));
        }
        idx = (uint8_t)(raw ^ ((uint8_t)(0 - neg) & idx_mask));

        if (j == (bitcount_t)(num_windows - 1)) {
            ct_select_ram_point(rx, ry, point, tab_x, tab_y, idx, 0, curve);
            if (initial_Z) {
                uECC_vli_set(rz, initial_Z, nw);
                apply_z(rx, ry, rz, curve);
            } else {
                vli_field_set_one(rz, curve);
            }
        } else {
            for (b = 0; b < uECC_MULT_WINDOW; ++b) {
                curve->double_jacobian(rx, ry, rz, curve);
            }
            ct_select_ram_point(tx, ty, point, tab_x, tab_y, idx, neg, curve);
            {
                uECC_word_t dbl_mask = jacobian_madd_fast(rx, ry, rz, tx, ty, curve);
                if (j == 0) {
                    ct_select_doubled_affine(rx, ry, rz, tx, ty, dbl_mask, curve);
                }
            }
        }
    }

    uECC_vli_set(result, rx, nw);
    uECC_vli_set(result + nw, ry, nw);
    uECC_vli_set(rz_out, rz, nw);
}

/* Constant-time regular signed-digit windowed Jacobian scalar multiplication (result may overlap point). */
static void EccPoint_mult_windowed(uECC_word_t *result,
                                   const uECC_word_t *point,
                                   const uECC_word_t *scalar,
                                   const uECC_word_t *initial_Z,
                                   uECC_Curve curve) {
    /* Separate X and Y tables keep each array <= 224 bytes (fits inside a 256-byte PIC18 RAM bank). */
    uECC_word_t tab_x[uECC_MW_NUM_PTS * uECC_MAX_WORDS];
    uECC_word_t tab_y[uECC_MW_NUM_PTS * uECC_MAX_WORDS];
    uECC_word_t k_odd[uECC_MAX_WORDS];
    wordcount_t nnw = (wordcount_t)BITS_TO_WORDS(curve->num_n_bits);
    uECC_word_t borrow, bmask, even, emask;
    unsigned w, nnw_u = (unsigned)nnw;

    /* Reduce scalar mod n if scalar >= n (handles arbitrary 0 <= scalar < 2n in constant time),
       using tab_x as temporary scratch before precomp_windowed() populates it. */
    k_odd[0] = 0;
    borrow = uECC_vli_sub(k_odd, scalar, curve->n, nnw);
    bmask = (uECC_word_t)0 - borrow;
#if defined(__GNUC__)
    __asm__ volatile ("" : "+g" (bmask));
#endif
    for (w = 0; w < nnw_u; ++w) {
        tab_x[w] = (k_odd[w] & (uECC_word_t)~bmask) | (scalar[w] & bmask);
    }

    /* Convert scalar to odd k_odd in [1, n]: if even, use n - k_red and negate final Y. */
    even = (uECC_word_t)((((k_odd[0] & (uECC_word_t)~bmask) | (scalar[0] & bmask)) & 1) ^ 1);
    emask = (uECC_word_t)0 - even;
    uECC_vli_sub(k_odd, curve->n, tab_x, nnw);
#if defined(__GNUC__)
    __asm__ volatile ("" : "+g" (emask));
#endif
    for (w = 0; w < nnw_u; ++w) {
        k_odd[w] = (tab_x[w] & (uECC_word_t)~emask) | (k_odd[w] & emask);
    }

    precomp_windowed(tab_x, tab_y, point, initial_Z, curve);
    /* Reuse k_odd as rz_out? No, pass tab_x as rz_out (tab_x is dead once the loop finishes!). */
    EccPoint_mult_windowed_loop(result, tab_x, point, tab_x, tab_y, k_odd, initial_Z, curve);
    {
        wordcount_t nw = curve->num_words;
        unsigned nw_u = (unsigned)nw;
        uECC_word_t zero_y;
        vli_field_inv(tab_x, curve);
        apply_z(result, result + nw, tab_x, curve);
        zero_y = (uECC_word_t)0 - (uECC_word_t)uECC_vli_isZero(result + nw, nw);
        uECC_vli_sub(k_odd, curve->p, result + nw, nw);
        emask &= (uECC_word_t)~zero_y;
        for (w = 0; w < nw_u; ++w) {
            result[nw_u + w] ^= (result[nw_u + w] ^ k_odd[w]) & emask;
        }
#if uECC_USE_P256_MONT
        if (uECC_IS_MONT_CURVE(curve)) {
            p256_from_mont(result, result);
            p256_from_mont(result + nw, result + nw);
        }
#endif
    }
}
#endif /* uECC_MULT_WINDOW */

#if uECC_FIXED_BASE_COMB
/* Constant-time Jacobian mixed addition (madd-2007-bl: 7M + 4S, 5 temporaries).
   Adds affine point (x2, y2) into Jacobian point (X1, Y1, Z1). Handles Z1 == 0 and H == 0
   (P == +-Q) so the result is mathematically complete for every scalar in [1, n - 1]. */
static void jacobian_madd(uECC_word_t *X1,
                          uECC_word_t *Y1,
                          uECC_word_t *Z1,
                          const uECC_word_t *x2,
                          const uECC_word_t *y2,
                          uECC_Curve curve) {
    uECC_word_t t1[uECC_MAX_WORDS];
    uECC_word_t t2[uECC_MAX_WORDS];
    uECC_word_t t3[uECC_MAX_WORDS];
    uECC_word_t t4[uECC_MAX_WORDS];
    uECC_word_t t5[uECC_MAX_WORDS];
    wordcount_t nw = curve->num_words;
    const uECC_word_t *p = curve->p;

    if (uECC_vli_isZero(Z1, nw)) {
        uECC_vli_set(X1, x2, nw);
        uECC_vli_set(Y1, y2, nw);
        vli_field_set_one(Z1, curve);
        return;
    }

    vli_field_square(t1, Z1, curve);          /* t1 = Z1^2 = Z1Z1 */
    vli_field_mult(t2, x2, t1, curve);        /* t2 = x2 * Z1Z1 = U2 */
    vli_field_mult(t3, y2, Z1, curve);        /* t3 = y2 * Z1 */
    vli_field_mult(t3, t3, t1, curve);        /* t3 = y2 * Z1^3 = S2 */
    uECC_vli_modSub(t2, t2, X1, p, nw);              /* t2 = U2 - X1 = H */
    uECC_vli_modSub(t3, t3, Y1, p, nw);              /* t3 = S2 - Y1 */
    if (uECC_vli_isZero(t2, nw)) {
        if (uECC_vli_isZero(t3, nw)) {
            curve->double_jacobian(X1, Y1, Z1, curve);
        } else {
            uECC_vli_clear(Z1, nw);
        }
        return;
    }
    uECC_vli_modAdd(t3, t3, t3, p, nw);              /* t3 = 2 * (S2 - Y1) = r */
    vli_field_square(t4, t2, curve);          /* t4 = H^2 = HH */
    uECC_vli_modAdd(t5, t4, t4, p, nw);
    uECC_vli_modAdd(t5, t5, t5, p, nw);              /* t5 = 4 * HH = I */
    uECC_vli_modAdd(Z1, Z1, t2, p, nw);              /* Z1 + H */
    vli_field_square(Z1, Z1, curve);          /* (Z1 + H)^2 */
    uECC_vli_modSub(Z1, Z1, t1, p, nw);              /* (Z1 + H)^2 - Z1Z1 */
    uECC_vli_modSub(Z1, Z1, t4, p, nw);              /* Z3 = (Z1 + H)^2 - Z1Z1 - HH */
    vli_field_mult(t1, t2, t5, curve);        /* t1 = H * I = J */
    vli_field_mult(t2, X1, t5, curve);        /* t2 = X1 * I = V */
    vli_field_square(X1, t3, curve);          /* r^2 */
    uECC_vli_modSub(X1, X1, t1, p, nw);              /* r^2 - J */
    uECC_vli_modSub(X1, X1, t2, p, nw);
    uECC_vli_modSub(X1, X1, t2, p, nw);              /* X3 = r^2 - J - 2*V */
    uECC_vli_modSub(t2, t2, X1, p, nw);              /* V - X3 */
    vli_field_mult(t2, t3, t2, curve);        /* r * (V - X3) */
    vli_field_mult(Y1, Y1, t1, curve);        /* Y1 * J */
    uECC_vli_modAdd(Y1, Y1, Y1, p, nw);              /* 2 * Y1 * J */
    uECC_vli_modSub(Y1, t2, Y1, p, nw);              /* Y3 = r*(V - X3) - 2*Y1*J */
}

/* Constant-time selection of entry idx (0..7) from an 8-point affine comb table in ROM,
   with constant-time conditional Y negation (neg = 0 or 1). */
static void ct_select_comb_point(uECC_word_t *ox,
                                 uECC_word_t *oy,
                                 const uECC_word_t *tbl,
                                 uint8_t idx,
                                 uint8_t neg,
                                 uECC_Curve curve) {
    uECC_word_t ny[uECC_MAX_WORDS];
    uECC_word_t nmask = (uECC_word_t)0 - (uECC_word_t)neg;
    wordcount_t nw = curve->num_words;
    wordcount_t j;
    uint8_t m;

    uECC_vli_clear(ox, nw);
    uECC_vli_clear(oy, nw);
    for (m = 0; m < 8; ++m) {
        uECC_word_t mask = ct_eq_mask(m, idx);
        const uECC_word_t *px = tbl + (unsigned)m * 2u * (unsigned)nw;
        const uECC_word_t *py = px + nw;
        for (j = 0; j < nw; ++j) {
            ox[j] |= uECC_COMB_READ_WORD(px + j) & mask;
            oy[j] |= uECC_COMB_READ_WORD(py + j) & mask;
        }
    }
    uECC_vli_sub(ny, curve->p, oy, nw);
#if defined(__GNUC__)
    __asm__ volatile ("" : "+g" (nmask));
#endif
    for (j = 0; j < nw; ++j) {
        oy[j] = (oy[j] & (uECC_word_t)~nmask) | (ny[j] & nmask);
    }
}

/* Returns bit pos of odd scalar k, with the implicit top bit at total_bits = 4*d equal to 1.
   pos and total_bits are public loop indices. */
static uint8_t comb_bit(const uECC_word_t *k, bitcount_t pos, bitcount_t total_bits) {
    if (pos == total_bits) {
        return 1;
    }
    return (uint8_t)vli_bit(k, pos);
}

/* Constant-time fixed-base scalar multiplication result = scalar * G using the precomputed
   4-chunk signed comb (0 < scalar < n). Applies initial_Z randomization when non-NULL. */
static void EccPoint_mult_comb_G(uECC_word_t *result,
                                 const uECC_word_t *scalar,
                                 const uECC_word_t *initial_Z,
                                 uECC_Curve curve) {
    uECC_word_t k_odd[uECC_MAX_WORDS];
    uECC_word_t rx[uECC_MAX_WORDS];
    uECC_word_t ry[uECC_MAX_WORDS];
    uECC_word_t rz[uECC_MAX_WORDS];
    uECC_word_t tx[uECC_MAX_WORDS];
    uECC_word_t ty[uECC_MAX_WORDS];
    wordcount_t nw = curve->num_words;
    wordcount_t nnw = (wordcount_t)BITS_TO_WORDS(curve->num_n_bits);
    bitcount_t d = curve->comb_d;
    bitcount_t total_bits = (bitcount_t)(d * 4);
    uECC_word_t even = (uECC_word_t)((scalar[0] & 1) ^ 1);
    uECC_word_t emask = (uECC_word_t)0 - even;
    wordcount_t w;
    bitcount_t i;

    /* Convert scalar to an odd value in [1, n - 1]: if even, use n - scalar and negate final Y. */
    uECC_vli_sub(rx, curve->n, scalar, nnw);
#if defined(__GNUC__)
    __asm__ volatile ("" : "+g" (emask));
#endif
    for (w = 0; w < nnw; ++w) {
        k_odd[w] = (scalar[w] & (uECC_word_t)~emask) | (rx[w] & emask);
    }

#if (uECC_FIXED_BASE_COMB >= 2)
    {
        bitcount_t half = (bitcount_t)(d / 2);
        const uECC_word_t *tbl0 = curve->comb_G;
        const uECC_word_t *tbl1 = tbl0 + 16u * (unsigned)nw;
        for (i = (bitcount_t)(half - 1); i >= 0; --i) {
            bitcount_t j = (bitcount_t)(i + half);
            uint8_t b0, b1, b2, b3, idx;
            if (i < (bitcount_t)(half - 1)) {
                curve->double_jacobian(rx, ry, rz, curve);
            }
            /* High half column j -> Table 1 */
            b0 = comb_bit(k_odd, (bitcount_t)(j + 1), total_bits);
            b1 = comb_bit(k_odd, (bitcount_t)(d + j + 1), total_bits);
            b2 = comb_bit(k_odd, (bitcount_t)(2 * d + j + 1), total_bits);
            b3 = comb_bit(k_odd, (bitcount_t)(3 * d + j + 1), total_bits);
            idx = (uint8_t)((b0 ^ b1) | ((b0 ^ b2) << 1) | ((b0 ^ b3) << 2));
            if (i == (bitcount_t)(half - 1)) {
                ct_select_comb_point(rx, ry, tbl1, idx, (uint8_t)(b0 ^ 1), curve);
                if (initial_Z) {
                    uECC_vli_set(rz, initial_Z, nw);
                    apply_z(rx, ry, rz, curve);
                } else {
                    vli_field_set_one(rz, curve);
                }
            } else {
                ct_select_comb_point(tx, ty, tbl1, idx, (uint8_t)(b0 ^ 1), curve);
                jacobian_madd(rx, ry, rz, tx, ty, curve);
            }
            /* Low half column i -> Table 0 */
            b0 = comb_bit(k_odd, (bitcount_t)(i + 1), total_bits);
            b1 = comb_bit(k_odd, (bitcount_t)(d + i + 1), total_bits);
            b2 = comb_bit(k_odd, (bitcount_t)(2 * d + i + 1), total_bits);
            b3 = comb_bit(k_odd, (bitcount_t)(3 * d + i + 1), total_bits);
            idx = (uint8_t)((b0 ^ b1) | ((b0 ^ b2) << 1) | ((b0 ^ b3) << 2));
            ct_select_comb_point(tx, ty, tbl0, idx, (uint8_t)(b0 ^ 1), curve);
            jacobian_madd(rx, ry, rz, tx, ty, curve);
        }
    }
#else
    {
        const uECC_word_t *tbl0 = curve->comb_G;
        for (i = (bitcount_t)(d - 1); i >= 0; --i) {
            uint8_t b0 = comb_bit(k_odd, (bitcount_t)(i + 1), total_bits);
            uint8_t b1 = comb_bit(k_odd, (bitcount_t)(d + i + 1), total_bits);
            uint8_t b2 = comb_bit(k_odd, (bitcount_t)(2 * d + i + 1), total_bits);
            uint8_t b3 = comb_bit(k_odd, (bitcount_t)(3 * d + i + 1), total_bits);
            uint8_t idx = (uint8_t)((b0 ^ b1) | ((b0 ^ b2) << 1) | ((b0 ^ b3) << 2));
            if (i == (bitcount_t)(d - 1)) {
                ct_select_comb_point(rx, ry, tbl0, idx, (uint8_t)(b0 ^ 1), curve);
                if (initial_Z) {
                    uECC_vli_set(rz, initial_Z, nw);
                    apply_z(rx, ry, rz, curve);
                } else {
                    vli_field_set_one(rz, curve);
                }
            } else {
                curve->double_jacobian(rx, ry, rz, curve);
                ct_select_comb_point(tx, ty, tbl0, idx, (uint8_t)(b0 ^ 1), curve);
                jacobian_madd(rx, ry, rz, tx, ty, curve);
            }
        }
    }
#endif

    /* Convert from Jacobian to affine and conditionally negate Y if scalar was even. */
    vli_field_inv(rz, curve);
    apply_z(rx, ry, rz, curve);
    uECC_vli_sub(ty, curve->p, ry, nw);
    for (w = 0; w < nw; ++w) {
        ry[w] = (ry[w] & (uECC_word_t)~emask) | (ty[w] & emask);
    }
#if uECC_USE_P256_MONT
    if (uECC_IS_MONT_CURVE(curve)) {
        p256_from_mont(result, rx);
        p256_from_mont(result + nw, ry);
    } else
#endif
    {
        uECC_vli_set(result, rx, nw);
        uECC_vli_set(result + nw, ry, nw);
    }
}
#endif /* uECC_FIXED_BASE_COMB */

#if !uECC_MULT_WINDOW
static uECC_word_t regularize_k(const uECC_word_t * const k,
                                uECC_word_t *k0,
                                uECC_word_t *k1,
                                uECC_Curve curve) {
    wordcount_t num_n_words = (wordcount_t)BITS_TO_WORDS(curve->num_n_bits);
    bitcount_t num_n_bits = curve->num_n_bits;
    /* carry = (k + n >= 2^num_n_bits), combined with '|' rather than '||' so there is no
       branch on the secret carry or bit (the num_n_bits comparison is public). */
    uECC_word_t carry = uECC_vli_add(k0, k, curve->n, num_n_words);
    if (num_n_bits < ((bitcount_t)num_n_words * uECC_WORD_SIZE * 8)) {
        carry |= vli_bit(k0, num_n_bits);
    }
    uECC_vli_add(k1, k0, curve->n, num_n_words);
    return carry;
}
#endif /* !uECC_MULT_WINDOW */

/* Generates a random integer in the range 0 < random < top.
   Both random and top have num_words words. */
uECC_VLI_API int uECC_generate_random_int(uECC_word_t *random,
                                          const uECC_word_t *top,
                                          wordcount_t num_words) {
    uECC_word_t mask = (uECC_word_t)-1;
    uECC_word_t tries;
    bitcount_t num_bits = uECC_vli_numBits(top, num_words);

    if (!g_rng_function) {
        return 0;
    }

    for (tries = 0; tries < uECC_RNG_MAX_TRIES; ++tries) {
        if (!g_rng_function((uint8_t *)random, (unsigned)(num_words * uECC_WORD_SIZE))) {
            return 0;
        }
        random[num_words - 1] &= mask >> ((bitcount_t)(num_words * uECC_WORD_SIZE * 8 - num_bits));
        if (!uECC_vli_isZero(random, num_words) &&
                uECC_vli_cmp(top, random, num_words) == 1) {
            return 1;
        }
    }
    return 0;
}

static uECC_word_t EccPoint_compute_public_key(uECC_word_t *result,
                                               uECC_word_t *private_key,
                                               uECC_Curve curve) {
    uECC_word_t tmp1[uECC_MAX_WORDS];
#if !uECC_FIXED_BASE_COMB && !uECC_MULT_WINDOW
    uECC_word_t tmp2[uECC_MAX_WORDS];
    uECC_word_t *scalar, *other;
    uECC_word_t carry;
#endif
    uECC_word_t *initial_Z = 0;

#if uECC_FIXED_BASE_COMB
    if (g_rng_function) {
        if (!uECC_generate_random_int(tmp1, curve->p, curve->num_words)) {
            return 0;
        }
        initial_Z = tmp1;
    }
    EccPoint_mult_comb_G(result, private_key, initial_Z, curve);
#elif uECC_MULT_WINDOW
    if (g_rng_function) {
        if (!uECC_generate_random_int(tmp1, curve->p, curve->num_words)) {
            return 0;
        }
        initial_Z = tmp1;
    }
#if uECC_USE_P256_MONT
    if (uECC_IS_MONT_CURVE(curve)) {
#if (uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18)
        p256_load_const(result, p256_mont_G, 2 * num_words_secp256r1);
        EccPoint_mult_windowed(result, result, private_key, initial_Z, curve);
#else
        EccPoint_mult_windowed(result, p256_mont_G, private_key, initial_Z, curve);
#endif
    } else
#endif
    {
        EccPoint_mult_windowed(result, curve->G, private_key, initial_Z, curve);
    }
#else
    /* Regularize the bitcount for the private key so that attackers cannot use a side channel
       attack to learn the number of leading zeros. */
    carry = regularize_k(private_key, tmp1, tmp2, curve);
    select_ptr(carry, tmp1, tmp2, &scalar, &other);

    /* If an RNG function was specified, try to get a random initial Z value to improve
       protection against side-channel attacks. */
    if (g_rng_function) {
        if (!uECC_generate_random_int(other, curve->p, curve->num_words)) {
            return 0;
        }
        initial_Z = other;
    }
    EccPoint_mult(result, curve->G, scalar, initial_Z, curve->num_n_bits + 1, curve);
#endif

    if (EccPoint_isZero(result, curve)) {
        return 0;
    }
    return 1;
}

#if !uECC_VLI_NATIVE_LITTLE_ENDIAN || uECC_ENABLE_VLI_API
#if uECC_WORD_SIZE == 1

uECC_VLI_API void uECC_vli_nativeToBytes(uint8_t *bytes,
                                         int num_bytes,
                                         const uint8_t *native) {
    wordcount_t i;
    for (i = 0; i < num_bytes; ++i) {
        bytes[i] = native[(num_bytes - 1) - i];
    }
}

uECC_VLI_API void uECC_vli_bytesToNative(uint8_t *native,
                                         const uint8_t *bytes,
                                         int num_bytes) {
    uECC_vli_nativeToBytes(native, num_bytes, bytes);
}

#else

uECC_VLI_API void uECC_vli_nativeToBytes(uint8_t *bytes,
                                         int num_bytes,
                                         const uECC_word_t *native) {
    int i;
    for (i = 0; i < num_bytes; ++i) {
        unsigned b = num_bytes - 1 - i;
        bytes[i] = native[b / uECC_WORD_SIZE] >> (8 * (b % uECC_WORD_SIZE));
    }
}

uECC_VLI_API void uECC_vli_bytesToNative(uECC_word_t *native,
                                         const uint8_t *bytes,
                                         int num_bytes) {
    int i;
    uECC_vli_clear(native, (num_bytes + (uECC_WORD_SIZE - 1)) / uECC_WORD_SIZE);
    for (i = 0; i < num_bytes; ++i) {
        unsigned b = num_bytes - 1 - i;
        native[b / uECC_WORD_SIZE] |=
            (uECC_word_t)bytes[i] << (8 * (b % uECC_WORD_SIZE));
    }
}

#endif /* uECC_WORD_SIZE */
#endif /* !uECC_VLI_NATIVE_LITTLE_ENDIAN || uECC_ENABLE_VLI_API */

/* Conversions between the API byte arrays and native words. With
   uECC_VLI_NATIVE_LITTLE_ENDIAN the bytes are already in native order, so they are copied
   (clearing the rest of the last word). API arrays that are a whole number of words are used
   directly as word arrays: points and signatures when uECC_LE_DIRECT, and private keys when
   uECC_LE_DIRECT_PRIVATE (secp160r1's 21-byte private keys are not whole words). */
#if uECC_VLI_NATIVE_LITTLE_ENDIAN
static void vli_fromBytes(uECC_word_t *native, const uint8_t *bytes, int num_bytes) {
    uint8_t *dst = (uint8_t *)native;
    int i;
    for (i = 0; i < (num_bytes + (uECC_WORD_SIZE - 1)) / uECC_WORD_SIZE * uECC_WORD_SIZE; ++i) {
        dst[i] = (i < num_bytes) ? bytes[i] : 0;
    }
}

#define vli_toBytes(bytes, num_bytes, native) \
    uECC_bcopy((bytes), (const uint8_t *)(native), (unsigned)(num_bytes))

/* With 64-bit words, secp160r1 and secp224r1 values are not whole words. */
#define uECC_LE_DIRECT (uECC_WORD_SIZE <= 4)
#define uECC_LE_DIRECT_PRIVATE \
    (uECC_LE_DIRECT && ((uECC_WORD_SIZE == 1) || !uECC_SUPPORTS_secp160r1))
#else
#define vli_fromBytes uECC_vli_bytesToNative
#define vli_toBytes uECC_vli_nativeToBytes
#define uECC_LE_DIRECT 0
#define uECC_LE_DIRECT_PRIVATE 0
#endif

int uECC_make_key(uint8_t *public_key,
                  uint8_t *private_key,
                  uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
#if uECC_LE_DIRECT_PRIVATE
    uECC_word_t *_private = (uECC_word_t *)private_key;
#else
    uECC_word_t _private[uECC_MAX_WORDS];
#endif
#if uECC_LE_DIRECT
    uECC_word_t *_public = (uECC_word_t *)public_key;
#else
    uECC_word_t _public[uECC_MAX_WORDS * 2];
#endif
    uECC_word_t tries;

    for (tries = 0; tries < uECC_RNG_MAX_TRIES; ++tries) {
        if (!uECC_generate_random_int(_private, curve->n, (wordcount_t)BITS_TO_WORDS(curve->num_n_bits))) {
            return 0;
        }

        if (EccPoint_compute_public_key(_public, _private, curve)) {
#if !uECC_LE_DIRECT_PRIVATE
            vli_toBytes(private_key, BITS_TO_BYTES(curve->num_n_bits), _private);
#endif
#if !uECC_LE_DIRECT
            vli_toBytes(public_key, curve->num_bytes, _public);
            vli_toBytes(public_key + curve->num_bytes, curve->num_bytes, _public + curve->num_words);
#endif
            return 1;
        }
    }
    return 0;
}

int uECC_shared_secret(const uint8_t *public_key,
                       const uint8_t *private_key,
                       uint8_t *secret,
                       uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    uECC_word_t _public[uECC_MAX_WORDS * 2];
    uECC_word_t _private[uECC_MAX_WORDS];

    uECC_word_t tmp[uECC_MAX_WORDS];
#if !uECC_MULT_WINDOW
    uECC_word_t *scalar, *other;
    uECC_word_t carry;
#endif
    uECC_word_t *initial_Z = 0;
    wordcount_t num_words = curve->num_words;
    wordcount_t num_bytes = curve->num_bytes;

    vli_fromBytes(_private, private_key, BITS_TO_BYTES(curve->num_n_bits));
    vli_fromBytes(_public, public_key, num_bytes);
    vli_fromBytes(_public + num_words, public_key + num_bytes, num_bytes);

#if uECC_MULT_WINDOW
    if (g_rng_function) {
        if (!uECC_generate_random_int(tmp, curve->p, num_words)) {
            return 0;
        }
        initial_Z = tmp;
    }
#if uECC_USE_P256_MONT
    if (uECC_IS_MONT_CURVE(curve)) {
        p256_to_mont(_public, _public, curve);
        p256_to_mont(_public + num_words, _public + num_words, curve);
    }
#endif
    EccPoint_mult_windowed(_public, _public, _private, initial_Z, curve);
#else
    /* Regularize the bitcount for the private key so that attackers cannot use a side channel
       attack to learn the number of leading zeros. */
    carry = regularize_k(_private, _private, tmp, curve);
    select_ptr(carry, _private, tmp, &scalar, &other);

    /* If an RNG function was specified, try to get a random initial Z value to improve
       protection against side-channel attacks. */
    if (g_rng_function) {
        if (!uECC_generate_random_int(other, curve->p, num_words)) {
            return 0;
        }
        initial_Z = other;
    }

    EccPoint_mult(_public, _public, scalar, initial_Z, curve->num_n_bits + 1, curve);
#endif
    vli_toBytes(secret, num_bytes, _public);
    return !EccPoint_isZero(_public, curve);
}

#if uECC_SUPPORT_COMPRESSED_POINT
void uECC_compress(const uint8_t *public_key, uint8_t *compressed, uECC_Curve curve) {
    wordcount_t i;
    for (i = 0; i < curve->num_bytes; ++i) {
        compressed[i+1] = public_key[i];
    }
#if uECC_VLI_NATIVE_LITTLE_ENDIAN
    compressed[0] = 2 + (public_key[curve->num_bytes] & 0x01);
#else
    compressed[0] = 2 + (public_key[curve->num_bytes * 2 - 1] & 0x01);
#endif
}

void uECC_decompress(const uint8_t *compressed, uint8_t *public_key, uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
#if uECC_LE_DIRECT
    uECC_word_t *point = (uECC_word_t *)public_key;
#else
    uECC_word_t point[uECC_MAX_WORDS * 2];
#endif
    uECC_word_t *y = point + curve->num_words;
#if uECC_LE_DIRECT
    uECC_bcopy(public_key, compressed+1, curve->num_bytes);
#else
    vli_fromBytes(point, compressed + 1, curve->num_bytes);
#endif
    curve->x_side(y, point, curve);
    curve->mod_sqrt(y, curve);

    if ((y[0] & 0x01) != (compressed[0] & 0x01)) {
        uECC_vli_sub(y, curve->p, y, curve->num_words);
    }

#if !uECC_LE_DIRECT
    vli_toBytes(public_key, curve->num_bytes, point);
    vli_toBytes(public_key + curve->num_bytes, curve->num_bytes, y);
#endif
}
#endif /* uECC_SUPPORT_COMPRESSED_POINT */

uECC_VLI_API int uECC_valid_point(const uECC_word_t *point, uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    uECC_word_t tmp1[uECC_MAX_WORDS];
    uECC_word_t tmp2[uECC_MAX_WORDS];
    wordcount_t num_words = curve->num_words;

    /* The point at infinity is invalid. */
    if (EccPoint_isZero(point, curve)) {
        return 0;
    }

    /* x and y must be smaller than p. */
    if (uECC_vli_cmp_unsafe(curve->p, point, num_words) != 1 ||
            uECC_vli_cmp_unsafe(curve->p, point + num_words, num_words) != 1) {
        return 0;
    }

    vli_field_square(tmp1, point + num_words, curve);
#if uECC_USE_P256_MONT
    if (uECC_IS_MONT_CURVE(curve)) {
        p256_to_mont(tmp1, tmp1, curve);
    }
#endif
    curve->x_side(tmp2, point, curve); /* tmp2 = x^3 + ax + b */

    /* Make sure that y^2 == x^3 + ax + b */
    return (int)(uECC_vli_equal(tmp1, tmp2, num_words));
}

int uECC_valid_public_key(const uint8_t *public_key, uECC_Curve curve) {
#if uECC_LE_DIRECT
    uECC_word_t *_public = (uECC_word_t *)public_key;
#else
    uECC_word_t _public[uECC_MAX_WORDS * 2];

    vli_fromBytes(_public, public_key, curve->num_bytes);
    vli_fromBytes(_public + curve->num_words, public_key + curve->num_bytes, curve->num_bytes);
#endif
    return uECC_valid_point(_public, curve);
}

int uECC_compute_public_key(const uint8_t *private_key, uint8_t *public_key, uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
#if uECC_LE_DIRECT_PRIVATE
    uECC_word_t *_private = (uECC_word_t *)private_key;
#else
    uECC_word_t _private[uECC_MAX_WORDS];
#endif
#if uECC_LE_DIRECT
    uECC_word_t *_public = (uECC_word_t *)public_key;
#else
    uECC_word_t _public[uECC_MAX_WORDS * 2];
#endif

#if !uECC_LE_DIRECT_PRIVATE
    vli_fromBytes(_private, private_key, BITS_TO_BYTES(curve->num_n_bits));
#endif

    /* Make sure the private key is in the range [1, n-1]. */
    if (uECC_vli_isZero(_private, (wordcount_t)BITS_TO_WORDS(curve->num_n_bits))) {
        return 0;
    }

    if (uECC_vli_cmp(curve->n, _private, (wordcount_t)BITS_TO_WORDS(curve->num_n_bits)) != 1) {
        return 0;
    }

    /* Compute public key. */
    if (!EccPoint_compute_public_key(_public, _private, curve)) {
        return 0;
    }

#if !uECC_LE_DIRECT
    vli_toBytes(public_key, curve->num_bytes, _public);
    vli_toBytes(public_key + curve->num_bytes, curve->num_bytes, _public + curve->num_words);
#endif
    return 1;
}


/* -------- ECDSA code -------- */

static void bits2int(uECC_word_t *native,
                     const uint8_t *bits,
                     unsigned bits_size,
                     uECC_Curve curve) {
    unsigned num_n_bytes = (unsigned)BITS_TO_BYTES(curve->num_n_bits);
    unsigned num_n_words = (unsigned)BITS_TO_WORDS(curve->num_n_bits);
    int shift;
    uECC_word_t carry;
    uECC_word_t *ptr;

    if (bits_size > num_n_bytes) {
        bits_size = num_n_bytes;
    }

    uECC_vli_clear(native, (wordcount_t)num_n_words);
    vli_fromBytes(native, bits, (int)bits_size);
    if (bits_size * 8 <= (unsigned)curve->num_n_bits) {
        return;
    }
    shift = (int)(bits_size * 8 - (unsigned)curve->num_n_bits);
    carry = 0;
    ptr = native + num_n_words;
    while (ptr-- > native) {
        uECC_word_t temp = *ptr;
        *ptr = (temp >> shift) | carry;
        carry = (uECC_word_t)(temp << (uECC_WORD_BITS - shift));
    }

    /* Reduce mod curve_n */
    if (uECC_vli_cmp_unsafe(curve->n, native, (wordcount_t)num_n_words) != 1) {
        uECC_vli_sub(native, native, curve->n, (wordcount_t)num_n_words);
    }
}

static int uECC_sign_with_k_internal(const uint8_t *private_key,
                            const uint8_t *message_hash,
                            unsigned hash_size,
                            uECC_word_t *k,
                            uint8_t *signature,
                            uECC_Curve curve) {

    uECC_word_t tmp[uECC_MAX_WORDS];
    uECC_word_t s[uECC_MAX_WORDS];
#if !uECC_FIXED_BASE_COMB && !uECC_MULT_WINDOW
    uECC_word_t *scalar, *other;
    uECC_word_t carry;
    bitcount_t num_n_bits = curve->num_n_bits;
#endif
    uECC_word_t *initial_Z = 0;
#if uECC_LE_DIRECT
    uECC_word_t *p = (uECC_word_t *)signature;
#else
    uECC_word_t p[uECC_MAX_WORDS * 2];
#endif
    wordcount_t num_words = curve->num_words;
    wordcount_t num_n_words = (wordcount_t)BITS_TO_WORDS(curve->num_n_bits);

    /* Make sure 0 < k < curve_n */
    if (uECC_vli_isZero(k, num_words) || uECC_vli_cmp(curve->n, k, num_n_words) != 1) {
        return 0;
    }

#if uECC_FIXED_BASE_COMB
    if (g_rng_function) {
        if (!uECC_generate_random_int(tmp, curve->p, num_words)) {
            return 0;
        }
        initial_Z = tmp;
    }
    EccPoint_mult_comb_G(p, k, initial_Z, curve);
#elif uECC_MULT_WINDOW
    if (g_rng_function) {
        if (!uECC_generate_random_int(tmp, curve->p, num_words)) {
            return 0;
        }
        initial_Z = tmp;
    }
#if uECC_USE_P256_MONT
    if (uECC_IS_MONT_CURVE(curve)) {
#if (uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18)
        p256_load_const(p, p256_mont_G, 2 * num_words_secp256r1);
        EccPoint_mult_windowed(p, p, k, initial_Z, curve);
#else
        EccPoint_mult_windowed(p, p256_mont_G, k, initial_Z, curve);
#endif
    } else
#endif
    {
        EccPoint_mult_windowed(p, curve->G, k, initial_Z, curve);
    }
#else
    carry = regularize_k(k, tmp, s, curve);
    select_ptr(carry, tmp, s, &scalar, &other);
    /* If an RNG function was specified, try to get a random initial Z value to improve
       protection against side-channel attacks. */
    if (g_rng_function) {
        if (!uECC_generate_random_int(other, curve->p, num_words)) {
            return 0;
        }
        initial_Z = other;
    }
    EccPoint_mult(p, curve->G, scalar, initial_Z, num_n_bits + 1, curve);
#endif
    if (uECC_vli_isZero(p, num_words)) {
        return 0;
    }

    /* If an RNG function was specified, get a random number
       to prevent side channel analysis of k. */
    if (!g_rng_function) {
        uECC_vli_clear(tmp, num_n_words);
        tmp[0] = 1;
    } else if (!uECC_generate_random_int(tmp, curve->n, num_n_words)) {
        return 0;
    }

    /* Prevent side channel analysis of uECC_vli_modInv() to determine
       bits of k / the private key by premultiplying by a random number.
       The arithmetic mod n uses Montgomery multiplication, M(a, b) = a * b / R
       (R = 2^(uECC_WORD_BITS * num_n_words)); the powers of R are arranged to cancel
       out, so that no Montgomery-form constants are needed. */
#if (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_ARM_COMPACT_L1
    vli_montMult(k, k, tmp, curve->n, num_n_words);    /* k' = rand * k / R */
    vli_montReduce(k, k, curve->n, num_n_words);       /* k' = rand * k / R^2 */
    vli_montReduce(k, k, curve->n, num_n_words);       /* k' = rand * k / R^3 */
    uECC_vli_modInv(k, k, curve->n, num_n_words);      /* k = R^3 / (rand * k) */
    vli_montMult(k, k, tmp, curve->n, num_n_words);    /* k = R^2 / k */
#else
    uECC_vli_modMult(k, k, tmp, curve->n, num_n_words); /* k' = rand * k */
    uECC_vli_modInv(k, k, curve->n, num_n_words);       /* k = 1 / k' */
    uECC_vli_modMult(k, k, tmp, curve->n, num_n_words); /* k = 1 / k */
#endif

#if !uECC_LE_DIRECT
    vli_toBytes(signature, curve->num_bytes, p); /* store r */
#endif

    vli_fromBytes(tmp, private_key, BITS_TO_BYTES(curve->num_n_bits)); /* tmp = d */

    s[num_n_words - 1] = 0;
    uECC_vli_set(s, p, num_words);
#if (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_ARM_COMPACT_L1
    vli_montMult(s, s, tmp, curve->n, num_n_words);    /* s = r * d / R */

    bits2int(tmp, message_hash, hash_size, curve);
    vli_montReduce(tmp, tmp, curve->n, num_n_words);   /* tmp = e / R */
    uECC_vli_modAdd(s, tmp, s, curve->n, num_n_words); /* s = (e + r * d) / R */
    vli_montMult(s, s, k, curve->n, num_n_words);      /* s = (e + r * d) / k */
#else
    uECC_vli_modMult(s, tmp, s, curve->n, num_n_words); /* s = r*d */

    bits2int(tmp, message_hash, hash_size, curve);
    uECC_vli_modAdd(s, tmp, s, curve->n, num_n_words); /* s = e + r*d */
    uECC_vli_modMult(s, s, k, curve->n, num_n_words);  /* s = (e + r*d) / k */
#endif
    if (curve->num_n_bits > (bitcount_t)curve->num_bytes * 8) {
        bitcount_t max_bits = (bitcount_t)curve->num_bytes * 8;
        wordcount_t w = (wordcount_t)(max_bits >> uECC_WORD_BITS_SHIFT);
        uECC_word_t overflow = s[w] >> (max_bits & uECC_WORD_BITS_MASK);
        while (++w < num_n_words) {
            overflow |= s[w];
        }
        if (overflow) {
            return 0;
        }
    }
    vli_toBytes(signature + curve->num_bytes, curve->num_bytes, s);
    return 1;
}

/* For testing - sign with an explicitly specified k value */
int uECC_sign_with_k(const uint8_t *private_key,
                            const uint8_t *message_hash,
                            unsigned hash_size,
                            const uint8_t *k,
                            uint8_t *signature,
                            uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    uECC_word_t k2[uECC_MAX_WORDS];
    bits2int(k2, k, (unsigned)BITS_TO_BYTES(curve->num_n_bits), curve);
    return uECC_sign_with_k_internal(private_key, message_hash, hash_size, k2, signature, curve);
}

int uECC_sign(const uint8_t *private_key,
              const uint8_t *message_hash,
              unsigned hash_size,
              uint8_t *signature,
              uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    uECC_word_t k[uECC_MAX_WORDS];
    uECC_word_t tries;

    for (tries = 0; tries < uECC_RNG_MAX_TRIES; ++tries) {
        if (!uECC_generate_random_int(k, curve->n, (wordcount_t)BITS_TO_WORDS(curve->num_n_bits))) {
            return 0;
        }

        if (uECC_sign_with_k_internal(private_key, message_hash, hash_size, k, signature, curve)) {
            return 1;
        }
    }
    return 0;
}

/* Compute an HMAC using K as a key (as in RFC 6979). Note that K is always
   the same size as the hash result size. */
static void HMAC_init(const uECC_HashContext *hash_context, const uint8_t *K) {
    uint8_t *pad = hash_context->tmp + 2 * hash_context->result_size;
    unsigned i;
    for (i = 0; i < hash_context->result_size; ++i)
        pad[i] = K[i] ^ 0x36;
    for (; i < hash_context->block_size; ++i)
        pad[i] = 0x36;

    hash_context->init_hash(hash_context);
    hash_context->update_hash(hash_context, pad, hash_context->block_size);
}

static void HMAC_update(const uECC_HashContext *hash_context,
                        const uint8_t *message,
                        unsigned message_size) {
    hash_context->update_hash(hash_context, message, message_size);
}

static void HMAC_finish(const uECC_HashContext *hash_context,
                        const uint8_t *K,
                        uint8_t *result) {
    uint8_t *pad = hash_context->tmp + 2 * hash_context->result_size;
    unsigned i;
    for (i = 0; i < hash_context->result_size; ++i)
        pad[i] = K[i] ^ 0x5c;
    for (; i < hash_context->block_size; ++i)
        pad[i] = 0x5c;

    hash_context->finish_hash(hash_context, result);

    hash_context->init_hash(hash_context);
    hash_context->update_hash(hash_context, pad, hash_context->block_size);
    hash_context->update_hash(hash_context, result, hash_context->result_size);
    hash_context->finish_hash(hash_context, result);
}

/* V = HMAC_K(V) */
static void update_V(const uECC_HashContext *hash_context, uint8_t *K, uint8_t *V) {
    HMAC_init(hash_context, K);
    HMAC_update(hash_context, V, hash_context->result_size);
    HMAC_finish(hash_context, K, V);
}

/* Deterministic signing, similar to RFC 6979. Differences are:
    * We just use H(m) directly rather than bits2octets(H(m))
      (it is not reduced modulo curve_n).
    * We generate a value for k (aka T) directly rather than converting endianness.

   Layout of hash_context->tmp: <K> | <V> | (1 byte overlapped 0x00 or 0x01) / <HMAC pad> */
int uECC_sign_deterministic(const uint8_t *private_key,
                            const uint8_t *message_hash,
                            unsigned hash_size,
                            const uECC_HashContext *hash_context,
                            uint8_t *signature,
                            uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    uint8_t *K = hash_context->tmp;
    uint8_t *V = K + hash_context->result_size;
    wordcount_t num_bytes = curve->num_bytes;
    wordcount_t num_n_words = (wordcount_t)BITS_TO_WORDS(curve->num_n_bits);
    bitcount_t num_n_bits = curve->num_n_bits;
    uECC_word_t tries;
    unsigned i;
    for (i = 0; i < hash_context->result_size; ++i) {
        V[i] = 0x01;
        K[i] = 0;
    }

    /* K = HMAC_K(V || 0x00 || int2octets(x) || h(m)) */
    HMAC_init(hash_context, K);
    V[hash_context->result_size] = 0x00;
    HMAC_update(hash_context, V, hash_context->result_size + 1);
    HMAC_update(hash_context, private_key, (unsigned)num_bytes);
    HMAC_update(hash_context, message_hash, hash_size);
    HMAC_finish(hash_context, K, K);

    update_V(hash_context, K, V);

    /* K = HMAC_K(V || 0x01 || int2octets(x) || h(m)) */
    HMAC_init(hash_context, K);
    V[hash_context->result_size] = 0x01;
    HMAC_update(hash_context, V, hash_context->result_size + 1);
    HMAC_update(hash_context, private_key, (unsigned)num_bytes);
    HMAC_update(hash_context, message_hash, hash_size);
    HMAC_finish(hash_context, K, K);

    update_V(hash_context, K, V);

    for (tries = 0; tries < uECC_RNG_MAX_TRIES; ++tries) {
        uECC_word_t T[uECC_MAX_WORDS];
        uint8_t *T_ptr = (uint8_t *)T;
        wordcount_t T_bytes = 0;
        for (;;) {
            update_V(hash_context, K, V);
            for (i = 0; i < hash_context->result_size; ++i) {
                T_ptr[T_bytes++] = V[i];
                if (T_bytes >= num_n_words * uECC_WORD_SIZE) {
                    goto filled;
                }
            }
        }
    filled:
        if ((bitcount_t)num_n_words * uECC_WORD_SIZE * 8 > num_n_bits) {
            uECC_word_t mask = (uECC_word_t)-1;
            T[num_n_words - 1] &=
                mask >> ((bitcount_t)(num_n_words * uECC_WORD_SIZE * 8 - num_n_bits));
        }

        if (uECC_sign_with_k_internal(private_key, message_hash, hash_size, T, signature, curve)) {
            return 1;
        }

        /* K = HMAC_K(V || 0x00) */
        HMAC_init(hash_context, K);
        V[hash_context->result_size] = 0x00;
        HMAC_update(hash_context, V, hash_context->result_size + 1);
        HMAC_finish(hash_context, K, K);

        update_V(hash_context, K, V);
    }
    return 0;
}

static bitcount_t smax(bitcount_t a, bitcount_t b) {
    return (a > b ? a : b);
}

#if (uECC_VERIFY_METHOD == 1) || (uECC_VERIFY_METHOD == 2) || uECC_USE_SECP256K1_GLV
/* Complete affine-to-Jacobian mixed addition R += (+-P) for public verification points.
   Handles R == O (z == 0), R == P (doubling), and R == -P (cancellation to O). */
#if defined(__GNUC__)
__attribute__((noinline))
#endif
static void verify_add_affine(uECC_word_t *rx,
                              uECC_word_t *ry,
                              uECC_word_t *z,
                              const uECC_word_t *px,
                              const uECC_word_t *py,
                              int neg,
                              uECC_Curve curve) {
    uECC_word_t tx[uECC_MAX_WORDS];
    uECC_word_t ty[uECC_MAX_WORDS];
    uECC_word_t tz[uECC_MAX_WORDS];
    wordcount_t num_words = curve->num_words;

    uECC_vli_set(tx, px, num_words);
    if (neg && !uECC_vli_isZero(py, num_words)) {
        uECC_vli_sub(ty, curve->p, py, num_words);
    } else {
        uECC_vli_set(ty, py, num_words);
    }

    if (uECC_vli_isZero(z, num_words)) {
        uECC_vli_set(rx, tx, num_words);
        uECC_vli_set(ry, ty, num_words);
        vli_field_set_one(z, curve);
        return;
    }

    apply_z(tx, ty, z, curve);
    uECC_vli_modSub(tz, rx, tx, curve->p, num_words); /* Z = x2 - x1 */
    if (uECC_vli_isZero(tz, num_words)) {
        if (uECC_vli_equal(ry, ty, num_words)) {
            curve->double_jacobian(rx, ry, z, curve);
        } else {
            uECC_vli_clear(z, num_words); /* R + (-R) = O */
        }
    } else {
        XYcZ_add(tx, ty, rx, ry, tx, curve);
        vli_field_mult(z, z, tz, curve);
    }
}
#endif

#if ((uECC_VERIFY_METHOD == 1) && uECC_NEED_NON_GLV_VERIFY) || (uECC_USE_SECP256K1_GLV && (uECC_VERIFY_METHOD != 2))
/* Encode non-negative (u1, u2) into Solinas Joint Sparse Form (joint density 0.5).
   Each column j is packed as a 4-bit code in jsf[j >> 1]:
     bits 0..2: point index (0=none, 1=G, 2=Q, 3=G+Q, 4=G-Q)
     bit 3:     1 if the selected point is negated, 0 otherwise.
   Returns the number of columns (at most max(bits(u1), bits(u2)) + 1). */
static bitcount_t jsf_encode(uint8_t *jsf,
                             const uECC_word_t *u1,
                             const uECC_word_t *u2,
                             bitcount_t num_n_bits,
                             wordcount_t num_n_words) {
    const uECC_word_t *u[2];
    bitcount_t max_bits = smax(uECC_vli_numBits(u1, num_n_words),
                               uECC_vli_numBits(u2, num_n_words));
    bitcount_t j = 0;
    uint8_t d[2] = {0, 0};
    uint8_t w[2];
    int k;

    u[0] = u1;
    u[1] = u2;
    for (k = 0; k < 2; ++k) {
        w[k] = (uint8_t)((!!uECC_vli_testBit(u[k], 0)) |
                         ((!!uECC_vli_testBit(u[k], 1)) << 1));
    }

    while (j < max_bits || d[0] || d[1]) {
        uint8_t m[2];
        int8_t s[2];
        uint8_t code;

        for (k = 0; k < 2; ++k) {
            if (j + 2 < num_n_bits && uECC_vli_testBit(u[k], j + 2)) {
                w[k] |= 4;
            }
            m[k] = (uint8_t)(w[k] + d[k]);
        }
        for (k = 0; k < 2; ++k) {
            int8_t sk = 0;
            if (m[k] & 1) {
                sk = (m[k] & 2) ? -1 : 1;
                if (((m[k] & 7) == 3 || (m[k] & 7) == 5) && ((m[1 - k] & 3) == 2)) {
                    sk = (int8_t)-sk;
                }
            }
            s[k] = sk;
            d[k] = (uint8_t)((int)((w[k] & 1) + d[k]) - sk) >> 1;
            w[k] >>= 1;
        }

        code = (uint8_t)(s[0] ? (s[1] ? (s[0] == s[1] ? 3 : 4) : 1) : (s[1] ? 2 : 0));
        if (s[0] < 0 || (s[0] == 0 && s[1] < 0)) {
            code |= 8;
        }
        if (j & 1) {
            jsf[j >> 1] |= (uint8_t)(code << 4);
        } else {
            jsf[j >> 1] = code;
        }
        ++j;
    }
    return j;
}
#endif

#if (uECC_VERIFY_METHOD == 1) && uECC_NEED_NON_GLV_VERIFY
/* Computes (rx, *, z) = u1*G + u2*Q in Jacobian coordinates using JSF.
   Kept separate from uECC_verify() so its stack frame (including jsf[]) does not
   overlap with uECC_vli_modInv(). Sets z = 0 if the result is the point at infinity. */
#if defined(__GNUC__)
__attribute__((noinline))
#endif
static void EccPoint_double_mult_jsf(uECC_word_t *rx,
                                     uECC_word_t *z,
                                     const uECC_word_t *u1,
                                     const uECC_word_t *u2,
                                     const uECC_word_t *G,
                                     const uECC_word_t *Q,
                                     const uECC_word_t *sum,
                                     const uECC_word_t *diff,
                                     uECC_Curve curve) {
    uECC_word_t ry[uECC_MAX_WORDS];
    uint8_t jsf[(uECC_MAX_WORDS * uECC_WORD_BITS) / 2 + 1];
    const uECC_word_t *points[5];
    wordcount_t num_words = curve->num_words;
    wordcount_t num_n_words = (wordcount_t)BITS_TO_WORDS(curve->num_n_bits);
    bitcount_t i;

    points[0] = 0;
    points[1] = G;
    points[2] = Q;
    points[3] = sum;
    points[4] = diff;

    i = jsf_encode(jsf, u1, u2, curve->num_n_bits, num_n_words);
    uECC_vli_clear(z, num_words); /* Start at point at infinity (Z = 0). */

    while (--i >= 0) {
        uint8_t code = (i & 1) ? (uint8_t)(jsf[i >> 1] >> 4)
                               : (uint8_t)(jsf[i >> 1] & 0x0F);
        const uECC_word_t *point = points[code & 7];

        curve->double_jacobian(rx, ry, z, curve);

        if (point) {
            verify_add_affine(rx, ry, z, point, point + num_words, (code & 8) != 0, curve);
        }
    }
}
#endif /* uECC_VERIFY_METHOD == 1 */

#if (uECC_VERIFY_METHOD == 2)
/* Encode non-negative scalar k into 4-bit wNAF digits in {0, +-1, +-3, +-5, +-7},
   packed as 4-bit nibbles in naf[j >> 1]:
     0: zero digit
     1..4: +1, +3, +5, +7 (index = (code & 7) - 1)
     9..12: -1, -3, -5, -7 (bit 3 = sign).
   Returns length (at most max_bits + 1). */
static bitcount_t wnaf4_encode(uint8_t *naf, const uECC_word_t *k, bitcount_t max_bits) {
    bitcount_t nbytes = (bitcount_t)((max_bits + 2) / 2);
    bitcount_t j = 0, last = -1;
    int c = 0;

    for (j = 0; j < nbytes; ++j) {
        naf[j] = 0;
    }
    j = 0;
    while (j < max_bits || c) {
        int b0 = (j < max_bits && uECC_vli_testBit(k, j)) ? 1 : 0;
        if (((b0 + c) & 1) == 0) {
            c = (b0 + c) >> 1;
            ++j;
        } else {
            int win = b0;
            int t, val;
            uint8_t code;
            for (t = 1; t < 4; ++t) {
                if (j + t < max_bits && uECC_vli_testBit(k, j + t)) {
                    win |= (1 << t);
                }
            }
            val = win + c;
            if (val >= 8) {
                code = (uint8_t)(((16 - val) >> 1) + 1) | 8;
                c = 1;
            } else {
                code = (uint8_t)((val >> 1) + 1);
                c = 0;
            }
            if (j & 1) {
                naf[j >> 1] |= (uint8_t)(code << 4);
            } else {
                naf[j >> 1] |= code;
            }
            last = j;
            j += 4;
        }
    }
    return last + 1;
}

static uint8_t nibble_get(const uint8_t *buf, bitcount_t i) {
    return (i & 1) ? (uint8_t)(buf[i >> 1] >> 4) : (uint8_t)(buf[i >> 1] & 0x0F);
}

/* Precompute Co-Z odd multiples {3P, 5P, 7P} into tab[0..2] (each 2*nw words).
   Stores cumulative Z product in z_out and per-step deltas in dz[0..2]. */
static void precomp_odd3_coz(uECC_word_t *tab,
                             uECC_word_t *dz,
                             uECC_word_t *z_out,
                             const uECC_word_t *P,
                             uECC_Curve curve) {
    uECC_word_t x2[uECC_MAX_WORDS], y2[uECC_MAX_WORDS];
    uECC_word_t px[uECC_MAX_WORDS], py[uECC_MAX_WORDS], sub[uECC_MAX_WORDS];
    wordcount_t nw = curve->num_words;
    int i;

    /* (x2, y2, z_out) = 2P */
    uECC_vli_set(x2, P, nw);
    uECC_vli_set(y2, P + nw, nw);
    vli_field_set_one(z_out, curve);
    curve->double_jacobian(x2, y2, z_out, curve);

    /* Scale P to Z = z_out */
    uECC_vli_set(px, P, nw);
    uECC_vli_set(py, P + nw, nw);
    apply_z(px, py, z_out, curve);

    for (i = 0; i < 3; ++i) {
        uECC_word_t *dst = tab + (unsigned)(2 * i) * (unsigned)nw;
        uECC_word_t *dzi = dz + (unsigned)i * (unsigned)nw;
        uECC_vli_modSub(dzi, px, x2, curve->p, nw);
        XYcZ_add(x2, y2, px, py, sub, curve);
        uECC_vli_set(dst, px, nw);
        uECC_vli_set(dst + nw, py, nw);
        vli_field_mult(z_out, z_out, dzi, curve);
    }
}

static void finish_odd3_affine(uECC_word_t *tab,
                               const uECC_word_t *dz,
                               uECC_word_t *z_inv,
                               uECC_Curve curve) {
    wordcount_t nw = curve->num_words;
    int i;
    for (i = 2; i >= 0; --i) {
        uECC_word_t *dst = tab + (unsigned)(2 * i) * (unsigned)nw;
        apply_z(dst, dst + nw, z_inv, curve);
        if (i > 0) {
            vli_field_mult(z_inv, z_inv, dz + (unsigned)i * (unsigned)nw, curve);
        }
    }
}

/* Precompute affine {3G, 5G, 7G} and {3Q, 5Q, 7Q} using a single batch uECC_vli_modInv().
   Kept out-of-line so dz[] and uECC_vli_modInv() do not overlap with naf[] on the stack.
   Returns 0 if Z_all == 0 (invalid/degenerate Q). */
#if defined(__GNUC__)
__attribute__((noinline))
#endif
static int precomp_wnaf4_tables(uECC_word_t *tabG,
                                uECC_word_t *tabQ,
                                const uECC_word_t *G,
                                const uECC_word_t *Q,
                                uECC_Curve curve) {
    uECC_word_t dzG[3 * uECC_MAX_WORDS];
    uECC_word_t dzQ[3 * uECC_MAX_WORDS];
    uECC_word_t zG[uECC_MAX_WORDS], zQ[uECC_MAX_WORDS];
    uECC_word_t zAll[uECC_MAX_WORDS], zInv[uECC_MAX_WORDS];
    wordcount_t nw = curve->num_words;

    precomp_odd3_coz(tabG, dzG, zG, G, curve);
    precomp_odd3_coz(tabQ, dzQ, zQ, Q, curve);
    vli_field_mult(zAll, zG, zQ, curve);
    if (uECC_vli_isZero(zAll, nw)) {
        return 0;
    }
    vli_field_inv(zAll, curve);
    vli_field_mult(zInv, zAll, zQ, curve);
    finish_odd3_affine(tabG, dzG, zInv, curve);
    vli_field_mult(zInv, zAll, zG, curve);
    finish_odd3_affine(tabQ, dzQ, zInv, curve);
    return 1;
}

#if uECC_NEED_NON_GLV_VERIFY
#if defined(__GNUC__)
__attribute__((noinline))
#endif
static void EccPoint_double_mult_wnaf4_loop(uECC_word_t *rx,
                                            uECC_word_t *z,
                                            const uECC_word_t *u1,
                                            const uECC_word_t *u2,
                                            const uECC_word_t *G,
                                            const uECC_word_t *Q,
                                            const uECC_word_t *tabG,
                                            const uECC_word_t *tabQ,
                                            uECC_Curve curve) {
    uECC_word_t ry[uECC_MAX_WORDS];
    uint8_t naf1[(uECC_MAX_WORDS * uECC_WORD_BITS) / 2 + 1];
    uint8_t naf2[(uECC_MAX_WORDS * uECC_WORD_BITS) / 2 + 1];
    wordcount_t nw = curve->num_words;
    bitcount_t l1 = wnaf4_encode(naf1, u1, curve->num_n_bits);
    bitcount_t l2 = wnaf4_encode(naf2, u2, curve->num_n_bits);
    bitcount_t i = smax(l1, l2);

    uECC_vli_clear(z, nw);
    while (--i >= 0) {
        curve->double_jacobian(rx, ry, z, curve);
        if (i < l1) {
            uint8_t code = nibble_get(naf1, i);
            if (code) {
                uint8_t idx = (uint8_t)(code & 7) - 1;
                const uECC_word_t *pt = (idx == 0) ? G : (tabG + (unsigned)(2 * (idx - 1)) * (unsigned)nw);
                verify_add_affine(rx, ry, z, pt, pt + nw, (code & 8) != 0, curve);
            }
        }
        if (i < l2) {
            uint8_t code = nibble_get(naf2, i);
            if (code) {
                uint8_t idx = (uint8_t)(code & 7) - 1;
                const uECC_word_t *pt = (idx == 0) ? Q : (tabQ + (unsigned)(2 * (idx - 1)) * (unsigned)nw);
                verify_add_affine(rx, ry, z, pt, pt + nw, (code & 8) != 0, curve);
            }
        }
    }
}

#if defined(__GNUC__)
__attribute__((noinline))
#endif
static int EccPoint_double_mult_wnaf4(uECC_word_t *rx,
                                      uECC_word_t *z,
                                      const uECC_word_t *u1,
                                      const uECC_word_t *u2,
                                      const uECC_word_t *G,
                                      const uECC_word_t *Q,
                                      uECC_Curve curve) {
    uECC_word_t tabG[3 * 2 * uECC_MAX_WORDS];
    uECC_word_t tabQ[3 * 2 * uECC_MAX_WORDS];

    if (!precomp_wnaf4_tables(tabG, tabQ, G, Q, curve)) {
        return 0;
    }
    EccPoint_double_mult_wnaf4_loop(rx, z, u1, u2, G, Q, tabG, tabQ, curve);
    return 1;
}
#endif /* uECC_NEED_NON_GLV_VERIFY */
#endif /* uECC_VERIFY_METHOD == 2 */

#if uECC_USE_SECP256K1_GLV
/* secp256k1 GLV endomorphism constants: phi(x, y) = (beta * x mod p, y) = lambda * (x, y).
   Stored in ROM / AVR PROGMEM and copied to RAM via glv_load_const() so AVR PROGMEM
   and PIC18 RAM-only assembly both work with 0 static RAM. */
static const uECC_word_t glv_k1_beta[num_words_secp256k1] uECC_COMB_PROGMEM = {
    BYTES_TO_WORDS_8(EE, 01, 95, 71, 28, 6C, 39, C1),
    BYTES_TO_WORDS_8(95, 89, F5, 12, 75, 49, F0, 9C),
    BYTES_TO_WORDS_8(E9, 34, 34, AC, 9E, 47, 64, 6E),
    BYTES_TO_WORDS_8(10, 07, 7C, 65, 2B, 6A, E9, 7A)
};
static const uECC_word_t glv_k1_g1[num_words_secp256k1] uECC_COMB_PROGMEM = {
    BYTES_TO_WORDS_8(31, B0, DB, 45, 9A, 20, 93, E8),
    BYTES_TO_WORDS_8(7F, CA, E8, 71, 14, 8A, AA, 3D),
    BYTES_TO_WORDS_8(15, EB, 84, 92, E4, 90, 6C, E8),
    BYTES_TO_WORDS_8(CD, 6B, D4, A7, 21, D2, 86, 30)
};
static const uECC_word_t glv_k1_g2[num_words_secp256k1] uECC_COMB_PROGMEM = {
    BYTES_TO_WORDS_8(71, 7F, C4, 8A, AE, B4, 71, 15),
    BYTES_TO_WORDS_8(C6, 06, F5, 9D, AC, 08, 12, 22),
    BYTES_TO_WORDS_8(C4, E4, BF, 0A, A9, 7F, 54, 6F),
    BYTES_TO_WORDS_8(28, 88, 0E, 01, D6, 7E, 43, E4)
};
static const uECC_word_t glv_k1_a1[num_words_secp256k1] uECC_COMB_PROGMEM = {
    BYTES_TO_WORDS_8(15, EB, 84, 92, E4, 90, 6C, E8),
    BYTES_TO_WORDS_8(CD, 6B, D4, A7, 21, D2, 86, 30),
    BYTES_TO_WORDS_8(00, 00, 00, 00, 00, 00, 00, 00),
    BYTES_TO_WORDS_8(00, 00, 00, 00, 00, 00, 00, 00)
};
static const uECC_word_t glv_k1_mb1[num_words_secp256k1] uECC_COMB_PROGMEM = {
    BYTES_TO_WORDS_8(C3, E4, BF, 0A, A9, 7F, 54, 6F),
    BYTES_TO_WORDS_8(28, 88, 0E, 01, D6, 7E, 43, E4),
    BYTES_TO_WORDS_8(00, 00, 00, 00, 00, 00, 00, 00),
    BYTES_TO_WORDS_8(00, 00, 00, 00, 00, 00, 00, 00)
};
static const uECC_word_t glv_k1_a2[num_words_secp256k1] uECC_COMB_PROGMEM = {
    BYTES_TO_WORDS_8(D8, CF, 44, 9D, 8D, 10, C1, 57),
    BYTES_TO_WORDS_8(F6, F3, E2, A8, F7, 50, CA, 14),
    BYTES_TO_WORDS_8(01, 00, 00, 00, 00, 00, 00, 00),
    BYTES_TO_WORDS_8(00, 00, 00, 00, 00, 00, 00, 00)
};

static void glv_load_const(uECC_word_t *dst, const uECC_word_t *src, wordcount_t nw) {
    wordcount_t i;
    for (i = 0; i < nw; ++i) {
        dst[i] = uECC_COMB_READ_WORD(src + i);
    }
}

/* Split k into k1, k2 with |k1|, |k2| < 2^128 and (-1)^neg1*k1 + (-1)^neg2*k2*lambda == k (mod n). */
static void glv_split_secp256k1(uECC_word_t *k1, int *neg1,
                                uECC_word_t *k2, int *neg2,
                                const uECC_word_t *k) {
    const wordcount_t nw = num_words_secp256k1;
    const wordcount_t half = (wordcount_t)(num_words_secp256k1 / 2);
    uECC_word_t prod[num_words_secp256k1 * 2];
    uECC_word_t c1[num_words_secp256k1], c2[num_words_secp256k1];
    uECC_word_t rom[num_words_secp256k1], zero[num_words_secp256k1];
    wordcount_t i;
    uECC_word_t msb_mask = (uECC_word_t)1 << (uECC_WORD_BITS - 1);

    uECC_vli_clear(zero, nw);

    /* c1 = round(k * g1 / 2^384) */
    glv_load_const(rom, glv_k1_g1, nw);
    uECC_vli_mult(prod, k, rom, nw);
    uECC_vli_clear(c1, nw);
    for (i = 0; i < half; ++i) {
        c1[i] = prod[nw + half + i];
    }
    if (prod[nw + half - 1] & msb_mask) {
        uECC_vli_clear(rom, nw);
        rom[0] = 1;
        uECC_vli_add(c1, c1, rom, nw);
    }

    /* c2 = round(k * g2 / 2^384) */
    glv_load_const(rom, glv_k1_g2, nw);
    uECC_vli_mult(prod, k, rom, nw);
    uECC_vli_clear(c2, nw);
    for (i = 0; i < half; ++i) {
        c2[i] = prod[nw + half + i];
    }
    if (prod[nw + half - 1] & msb_mask) {
        uECC_vli_clear(rom, nw);
        rom[0] = 1;
        uECC_vli_add(c2, c2, rom, nw);
    }

    /* k2 = c1 * (-b1) - c2 * a1 (mod 2^256; since b2 == a1) */
    glv_load_const(rom, glv_k1_mb1, nw);
    uECC_vli_mult(prod, c1, rom, nw);
    uECC_vli_set(k2, prod, nw);
    glv_load_const(rom, glv_k1_a1, nw);
    uECC_vli_mult(prod, c2, rom, nw);
    uECC_vli_sub(k2, k2, prod, nw);
    *neg2 = (k2[nw - 1] & msb_mask) ? 1 : 0;
    if (*neg2) {
        uECC_vli_sub(k2, zero, k2, nw);
    }

    /* k1 = k - c1 * a1 - c2 * a2 (mod 2^256; rom still holds a1) */
    uECC_vli_mult(prod, c1, rom, nw);
    uECC_vli_sub(k1, k, prod, nw);
    glv_load_const(rom, glv_k1_a2, nw);
    uECC_vli_mult(prod, c2, rom, nw);
    uECC_vli_sub(k1, k1, prod, nw);
    *neg1 = (k1[nw - 1] & msb_mask) ? 1 : 0;
    if (*neg1) {
        uECC_vli_sub(k1, zero, k1, nw);
    }
}

#if (uECC_VERIFY_METHOD == 2)
#if defined(__GNUC__)
__attribute__((noinline))
#endif
static void EccPoint_double_mult_glv_wnaf4_loop(uECC_word_t *rx,
                                                uECC_word_t *z,
                                                const uECC_word_t *k1a, int n1a,
                                                const uECC_word_t *k1b, int n1b,
                                                const uECC_word_t *k2a, int n2a,
                                                const uECC_word_t *k2b, int n2b,
                                                const uECC_word_t *Q,
                                                const uECC_word_t *tabG,
                                                const uECC_word_t *tabQ,
                                                uECC_Curve curve) {
    uECC_word_t ry[uECC_MAX_WORDS], phi_x[uECC_MAX_WORDS], beta[num_words_secp256k1];
    uint8_t nG1[65], nG2[65], nQ1[65], nQ2[65];
    wordcount_t nw = curve->num_words;
    bitcount_t l1a = wnaf4_encode(nG1, k1a, 128);
    bitcount_t l1b = wnaf4_encode(nG2, k1b, 128);
    bitcount_t l2a = wnaf4_encode(nQ1, k2a, 128);
    bitcount_t l2b = wnaf4_encode(nQ2, k2b, 128);
    bitcount_t i = smax(smax(l1a, l1b), smax(l2a, l2b));

    glv_load_const(beta, glv_k1_beta, num_words_secp256k1);
    uECC_vli_clear(z, nw);

    while (--i >= 0) {
        curve->double_jacobian(rx, ry, z, curve);
        if (i < l1a) {
            uint8_t code = nibble_get(nG1, i);
            if (code) {
                uint8_t idx = (uint8_t)(code & 7) - 1;
                const uECC_word_t *pt = (idx == 0) ? curve->G : (tabG + (unsigned)(2 * (idx - 1)) * (unsigned)nw);
                verify_add_affine(rx, ry, z, pt, pt + nw, ((code & 8) != 0) ^ n1a, curve);
            }
        }
        if (i < l1b) {
            uint8_t code = nibble_get(nG2, i);
            if (code) {
                uint8_t idx = (uint8_t)(code & 7) - 1;
                const uECC_word_t *pt = (idx == 0) ? curve->G : (tabG + (unsigned)(2 * (idx - 1)) * (unsigned)nw);
                vli_field_mult(phi_x, pt, beta, curve);
                verify_add_affine(rx, ry, z, phi_x, pt + nw, ((code & 8) != 0) ^ n1b, curve);
            }
        }
        if (i < l2a) {
            uint8_t code = nibble_get(nQ1, i);
            if (code) {
                uint8_t idx = (uint8_t)(code & 7) - 1;
                const uECC_word_t *pt = (idx == 0) ? Q : (tabQ + (unsigned)(2 * (idx - 1)) * (unsigned)nw);
                verify_add_affine(rx, ry, z, pt, pt + nw, ((code & 8) != 0) ^ n2a, curve);
            }
        }
        if (i < l2b) {
            uint8_t code = nibble_get(nQ2, i);
            if (code) {
                uint8_t idx = (uint8_t)(code & 7) - 1;
                const uECC_word_t *pt = (idx == 0) ? Q : (tabQ + (unsigned)(2 * (idx - 1)) * (unsigned)nw);
                vli_field_mult(phi_x, pt, beta, curve);
                verify_add_affine(rx, ry, z, phi_x, pt + nw, ((code & 8) != 0) ^ n2b, curve);
            }
        }
    }
}

#if defined(__GNUC__)
__attribute__((noinline))
#endif
static int EccPoint_double_mult_glv(uECC_word_t *rx,
                                    uECC_word_t *z,
                                    const uECC_word_t *u1,
                                    const uECC_word_t *u2,
                                    const uECC_word_t *Q,
                                    uECC_Curve curve) {
    uECC_word_t k1a[num_words_secp256k1], k1b[num_words_secp256k1];
    uECC_word_t k2a[num_words_secp256k1], k2b[num_words_secp256k1];
    uECC_word_t tabG[3 * 2 * uECC_MAX_WORDS], tabQ[3 * 2 * uECC_MAX_WORDS];
    int n1a, n1b, n2a, n2b;

    glv_split_secp256k1(k1a, &n1a, k1b, &n1b, u1);
    glv_split_secp256k1(k2a, &n2a, k2b, &n2b, u2);

    if (!precomp_wnaf4_tables(tabG, tabQ, curve->G, Q, curve)) {
        return 0;
    }

    EccPoint_double_mult_glv_wnaf4_loop(rx, z, k1a, n1a, k1b, n1b, k2a, n2a, k2b, n2b,
                                        Q, tabG, tabQ, curve);
    return 1;
}
#else /* GLV + 2x JSF (when uECC_VERIFY_METHOD == 0 or 1) */
#if defined(__GNUC__)
__attribute__((noinline))
#endif
static void EccPoint_double_mult_glv_jsf_loop(uECC_word_t *rx,
                                              uECC_word_t *z,
                                              const uECC_word_t *k1a,
                                              const uECC_word_t *k1b,
                                              const uECC_word_t *k2a,
                                              const uECC_word_t *k2b,
                                              const uECC_word_t *Ga,
                                              const uECC_word_t *Gb,
                                              const uECC_word_t *Gsum,
                                              const uECC_word_t *Gdiff,
                                              const uECC_word_t *Qa,
                                              const uECC_word_t *Qb,
                                              const uECC_word_t *Qsum,
                                              const uECC_word_t *Qdiff,
                                              uECC_Curve curve) {
    uECC_word_t ry[uECC_MAX_WORDS];
    uint8_t jsfG[65], jsfQ[65];
    const uECC_word_t *ptsG[5], *ptsQ[5];
    wordcount_t nw = curve->num_words;
    bitcount_t lG = jsf_encode(jsfG, k1a, k1b, 128, (wordcount_t)(nw / 2));
    bitcount_t lQ = jsf_encode(jsfQ, k2a, k2b, 128, (wordcount_t)(nw / 2));
    bitcount_t i = smax(lG, lQ);

    ptsG[0] = 0; ptsG[1] = Ga; ptsG[2] = Gb; ptsG[3] = Gsum; ptsG[4] = Gdiff;
    ptsQ[0] = 0; ptsQ[1] = Qa; ptsQ[2] = Qb; ptsQ[3] = Qsum; ptsQ[4] = Qdiff;

    uECC_vli_clear(z, nw);
    while (--i >= 0) {
        curve->double_jacobian(rx, ry, z, curve);
        if (i < lG) {
            uint8_t code = (i & 1) ? (uint8_t)(jsfG[i >> 1] >> 4) : (uint8_t)(jsfG[i >> 1] & 0x0F);
            const uECC_word_t *pt = ptsG[code & 7];
            if (pt) {
                verify_add_affine(rx, ry, z, pt, pt + nw, (code & 8) != 0, curve);
            }
        }
        if (i < lQ) {
            uint8_t code = (i & 1) ? (uint8_t)(jsfQ[i >> 1] >> 4) : (uint8_t)(jsfQ[i >> 1] & 0x0F);
            const uECC_word_t *pt = ptsQ[code & 7];
            if (pt) {
                verify_add_affine(rx, ry, z, pt, pt + nw, (code & 8) != 0, curve);
            }
        }
    }
}

#if defined(__GNUC__)
__attribute__((noinline))
#endif
static int EccPoint_double_mult_glv(uECC_word_t *rx,
                                    uECC_word_t *z,
                                    const uECC_word_t *u1,
                                    const uECC_word_t *u2,
                                    const uECC_word_t *Q,
                                    uECC_Curve curve) {
    uECC_word_t k1a[num_words_secp256k1], k1b[num_words_secp256k1];
    uECC_word_t k2a[num_words_secp256k1], k2b[num_words_secp256k1];
    uECC_word_t Ga[num_words_secp256k1 * 2], Gb[num_words_secp256k1 * 2];
    uECC_word_t Gsum[num_words_secp256k1 * 2], Gdiff[num_words_secp256k1 * 2];
    uECC_word_t Qa[num_words_secp256k1 * 2], Qb[num_words_secp256k1 * 2];
    uECC_word_t Qsum[num_words_secp256k1 * 2], Qdiff[num_words_secp256k1 * 2];
    uECC_word_t zG[num_words_secp256k1], zQ[num_words_secp256k1];
    uECC_word_t zAll[num_words_secp256k1], beta[num_words_secp256k1];
    int n1a, n1b, n2a, n2b;
    wordcount_t nw = curve->num_words;

    glv_split_secp256k1(k1a, &n1a, k1b, &n1b, u1);
    glv_split_secp256k1(k2a, &n2a, k2b, &n2b, u2);

    glv_load_const(beta, glv_k1_beta, num_words_secp256k1);

    /* Ga = +-G, Gb = +-phi(G) */
    uECC_vli_set(Ga, curve->G, nw);
    if (n1a) {
        uECC_vli_sub(Ga + nw, curve->p, curve->G + nw, nw);
    } else {
        uECC_vli_set(Ga + nw, curve->G + nw, nw);
    }
    vli_field_mult(Gb, curve->G, beta, curve);
    if (n1b) {
        uECC_vli_sub(Gb + nw, curve->p, curve->G + nw, nw);
    } else {
        uECC_vli_set(Gb + nw, curve->G + nw, nw);
    }

    /* Qa = +-Q, Qb = +-phi(Q) */
    uECC_vli_set(Qa, Q, nw);
    if (n2a && !uECC_vli_isZero(Q + nw, nw)) {
        uECC_vli_sub(Qa + nw, curve->p, Q + nw, nw);
    } else {
        uECC_vli_set(Qa + nw, Q + nw, nw);
    }
    vli_field_mult(Qb, Q, beta, curve);
    if (n2b && !uECC_vli_isZero(Q + nw, nw)) {
        uECC_vli_sub(Qb + nw, curve->p, Q + nw, nw);
    } else {
        uECC_vli_set(Qb + nw, Q + nw, nw);
    }

    /* Precompute Gsum = Ga+Gb, Gdiff = Ga-Gb and Qsum = Qa+Qb, Qdiff = Qa-Qb with ONE modInv. */
    uECC_vli_set(Gsum, Gb, nw); uECC_vli_set(Gsum + nw, Gb + nw, nw);
    uECC_vli_set(Gdiff, Ga, nw); uECC_vli_set(Gdiff + nw, Ga + nw, nw);
    uECC_vli_modSub(zG, Gsum, Gdiff, curve->p, nw);
    XYcZ_addC(Gdiff, Gdiff + nw, Gsum, Gsum + nw, zG, curve);

    uECC_vli_set(Qsum, Qb, nw); uECC_vli_set(Qsum + nw, Qb + nw, nw);
    uECC_vli_set(Qdiff, Qa, nw); uECC_vli_set(Qdiff + nw, Qa + nw, nw);
    uECC_vli_modSub(zQ, Qsum, Qdiff, curve->p, nw);
    XYcZ_addC(Qdiff, Qdiff + nw, Qsum, Qsum + nw, zQ, curve);

    vli_field_mult(zAll, zG, zQ, curve);
    if (uECC_vli_isZero(zAll, nw)) {
        return 0;
    }
    uECC_vli_modInv(zAll, zAll, curve->p, nw);
    vli_field_mult(z, zAll, zQ, curve);
    apply_z(Gsum, Gsum + nw, z, curve);
    apply_z(Gdiff, Gdiff + nw, z, curve);
    vli_field_mult(z, zAll, zG, curve);
    apply_z(Qsum, Qsum + nw, z, curve);
    apply_z(Qdiff, Qdiff + nw, z, curve);

    EccPoint_double_mult_glv_jsf_loop(rx, z, k1a, k1b, k2a, k2b,
                                      Ga, Gb, Gsum, Gdiff, Qa, Qb, Qsum, Qdiff, curve);
    return 1;
}
#endif /* uECC_VERIFY_METHOD == 2 vs 0/1 */
#endif /* uECC_USE_SECP256K1_GLV */

int uECC_verify(const uint8_t *public_key,
                const uint8_t *message_hash,
                unsigned hash_size,
                const uint8_t *signature,
                uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    uECC_word_t u1[uECC_MAX_WORDS], u2[uECC_MAX_WORDS];
    uECC_word_t z[uECC_MAX_WORDS];
    uECC_word_t rx[uECC_MAX_WORDS];
#if uECC_NEED_NON_GLV_VERIFY
#if (uECC_VERIFY_METHOD == 0)
    uECC_word_t sum[uECC_MAX_WORDS * 2];
    uECC_word_t ry[uECC_MAX_WORDS];
    uECC_word_t tx[uECC_MAX_WORDS];
    uECC_word_t ty[uECC_MAX_WORDS];
    uECC_word_t tz[uECC_MAX_WORDS];
    const uECC_word_t *points[4];
    const uECC_word_t *point;
    bitcount_t num_bits;
    bitcount_t i;
#elif (uECC_VERIFY_METHOD == 1)
    uECC_word_t sum[uECC_MAX_WORDS * 2];
    uECC_word_t diff[uECC_MAX_WORDS * 2];
#endif
#endif
#if uECC_LE_DIRECT && !uECC_USE_P256_MONT
    uECC_word_t *_public = (uECC_word_t *)public_key;
#else
    uECC_word_t _public[uECC_MAX_WORDS * 2];
#endif
#if uECC_NEED_NON_GLV_VERIFY
#if uECC_USE_P256_MONT && ((uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18))
    uECC_word_t G_ram[2 * num_words_secp256r1];
    const uECC_word_t *G_pt = curve->G;
#else
    const uECC_word_t *G_pt = vli_field_G(curve);
#endif
#endif
    uECC_word_t r[uECC_MAX_WORDS], s[uECC_MAX_WORDS];
    wordcount_t num_words = curve->num_words;
    wordcount_t num_n_words = (wordcount_t)BITS_TO_WORDS(curve->num_n_bits);

    rx[num_n_words - 1] = 0;
    r[num_n_words - 1] = 0;
    s[num_n_words - 1] = 0;

#if !uECC_LE_DIRECT || uECC_USE_P256_MONT
    vli_fromBytes(_public, public_key, curve->num_bytes);
    vli_fromBytes(_public + num_words, public_key + curve->num_bytes, curve->num_bytes);
#endif
    vli_fromBytes(r, signature, curve->num_bytes);
    vli_fromBytes(s, signature + curve->num_bytes, curve->num_bytes);

    /* r, s must not be 0. */
    if (uECC_vli_isZero(r, num_words) || uECC_vli_isZero(s, num_words)) {
        return 0;
    }

    /* r, s must be < n. */
    if (uECC_vli_cmp_unsafe(curve->n, r, num_n_words) != 1 ||
            uECC_vli_cmp_unsafe(curve->n, s, num_n_words) != 1) {
        return 0;
    }

    /* Calculate u1 and u2, using Montgomery multiplication M(a, b) = a * b / R. */
#if (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_ARM_COMPACT_L1
    vli_montReduce(z, s, curve->n, num_n_words);    /* z = s / R */
    uECC_vli_modInv(z, z, curve->n, num_n_words);   /* z = R / s */
    bits2int(u1, message_hash, hash_size, curve);
    vli_montMult(u1, u1, z, curve->n, num_n_words); /* u1 = e / s */
    vli_montMult(u2, r, z, curve->n, num_n_words);  /* u2 = r / s */
#else
    uECC_vli_modInv(z, s, curve->n, num_n_words);   /* z = 1/s */
    bits2int(u1, message_hash, hash_size, curve);
    uECC_vli_modMult(u1, u1, z, curve->n, num_n_words); /* u1 = e/s */
    uECC_vli_modMult(u2, r, z, curve->n, num_n_words);  /* u2 = r/s */
#endif

#if uECC_USE_SECP256K1_GLV
#if !uECC_ONLY_SECP256K1
    if (curve_in == &curve_secp256k1)
#endif
    {
        if (!EccPoint_double_mult_glv(rx, z, u1, u2, _public, curve)) {
            return 0;
        }
        uECC_vli_modInv(z, z, curve->p, num_words); /* Z = 1/Z */
        apply_z(rx, u1, z, curve);                  /* u1 is unused scratch for Y */
    }
#if !uECC_ONLY_SECP256K1
    else
#endif
#endif
#if uECC_NEED_NON_GLV_VERIFY
    {
#if uECC_USE_P256_MONT
        if (uECC_IS_MONT_CURVE(curve)) {
            p256_to_mont(_public, _public, curve);
            p256_to_mont(_public + num_words, _public + num_words, curve);
#if (uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18)
            p256_load_const(G_ram, p256_mont_G, 2 * num_words_secp256r1);
            G_pt = G_ram;
#endif
        }
#endif
#if (uECC_VERIFY_METHOD == 2)
        if (!EccPoint_double_mult_wnaf4(rx, z, u1, u2, G_pt, _public, curve)) {
            return 0;
        }

        vli_field_inv(z, curve);   /* Z = 1/Z */
        apply_z(rx, u1, z, curve); /* u1 is unused scratch for Y */
#elif (uECC_VERIFY_METHOD == 1)
        if (uECC_vli_equal(_public, G_pt, num_words)) {
            /* Q == +G or Q == -G: collapse u1*G + u2*Q into u1'*G so x_Q - x_G != 0. */
            if (uECC_vli_equal(_public + num_words, G_pt + num_words, num_words)) {
                uECC_vli_modAdd(u1, u1, u2, curve->n, num_n_words);
            } else {
                uECC_vli_sub(z, curve->p, G_pt + num_words, num_words);
                if (!uECC_vli_equal(_public + num_words, z, num_words)) {
                    return 0;
                }
                uECC_vli_modSub(u1, u1, u2, curve->n, num_n_words);
            }
            uECC_vli_clear(u2, num_n_words);
            if (uECC_vli_isZero(u1, num_n_words)) {
                return 0;
            }
        } else {
            /* Calculate sum = G + Q and diff = G - Q sharing Z = x_Q - x_G (one modInv). */
            uECC_vli_set(sum, _public, num_words);
            uECC_vli_set(sum + num_words, _public + num_words, num_words);
            uECC_vli_set(diff, G_pt, num_words);
            uECC_vli_set(diff + num_words, G_pt + num_words, num_words);
            uECC_vli_modSub(z, sum, diff, curve->p, num_words); /* z = x_Q - x_G */
            XYcZ_addC(diff, diff + num_words, sum, sum + num_words, z, curve);
            vli_field_inv(z, curve);                   /* z = 1 / (x_Q - x_G) */
            apply_z(sum, sum + num_words, z, curve);   /* sum = G + Q */
            apply_z(diff, diff + num_words, z, curve); /* diff = G - Q */
        }

        EccPoint_double_mult_jsf(rx, z, u1, u2, G_pt, _public, sum, diff, curve);

        vli_field_inv(z, curve);   /* Z = 1/Z */
        apply_z(rx, u1, z, curve); /* u1 is unused scratch for Y */
#else /* uECC_VERIFY_METHOD == 0 */
        /* Calculate sum = G + Q. */
        uECC_vli_set(sum, _public, num_words);
        uECC_vli_set(sum + num_words, _public + num_words, num_words);
        uECC_vli_set(tx, G_pt, num_words);
        uECC_vli_set(ty, G_pt + num_words, num_words);
        uECC_vli_modSub(z, sum, tx, curve->p, num_words); /* z = x2 - x1 */
        /* Note: safe to use tx for 'sub' param, since tx is not used after XYcZ_add. */
        XYcZ_add(tx, ty, sum, sum + num_words, tx, curve);
        vli_field_inv(z, curve); /* z = 1/z */
        apply_z(sum, sum + num_words, z, curve);

        /* Use Shamir's trick to calculate u1*G + u2*Q */
        points[0] = 0;
        points[1] = G_pt;
        points[2] = _public;
        points[3] = sum;
        num_bits = smax(uECC_vli_numBits(u1, num_n_words),
                        uECC_vli_numBits(u2, num_n_words));

        point = points[(!!uECC_vli_testBit(u1, num_bits - 1)) |
                       ((!!uECC_vli_testBit(u2, num_bits - 1)) << 1)];
        uECC_vli_set(rx, point, num_words);
        uECC_vli_set(ry, point + num_words, num_words);
        vli_field_set_one(z, curve);

        for (i = num_bits - 2; i >= 0; --i) {
            uECC_word_t index;
            curve->double_jacobian(rx, ry, z, curve);

            index = (uECC_word_t)((!!uECC_vli_testBit(u1, i)) | ((!!uECC_vli_testBit(u2, i)) << 1));
            point = points[index];
            if (point) {
                uECC_vli_set(tx, point, num_words);
                uECC_vli_set(ty, point + num_words, num_words);
                apply_z(tx, ty, z, curve);
                uECC_vli_modSub(tz, rx, tx, curve->p, num_words); /* Z = x2 - x1 */
                XYcZ_add(tx, ty, rx, ry, tx, curve);
                vli_field_mult(z, z, tz, curve);
            }
        }

        vli_field_inv(z, curve); /* Z = 1/Z */
        apply_z(rx, ry, z, curve);
#endif
#if uECC_USE_P256_MONT
        if (uECC_IS_MONT_CURVE(curve)) {
            p256_from_mont(rx, rx);
        }
#endif
    }
#endif /* uECC_NEED_NON_GLV_VERIFY */

    /* v = x1 (mod n) */
    if (uECC_vli_cmp_unsafe(curve->n, rx, num_n_words) != 1) {
        uECC_vli_sub(rx, rx, curve->n, num_n_words);
    }

    /* Accept only if v == r. */
    return (int)(uECC_vli_equal(rx, r, num_words));
}

#if uECC_ENABLE_VLI_API

unsigned uECC_curve_num_words(uECC_Curve curve) {
    return (unsigned)curve->num_words;
}

unsigned uECC_curve_num_bytes(uECC_Curve curve) {
    return (unsigned)curve->num_bytes;
}

unsigned uECC_curve_num_bits(uECC_Curve curve) {
    return (unsigned)curve->num_bytes * 8;
}

unsigned uECC_curve_num_n_words(uECC_Curve curve) {
    return (unsigned)BITS_TO_WORDS(curve->num_n_bits);
}

unsigned uECC_curve_num_n_bytes(uECC_Curve curve) {
    return (unsigned)BITS_TO_BYTES(curve->num_n_bits);
}

unsigned uECC_curve_num_n_bits(uECC_Curve curve) {
    return (unsigned)curve->num_n_bits;
}

const uECC_word_t *uECC_curve_p(uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    return curve->p;
}

const uECC_word_t *uECC_curve_n(uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    return curve->n;
}

const uECC_word_t *uECC_curve_G(uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    return curve->G;
}

const uECC_word_t *uECC_curve_b(uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    return curve->b;
}

#if uECC_SUPPORT_COMPRESSED_POINT
void uECC_vli_mod_sqrt(uECC_word_t *a, uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    curve->mod_sqrt(a, curve);
}
#endif

void uECC_vli_modMult_fast(uECC_word_t *result,
                           const uECC_word_t *left,
                           const uECC_word_t *right,
                           uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    vli_field_mult(result, left, right, curve);
#if uECC_USE_P256_MONT
    if (uECC_IS_MONT_CURVE(curve)) {
        p256_to_mont(result, result, curve);
    }
#endif
}

void uECC_vli_modSquare_fast(uECC_word_t *result,
                             const uECC_word_t *left,
                             uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    vli_field_square(result, left, curve);
#if uECC_USE_P256_MONT
    if (uECC_IS_MONT_CURVE(curve)) {
        p256_to_mont(result, result, curve);
    }
#endif
}

void uECC_vli_mmod_fast(uECC_word_t *result, uECC_word_t *product, uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
#if (uECC_OPTIMIZATION_LEVEL > 0)
    curve->mmod_fast(result, product);
#if uECC_USE_P256_MONT
    if (uECC_IS_MONT_CURVE(curve)) {
        p256_to_mont(result, result, curve);
    }
#endif
#else
    uECC_vli_mmod(result, product, curve->p, curve->num_words);
#endif
}

void uECC_point_mult(uECC_word_t *result,
                     const uECC_word_t *point,
                     const uECC_word_t *scalar,
                     uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
#if uECC_MULT_WINDOW
#if uECC_USE_P256_MONT
    if (uECC_IS_MONT_CURVE(curve)) {
        p256_to_mont(result, point, curve);
        p256_to_mont(result + num_words_secp256r1, point + num_words_secp256r1, curve);
        EccPoint_mult_windowed(result, result, scalar, 0, curve);
        return;
    }
#endif
    EccPoint_mult_windowed(result, point, scalar, 0, curve);
#else
    uECC_word_t tmp1[uECC_MAX_WORDS];
    uECC_word_t tmp2[uECC_MAX_WORDS];
    uECC_word_t *k, *other;
    uECC_word_t carry = regularize_k(scalar, tmp1, tmp2, curve);

    select_ptr(carry, tmp1, tmp2, &k, &other);
    EccPoint_mult(result, point, k, 0, curve->num_n_bits + 1, curve);
#endif
}

#endif /* uECC_ENABLE_VLI_API */
