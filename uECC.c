/* Copyright 2014, Kenneth MacKay. Licensed under the BSD 2-clause license. */

#include "uECC.h"
#include "uECC_vli.h"

#ifndef uECC_RNG_MAX_TRIES
    #define uECC_RNG_MAX_TRIES 64
#endif

#if defined(__GNUC__) && !defined(__CC_ARM) && !defined(__IAR_SYSTEMS_ICC__)
    #define uECC_HAVE_GNU_ASM 1
#else
    #define uECC_HAVE_GNU_ASM 0
#endif

#if uECC_ENABLE_VLI_API
    #define uECC_VLI_API
    #define uECC_VLI_MAYBE_UNUSED
#else
    #define uECC_VLI_API static
    #if uECC_HAVE_GNU_ASM || defined(__clang__)
        #define uECC_VLI_MAYBE_UNUSED __attribute__((unused))
    #else
        #define uECC_VLI_MAYBE_UNUSED
    #endif
#endif

#if uECC_HAVE_GNU_ASM || defined(__clang__)
    #define uECC_MAYBE_UNUSED __attribute__((unused))
#else
    #define uECC_MAYBE_UNUSED
#endif

#if uECC_HAVE_GNU_ASM
    #define uECC_NOINLINE __attribute__((noinline))
    #define uECC_CT_NOINLINE __attribute__((noinline))
    #define uECC_INLINE static __inline__ __attribute__((always_inline))
    #define uECC_BARRIER_R(x) __asm__ volatile ("" : "+r" (x))
    #define uECC_BARRIER_G(x) __asm__ volatile ("" : "+g" (x))
    #define uECC_LOOP_BARRIER(x) __asm__ volatile ("" : "+r" (x))
#else
    #if defined(_MSC_VER)
        #define uECC_NOINLINE
        #define uECC_CT_NOINLINE __declspec(noinline)
        #define uECC_INLINE static __forceinline
    #else
        #define uECC_NOINLINE
        #define uECC_CT_NOINLINE
        #define uECC_INLINE static
    #endif
    /* Volatile zero barrier prevents non-GNU compilers (PIC18 XC8, MSVC, IAR, Keil AC5)
       from proving secret masks are {0, 1} / {0, ~0} and folding masked ops into branches. */
    static volatile uint8_t uECC_ct_barrier_zero_ = 0;
    #if defined(__XC8)
        /* Single-byte XOR avoids 16-bit integer promotion overhead on 8-bit PIC18. */
        #define uECC_BARRIER_R(x) do { (x) ^= uECC_ct_barrier_zero_; } while (0)
        #define uECC_BARRIER_G(x) do { (x) ^= uECC_ct_barrier_zero_; } while (0)
    #else
        /* Negating the volatile byte yields 0 at runtime while hiding all bit positions
           (up to 64 bits via sign extension) from value-range analysis. */
        #define uECC_BARRIER_R(x) do { (x) ^= (0 - (int)uECC_ct_barrier_zero_); } while (0)
        #define uECC_BARRIER_G(x) do { (x) ^= (0 - (int)uECC_ct_barrier_zero_); } while (0)
    #endif
    #define uECC_LOOP_BARRIER(x) ((void)0)
#endif

#include "platform-specific.inc"
#include "optimization-levels.inc"
/* On x86-64 at L2+, stack/code size is unconstrained; let the compiler inline
   hot field/point helpers freely while keeping L1 compact for monotonicity. */
#if (uECC_PLATFORM == uECC_x86_64) && uECC_HAVE_GNU_ASM && (uECC_OPTIMIZATION_LEVEL >= 2)
    #undef uECC_NOINLINE
    #define uECC_NOINLINE
#endif
#if uECC_ONLY_CURVE25519 && !uECC_ENABLE_VLI_API
    #undef uECC_VLI_API
    #define uECC_VLI_API uECC_VLI_MAYBE_UNUSED static
#endif
#if (uECC_WORD_SIZE == 8) && (uECC_X64_DESKTOP_TABLES || (uECC_SUPPORTS_ed25519 && (uECC_ED25519_VERIFY_WB >= 7)))
#include "x64_desktop_tables.inc"
#endif

#define BITS_TO_WORDS(num_bits) (((num_bits) + ((uECC_WORD_SIZE * 8) - 1)) / (uECC_WORD_SIZE * 8))
#define BITS_TO_BYTES(num_bits) (((num_bits) + 7) / 8)

#if uECC_HAS_WEIERSTRASS || uECC_ENABLE_VLI_API || uECC_X25519_USE_SAFEGCD || uECC_SUPPORTS_ed25519
/* Constant-time (v != 0) as 0 or 1. The barrier on neg prevents LLVM InstCombine from
   recognizing (v | -v) >> (W - 1) and lowering it to a conditional branch on targets
   without predicated instructions (such as ARM Thumb-1). */
uECC_INLINE uECC_MAYBE_UNUSED uECC_word_t ct_is_nonzero_bit(uECC_word_t v) {
    uECC_word_t neg = (uECC_word_t)((uECC_word_t)0 - v);
    uECC_BARRIER_R(neg);
    return (uECC_word_t)((uECC_word_t)(v | neg) >> (uECC_WORD_BITS - 1));
}
#endif

#if uECC_USE_MONT_REDC
#if (uECC_WORD_SIZE == 8)
    typedef uint64_t uECC_mont_inv_t;
#else
    typedef uint32_t uECC_mont_inv_t;
#endif
#endif

#if uECC_HAS_WEIERSTRASS
#define num_bytes_secp160r1 20
#define num_bytes_secp192r1 24
#define num_bytes_secp224r1 28
#define num_bytes_secp256r1 32
#define num_bytes_secp256k1 32
#define num_bytes_secp384r1 48
#define num_bytes_brainpoolP256r1 32
#define num_bytes_brainpoolP384r1 48

#if (uECC_WORD_SIZE == 1)
    #define num_words_secp160r1 20
    #define num_words_secp192r1 24
    #define num_words_secp224r1 28
    #define num_words_secp256r1 32
    #define num_words_secp256k1 32
    #define num_words_secp384r1 48
    #define num_words_brainpoolP256r1 32
    #define num_words_brainpoolP384r1 48
#elif (uECC_WORD_SIZE == 2)
    #define num_words_secp160r1 10
    #define num_words_secp192r1 12
    #define num_words_secp224r1 14
    #define num_words_secp256r1 16
    #define num_words_secp256k1 16
    #define num_words_secp384r1 24
    #define num_words_brainpoolP256r1 16
    #define num_words_brainpoolP384r1 24
#elif (uECC_WORD_SIZE == 4)
    #define num_words_secp160r1 5
    #define num_words_secp192r1 6
    #define num_words_secp224r1 7
    #define num_words_secp256r1 8
    #define num_words_secp256k1 8
    #define num_words_secp384r1 12
    #define num_words_brainpoolP256r1 8
    #define num_words_brainpoolP384r1 12
#elif (uECC_WORD_SIZE == 8)
    #define num_words_secp160r1 3
    #define num_words_secp192r1 3
    #define num_words_secp224r1 4
    #define num_words_secp256r1 4
    #define num_words_secp256k1 4
    #define num_words_secp384r1 6
    #define num_words_brainpoolP256r1 4
    #define num_words_brainpoolP384r1 6
#endif /* uECC_WORD_SIZE */

#if uECC_SINGLE_CURVE
    #if uECC_SUPPORTS_secp160r1
        #define uECC_SINGLE_CURVE_NUM_WORDS  num_words_secp160r1
        #define uECC_SINGLE_CURVE_NUM_BYTES  num_bytes_secp160r1
        #define uECC_SINGLE_CURVE_NUM_N_BITS 161
    #elif uECC_SUPPORTS_secp192r1
        #define uECC_SINGLE_CURVE_NUM_WORDS  num_words_secp192r1
        #define uECC_SINGLE_CURVE_NUM_BYTES  num_bytes_secp192r1
        #define uECC_SINGLE_CURVE_NUM_N_BITS 192
    #elif uECC_SUPPORTS_secp224r1
        #define uECC_SINGLE_CURVE_NUM_WORDS  num_words_secp224r1
        #define uECC_SINGLE_CURVE_NUM_BYTES  num_bytes_secp224r1
        #define uECC_SINGLE_CURVE_NUM_N_BITS 224
    #elif uECC_SUPPORTS_secp256r1
        #define uECC_SINGLE_CURVE_NUM_WORDS  num_words_secp256r1
        #define uECC_SINGLE_CURVE_NUM_BYTES  num_bytes_secp256r1
        #define uECC_SINGLE_CURVE_NUM_N_BITS 256
    #elif uECC_SUPPORTS_secp256k1
        #define uECC_SINGLE_CURVE_NUM_WORDS  num_words_secp256k1
        #define uECC_SINGLE_CURVE_NUM_BYTES  num_bytes_secp256k1
        #define uECC_SINGLE_CURVE_NUM_N_BITS 256
    #elif uECC_SUPPORTS_secp384r1
        #define uECC_SINGLE_CURVE_NUM_WORDS  num_words_secp384r1
        #define uECC_SINGLE_CURVE_NUM_BYTES  num_bytes_secp384r1
        #define uECC_SINGLE_CURVE_NUM_N_BITS 384
    #elif uECC_SUPPORTS_brainpoolP256r1
        #define uECC_SINGLE_CURVE_NUM_WORDS  num_words_brainpoolP256r1
        #define uECC_SINGLE_CURVE_NUM_BYTES  num_bytes_brainpoolP256r1
        #define uECC_SINGLE_CURVE_NUM_N_BITS 256
    #elif uECC_SUPPORTS_brainpoolP384r1
        #define uECC_SINGLE_CURVE_NUM_WORDS  num_words_brainpoolP384r1
        #define uECC_SINGLE_CURVE_NUM_BYTES  num_bytes_brainpoolP384r1
        #define uECC_SINGLE_CURVE_NUM_N_BITS 384
    #endif
    #define uECC_CURVE_NUM_WORDS(curve)   ((wordcount_t)uECC_SINGLE_CURVE_NUM_WORDS)
    #define uECC_CURVE_NUM_BYTES(curve)   ((wordcount_t)uECC_SINGLE_CURVE_NUM_BYTES)
    #define uECC_CURVE_NUM_N_BITS(curve)  ((bitcount_t)uECC_SINGLE_CURVE_NUM_N_BITS)
#else
    #define uECC_CURVE_NUM_WORDS(curve)   ((curve)->num_words)
    #define uECC_CURVE_NUM_BYTES(curve)   ((curve)->num_bytes)
    #define uECC_CURVE_NUM_N_BITS(curve)  ((curve)->num_n_bits)
#endif
#if uECC_MULTI_CURVE
enum {
    uECC_CURVE_ID_SECP160R1 = 0,
    uECC_CURVE_ID_SECP192R1 = 1,
    uECC_CURVE_ID_SECP224R1 = 2,
    uECC_CURVE_ID_SECP256R1 = 3,
    uECC_CURVE_ID_SECP256K1 = 4,
    uECC_CURVE_ID_SECP384R1 = 5,
    uECC_CURVE_ID_BRAINPOOL_P256R1 = 6,
    uECC_CURVE_ID_BRAINPOOL_P384R1 = 7
};
#endif

#if uECC_ONLY_SECP256R1
    #define uECC_IS_SECP256R1(curve) 1
#elif uECC_SUPPORTS_secp256r1
    #define uECC_IS_SECP256R1(curve) ((curve)->curve_id == uECC_CURVE_ID_SECP256R1)
#else
    #define uECC_IS_SECP256R1(curve) 0
#endif

#if uECC_ONLY_SECP256K1
    #define uECC_IS_SECP256K1(curve) 1
#elif uECC_SUPPORTS_secp256k1
    #define uECC_IS_SECP256K1(curve) ((curve)->curve_id == uECC_CURVE_ID_SECP256K1)
#else
    #define uECC_IS_SECP256K1(curve) 0
#endif

#if uECC_ONLY_SECP224R1
    #define uECC_IS_SECP224R1(curve) 1
#elif uECC_SUPPORTS_secp224r1
    #define uECC_IS_SECP224R1(curve) ((curve)->curve_id == uECC_CURVE_ID_SECP224R1)
#else
    #define uECC_IS_SECP224R1(curve) 0
#endif

#if uECC_SUPPORTS_secp384r1 && !uECC_MULTI_CURVE
    #define uECC_IS_SECP384R1(curve) 1
#elif uECC_SUPPORTS_secp384r1
    #define uECC_IS_SECP384R1(curve) ((curve)->curve_id == uECC_CURVE_ID_SECP384R1)
#else
    #define uECC_IS_SECP384R1(curve) 0
#endif

#if uECC_SUPPORTS_BRAINPOOL && !uECC_SUPPORTS_A_MINUS_3 && !uECC_SUPPORTS_secp256k1
    #define uECC_IS_BRAINPOOL(curve) 1
#elif uECC_SUPPORTS_BRAINPOOL
    #define uECC_IS_BRAINPOOL(curve) ((curve)->curve_id >= uECC_CURVE_ID_BRAINPOOL_P256R1)
#else
    #define uECC_IS_BRAINPOOL(curve) 0
#endif

struct uECC_Curve_t {
    wordcount_t num_words;
    wordcount_t num_bytes;
    bitcount_t num_n_bits;
#if uECC_FIXED_BASE_COMB
    bitcount_t comb_d;
#endif
#if uECC_MULTI_CURVE
    uint8_t curve_id;
#endif
    uECC_word_t p[uECC_MAX_WORDS];
    uECC_word_t n[uECC_MAX_WORDS];
    uECC_word_t G[uECC_MAX_WORDS * 2];
    uECC_word_t b[uECC_MAX_WORDS];
#if uECC_FIXED_BASE_COMB
    const uECC_word_t *comb_G;
#endif
#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3)
    const uECC_word_t *verify_G;
#endif
#if uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL > 0)
    void (*mmod_fast)(uECC_word_t *result, uECC_word_t *product);
#endif
#if uECC_MODN_MULT_TABLE
    const uECC_word_t *n_inv; /* 1 / n mod 2^(uECC_WORD_BITS * num_n_words) */
#endif
#if uECC_SUPPORTS_BRAINPOOL
    const uECC_word_t *a_coeff; /* Curve parameter a (Montgomery form when uECC_USE_BRAINPOOL_MONT). */
#endif
#if uECC_USE_BRAINPOOL_MONT
    const uECC_word_t *mont_one; /* R mod p */
    const uECC_word_t *mont_r2;  /* R^2 mod p */
    const uECC_word_t *mont_G;   /* (G_x * R, G_y * R) mod p */
    uECC_mont_inv_t mont_m0inv;  /* -p^-1 mod 2^W (0 if non-Montgomery or specialized p256) */
#endif
};

#if (uECC_PLATFORM == uECC_pic18)
/* On PIC18, the curve parameters are const data in flash. XC8 reads through a pointer that might
   point to flash with a run-time address check on every access, and the assembly routines only
   handle RAM pointers. So each public function first copies the curve into this RAM copy (skipped
   if that curve is already loaded) and works from the copy. This is not reentrant, but neither is
   code using XC8's compiled stack. */
static struct uECC_Curve_t g_curve_ram;
#endif /* uECC_PLATFORM == uECC_pic18 */

#if uECC_FIXED_BASE_COMB || uECC_MULT_WINDOW
/* Constant-time all-ones mask iff a == b (for small indices a, b in 0..15). */
uECC_MAYBE_UNUSED static uECC_word_t ct_eq_mask(uint8_t a, uint8_t b) {
    uECC_word_t d = (uECC_word_t)(a ^ b);
    uECC_word_t mask;
    uECC_BARRIER_R(d);
    mask = (uECC_word_t)0 - (uECC_word_t)((uECC_word_t)(d - 1) >> (uECC_WORD_BITS - 1));
    uECC_BARRIER_G(mask);
    return mask;
}
#endif /* uECC_FIXED_BASE_COMB || uECC_MULT_WINDOW */
#endif /* uECC_HAS_WEIERSTRASS */

#if uECC_SUPPORTS_384 && (uECC_OPTIMIZATION_LEVEL >= 2)
#define uECC_HALF_384_WORDS (24 / uECC_WORD_SIZE)
#define uECC_FULL_384_WORDS (48 / uECC_WORD_SIZE)
#endif

#if uECC_SINGLE_CURVE && (uECC_OPTIMIZATION_LEVEL > 0)
    #if uECC_SUPPORTS_secp160r1
        #define uECC_SINGLE_MMOD_FAST vli_mmod_fast_secp160r1
    #elif uECC_SUPPORTS_secp192r1
        #define uECC_SINGLE_MMOD_FAST vli_mmod_fast_secp192r1
    #elif uECC_SUPPORTS_secp224r1
        #define uECC_SINGLE_MMOD_FAST vli_mmod_fast_secp224r1
    #elif uECC_SUPPORTS_secp256r1
        #define uECC_SINGLE_MMOD_FAST vli_mmod_fast_secp256r1
    #elif uECC_SUPPORTS_secp256k1
        #define uECC_SINGLE_MMOD_FAST vli_mmod_fast_secp256k1
    #elif uECC_SUPPORTS_secp384r1
        #define uECC_SINGLE_MMOD_FAST vli_mmod_fast_secp384r1
    #elif uECC_SUPPORTS_brainpoolP256r1
        #define uECC_SINGLE_MMOD_FAST vli_mmod_fast_brainpoolP256r1
    #elif uECC_SUPPORTS_brainpoolP384r1
        #define uECC_SINGLE_MMOD_FAST vli_mmod_fast_brainpoolP384r1
    #endif
    uECC_MAYBE_UNUSED static void uECC_SINGLE_MMOD_FAST(uECC_word_t *result, uECC_word_t *product);
#endif

#if (uECC_OPTIMIZATION_LEVEL >= 1)
#if (defined(__GNUC__) && ((__GNUC__ > 4) || (__GNUC__ == 4 && __GNUC_MINOR__ >= 6))) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Woverlength-strings"
#elif defined(__GNUC__) && ((__GNUC__ > 4) || (__GNUC__ == 4 && __GNUC_MINOR__ >= 2))
#pragma GCC diagnostic ignored "-Woverlength-strings"
#endif
#if (uECC_PLATFORM == uECC_arm || uECC_PLATFORM == uECC_arm_thumb || \
        uECC_PLATFORM == uECC_arm_thumb2) && uECC_HAVE_GNU_ASM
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

#if uECC_IS_RISCV32_ASM
    #include "asm_riscv32.inc"
#endif

#if uECC_IS_RISCV64_ASM
    #include "asm_riscv64.inc"
#endif

#if (uECC_PLATFORM == uECC_x86_64) && uECC_HAVE_GNU_ASM && (uECC_WORD_SIZE == 8) && \
    (uECC_X64_ASM || uECC_X25519_X64_ASM || uECC_X64_SAFEGCD62)
    #include "asm_x64_cpuid.inc"
#endif

#if (uECC_PLATFORM == uECC_x86_64) && uECC_HAVE_GNU_ASM && (uECC_WORD_SIZE == 8) && uECC_X64_ASM
    #include "asm_x64.inc"
#endif
#if (defined(__GNUC__) && ((__GNUC__ > 4) || (__GNUC__ == 4 && __GNUC_MINOR__ >= 6))) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
#endif /* (uECC_OPTIMIZATION_LEVEL >= 1) */
/* Default undefined assembly-override and feature-detection macros to 0 for -Wundef cleanliness. */
#ifndef default_RNG_defined
    #define default_RNG_defined 0
#endif
#ifndef asm_clear
    #define asm_clear 0
#endif
#ifndef asm_isZero
    #define asm_isZero 0
#endif
#ifndef asm_set
    #define asm_set 0
#endif
#ifndef asm_cmp_unsafe
    #define asm_cmp_unsafe 0
#endif
#ifndef asm_rshift1
    #define asm_rshift1 0
#endif
#ifndef asm_add
    #define asm_add 0
#endif
#ifndef asm_sub
    #define asm_sub 0
#endif
#ifndef asm_mult
    #define asm_mult 0
#endif
#ifndef asm_mult_192
    #define asm_mult_192 0
#endif
#ifndef asm_square
    #define asm_square 0
#endif
#ifndef asm_square_192
    #define asm_square_192 0
#endif
#ifndef asm_modAdd
    #define asm_modAdd 0
#endif
#ifndef asm_modSub
    #define asm_modSub 0
#endif
#ifndef asm_mont_redc
    #define asm_mont_redc 0
#endif
#ifndef asm_mont_mult
    #define asm_mont_mult 0
#endif
#ifndef asm_mont_mult_8_only
    #define asm_mont_mult_8_only 0
#endif
#ifndef asm_mmod_fast_secp160r1
    #define asm_mmod_fast_secp160r1 0
#endif
#ifndef asm_mmod_fast_secp192r1
    #define asm_mmod_fast_secp192r1 0
#endif
#ifndef asm_mmod_fast_secp224r1
    #define asm_mmod_fast_secp224r1 0
#endif
#ifndef asm_mmod_fast_secp256r1
    #define asm_mmod_fast_secp256r1 0
#endif
#ifndef asm_mmod_fast_secp256k1
    #define asm_mmod_fast_secp256k1 0
#endif
#ifndef asm_mmod_fast_secp384r1
    #define asm_mmod_fast_secp384r1 0
#endif
#ifndef asm_field_mult_secp256r1
    #define asm_field_mult_secp256r1 0
#endif
#ifndef asm_field_square_secp256r1
    #define asm_field_square_secp256r1 0
#endif
#ifndef asm_field_mult_secp256k1
    #define asm_field_mult_secp256k1 0
#endif
#ifndef asm_field_square_secp256k1
    #define asm_field_square_secp256k1 0
#endif
#ifndef asm_modHalf
    #define asm_modHalf 0
#endif
#ifndef asm_ct_cswap
    #define asm_ct_cswap 0
#endif
#ifndef asm_ct_select_comb_point
    #define asm_ct_select_comb_point 0
#endif
#ifndef asm_ct_select_ram_point
    #define asm_ct_select_ram_point 0
#endif
#ifndef asm_double_jacobian_secp256r1
    #define asm_double_jacobian_secp256r1 0
#endif
#ifndef asm_jacobian_madd_secp256r1
    #define asm_jacobian_madd_secp256r1 0
#endif
#ifndef asm_double_jacobian_secp256k1
    #define asm_double_jacobian_secp256k1 0
#endif
#ifndef asm_jacobian_madd_secp256k1
    #define asm_jacobian_madd_secp256k1 0
#endif
#ifndef asm_double_jacobian_secp384r1
    #define asm_double_jacobian_secp384r1 0
#endif
#ifndef asm_jacobian_madd_secp384r1
    #define asm_jacobian_madd_secp384r1 0
#endif
#ifndef asm_double_jacobian_n_brainpool
    #define asm_double_jacobian_n_brainpool 0
#endif
#ifndef asm_jacobian_madd_brainpool
    #define asm_jacobian_madd_brainpool 0
#endif
#ifndef asm_s30_update
    #define asm_s30_update 0
#endif
#ifndef asm_s14_update
    #define asm_s14_update 0
#endif


/* Word multiplication hooks (the platform asm may define them, e.g. as constant-time
   software multiplies on MSP430 without a hardware multiplier). */
#ifndef uECC_MUL_WORD
    #define uECC_MUL_WORD(a, b) ((uECC_dword_t)((uECC_dword_t)(a) * (uECC_dword_t)(b))) /* full product */
#endif
#ifndef uECC_MUL_WORD_LO
    #define uECC_MUL_WORD_LO(a, b) ((uECC_word_t)((0u + (a)) * (b))) /* low word */
#endif
/* (a < b) as 0 or 1 for words a, b (the platform asm may define it without a branch). */
#ifndef uECC_WORD_LT
    #define uECC_WORD_LT(a, b) ((a) < (b))
#endif

/* Branchless carry/borrow propagation in C VLI primitives avoids secret-dependent branches on
   carry-flag-less targets without conditional moves (such as RISC-V) and simplifies 32/64-bit
   codegen. Keep the compact single-comparison form at L0 (always uECC_CONSTANT_TIME == 0) where
   8/16-bit compilers (e.g. PIC18 XC8) otherwise incur significant L0 code/cycle overhead. */
#ifndef uECC_BRANCHLESS_CARRY
    #if (uECC_OPTIMIZATION_LEVEL > 0)
        #define uECC_BRANCHLESS_CARRY 1
    #else
        #define uECC_BRANCHLESS_CARRY 0
    #endif
#endif
/* Force inlining of branchless muladd/mul2add so -Os does not spill r0/r1/r2 to the stack. */
#if uECC_BRANCHLESS_CARRY
    #define uECC_MULADD_QUAL uECC_MAYBE_UNUSED uECC_INLINE
#else
    #define uECC_MULADD_QUAL uECC_MAYBE_UNUSED static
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

#if uECC_HAS_WEIERSTRASS
int uECC_curve_private_key_size(uECC_Curve curve) {
    (void)curve;
    return BITS_TO_BYTES(uECC_CURVE_NUM_N_BITS(curve));
}

int uECC_curve_public_key_size(uECC_Curve curve) {
    (void)curve;
    return 2 * uECC_CURVE_NUM_BYTES(curve);
}
#endif /* uECC_HAS_WEIERSTRASS */

#if !asm_clear
uECC_VLI_API void uECC_vli_clear(uECC_word_t *vli, wordcount_t num_words) {
    uECC_word_t zero = 0;
    wordcount_t i;
    /* Prevent GCC -ftree-loop-distribute-patterns from turning this tiny loop into a libc memset() call. */
    uECC_LOOP_BARRIER(zero);
    for (i = 0; i < num_words; ++i) {
        vli[i] = zero;
    }
}
#endif /* !asm_clear */

/* Constant-time comparison to zero - secure way to compare long integers */
/* Returns 1 if vli == 0, 0 otherwise. */
#if uECC_HAS_WEIERSTRASS || uECC_ENABLE_VLI_API || uECC_X25519_USE_SAFEGCD
#if !asm_isZero
uECC_NOINLINE uECC_VLI_MAYBE_UNUSED uECC_VLI_API uECC_word_t uECC_vli_isZero(const uECC_word_t *vli, wordcount_t num_words) {
    uECC_word_t bits = 0;
    wordcount_t i;
    for (i = 0; i < num_words; ++i) {
        bits |= vli[i];
    }
    bits = (uECC_word_t)(ct_is_nonzero_bit(bits) ^ 1u);
    uECC_BARRIER_R(bits);
    return bits;
}
#endif /* !asm_isZero */
#endif

#if uECC_HAS_WEIERSTRASS || uECC_ENABLE_VLI_API
/* Returns nonzero if bit 'bit' of vli is set. */
uECC_VLI_MAYBE_UNUSED uECC_VLI_API uECC_word_t uECC_vli_testBit(const uECC_word_t *vli, bitcount_t bit) {
#if uECC_ENABLE_VLI_API
    if (bit < 0) {
        return 0;
    }
#endif
    return (vli[bit >> uECC_WORD_BITS_SHIFT] & ((uECC_word_t)1 << (bit & uECC_WORD_BITS_MASK)));
}

/* Counts the number of words in vli. */
static wordcount_t vli_numDigits(const uECC_word_t *vli, const wordcount_t max_words) {
    wordcount_t i;
#if uECC_ENABLE_VLI_API
    if (max_words <= 0) {
        return 0;
    }
#endif
    /* Search from the end until we find a non-zero digit.
       We do it in reverse because we expect that most digits will be nonzero. */
    for (i = (wordcount_t)(max_words - 1); i >= 0 && vli[i] == 0; --i) {
    }

    return (wordcount_t)(i + 1);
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

    return (bitcount_t)(((num_digits - 1) << uECC_WORD_BITS_SHIFT) + (int)i);
}
#endif /* uECC_HAS_WEIERSTRASS || uECC_ENABLE_VLI_API */

/* Sets dest = src. */
#if !asm_set
uECC_VLI_API void uECC_vli_set(uECC_word_t *dest, const uECC_word_t *src, wordcount_t num_words) {
    wordcount_t i;
    for (i = 0; i < num_words; ++i) {
        dest[i] = src[i];
    }
}
#endif /* !asm_set */

#if uECC_HAS_WEIERSTRASS || uECC_ENABLE_VLI_API || uECC_X25519_USE_SAFEGCD
#if !asm_cmp_unsafe
/* Returns sign of left - right. */
uECC_MAYBE_UNUSED static cmpresult_t uECC_vli_cmp_unsafe(const uECC_word_t *left,
                                                         const uECC_word_t *right,
                                                         wordcount_t num_words) {
    wordcount_t i;
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return 0;
    }
#endif
    for (i = (wordcount_t)(num_words - 1); i >= 0; --i) {
        if (left[i] > right[i]) {
            return 1;
        } else if (left[i] < right[i]) {
            return -1;
        }
    }
    return 0;
}
#endif /* !asm_cmp_unsafe */

#if uECC_HAS_WEIERSTRASS || uECC_ENABLE_VLI_API
#if uECC_HAS_ECDSA || uECC_ENABLE_VLI_API
/* Constant-time comparison function - secure way to compare long integers */
/* Returns one if left == right, zero otherwise. */
uECC_NOINLINE uECC_VLI_MAYBE_UNUSED uECC_VLI_API uECC_word_t uECC_vli_equal(const uECC_word_t *left,
                                                              const uECC_word_t *right,
                                                              wordcount_t num_words) {
    uECC_word_t diff = 0;
    wordcount_t i;
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return 1;
    }
#endif
    for (i = (wordcount_t)(num_words - 1); i >= 0; --i) {
        diff |= (left[i] ^ right[i]);
    }
    diff = (uECC_word_t)(ct_is_nonzero_bit(diff) ^ 1u);
    uECC_BARRIER_R(diff);
    return diff;
}
#endif

uECC_VLI_API uECC_word_t uECC_vli_sub(uECC_word_t *result,
                                      const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words);

/* Returns sign of left - right, in constant time. */
uECC_NOINLINE uECC_VLI_API cmpresult_t uECC_vli_cmp(const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words) {
    uECC_word_t tmp[uECC_MAX_WORDS];
    uECC_word_t borrow, neg, equal, neq;
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return 0;
    }
    if (num_words > uECC_MAX_WORDS) {
        uECC_word_t b = 0, diff = 0;
        wordcount_t i;
        for (i = 0; i < num_words; ++i) {
            uECC_word_t l = left[i];
            uECC_word_t r = right[i];
            uECC_word_t d1 = (uECC_word_t)(l - r);
            uECC_word_t d2 = (uECC_word_t)(d1 - b);
            b = (uECC_word_t)((uECC_word_t)uECC_WORD_LT(l, r) |
                              (uECC_word_t)uECC_WORD_LT(d1, b));
            diff |= d2;
        }
        neg = ct_is_nonzero_bit(b);
        neq = ct_is_nonzero_bit(diff);
        uECC_BARRIER_R(neg);
        uECC_BARRIER_R(neq);
        return (cmpresult_t)((int)neq - (int)(neg << 1));
    }
#endif
    borrow = uECC_vli_sub(tmp, left, right, num_words);
    neg = ct_is_nonzero_bit(borrow);
    equal = uECC_vli_isZero(tmp, num_words);
    neq = (uECC_word_t)(equal ^ 1u);
    uECC_BARRIER_R(neg);
    uECC_BARRIER_R(neq);
    return (cmpresult_t)((int)neq - (int)(neg << 1));
}
#endif /* uECC_HAS_WEIERSTRASS || uECC_ENABLE_VLI_API */

/* Computes vli = vli >> 1. */
#if !asm_rshift1
uECC_VLI_MAYBE_UNUSED uECC_VLI_API void uECC_vli_rshift1(uECC_word_t *vli, wordcount_t num_words) {
    uECC_word_t *end = vli;
    uECC_word_t carry = 0;
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return;
    }
#endif

    vli += num_words;
    while (vli-- > end) {
        uECC_word_t temp = *vli;
        *vli = (temp >> 1) | carry;
        carry = (uECC_word_t)(temp << (uECC_WORD_BITS - 1));
    }
}
#endif /* !asm_rshift1 */
#endif /* uECC_HAS_WEIERSTRASS || uECC_ENABLE_VLI_API || uECC_X25519_USE_SAFEGCD */

/* Computes result = left + right, returning carry. Can modify in place. */
#if !asm_add
uECC_VLI_MAYBE_UNUSED uECC_VLI_API uECC_word_t uECC_vli_add(uECC_word_t *result,
                                      const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words) {
    uECC_word_t carry = 0;
    wordcount_t i;
    for (i = 0; i < num_words; ++i) {
#if uECC_BRANCHLESS_CARRY
        uECC_word_t l = left[i];
        uECC_word_t sum1 = (uECC_word_t)(l + right[i]);
        uECC_word_t sum2 = (uECC_word_t)(sum1 + carry);
        carry = (uECC_word_t)((uECC_word_t)uECC_WORD_LT(sum1, l) |
                              (uECC_word_t)uECC_WORD_LT(sum2, sum1));
        result[i] = sum2;
#else
        uECC_word_t sum = (uECC_word_t)(left[i] + right[i] + carry);
        if (sum != left[i]) {
            carry = (sum < left[i]);
        }
        result[i] = sum;
#endif
    }
    return carry;
}
#endif /* !asm_add */

/* Computes result = left - right, returning borrow. Can modify in place. */
#if !asm_sub
uECC_VLI_MAYBE_UNUSED uECC_VLI_API uECC_word_t uECC_vli_sub(uECC_word_t *result,
                                      const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words) {
    uECC_word_t borrow = 0;
    wordcount_t i;
    for (i = 0; i < num_words; ++i) {
#if uECC_BRANCHLESS_CARRY
        uECC_word_t l = left[i];
        uECC_word_t r = right[i];
        uECC_word_t diff1 = (uECC_word_t)(l - r);
        uECC_word_t diff2 = (uECC_word_t)(diff1 - borrow);
        borrow = (uECC_word_t)((uECC_word_t)uECC_WORD_LT(l, r) |
                               (uECC_word_t)uECC_WORD_LT(diff1, borrow));
        result[i] = diff2;
#else
        uECC_word_t diff = (uECC_word_t)(left[i] - right[i] - borrow);
        if (diff != left[i]) {
            borrow = (diff > left[i]);
        }
        result[i] = diff;
#endif
    }
    return borrow;
}
#endif /* !asm_sub */

#if !asm_mult || (uECC_SQUARE_FUNC && !asm_square) || \
    ((uECC_WORD_SIZE == 8) && !SUPPORTS_INT128 && \
     (uECC_USE_MONT_REDC || uECC_SUPPORTS_ed25519 || (uECC_MODN_MULT == 0)))
#if uECC_WORD_SIZE == 8 && !SUPPORTS_INT128
uECC_MULADD_QUAL void muladd(uECC_word_t a,
                   uECC_word_t b,
                   uECC_word_t *r0,
                   uECC_word_t *r1,
                   uECC_word_t *r2) {
    uint64_t a0 = a & 0xffffffffull;
    uint64_t a1 = a >> 32;
    uint64_t b0 = b & 0xffffffffull;
    uint64_t b1 = b >> 32;

    uint64_t i0 = a0 * b0;
    uint64_t i1 = a0 * b1;
    uint64_t i2 = a1 * b0;
    uint64_t i3 = a1 * b1;

    uint64_t p0, p1, lo, c0, hi1, c1, hi, c2;

    i2 += (i0 >> 32);
    i2 += i1;
    i3 += (uint64_t)uECC_WORD_LT(i2, i1) << 32; /* overflow */

    p0 = (i0 & 0xffffffffull) | (i2 << 32);
    p1 = i3 + (i2 >> 32);

    lo = *r0 + p0;
    c0 = (uint64_t)uECC_WORD_LT(lo, p0);
    hi1 = *r1 + p1;
    c1 = (uint64_t)uECC_WORD_LT(hi1, p1);
    hi = hi1 + c0;
    c2 = (uint64_t)uECC_WORD_LT(hi, hi1);
    *r2 += c1 + c2;
    *r1 = hi;
    *r0 = lo;
}
#else
uECC_MULADD_QUAL void muladd(uECC_word_t a,
                   uECC_word_t b,
                   uECC_word_t *r0,
                   uECC_word_t *r1,
                   uECC_word_t *r2) {
    uECC_dword_t p = uECC_MUL_WORD(a, b);
#if uECC_BRANCHLESS_CARRY
    uECC_word_t p0 = (uECC_word_t)p;
    uECC_word_t p1 = (uECC_word_t)(p >> uECC_WORD_BITS);
    uECC_word_t lo = (uECC_word_t)(*r0 + p0);
    uECC_word_t c0 = (uECC_word_t)uECC_WORD_LT(lo, p0);
    uECC_word_t hi1 = (uECC_word_t)(*r1 + p1);
    uECC_word_t c1 = (uECC_word_t)uECC_WORD_LT(hi1, p1);
    uECC_word_t hi = (uECC_word_t)(hi1 + c0);
    uECC_word_t c2 = (uECC_word_t)uECC_WORD_LT(hi, hi1);
    *r2 = (uECC_word_t)(*r2 + c1 + c2);
    *r1 = hi;
    *r0 = lo;
#else
    uECC_dword_t r01 = (uECC_dword_t)(((uECC_dword_t)(*r1) << uECC_WORD_BITS) | *r0);
    r01 += p;
    *r2 = (uECC_word_t)(*r2 + (uECC_word_t)(r01 < p));
    *r1 = (uECC_word_t)(r01 >> uECC_WORD_BITS);
    *r0 = (uECC_word_t)r01;
#endif
}
#endif
#endif /* muladd needed */

#if !asm_mult
#if uECC_SUPPORTS_384 && (uECC_OPTIMIZATION_LEVEL >= 2)
    #define uECC_C_MULT_FN static void vli_mult_schoolbook
#else
    #define uECC_C_MULT_FN uECC_VLI_MAYBE_UNUSED uECC_VLI_API void uECC_vli_mult
#endif
uECC_C_MULT_FN(uECC_word_t *result,
               const uECC_word_t *left,
               const uECC_word_t *right,
               wordcount_t num_words) {
    uECC_word_t r0 = 0;
    uECC_word_t r1 = 0;
    uECC_word_t r2 = 0;
#if uECC_ENABLE_VLI_API
    int i, k;
    if (num_words <= 0) {
        return;
    }
#else
    wordcount_t i, k;
#endif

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

#if uECC_SUPPORTS_384 && (uECC_OPTIMIZATION_LEVEL >= 2)
static void vli_mult_192(uECC_word_t *result,
                         const uECC_word_t *left,
                         const uECC_word_t *right) {
    vli_mult_schoolbook(result, left, right, uECC_HALF_384_WORDS);
}
#define uECC_HAVE_MULT_192 1
static void vli_mult_karatsuba_384(uECC_word_t *result, const uECC_word_t *left, const uECC_word_t *right);

uECC_VLI_API void uECC_vli_mult(uECC_word_t *result,
                                const uECC_word_t *left,
                                const uECC_word_t *right,
                                wordcount_t num_words) {
    if (num_words == uECC_FULL_384_WORDS) {
        vli_mult_karatsuba_384(result, left, right);
        return;
    }
    vli_mult_schoolbook(result, left, right, num_words);
}
#endif
#undef uECC_C_MULT_FN
#endif /* !asm_mult */

#if uECC_SQUARE_FUNC

#if !asm_square
#if uECC_WORD_SIZE == 8 && !SUPPORTS_INT128
uECC_MULADD_QUAL void mul2add(uECC_word_t a,
                    uECC_word_t b,
                    uECC_word_t *r0,
                    uECC_word_t *r1,
                    uECC_word_t *r2) {
    uint64_t a0 = a & 0xffffffffull;
    uint64_t a1 = a >> 32;
    uint64_t b0 = b & 0xffffffffull;
    uint64_t b1 = b >> 32;

    uint64_t i0 = a0 * b0;
    uint64_t i1 = a0 * b1;
    uint64_t i2 = a1 * b0;
    uint64_t i3 = a1 * b1;

    uint64_t p0, p1, lo, c0, hi1, c1, hi, c2;

    i2 += (i0 >> 32);
    i2 += i1;
    i3 += (uint64_t)uECC_WORD_LT(i2, i1) << 32; /* overflow */

    p0 = (i0 & 0xffffffffull) | (i2 << 32);
    p1 = i3 + (i2 >> 32);

    *r2 += (p1 >> 63);
    p1 = (p1 << 1) | (p0 >> 63);
    p0 <<= 1;

    lo = *r0 + p0;
    c0 = (uint64_t)uECC_WORD_LT(lo, p0);
    hi1 = *r1 + p1;
    c1 = (uint64_t)uECC_WORD_LT(hi1, p1);
    hi = hi1 + c0;
    c2 = (uint64_t)uECC_WORD_LT(hi, hi1);
    *r2 += c1 + c2;
    *r1 = hi;
    *r0 = lo;
}
#else
uECC_MULADD_QUAL void mul2add(uECC_word_t a,
                    uECC_word_t b,
                    uECC_word_t *r0,
                    uECC_word_t *r1,
                    uECC_word_t *r2) {
    uECC_dword_t p = uECC_MUL_WORD(a, b);
#if uECC_BRANCHLESS_CARRY
    uECC_word_t p0 = (uECC_word_t)p;
    uECC_word_t p1 = (uECC_word_t)(p >> uECC_WORD_BITS);
    uECC_word_t hi_carry = (uECC_word_t)(p1 >> (uECC_WORD_BITS - 1));
    uECC_word_t lo, c0, hi1, c1, hi, c2;
    p1 = (uECC_word_t)((p1 << 1) | (p0 >> (uECC_WORD_BITS - 1)));
    p0 = (uECC_word_t)(p0 << 1);
    lo = (uECC_word_t)(*r0 + p0);
    c0 = (uECC_word_t)uECC_WORD_LT(lo, p0);
    hi1 = (uECC_word_t)(*r1 + p1);
    c1 = (uECC_word_t)uECC_WORD_LT(hi1, p1);
    hi = (uECC_word_t)(hi1 + c0);
    c2 = (uECC_word_t)uECC_WORD_LT(hi, hi1);
    *r2 = (uECC_word_t)(*r2 + hi_carry + c1 + c2);
    *r1 = hi;
    *r0 = lo;
#else
    uECC_dword_t r01 = (uECC_dword_t)(((uECC_dword_t)(*r1) << uECC_WORD_BITS) | *r0);
    *r2 = (uECC_word_t)(*r2 + (uECC_word_t)(p >> (uECC_WORD_BITS * 2 - 1)));
    p *= 2;
    r01 += p;
    *r2 = (uECC_word_t)(*r2 + (uECC_word_t)(r01 < p));
    *r1 = (uECC_word_t)(r01 >> uECC_WORD_BITS);
    *r0 = (uECC_word_t)r01;
#endif
}
#endif

#if uECC_SUPPORTS_384 && (uECC_OPTIMIZATION_LEVEL >= 2)
    #define uECC_C_SQUARE_FN static void vli_square_schoolbook
#else
    #define uECC_C_SQUARE_FN uECC_VLI_MAYBE_UNUSED uECC_VLI_API void uECC_vli_square
#endif
uECC_C_SQUARE_FN(uECC_word_t *result,
                 const uECC_word_t *left,
                 wordcount_t num_words) {
    uECC_word_t r0 = 0;
    uECC_word_t r1 = 0;
    uECC_word_t r2 = 0;
#if uECC_ENABLE_VLI_API
    int i, k;
    if (num_words <= 0) {
        return;
    }
#else
    wordcount_t i, k;
#endif

    for (k = 0; k < num_words * 2 - 1; ++k) {
#if uECC_ENABLE_VLI_API
        int min = (k < num_words ? 0 : (k + 1) - num_words);
        for (i = min; i <= k && i <= k - i; ++i) {
#else
        wordcount_t min = (wordcount_t)(k < num_words ? 0 : (k + 1) - num_words);
        for (i = min; i <= k && i <= k - i; ++i) {
#endif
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

#if uECC_SUPPORTS_384 && (uECC_OPTIMIZATION_LEVEL >= 2)
static void vli_square_192(uECC_word_t *result, const uECC_word_t *left) {
    vli_square_schoolbook(result, left, uECC_HALF_384_WORDS);
}
#define uECC_HAVE_SQUARE_192 1
static void vli_square_karatsuba_384(uECC_word_t *result, const uECC_word_t *left);

uECC_VLI_API void uECC_vli_square(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  wordcount_t num_words) {
    if (num_words == uECC_FULL_384_WORDS) {
        vli_square_karatsuba_384(result, left);
        return;
    }
    vli_square_schoolbook(result, left, num_words);
}
#endif
#undef uECC_C_SQUARE_FN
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

#ifndef uECC_HAVE_MULT_192
    #define uECC_HAVE_MULT_192 0
#endif
#ifndef uECC_HAVE_SQUARE_192
    #define uECC_HAVE_SQUARE_192 0
#endif
#if asm_mult_192 || uECC_HAVE_MULT_192 || (uECC_SQUARE_FUNC && (asm_square_192 || uECC_HAVE_SQUARE_192))
/* Constant-time |a - b| of length uECC_HALF_384_WORDS; returns 1 if a < b, 0 otherwise.
   alt must hold uECC_HALF_384_WORDS words. */
static uECC_word_t vli_abs_diff_half384(uECC_word_t *dst,
                                        const uECC_word_t *a,
                                        const uECC_word_t *b,
                                        uECC_word_t *alt) {
    uECC_word_t borrow = uECC_vli_sub(dst, a, b, uECC_HALF_384_WORDS);
    uECC_word_t mask = (uECC_word_t)0 - borrow;
    wordcount_t i;
    uECC_vli_sub(alt, b, a, uECC_HALF_384_WORDS);
    uECC_BARRIER_R(mask);
    for (i = 0; i < uECC_HALF_384_WORDS; ++i) {
        dst[i] = (alt[i] & mask) | (dst[i] & (uECC_word_t)~mask);
    }
    return borrow;
}

/* Constant-time carry propagation of carry (in 0..2) into result[3*h .. 4*h-1]. */
static void vli_prop_carry_half384(uECC_word_t *dst, uECC_word_t carry) {
    wordcount_t i;
    for (i = 0; i < uECC_HALF_384_WORDS; ++i) {
        uECC_word_t s = dst[i] + carry;
        carry = uECC_WORD_LT(s, carry);
        dst[i] = s;
    }
}
#endif

#if asm_mult_192 || uECC_HAVE_MULT_192
/* Constant-time subtractive Karatsuba for 384-bit multiplication (2 * 192 bits). */
uECC_NOINLINE
static void vli_mult_karatsuba_384(uECC_word_t *result,
                                   const uECC_word_t *left,
                                   const uECC_word_t *right) {
    const wordcount_t h = uECC_HALF_384_WORDS;
    const wordcount_t n = uECC_FULL_384_WORDS;
    uECC_word_t dA[uECC_HALF_384_WORDS];
    uECC_word_t dB[uECC_HALF_384_WORDS];
    uECC_word_t P1[uECC_FULL_384_WORDS];
    uECC_word_t M[uECC_FULL_384_WORDS];
    uECC_word_t M_alt[uECC_FULL_384_WORDS];
    uECC_word_t sA, sB, mask, c0, c_add, b_sub, m_hi, carry;
    wordcount_t i;

    vli_mult_192(result, left, right);                  /* P0 = A0 * B0 */
    vli_mult_192(result + n, left + h, right + h);      /* P2 = A1 * B1 */

    sA = vli_abs_diff_half384(dA, left + h, left, M);
    sB = vli_abs_diff_half384(dB, right + h, right, M);
    vli_mult_192(P1, dA, dB);                           /* P1 = |A1 - A0| * |B1 - B0| */

    c0 = uECC_vli_add(M, result, result + n, n);        /* (c0, M) = P0 + P2 */
    b_sub = uECC_vli_sub(M_alt, M, P1, n);              /* (c0 - b_sub, M_alt) = P0 + P2 - P1 */
    c_add = uECC_vli_add(M, M, P1, n);                  /* (c0 + c_add, M)     = P0 + P2 + P1 */

    mask = (uECC_word_t)0 - (uECC_word_t)(sA ^ sB);
    uECC_BARRIER_R(mask);
    for (i = 0; i < n; ++i) {
        M[i] = (M[i] & mask) | (M_alt[i] & (uECC_word_t)~mask);
    }
    m_hi = (uECC_word_t)(((uECC_word_t)(c0 + c_add) & mask) |
                         ((uECC_word_t)(c0 - b_sub) & (uECC_word_t)~mask));

    carry = (uECC_word_t)(m_hi + uECC_vli_add(result + h, result + h, M, n));
    vli_prop_carry_half384(result + 3 * h, carry);
}
#endif /* asm_mult_192 || uECC_HAVE_MULT_192 */

#if uECC_SQUARE_FUNC && (asm_square_192 || uECC_HAVE_SQUARE_192)
/* Constant-time subtractive Karatsuba for 384-bit squaring (2 * 192 bits). */
uECC_NOINLINE
static void vli_square_karatsuba_384(uECC_word_t *result,
                                     const uECC_word_t *left) {
    const wordcount_t h = uECC_HALF_384_WORDS;
    const wordcount_t n = uECC_FULL_384_WORDS;
    uECC_word_t dA[uECC_HALF_384_WORDS];
    uECC_word_t P1[uECC_FULL_384_WORDS];
    uECC_word_t M[uECC_FULL_384_WORDS];
    uECC_word_t c0, b_sub, carry;

    vli_square_192(result, left);                       /* P0 = A0^2 */
    vli_square_192(result + n, left + h);               /* P2 = A1^2 */

    (void)vli_abs_diff_half384(dA, left + h, left, M);
    vli_square_192(P1, dA);                             /* P1 = (A1 - A0)^2 */

    c0 = uECC_vli_add(M, result, result + n, n);        /* (c0, M) = P0 + P2 */
    b_sub = uECC_vli_sub(M, M, P1, n);                  /* (c0 - b_sub, M) = 2 * A0 * A1 */
    carry = (uECC_word_t)((c0 - b_sub) + uECC_vli_add(result + h, result + h, M, n));
    vli_prop_carry_half384(result + 3 * h, carry);
}
#endif /* uECC_SQUARE_FUNC && (asm_square_192 || uECC_HAVE_SQUARE_192) */

#if uECC_USE_MONT_REDC
#if !asm_mont_redc
#if (uECC_WORD_SIZE == 8) && !SUPPORTS_INT128
static uECC_word_t vli_mont_mac(uECC_word_t a, uECC_word_t b, uECC_word_t c, uECC_word_t *carry) {
    uECC_word_t r0 = c, r1 = 0, r2 = 0;
    muladd(a, b, &r0, &r1, &r2);
    r0 += *carry;
    *carry = r1 + (uECC_word_t)uECC_WORD_LT(r0, *carry);
    return r0;
}
#else
static uECC_word_t vli_mont_mac(uECC_word_t a, uECC_word_t b, uECC_word_t c, uECC_word_t *carry) {
    uECC_dword_t p = (uECC_dword_t)(uECC_MUL_WORD(a, b) + c + *carry);
    *carry = (uECC_word_t)(p >> uECC_WORD_BITS);
    return (uECC_word_t)p;
}
#endif

/* Generic constant-time Montgomery reduction: result = product * R^-1 mod mod,
   where R = 2^(uECC_WORD_BITS * num_words), mod is odd, m0inv = -mod^-1 mod 2^W,
   and product (2 * num_words words) < mod * R. product is overwritten as scratch;
   result may alias product. */
uECC_MAYBE_UNUSED uECC_NOINLINE
static void uECC_vli_mont_redc(uECC_word_t *result,
                               uECC_word_t *product,
                               const uECC_word_t *mod,
                               uECC_mont_inv_t m0inv,
                               wordcount_t num_words) {
    uECC_word_t tmp[uECC_MAX_WORDS];
    uECC_word_t top_carry = 0;
    uECC_word_t inv = (uECC_word_t)m0inv;
    uECC_word_t borrow, mask;
    wordcount_t i, j;

    for (i = 0; i < num_words; ++i) {
        uECC_word_t m = uECC_MUL_WORD_LO(product[i], inv);
        uECC_word_t carry = 0;
        uECC_word_t s1, c1, s2, c2;
        for (j = 0; j < num_words; ++j) {
            product[i + j] = vli_mont_mac(m, mod[j], product[i + j], &carry);
        }
        s1 = (uECC_word_t)(product[i + num_words] + carry);
        c1 = uECC_WORD_LT(s1, carry);
        s2 = (uECC_word_t)(s1 + top_carry);
        c2 = uECC_WORD_LT(s2, top_carry);
        product[i + num_words] = s2;
        top_carry = (uECC_word_t)(c1 + c2);
    }

    borrow = uECC_vli_sub(tmp, product + num_words, mod, num_words);
    mask = (uECC_word_t)0 - (uECC_word_t)(borrow & (top_carry ^ 1));
    uECC_BARRIER_R(mask);
    for (i = 0; i < num_words; ++i) {
        result[i] = (uECC_word_t)((product[num_words + i] & mask) |
                                  (tmp[i] & (uECC_word_t)~mask));
    }
}
#endif /* !asm_mont_redc */

#if !asm_mont_mult && (uECC_WORD_SIZE == 8) && SUPPORTS_INT128
/* Fused 64-bit CIOS Montgomery multiplication using uECC_dword_t:
   result = left * right * R^-1 mod mod. result may alias left or right. */
uECC_MAYBE_UNUSED uECC_NOINLINE
static void uECC_vli_mont_mult(uECC_word_t *result,
                               const uECC_word_t *left,
                               const uECC_word_t *right,
                               const uECC_word_t *mod,
                               uECC_mont_inv_t m0inv,
                               wordcount_t num_words) {
    uint64_t t[uECC_MAX_WORDS + 1];
    uint64_t tmp[uECC_MAX_WORDS];
    uint64_t borrow, mask;
    wordcount_t i, j;

    for (i = 0; i <= num_words; ++i) {
        t[i] = 0;
    }
    for (i = 0; i < num_words; ++i) {
        uint64_t ai = left[i];
        uint64_t c = 0;
        uint64_t top, q;
        uECC_dword_t p;

        for (j = 0; j < num_words; ++j) {
            p = (uECC_dword_t)ai * right[j] + t[j] + c;
            t[j] = (uint64_t)p;
            c = (uint64_t)(p >> 64);
        }
        p = (uECC_dword_t)t[num_words] + c;
        t[num_words] = (uint64_t)p;
        top = (uint64_t)(p >> 64);

        q = t[0] * m0inv;
        p = (uECC_dword_t)q * mod[0] + t[0];
        c = (uint64_t)(p >> 64);
        for (j = 1; j < num_words; ++j) {
            p = (uECC_dword_t)q * mod[j] + t[j] + c;
            t[j - 1] = (uint64_t)p;
            c = (uint64_t)(p >> 64);
        }
        p = (uECC_dword_t)t[num_words] + c;
        t[num_words - 1] = (uint64_t)p;
        t[num_words] = top + (uint64_t)(p >> 64);
    }

    borrow = uECC_vli_sub(tmp, t, mod, num_words);
    mask = (uint64_t)0 - (uint64_t)(borrow & (t[num_words] ^ 1));
    uECC_BARRIER_R(mask);
    for (i = 0; i < num_words; ++i) {
        result[i] = (t[i] & mask) | (tmp[i] & ~mask);
    }
}
#undef asm_mont_mult
#define asm_mont_mult 1
#endif /* !asm_mont_mult && (uECC_WORD_SIZE == 8) && SUPPORTS_INT128 */
#endif /* uECC_USE_MONT_REDC */

#if uECC_HAS_WEIERSTRASS || uECC_ENABLE_VLI_API
/* Computes result = (left + right) % mod.
   Assumes that left < mod and right < mod, and that result does not overlap mod. */
#if !asm_modAdd
#if uECC_CONSTANT_TIME
#if uECC_ENABLE_VLI_API
uECC_NOINLINE
#endif
uECC_VLI_API void uECC_vli_modAdd(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  const uECC_word_t *right,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
    uECC_word_t tmp[uECC_MAX_WORDS];
    uECC_word_t carry, borrow, mask;
    wordcount_t i;
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
#endif
    carry = uECC_vli_add(result, left, right, num_words);
    borrow = uECC_vli_sub(tmp, result, mod, num_words);
    mask = (uECC_word_t)0 - (uECC_word_t)(carry | (borrow ^ 1));
    uECC_BARRIER_R(mask);
    for (i = 0; i < num_words; ++i) {
        result[i] ^= (result[i] ^ tmp[i]) & mask;
    }
}
#else
#if uECC_ENABLE_VLI_API
uECC_NOINLINE
#endif
uECC_VLI_API void uECC_vli_modAdd(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  const uECC_word_t *right,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
    uECC_word_t carry;
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
#endif
    carry = uECC_vli_add(result, left, right, num_words);
    if (carry || uECC_vli_cmp_unsafe(mod, result, num_words) != 1) {
        /* result >= mod (result = mod + remainder), so subtract mod to get remainder. */
        uECC_vli_sub(result, result, mod, num_words);
    }
}
#endif
#endif /* !asm_modAdd */

/* Computes result = (left - right) % mod.
   Assumes that left < mod and right < mod, and that result does not overlap mod. */
#if !asm_modSub
#if uECC_CONSTANT_TIME
#if uECC_ENABLE_VLI_API
uECC_NOINLINE
#endif
uECC_VLI_API void uECC_vli_modSub(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  const uECC_word_t *right,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
    uECC_word_t tmp[uECC_MAX_WORDS];
    uECC_word_t borrow, mask;
    wordcount_t i;
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
#endif
    borrow = uECC_vli_sub(result, left, right, num_words);
    mask = (uECC_word_t)0 - borrow;
    uECC_vli_add(tmp, result, mod, num_words);
    uECC_BARRIER_R(mask);
    for (i = 0; i < num_words; ++i) {
        result[i] ^= (result[i] ^ tmp[i]) & mask;
    }
}
#else
#if uECC_ENABLE_VLI_API
uECC_NOINLINE
#endif
uECC_VLI_API void uECC_vli_modSub(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  const uECC_word_t *right,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
    uECC_word_t l_borrow;
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
#endif
    l_borrow = uECC_vli_sub(result, left, right, num_words);
    if (l_borrow) {
        /* In this case, result == -diff == (max int) + 1 - diff. Since -x % d == d - x,
           we can get the correct result from result + mod (with overflow). */
        uECC_vli_add(result, result, mod, num_words);
    }
}
#endif
#endif /* !asm_modSub */

/* The generic mod-n multiplication is only needed when Montgomery multiplication
   (below) is not used, or for the public VLI API. */
#if uECC_ENABLE_VLI_API || (uECC_HAS_WEIERSTRASS && (uECC_OPTIMIZATION_LEVEL == 0)) || \
    (uECC_HAS_ECDSA && uECC_MODN_GENERIC)
/* Computes result = product % mod, where product is 2N words long. */
/* Currently only designed to work for curve->p or curve->n. */
uECC_VLI_API void uECC_vli_mmod(uECC_word_t *result,
                                uECC_word_t *product,
                                const uECC_word_t *mod,
                                wordcount_t num_words) {
    uECC_word_t mod_multiple[2 * uECC_MAX_WORDS];
    uECC_word_t tmp[2 * uECC_MAX_WORDS];
#if !(uECC_CONSTANT_TIME && uECC_CACHE_SAFE)
    uECC_word_t *v[2];
#endif
    uECC_word_t index;
    bitcount_t mod_bits;
    bitcount_t shift;
    wordcount_t word_shift;
    wordcount_t bit_shift;
    wordcount_t count;
    uECC_word_t carry = 0;

#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
#endif
#if !(uECC_CONSTANT_TIME && uECC_CACHE_SAFE)
    v[0] = tmp;
    v[1] = product;
#endif
    mod_bits = uECC_vli_numBits(mod, num_words);
#if uECC_ENABLE_VLI_API
    if (mod_bits == 0) {
        uECC_vli_clear(result, num_words);
        return;
    }
#endif

    /* Shift mod so its highest set bit is at the maximum position. */
    shift = (bitcount_t)(num_words * 2 * uECC_WORD_BITS) - mod_bits;
    word_shift = (wordcount_t)(shift / uECC_WORD_BITS);
    bit_shift = (wordcount_t)(shift % uECC_WORD_BITS);
    count = (wordcount_t)(num_words * 2 - word_shift);
    uECC_vli_clear(mod_multiple, word_shift);
    if (bit_shift > 0) {
        for (index = 0; index < (uECC_word_t)count; ++index) {
            mod_multiple[(uECC_word_t)word_shift + index] = (uECC_word_t)((mod[index] << bit_shift) | carry);
            carry = mod[index] >> (uECC_WORD_BITS - bit_shift);
        }
    } else {
        uECC_vli_set(mod_multiple + word_shift, mod, count);
    }

#if uECC_CONSTANT_TIME && uECC_CACHE_SAFE
    for (; shift >= 0; --shift) {
        uECC_word_t borrow = 0;
        uECC_word_t mask;
        wordcount_t i;
        for (i = 0; i < num_words * 2; ++i) {
            uECC_word_t a = product[i];
            uECC_word_t b = mod_multiple[i];
            uECC_word_t diff1 = (uECC_word_t)(a - b);
            uECC_word_t diff2 = (uECC_word_t)(diff1 - borrow);
            borrow = (uECC_word_t)((uECC_word_t)uECC_WORD_LT(a, b) |
                                   (uECC_word_t)uECC_WORD_LT(diff1, borrow));
            tmp[i] = diff2;
        }
        /* Masked in-place select (all-1s iff borrow == 0) avoids secret-dependent buffer swaps. */
        mask = (uECC_word_t)(borrow - (uECC_word_t)1u);
        uECC_BARRIER_G(mask);
        for (i = 0; i < num_words * 2; ++i) {
            product[i] ^= (uECC_word_t)((product[i] ^ tmp[i]) & mask);
        }
        uECC_vli_rshift1(mod_multiple, num_words);
        mod_multiple[num_words - 1] |= mod_multiple[num_words] << (uECC_WORD_BITS - 1);
        uECC_vli_rshift1(mod_multiple + num_words, num_words);
    }
    uECC_vli_set(result, product, num_words);
#else
    for (index = 1; shift >= 0; --shift) {
        uECC_word_t borrow = 0;
        wordcount_t i;
        for (i = 0; i < num_words * 2; ++i) {
#if uECC_CONSTANT_TIME
            uECC_word_t a = v[index][i];
            uECC_word_t b = mod_multiple[i];
            uECC_word_t diff1 = (uECC_word_t)(a - b);
            uECC_word_t diff2 = (uECC_word_t)(diff1 - borrow);
            borrow = (uECC_word_t)((uECC_word_t)uECC_WORD_LT(a, b) |
                                   (uECC_word_t)uECC_WORD_LT(diff1, borrow));
            v[1 - index][i] = diff2;
#else
            uECC_word_t diff = (uECC_word_t)(v[index][i] - mod_multiple[i] - borrow);
            if (diff != v[index][i]) {
                borrow = (diff > v[index][i]);
            }
            v[1 - index][i] = diff;
#endif
        }
        index = !(index ^ borrow); /* Swap the index if there was no borrow */
        uECC_vli_rshift1(mod_multiple, num_words);
        mod_multiple[num_words - 1] |= mod_multiple[num_words] << (uECC_WORD_BITS - 1);
        uECC_vli_rshift1(mod_multiple + num_words, num_words);
    }
    uECC_vli_set(result, v[index], num_words);
#endif
}
#endif /* uECC_ENABLE_VLI_API || L0 || (uECC_HAS_ECDSA && uECC_MODN_GENERIC) */

#if uECC_HAS_ECDSA && !uECC_MODN_GENERIC
/* ---- Montgomery multiplication (used for the arithmetic mod n in ECDSA) ----
   M(a, b) = a * b / R mod n, with R = 2^(uECC_WORD_BITS * num_n_words).
   uECC_MODN_MULT selects the implementation (see optimization-levels.inc):
   0 - word-serial Montgomery multiplication in C (vli_mac).
   1 - full-width Montgomery multiplication on uECC_vli_mult (3 multiplications for M,
       2 for the reduction), with 1 / n mod R computed at run time (Newton iteration).
   2 - same as 1, with 1 / n mod R precomputed for each curve (ROM). */

#if (uECC_MODN_MULT != 2)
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
#endif /* uECC_MODN_MULT != 2 */

#if (uECC_MODN_MULT == 0)

/* Returns the low word of a * b + c + *carry, and sets *carry to the high word. */
#if (uECC_WORD_SIZE == 8) && !SUPPORTS_INT128
static uECC_word_t vli_mac(uECC_word_t a, uECC_word_t b, uECC_word_t c, uECC_word_t *carry) {
    uECC_word_t r0 = c, r1 = 0, r2 = 0;
    muladd(a, b, &r0, &r1, &r2);
    r0 += *carry;
    *carry = r1 + (uECC_word_t)uECC_WORD_LT(r0, *carry);
    return r0;
}
#else
static uECC_word_t vli_mac(uECC_word_t a, uECC_word_t b, uECC_word_t c, uECC_word_t *carry) {
    uECC_dword_t p = (uECC_dword_t)(uECC_MUL_WORD(a, b) + c + *carry);
    *carry = (uECC_word_t)(p >> uECC_WORD_BITS);
    return (uECC_word_t)p;
}
#endif /* (uECC_WORD_SIZE == 8) && !SUPPORTS_INT128 */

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
    uECC_BARRIER_R(mask);
    for (i = 0; i < num_words; ++i) {
        result[i] = (t[i] & mask) | (result[i] & ~mask);
    }
}

/* Computes result = left * right / R % mod, with R = 2^(uECC_WORD_BITS * num_words),
   in constant time (word-serial Montgomery multiplication). mod must be odd, and
   left * right < mod * R (e.g. right < mod). result may alias left or right.
   Marked uECC_NOINLINE so its local accumulator does not inflate caller stack frames. */
uECC_NOINLINE static void vli_montMult(uECC_word_t *result,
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
   be odd and left < R. result may alias left.
   Marked uECC_NOINLINE so its local accumulator does not inflate caller stack frames. */
uECC_NOINLINE static void vli_montReduce(uECC_word_t *result,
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

#define MODN_DECL_INV
#define MODN_SETUP(curve, num_n_words)
#define vli_montMultN(result, left, right, curve, num_n_words) \
    vli_montMult((result), (left), (right), (curve)->n, (num_n_words))
#define vli_montReduceN(result, left, curve, num_n_words) \
    vli_montReduce((result), (left), (curve)->n, (num_n_words))

#else /* uECC_MODN_MULT != 0 */

/* uECC_MODN_RDE - If nonzero, uECC_sign() adds e to r * d before the Montgomery reduction (see
   ecdsa_sign_rde()) instead of reducing e separately: ~0.1-0.2% faster signing, for 70-300 bytes
   of code. */
#ifndef uECC_MODN_RDE
    #define uECC_MODN_RDE 0
#endif

/* uECC_MODN_COPY (with uECC_MODN_MULT == 2) - Copies the 1 / n table into RAM for each
   Montgomery reduction (1: on AVR and PIC18, where it is in program memory, which the assembly
   multiplication cannot read), and also n (2: on PIC24, where a multiplication with an operand in
   flash, read through the PSV window, is ~40% slower). */
#ifndef uECC_MODN_COPY
    #if (uECC_MODN_MULT == 2) && (uECC_PLATFORM == uECC_pic24)
        #define uECC_MODN_COPY 2
    #elif (uECC_MODN_MULT == 2) && ((uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18))
        #define uECC_MODN_COPY 1
    #else
        #define uECC_MODN_COPY 0
    #endif
#endif

/* Size of the scratch space of vli_montRedc(). */
#define uECC_MODN_X_WORDS ((uECC_MODN_COPY ? 4 : 3) * uECC_MAX_WORDS)

#if uECC_MODN_COPY
#define MONT_LOAD_INV(X, mod_inv, num_words) do { \
    uECC_word_t *mc_inv_ = (X) + 3 * (num_words); \
    wordcount_t mc_i_; \
    for (mc_i_ = 0; mc_i_ < (num_words); ++mc_i_) { \
        mc_inv_[mc_i_] = uECC_COMB_READ_WORD((mod_inv) + mc_i_); \
    } \
    (mod_inv) = mc_inv_; \
} while (0)
#else
#define MONT_LOAD_INV(X, mod_inv, num_words) ((void)0)
#endif /* uECC_MODN_COPY */

#if (uECC_MODN_COPY == 2)
#define MONT_MULT_MOD(dst, a, mod, X, num_words) do { \
    uECC_word_t *mc_tmp_ = (X) + 3 * (num_words); \
    uECC_vli_set(mc_tmp_, (mod), (num_words)); \
    uECC_vli_mult((dst), (a), mc_tmp_, (num_words)); \
} while (0)
#else
#define MONT_MULT_MOD(dst, a, mod, X, num_words) \
    uECC_vli_mult((dst), (a), (mod), (num_words))
#endif /* uECC_MODN_COPY == 2 */

/* Montgomery reduction on top of uECC_vli_mult: result = T / R % mod, for T = T_hi * R + T_lo
   < mod * R. X is scratch space of uECC_MODN_X_WORDS words. If has_hi, X holds T (and T_lo == X);
   otherwise T_hi = 0 and T_lo may alias result.
   With m = T_lo / mod (mod R), m * mod = T_lo (mod R), so T - m * mod = (T_hi - (m * mod)_hi) * R
   exactly, where T_hi and (m * mod)_hi are both < mod. Constant time. */
uECC_NOINLINE
static void vli_montRedc(uECC_word_t *result,
                         const uECC_word_t *T_lo,
                         uECC_word_t *X,
                         uECC_word_t has_hi,
                         const uECC_word_t *mod,
                         const uECC_word_t *mod_inv,
                         wordcount_t num_words) {
    uECC_word_t *X1 = X + num_words;
    uECC_word_t mask;
    wordcount_t i;
    MONT_LOAD_INV(X, mod_inv, num_words);
    if (has_hi) {
        uECC_vli_set(result, X1, num_words);        /* T_hi */
        uECC_vli_mult(X1, X, mod_inv, num_words);   /* low half: m = T_lo / mod (mod R) */
        uECC_vli_set(X, X1, num_words);
    } else {
        uECC_vli_mult(X, T_lo, mod_inv, num_words);
        uECC_vli_clear(result, num_words);
    }
    MONT_MULT_MOD(X1, X, mod, X, num_words);        /* m * mod */
    /* result = T_hi - (m * mod)_hi, + mod if negative (in constant time). */
    mask = (uECC_word_t)0 - uECC_vli_sub(result, result, X1 + num_words, num_words);
    uECC_BARRIER_R(mask);
    for (i = 0; i < num_words; ++i) {
        X[i] = mod[i] & mask;
    }
    uECC_vli_add(result, result, X, num_words);
}
#undef MONT_LOAD_INV
#undef MONT_MULT_MOD

/* Computes result = left * right / R % mod. left * right < mod * R (e.g. right < mod).
   result may alias left or right. */
uECC_NOINLINE
static void vli_montMult(uECC_word_t *result,
                         const uECC_word_t *left,
                         const uECC_word_t *right,
                         const uECC_word_t *mod,
                         const uECC_word_t *mod_inv,
                         wordcount_t num_words) {
    uECC_word_t X[uECC_MODN_X_WORDS];
    uECC_vli_mult(X, left, right, num_words);
    vli_montRedc(result, X, X, 1, mod, mod_inv, num_words);
}

/* Computes result = left / R % mod (Montgomery reduction). result may alias left. */
uECC_NOINLINE
static void vli_montReduce(uECC_word_t *result,
                           const uECC_word_t *left,
                           const uECC_word_t *mod,
                           const uECC_word_t *mod_inv,
                           wordcount_t num_words) {
    uECC_word_t X[uECC_MODN_X_WORDS];
    vli_montRedc(result, left, X, 0, mod, mod_inv, num_words);
}

#if (uECC_MODN_MULT == 1)
/* Computes mod_inv = 1 / mod (mod R) for odd mod, by Newton iteration from the inverse
   mod 2^uECC_WORD_BITS: inv' = inv * (2 - mod * inv) doubles the number of correct words.
   mod is public, so this does not need to be constant time. */
uECC_NOINLINE
static void vli_montSetup(uECC_word_t *mod_inv, const uECC_word_t *mod, wordcount_t num_words) {
    uECC_word_t P[2 * uECC_MAX_WORDS];
    uECC_word_t T[uECC_MAX_WORDS];
    wordcount_t words;
    uECC_vli_clear(mod_inv, num_words);
    mod_inv[0] = (uECC_word_t)(0u - vli_montInv(mod));
    for (words = 1; words < num_words; words = (wordcount_t)(words * 2)) {
        uECC_vli_mult(P, mod, mod_inv, num_words);
        uECC_vli_clear(T, num_words);
        T[0] = 2;
        uECC_vli_sub(T, T, P, num_words);        /* T = 2 - mod * inv (mod R) */
        uECC_vli_mult(P, mod_inv, T, num_words);
        uECC_vli_set(mod_inv, P, num_words);
    }
}

#define MODN_DECL_INV uECC_word_t n_inv[uECC_MAX_WORDS];
#define MODN_SETUP(curve, num_n_words) vli_montSetup(n_inv, (curve)->n, (num_n_words))
#define MODN_INV(curve) n_inv
#else /* uECC_MODN_MULT == 2 */
#define MODN_DECL_INV
#define MODN_SETUP(curve, num_n_words)
#define MODN_INV(curve) ((curve)->n_inv)
#endif /* uECC_MODN_MULT == 1 */

#define vli_montMultN(result, left, right, curve, num_n_words) \
    vli_montMult((result), (left), (right), (curve)->n, MODN_INV(curve), (num_n_words))
#define vli_montReduceN(result, left, curve, num_n_words) \
    vli_montReduce((result), (left), (curve)->n, MODN_INV(curve), (num_n_words))

#endif /* uECC_MODN_MULT == 0 */
#endif /* uECC_HAS_ECDSA && !uECC_MODN_GENERIC */

#if uECC_ENABLE_VLI_API || (uECC_HAS_ECDSA && uECC_MODN_GENERIC)
/* Computes result = (left * right) % mod. */
uECC_VLI_API void uECC_vli_modMult(uECC_word_t *result,
                                   const uECC_word_t *left,
                                   const uECC_word_t *right,
                                   const uECC_word_t *mod,
                                   wordcount_t num_words) {
    uECC_word_t product[2 * uECC_MAX_WORDS];
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
#endif
    uECC_vli_mult(product, left, right, num_words);
    uECC_vli_mmod(result, product, mod, num_words);
}
#endif /* uECC_ENABLE_VLI_API || (uECC_HAS_ECDSA && uECC_MODN_GENERIC) */

#if uECC_HAS_WEIERSTRASS
#if (uECC_OPTIMIZATION_LEVEL > 0)
#if uECC_SINGLE_CURVE
    #define vli_field_mmod(result, product, curve) uECC_SINGLE_MMOD_FAST((result), (product))
#else
    #define vli_field_mmod(result, product, curve) (curve)->mmod_fast((result), (product))
#endif
#else
    #define vli_field_mmod(result, product, curve) \
        uECC_vli_mmod((result), (product), (curve)->p, uECC_CURVE_NUM_WORDS(curve))
#endif

static void vli_field_mult(uECC_word_t *result,
                           const uECC_word_t *left,
                           const uECC_word_t *right,
                           uECC_Curve curve) {
    (void)curve;
#if asm_field_mult_secp256r1
    if (uECC_IS_SECP256R1(curve)) {
        vli_field_mult_secp256r1(result, left, right);
        return;
    }
#endif
#if asm_field_mult_secp256k1
    if (uECC_IS_SECP256K1(curve)) {
        vli_field_mult_secp256k1(result, left, right);
        return;
    }
#endif
#if asm_mont_mult && uECC_USE_BRAINPOOL_MONT
#if !uECC_SUPPORTS_secp160r1 && !uECC_SUPPORTS_secp192r1 && !uECC_SUPPORTS_secp224r1 && \
    !uECC_SUPPORTS_secp256r1 && !uECC_SUPPORTS_secp256k1 && !uECC_SUPPORTS_secp384r1 && \
    (!asm_mont_mult_8_only || !uECC_SUPPORTS_brainpoolP384r1)
    if (1) {
#else
    if (curve->mont_m0inv
#if asm_mont_mult_8_only
        && (uECC_CURVE_NUM_WORDS(curve) == 8)
#endif
    ) {
#endif
        uECC_vli_mont_mult(result, left, right, curve->p, curve->mont_m0inv, uECC_CURVE_NUM_WORDS(curve));
        return;
    }
#endif
    {
        uECC_word_t product[2 * uECC_MAX_WORDS];
        uECC_vli_mult(product, left, right, uECC_CURVE_NUM_WORDS(curve));
        vli_field_mmod(result, product, curve);
    }
}
#endif /* uECC_HAS_WEIERSTRASS */

#if uECC_SQUARE_FUNC

#if uECC_ENABLE_VLI_API
/* Computes result = left^2 % mod. */
uECC_VLI_API void uECC_vli_modSquare(uECC_word_t *result,
                                     const uECC_word_t *left,
                                     const uECC_word_t *mod,
                                     wordcount_t num_words) {
    uECC_word_t product[2 * uECC_MAX_WORDS];
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
#endif
    uECC_vli_square(product, left, num_words);
    uECC_vli_mmod(result, product, mod, num_words);
}
#endif /* uECC_ENABLE_VLI_API */

#if uECC_HAS_WEIERSTRASS
static void vli_field_square(uECC_word_t *result,
                             const uECC_word_t *left,
                             uECC_Curve curve) {
    (void)curve;
#if asm_field_square_secp256r1
    if (uECC_IS_SECP256R1(curve)) {
        vli_field_square_secp256r1(result, left);
        return;
    }
#endif
#if asm_field_square_secp256k1
    if (uECC_IS_SECP256K1(curve)) {
        vli_field_square_secp256k1(result, left);
        return;
    }
#endif
    {
        uECC_word_t product[2 * uECC_MAX_WORDS];
        uECC_vli_square(product, left, uECC_CURVE_NUM_WORDS(curve));
        vli_field_mmod(result, product, curve);
    }
}
#endif /* uECC_HAS_WEIERSTRASS */

#else /* uECC_SQUARE_FUNC */

#if uECC_ENABLE_VLI_API
uECC_VLI_API void uECC_vli_modSquare(uECC_word_t *result,
                                     const uECC_word_t *left,
                                     const uECC_word_t *mod,
                                     wordcount_t num_words) {
    uECC_vli_modMult(result, left, left, mod, num_words);
}
#endif /* uECC_ENABLE_VLI_API */

#if uECC_HAS_WEIERSTRASS
static void vli_field_square(uECC_word_t *result,
                             const uECC_word_t *left,
                             uECC_Curve curve) {
    vli_field_mult(result, left, left, curve);
}
#endif /* uECC_HAS_WEIERSTRASS */

#endif /* uECC_SQUARE_FUNC */
#endif /* uECC_HAS_WEIERSTRASS || uECC_ENABLE_VLI_API */

#if uECC_HAS_WEIERSTRASS || uECC_ENABLE_VLI_API || uECC_X25519_USE_SAFEGCD
#include "modinv.inc"
#endif

#if uECC_HAS_WEIERSTRASS || uECC_ENABLE_VLI_API
/* Generates a random integer in the range 0 < random < top.
   Both random and top have num_words words. */
uECC_VLI_API int uECC_generate_random_int(uECC_word_t *random,
                                          const uECC_word_t *top,
                                          wordcount_t num_words) {
    uECC_word_t mask = (uECC_word_t)-1;
    uECC_word_t tries;
    bitcount_t num_bits;
#if uECC_ENABLE_VLI_API
    wordcount_t top_words;
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return 0;
    }
#endif

    if (!g_rng_function) {
        return 0;
    }

    num_bits = uECC_vli_numBits(top, num_words);
#if uECC_ENABLE_VLI_API
    if (num_bits <= 1) {
        return 0;
    }
    top_words = (wordcount_t)BITS_TO_WORDS(num_bits);
#endif

    for (tries = 0; tries < uECC_RNG_MAX_TRIES; ++tries) {
#if uECC_ENABLE_VLI_API
        if (!g_rng_function((uint8_t *)random, (unsigned)(top_words * uECC_WORD_SIZE))) {
            return 0;
        }
        if (top_words < num_words) {
            uECC_vli_clear(random + top_words, (wordcount_t)(num_words - top_words));
        }
        random[top_words - 1] &=
            mask >> ((bitcount_t)(top_words * uECC_WORD_BITS - num_bits));
#else
        if (!g_rng_function((uint8_t *)random, (unsigned)(num_words * uECC_WORD_SIZE))) {
            return 0;
        }
        random[num_words - 1] &=
            mask >> ((bitcount_t)(num_words * uECC_WORD_BITS - num_bits));
#endif
        if (!uECC_vli_isZero(random, num_words) &&
                uECC_vli_cmp(top, random, num_words) == 1) {
            return 1;
        }
    }
    return 0;
}
#endif /* uECC_HAS_WEIERSTRASS || uECC_ENABLE_VLI_API */

#if uECC_HAS_WEIERSTRASS || uECC_ENABLE_VLI_API
#if uECC_WORD_SIZE == 1

uECC_VLI_API void uECC_vli_nativeToBytes(uint8_t *bytes,
                                         int num_bytes,
                                         const uint8_t *native) {
    int i;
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
        unsigned b = (unsigned)(num_bytes - 1 - i);
        bytes[i] = (uint8_t)(native[b / uECC_WORD_SIZE] >> (8 * (b % uECC_WORD_SIZE)));
    }
}

uECC_VLI_API void uECC_vli_bytesToNative(uECC_word_t *native,
                                         const uint8_t *bytes,
                                         int num_bytes) {
    int i;
    int num_words;
#if uECC_ENABLE_VLI_API
    if (num_bytes <= 0) {
        return;
    }
#endif
    num_words = (num_bytes + (uECC_WORD_SIZE - 1)) / uECC_WORD_SIZE;
#if uECC_ENABLE_VLI_API
    if (num_words > 127) {
        for (i = 0; i < num_words; ++i) {
            native[i] = 0;
        }
    } else
#endif
    {
        uECC_vli_clear(native, (wordcount_t)num_words);
    }
    for (i = 0; i < num_bytes; ++i) {
        unsigned b = (unsigned)(num_bytes - 1 - i);
        native[b / uECC_WORD_SIZE] |=
            (uECC_word_t)bytes[i] << (8 * (b % uECC_WORD_SIZE));
    }
}

#endif /* uECC_WORD_SIZE */
#endif /* uECC_HAS_WEIERSTRASS || uECC_ENABLE_VLI_API */

#if uECC_HAS_WEIERSTRASS

/* ------ Point operations ------ */

#include "curve-specific.inc"

#if uECC_SINGLE_CURVE
    #if uECC_SUPPORTS_secp160r1
        #define uECC_SINGLE_CURVE_CONST_PTR (&curve_secp160r1)
    #elif uECC_SUPPORTS_secp192r1
        #define uECC_SINGLE_CURVE_CONST_PTR (&curve_secp192r1)
    #elif uECC_SUPPORTS_secp224r1
        #define uECC_SINGLE_CURVE_CONST_PTR (&curve_secp224r1)
    #elif uECC_SUPPORTS_secp256r1
        #define uECC_SINGLE_CURVE_CONST_PTR (&curve_secp256r1)
    #elif uECC_SUPPORTS_secp256k1
        #define uECC_SINGLE_CURVE_CONST_PTR (&curve_secp256k1)
    #elif uECC_SUPPORTS_secp384r1
        #define uECC_SINGLE_CURVE_CONST_PTR (&curve_secp384r1)
    #elif uECC_SUPPORTS_brainpoolP256r1
        #define uECC_SINGLE_CURVE_CONST_PTR (&curve_brainpoolP256r1)
    #elif uECC_SUPPORTS_brainpoolP384r1
        #define uECC_SINGLE_CURVE_CONST_PTR (&curve_brainpoolP384r1)
    #endif
#endif

/* Resolve the active curve pointer. In single-curve builds (uECC_SINGLE_CURVE), replace the
   caller's curve pointer with the compile-time constant uECC_SINGLE_CURVE_CONST_PTR (or copy it
   once into g_curve_ram on PIC18) so the compiler constant-folds curve fields and eliminates
   runtime dispatch without changing the public uECC.h API. */
#if (uECC_PLATFORM == uECC_pic18)
#if uECC_SINGLE_CURVE
static uint8_t g_curve_loaded;

static uECC_Curve load_curve(void) {
    if (!g_curve_loaded) {
        const uint8_t *src = (const uint8_t *)uECC_SINGLE_CURVE_CONST_PTR;
        uint8_t *dst = (uint8_t *)&g_curve_ram;
        unsigned i;
        for (i = 0; i < sizeof(g_curve_ram); ++i) {
            dst[i] = src[i];
        }
        g_curve_loaded = 1;
    }
    return &g_curve_ram;
}

#define uECC_LOAD_CURVE(curve) ((void)(curve), load_curve())
#else /* uECC_MULTI_CURVE */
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
#endif /* uECC_SINGLE_CURVE */
#else /* uECC_PLATFORM != uECC_pic18 */
#if uECC_SINGLE_CURVE
#define uECC_LOAD_CURVE(curve) ((void)(curve), uECC_SINGLE_CURVE_CONST_PTR)
#else
#define uECC_LOAD_CURVE(curve) (curve)
#endif
#endif /* uECC_PLATFORM == uECC_pic18 */

/* Compile-time constant pointer to the already-loaded curve for internal helpers called after
   uECC_LOAD_CURVE(). On PIC18 every loaded curve resides in g_curve_ram, allowing XC8 to fold
   curve->p / curve->b offsets to constant addresses even in multi-curve builds. */
#if (uECC_PLATFORM == uECC_pic18)
#define uECC_CONST_LOADED_CURVE 1
#define uECC_LOADED_CURVE_PTR ((uECC_Curve)&g_curve_ram)
#else
#define uECC_CONST_LOADED_CURVE 0
#endif

/* Returns 1 if 'point' is the point at infinity, 0 otherwise. */
#define EccPoint_isZero(point, curve) uECC_vli_isZero((point), (wordcount_t)(uECC_CURVE_NUM_WORDS(curve) * 2))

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
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);
    if (initial_Z) {
        uECC_vli_set(z, initial_Z, num_words);
    } else {
        vli_field_set_one(z, curve);
    }

    uECC_vli_set(X2, X1, num_words);
    uECC_vli_set(Y2, Y1, num_words);

    apply_z(X1, Y1, z, curve);
    curve_double_jacobian(X1, Y1, z, curve);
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
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);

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

#if !uECC_MULT_WINDOW || (uECC_HAS_ECDSA && (((uECC_VERIFY_METHOD == 1) && uECC_NEED_NON_GLV_VERIFY) || \
    (uECC_USE_SECP256K1_GLV && (uECC_VERIFY_METHOD != 2) && (uECC_VERIFY_METHOD != 3))))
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
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);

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
   shifts and masks (no '!', comparisons or array indexing), and the mask passes through a
   compiler barrier (uECC_BARRIER_G / uECC_BARRIER_R) so the optimizer cannot see that it is 0
   or all ones. */

/* Returns bit 'bit' of vli (0 or 1). */
static uECC_word_t vli_bit(const uECC_word_t *vli, bitcount_t bit) {
    return (vli[bit >> uECC_WORD_BITS_SHIFT] >> (bit & uECC_WORD_BITS_MASK)) & 1;
}

#if !uECC_MULT_WINDOW
#if uECC_PTR_SWAP
/* Sets *out0 = (condition ? val0 : val1) and *out1 to the other one. condition must be 0
   or 1. Used when uECC_PTR_SWAP is enabled (default on embedded targets, where uECC_CACHE_SAFE
   is 0). */
static void select_ptr(uECC_word_t condition,
                       uECC_word_t *val0,
                       uECC_word_t *val1,
                       uECC_word_t **out0,
                       uECC_word_t **out1) {
    uintptr_t mask = (uintptr_t)-(intptr_t)condition;
    uintptr_t a = (uintptr_t)val0;
    uintptr_t b = (uintptr_t)val1;
    uintptr_t x;
    uECC_BARRIER_G(mask);
    /* Written with temporaries because XC8 cannot compile the and/or form on pointer casts. */
    x = (a ^ b) & mask;
    *out0 = (uECC_word_t *)(b ^ x);
    *out1 = (uECC_word_t *)(a ^ x);
}
#else /* !uECC_PTR_SWAP */
#if !asm_ct_cswap
/* Constant-time word-level conditional swap of num_words words between a and b.
   swap must be 0 or 1. Avoids secret-dependent pointer/address patterns on cached CPUs. */
uECC_NOINLINE static void ct_cswap(uECC_word_t *a,
                                   uECC_word_t *b,
                                   uECC_word_t swap,
                                   wordcount_t num_words) {
    uECC_word_t mask = (uECC_word_t)((uECC_word_t)0 - swap);
    wordcount_t i;
    uECC_BARRIER_G(mask);
    for (i = 0; i < num_words; ++i) {
        uECC_word_t t = (uECC_word_t)((a[i] ^ b[i]) & mask);
        a[i] = (uECC_word_t)(a[i] ^ t);
        b[i] = (uECC_word_t)(b[i] ^ t);
    }
}
#endif /* !asm_ct_cswap */
#endif /* uECC_PTR_SWAP */

/* result may overlap point. */
static void EccPoint_mult(uECC_word_t * result,
                          const uECC_word_t * point,
                          const uECC_word_t * scalar,
                          const uECC_word_t * initial_Z,
                          bitcount_t num_bits,
                          uECC_Curve curve) {
    /* R0 and R1 */
#if uECC_PTR_SWAP
    uECC_word_t Rx[2][uECC_MAX_WORDS];
    uECC_word_t Ry[2][uECC_MAX_WORDS];
    uECC_word_t *x0, *x1, *y0, *y1;
#else
    /* Store each point contiguously as (X || Y) so one ct_cswap swaps both coordinates. */
    uECC_word_t R0[2 * uECC_MAX_WORDS];
    uECC_word_t R1[2 * uECC_MAX_WORDS];
    uECC_word_t swap = 0;
#endif
    uECC_word_t z[uECC_MAX_WORDS];
    uECC_word_t sub[uECC_MAX_WORDS];
    bitcount_t i;
    uECC_word_t b;
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);
#if !uECC_PTR_SWAP
    wordcount_t point_words = (wordcount_t)(2 * num_words);
    uECC_word_t *x0 = R0;
    uECC_word_t *y0 = R0 + num_words;
    uECC_word_t *x1 = R1;
    uECC_word_t *y1 = R1 + num_words;
#endif

#if uECC_PTR_SWAP
    vli_field_point_to_internal(Rx[1], Ry[1], point, curve);
    XYcZ_initial_double(Rx[1], Ry[1], Rx[0], Ry[0], initial_Z, curve);
    uECC_vli_modSub(sub, Rx[0], Rx[1], curve->p, num_words);
#else
    vli_field_point_to_internal(x1, y1, point, curve);
    XYcZ_initial_double(x1, y1, x0, y0, initial_Z, curve);
    uECC_vli_modSub(sub, x0, x1, curve->p, num_words);
#endif

    /* (x0, y0) = R[b] and (x1, y1) = R[1 - b], where b is the current scalar bit. */
    for (i = num_bits - 2; i > 0; --i) {
        b = vli_bit(scalar, i);
#if uECC_PTR_SWAP
        select_ptr(b, Rx[1], Rx[0], &x0, &x1);
        select_ptr(b, Ry[1], Ry[0], &y0, &y1);
#else
        ct_cswap(R0, R1, (uECC_word_t)(swap ^ b), point_words);
        swap = b;
#endif
        XYcZ_addC(x0, y0, x1, y1, sub, curve);
        XYcZ_add(x1, y1, x0, y0, sub, curve);
    }

    b = vli_bit(scalar, 0);
#if uECC_PTR_SWAP
    select_ptr(b, Rx[1], Rx[0], &x0, &x1);
    select_ptr(b, Ry[1], Ry[0], &y0, &y1);
#else
    ct_cswap(R0, R1, (uECC_word_t)(swap ^ b), point_words);
#endif
    XYcZ_addC(x0, y0, x1, y1, sub, curve);

    /* Find final 1/Z value. */
#if uECC_SUPPORTS_secp160r1 || uECC_SUPPORTS_secp192r1 || \
    uECC_SUPPORTS_secp256r1 || uECC_SUPPORTS_secp384r1
    {
        uECC_word_t x_is_zero = uECC_vli_isZero(point, num_words);
        if (x_is_zero) {
            /* Input point has xP == 0 (all supported curves admitting xP == 0 have a == -3):
               y0 = s * yP * Z'^3 (s = 2*b - 1), y0^2 = b_curve * Z'^6, so
               s * D = s * (y1^2 - y0^2 - x1^3) = -3 * s * x1 * Z'^4;
               with Z_final = -x1 * Z', 1/Z_final = 3 * y0 / (s * D * yP). */
            uECC_vli_modAdd(sub, y1, y0, curve->p, num_words); /* y1 + y0 */
            uECC_vli_modSub(z, y1, y0, curve->p, num_words);   /* y1 - y0 */
            vli_field_mult(sub, sub, z, curve);                /* y1^2 - y0^2 */
            vli_field_square(z, x1, curve);                    /* x1^2 */
            vli_field_mult(z, z, x1, curve);                   /* x1^3 */
#if uECC_PTR_SWAP
            {
                uECC_word_t *d0, *d1;
                select_ptr(b, sub, z, &d0, &d1);
                uECC_vli_modSub(sub, d0, d1, curve->p, num_words); /* s * (y1^2 - y0^2 - x1^3) */
            }
#else
            ct_cswap(sub, z, (uECC_word_t)(b ^ 1u), num_words);
            uECC_vli_modSub(sub, sub, z, curve->p, num_words); /* s * (y1^2 - y0^2 - x1^3) */
#endif
            vli_field_mult(z, sub, point + num_words, curve);  /* s * D * yP */
        } else {
#if uECC_PTR_SWAP
            uECC_vli_modSub(z, Rx[1], Rx[0], curve->p, num_words); /* X1 - X0 */
#else
            uECC_vli_modSub(z, x1, x0, curve->p, num_words);   /* X_{1-b} - X_b */
            uECC_vli_modSub(sub, x0, x1, curve->p, num_words); /* X_b - X_{1-b} */
            ct_cswap(z, sub, b, num_words);                    /* X_true[1] - X_true[0] */
#endif
            vli_field_mult(z, z, y0, curve);                   /* Yb * (X1 - X0) */
            vli_field_mult(z, z, point, curve);                /* xP * Yb * (X1 - X0) */
        }
        uECC_vli_modInv(z, z, curve->p, num_words);
        if (x_is_zero) {
            vli_field_mult(z, z, y0, curve);                   /* y0 / (s * D * yP) */
            uECC_vli_modAdd(sub, z, z, curve->p, num_words);   /* 2 * y0 / (s * D * yP) */
            uECC_vli_modAdd(z, z, sub, curve->p, num_words);   /* 3 * y0 / (s * D * yP) */
        } else {
            vli_field_mult(z, z, point + num_words, curve);    /* yP / (xP * Yb * (X1 - X0)) */
            vli_field_mult(z, z, x0, curve);                   /* Xb * yP / (xP * Yb * (X1 - X0)) */
#if uECC_USE_MONT
            if (uECC_IS_MONT_CURVE(curve)) {
                mont_to_domain(z, z, curve);
            }
#endif
        }
#if uECC_USE_MONT
        if (uECC_IS_MONT_CURVE(curve)) {
            mont_to_domain(z, z, curve);
        }
#endif
    }
#else
#if uECC_PTR_SWAP
    uECC_vli_modSub(z, Rx[1], Rx[0], curve->p, num_words); /* X1 - X0 */
#else
    uECC_vli_modSub(z, x1, x0, curve->p, num_words);   /* X_{1-b} - X_b */
    uECC_vli_modSub(sub, x0, x1, curve->p, num_words); /* X_b - X_{1-b} */
    ct_cswap(z, sub, b, num_words);                    /* X_true[1] - X_true[0] */
#endif
    vli_field_mult(z, z, y0, curve);                /* Yb * (X1 - X0) */
    vli_field_mult(z, z, point, curve);             /* xP * Yb * (X1 - X0) */
    uECC_vli_modInv(z, z, curve->p, num_words);     /* 1 / (xP * Yb * (X1 - X0)) */
    vli_field_mult(z, z, point + num_words, curve); /* yP / (xP * Yb * (X1 - X0)) */
    vli_field_mult(z, z, x0, curve);                /* Xb * yP / (xP * Yb * (X1 - X0)) */
#if uECC_USE_MONT
    if (uECC_IS_MONT_CURVE(curve)) {
        mont_to_domain(z, z, curve);
        mont_to_domain(z, z, curve);
    }
#endif
#endif
    /* End 1/Z calculation */

    XYcZ_add(x1, y1, x0, y0, sub, curve);
#if uECC_PTR_SWAP
    apply_z(Rx[0], Ry[0], z, curve);
    vli_field_point_from_internal(result, Rx[0], Ry[0], curve);
#else
    ct_cswap(R0, R1, b, point_words);
    apply_z(x0, y0, z, curve);
    vli_field_point_from_internal(result, x0, y0, curve);
#endif
}
#endif /* !uECC_MULT_WINDOW */

#define uECC_COMB_BRANCHLESS (uECC_FIXED_BASE_COMB && (uECC_CONSTANT_TIME || uECC_MULT_WINDOW))

#if uECC_MULT_WINDOW || uECC_COMB_BRANCHLESS
/* Constant-time all-ones mask iff v == 0. */
uECC_INLINE uECC_word_t ct_is_zero_mask(uECC_word_t v) {
    uECC_word_t mask = (uECC_word_t)(ct_is_nonzero_bit(v) - (uECC_word_t)1u);
    uECC_BARRIER_G(mask);
    return mask;
}

#if (uECC_COMB_BRANCHLESS && (uECC_FIXED_BASE_COMB >= 2)) || uECC_USE_SECP256K1_GLV_ECDH || uECC_MULT_WINDOW
/* Constant-time all-ones mask iff vli[0..num_words-1] == 0. */
static uECC_word_t ct_vli_is_zero_mask(const uECC_word_t *vli, wordcount_t num_words) {
    uECC_word_t acc = 0;
    wordcount_t i;
    for (i = 0; i < num_words; ++i) {
        acc |= vli[i];
    }
    return ct_is_zero_mask(acc);
}
#endif

#if (uECC_COMB_BRANCHLESS && (uECC_FIXED_BASE_COMB >= 2)) || uECC_USE_SECP256K1_GLV_ECDH
uECC_NOINLINE
static void ct_select_jacobian(uECC_word_t *X1,
                               uECC_word_t *Y1,
                               uECC_word_t *Z1,
                               const uECC_word_t *sx,
                               const uECC_word_t *sy,
                               const uECC_word_t *sz,
                               uECC_word_t mask,
                               wordcount_t nw) {
    unsigned i, nw_u = (unsigned)nw;
    for (i = 0; i < nw_u; ++i) {
        X1[i] ^= (X1[i] ^ sx[i]) & mask;
        Y1[i] ^= (Y1[i] ^ sy[i]) & mask;
        Z1[i] ^= (Z1[i] ^ sz[i]) & mask;
    }
}
#endif

/* Branchless constant-time Jacobian mixed addition.
   Assumes Z1 != 0. Returns all-ones mask iff H == 0 && (S2 - Y1) == 0 (i.e. P == Q, doubling).
   When H == 0 && S2 != Y1 (P == -Q), computes Z1 = 0 automatically. */
#if uECC_MADD_HMV
/* madd-2004-hmv: 8M + 3S, 1 modAdd + 6 modSub, 4 temporaries. */
uECC_NOINLINE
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
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    const uECC_word_t *p = curve->p;
    uECC_word_t hs_or = 0;
    wordcount_t i;

#if asm_jacobian_madd_secp256r1
    if (uECC_IS_SECP256R1(curve)) {
        return x64_jacobian_madd_p256(X1, Y1, Z1, x2, y2);
    }
#endif
#if asm_jacobian_madd_secp256k1
    if (uECC_IS_SECP256K1(curve)) {
        return x64_jacobian_madd_k256(X1, Y1, Z1, x2, y2);
    }
#endif
#if asm_jacobian_madd_secp384r1
    if (uECC_IS_SECP384R1(curve)) {
        return x64_jacobian_madd_p384(X1, Y1, Z1, x2, y2, curve->p);
    }
#endif
#if asm_jacobian_madd_brainpool
    if (uECC_IS_BRAINPOOL(curve)) {
        return x64_jacobian_madd_brainpool(X1, Y1, Z1, x2, y2, curve);
    }
#endif
    vli_field_square(t1, Z1, curve);          /* t1 = Z1^2 */
    vli_field_mult(t2, t1, Z1, curve);        /* t2 = Z1^3 */
    vli_field_mult(t1, t1, x2, curve);        /* t1 = U2 = x2 * Z1^2 */
    vli_field_mult(t2, t2, y2, curve);        /* t2 = S2 = y2 * Z1^3 */
    uECC_vli_modSub(t1, t1, X1, p, nw);       /* t1 = H = U2 - X1 */
    uECC_vli_modSub(t2, t2, Y1, p, nw);       /* t2 = R = S2 - Y1 */
    for (i = 0; i < nw; ++i) {
        hs_or |= t1[i] | t2[i];
    }
    vli_field_mult(Z1, Z1, t1, curve);        /* Z3 = Z1 * H */
    vli_field_square(t3, t1, curve);          /* t3 = H^2 */
    vli_field_mult(t4, t3, t1, curve);        /* t4 = H^3 */
    vli_field_mult(t3, t3, X1, curve);        /* t3 = X1 * H^2 */
    vli_field_square(X1, t2, curve);          /* X1 = R^2 */
    uECC_vli_modSub(X1, X1, t4, p, nw);       /* R^2 - H^3 */
    uECC_vli_modAdd(t1, t3, t3, p, nw);       /* t1 = 2 * X1 * H^2 */
    uECC_vli_modSub(X1, X1, t1, p, nw);       /* X3 = R^2 - H^3 - 2 * X1 * H^2 */
    uECC_vli_modSub(t3, t3, X1, p, nw);       /* t3 = X1 * H^2 - X3 */
    vli_field_mult(t3, t3, t2, curve);        /* t3 = R * (X1 * H^2 - X3) */
    vli_field_mult(t4, t4, Y1, curve);        /* t4 = Y1 * H^3 */
    uECC_vli_modSub(Y1, t3, t4, p, nw);       /* Y3 = R * (X1 * H^2 - X3) - Y1 * H^3 */
    return ct_is_zero_mask(hs_or);
}
#else
/* madd-2007-bl: 7M + 4S, 5 temporaries. */
uECC_NOINLINE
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
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    const uECC_word_t *p = curve->p;
    uECC_word_t hs_or = 0;
    wordcount_t i;

#if asm_jacobian_madd_secp256r1
    if (uECC_IS_SECP256R1(curve)) {
        return x64_jacobian_madd_p256(X1, Y1, Z1, x2, y2);
    }
#endif
#if asm_jacobian_madd_secp256k1
    if (uECC_IS_SECP256K1(curve)) {
        return x64_jacobian_madd_k256(X1, Y1, Z1, x2, y2);
    }
#endif
#if asm_jacobian_madd_secp384r1
    if (uECC_IS_SECP384R1(curve)) {
        return x64_jacobian_madd_p384(X1, Y1, Z1, x2, y2, curve->p);
    }
#endif
#if asm_jacobian_madd_brainpool
    if (uECC_IS_BRAINPOOL(curve)) {
        return x64_jacobian_madd_brainpool(X1, Y1, Z1, x2, y2, curve);
    }
#endif
    vli_field_square(t1, Z1, curve);          /* t1 = Z1^2 = Z1Z1 */
    vli_field_mult(t2, x2, t1, curve);        /* t2 = x2 * Z1Z1 = U2 */
    vli_field_mult(t3, y2, Z1, curve);        /* t3 = y2 * Z1 */
    vli_field_mult(t3, t3, t1, curve);        /* t3 = y2 * Z1^3 = S2 */
    uECC_vli_modSub(t2, t2, X1, p, nw);       /* t2 = U2 - X1 = H */
    uECC_vli_modSub(t3, t3, Y1, p, nw);       /* t3 = S2 - Y1 */
    for (i = 0; i < nw; ++i) {
        hs_or |= t2[i] | t3[i];
    }
    uECC_vli_modAdd(t3, t3, t3, p, nw);       /* t3 = 2 * (S2 - Y1) = r */
    vli_field_square(t4, t2, curve);          /* t4 = H^2 = HH */
    uECC_vli_modAdd(t5, t4, t4, p, nw);
    uECC_vli_modAdd(t5, t5, t5, p, nw);       /* t5 = 4 * HH = I */
    uECC_vli_modAdd(Z1, Z1, t2, p, nw);       /* Z1 + H */
    vli_field_square(Z1, Z1, curve);          /* (Z1 + H)^2 */
    uECC_vli_modSub(Z1, Z1, t1, p, nw);       /* (Z1 + H)^2 - Z1Z1 */
    uECC_vli_modSub(Z1, Z1, t4, p, nw);       /* Z3 = (Z1 + H)^2 - Z1Z1 - HH */
    vli_field_mult(t1, t2, t5, curve);        /* t1 = H * I = J */
    vli_field_mult(t2, X1, t5, curve);        /* t2 = X1 * I = V */
    vli_field_square(X1, t3, curve);          /* r^2 */
    uECC_vli_modSub(X1, X1, t1, p, nw);       /* r^2 - J */
    uECC_vli_modSub(X1, X1, t2, p, nw);
    uECC_vli_modSub(X1, X1, t2, p, nw);       /* X3 = r^2 - J - 2*V */
    uECC_vli_modSub(t2, t2, X1, p, nw);       /* V - X3 */
    vli_field_mult(t2, t3, t2, curve);        /* r * (V - X3) */
    vli_field_mult(Y1, Y1, t1, curve);        /* Y1 * J */
    uECC_vli_modAdd(Y1, Y1, Y1, p, nw);       /* 2 * Y1 * J */
    uECC_vli_modSub(Y1, t2, Y1, p, nw);       /* Y3 = r*(V - X3) - 2*Y1*J */
    return ct_is_zero_mask(hs_or);
}
#endif /* uECC_MADD_HMV */

/* Post-madd branchless fallback for final-iteration exceptional cases:
   - when dbl_mask is all-ones (P == Q), selects 2*(x2, y2, 1);
   - when z0_mask is all-ones (pre-madd Z1 == 0), selects (x2, y2, 1) (takes precedence).
   Runs after jacobian_madd_fast() returns so their stack frames never overlap. */
uECC_NOINLINE
static void ct_select_doubled_affine(uECC_word_t *X1,
                                     uECC_word_t *Y1,
                                     uECC_word_t *Z1,
                                     const uECC_word_t *x2,
                                     const uECC_word_t *y2,
                                     uECC_word_t dbl_mask,
                                     uECC_word_t z0_mask,
                                     uECC_Curve curve) {
    uECC_word_t dx[uECC_MAX_WORDS];
    uECC_word_t dy[uECC_MAX_WORDS];
    uECC_word_t dz[uECC_MAX_WORDS];
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);

    uECC_vli_set(dx, x2, nw);
    uECC_vli_set(dy, y2, nw);
    vli_field_set_one(dz, curve);
    curve_double_jacobian(dx, dy, dz, curve);
#if (uECC_COMB_BRANCHLESS && (uECC_FIXED_BASE_COMB >= 2)) || uECC_USE_SECP256K1_GLV_ECDH
    ct_select_jacobian(X1, Y1, Z1, dx, dy, dz, dbl_mask, nw);
    vli_field_set_one(dz, curve);
    ct_select_jacobian(X1, Y1, Z1, x2, y2, dz, z0_mask, nw);
#else
    {
        unsigned i, nw_u = (unsigned)nw;
        (void)z0_mask;
        for (i = 0; i < nw_u; ++i) {
            X1[i] ^= (X1[i] ^ dx[i]) & dbl_mask;
            Y1[i] ^= (Y1[i] ^ dy[i]) & dbl_mask;
            Z1[i] ^= (Z1[i] ^ dz[i]) & dbl_mask;
        }
    }
#endif
}
#endif /* uECC_MULT_WINDOW || uECC_COMB_BRANCHLESS */

#if uECC_MULT_WINDOW
#define uECC_MW_NUM_PTS ((1 << (uECC_MULT_WINDOW - 1)) - 1) /* 3 for w=3, 7 for w=4 */

/* Constant-time selection of entry idx (0 .. uECC_MW_NUM_PTS) from {point, tab_x/tab_y} in RAM,
   with constant-time conditional Y negation (neg = 0 or 1).
   Loops outer over words so ox[j]/oy[j] are accumulated in registers and stored once. */
#if !asm_ct_select_ram_point
#if (uECC_MULT_WINDOW == 5)
static void ct_select_ram_point(uECC_word_t *ox,
                                uECC_word_t *oy,
                                const uECC_word_t *point,
                                const uECC_word_t *tab_x,
                                const uECC_word_t *tab_y,
                                uint8_t idx,
                                uint8_t neg,
                                uECC_Curve curve) {
    uECC_word_t ny[uECC_MAX_WORDS];
    uECC_word_t bn = (uECC_word_t)neg;
    uECC_word_t nmask, m0;
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    unsigned nw_u = (unsigned)nw;
    unsigned j;
    uint8_t m;
    uECC_BARRIER_R(bn);
    nmask = (uECC_word_t)0 - bn;
    m0 = ct_eq_mask(0u, idx);
    for (j = 0; j < nw_u; ++j) {
        ox[j] = point[j] & m0;
        oy[j] = point[nw_u + j] & m0;
    }
    for (m = 1u; m < 16u; ++m) {
        uECC_word_t mk = ct_eq_mask(m, idx);
        unsigned off = (unsigned)(m - 1u) * nw_u;
        for (j = 0; j < nw_u; ++j) {
            ox[j] |= tab_x[off + j] & mk;
            oy[j] |= tab_y[off + j] & mk;
        }
    }
    uECC_vli_sub(ny, curve->p, oy, nw);
    for (j = 0; j < nw_u; ++j) {
        oy[j] ^= (oy[j] ^ ny[j]) & nmask;
    }
}
#elif uECC_SELW_TREE
#define uECC_CSEL(a, b, m) ((a) ^ (((a) ^ (b)) & (m)))
#if (uECC_MULT_WINDOW == 4)
/* Binary tree of constant-time 2:1 selections (8 entries, 3 index bits). */
static void ct_select_ram_point(uECC_word_t *ox,
                                uECC_word_t *oy,
                                const uECC_word_t *point,
                                const uECC_word_t *tab_x,
                                const uECC_word_t *tab_y,
                                uint8_t idx,
                                uint8_t neg,
                                uECC_Curve curve) {
    uECC_word_t ny[uECC_MAX_WORDS];
    uECC_word_t b0 = (uECC_word_t)(idx & 1);
    uECC_word_t b1 = (uECC_word_t)((idx >> 1) & 1);
    uECC_word_t b2 = (uECC_word_t)((idx >> 2) & 1);
    uECC_word_t bn = (uECC_word_t)neg;
    uECC_word_t m0, m1, m2, nmask;
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    unsigned nw_u = (unsigned)nw;
    unsigned j;
    uECC_BARRIER_R(b0);
    uECC_BARRIER_R(b1);
    uECC_BARRIER_R(b2);
    uECC_BARRIER_R(bn);
    m0 = (uECC_word_t)0 - b0;
    m1 = (uECC_word_t)0 - b1;
    m2 = (uECC_word_t)0 - b2;
    nmask = (uECC_word_t)0 - bn;
    for (j = 0; j < nw_u; ++j) {
        uECC_word_t a0, a1, ax, ay;
        a0 = uECC_CSEL(point[j], tab_x[j], m0);
        a1 = uECC_CSEL(tab_x[nw_u + j], tab_x[2u * nw_u + j], m0);
        ax = uECC_CSEL(a0, a1, m1);
        a0 = uECC_CSEL(tab_x[3u * nw_u + j], tab_x[4u * nw_u + j], m0);
        a1 = uECC_CSEL(tab_x[5u * nw_u + j], tab_x[6u * nw_u + j], m0);
        ax = uECC_CSEL(ax, uECC_CSEL(a0, a1, m1), m2);
        ox[j] = ax;
        a0 = uECC_CSEL(point[nw_u + j], tab_y[j], m0);
        a1 = uECC_CSEL(tab_y[nw_u + j], tab_y[2u * nw_u + j], m0);
        ay = uECC_CSEL(a0, a1, m1);
        a0 = uECC_CSEL(tab_y[3u * nw_u + j], tab_y[4u * nw_u + j], m0);
        a1 = uECC_CSEL(tab_y[5u * nw_u + j], tab_y[6u * nw_u + j], m0);
        ay = uECC_CSEL(ay, uECC_CSEL(a0, a1, m1), m2);
        oy[j] = ay;
    }
    uECC_vli_sub(ny, curve->p, oy, nw);
    for (j = 0; j < nw_u; ++j) {
        oy[j] ^= (oy[j] ^ ny[j]) & nmask;
    }
}
#else /* uECC_MULT_WINDOW == 3 */
/* Binary tree of constant-time 2:1 selections (4 entries, 2 index bits). */
static void ct_select_ram_point(uECC_word_t *ox,
                                uECC_word_t *oy,
                                const uECC_word_t *point,
                                const uECC_word_t *tab_x,
                                const uECC_word_t *tab_y,
                                uint8_t idx,
                                uint8_t neg,
                                uECC_Curve curve) {
    uECC_word_t ny[uECC_MAX_WORDS];
    uECC_word_t b0 = (uECC_word_t)(idx & 1);
    uECC_word_t b1 = (uECC_word_t)((idx >> 1) & 1);
    uECC_word_t bn = (uECC_word_t)neg;
    uECC_word_t m0, m1, nmask;
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    unsigned nw_u = (unsigned)nw;
    unsigned j;
    uECC_BARRIER_R(b0);
    uECC_BARRIER_R(b1);
    uECC_BARRIER_R(bn);
    m0 = (uECC_word_t)0 - b0;
    m1 = (uECC_word_t)0 - b1;
    nmask = (uECC_word_t)0 - bn;
    for (j = 0; j < nw_u; ++j) {
        uECC_word_t a0, a1;
        a0 = uECC_CSEL(point[j], tab_x[j], m0);
        a1 = uECC_CSEL(tab_x[nw_u + j], tab_x[2u * nw_u + j], m0);
        ox[j] = uECC_CSEL(a0, a1, m1);
        a0 = uECC_CSEL(point[nw_u + j], tab_y[j], m0);
        a1 = uECC_CSEL(tab_y[nw_u + j], tab_y[2u * nw_u + j], m0);
        oy[j] = uECC_CSEL(a0, a1, m1);
    }
    uECC_vli_sub(ny, curve->p, oy, nw);
    for (j = 0; j < nw_u; ++j) {
        oy[j] ^= (oy[j] ^ ny[j]) & nmask;
    }
}
#endif
#undef uECC_CSEL
#elif (uECC_MULT_WINDOW == 4)
static void ct_select_ram_point(uECC_word_t *ox,
                                uECC_word_t *oy,
                                const uECC_word_t *point,
                                const uECC_word_t *tab_x,
                                const uECC_word_t *tab_y,
                                uint8_t idx,
                                uint8_t neg,
                                uECC_Curve curve) {
    uECC_word_t ny[uECC_MAX_WORDS];
    uECC_word_t masks[8];
    uECC_word_t nmask = (uECC_word_t)0 - (uECC_word_t)neg;
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    unsigned nw_u = (unsigned)nw;
    unsigned j;
    uint8_t m;

    for (m = 0; m < 8; ++m) {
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
        ax |= tab_x[3u * nw_u + j] & masks[4];
        ay |= tab_y[3u * nw_u + j] & masks[4];
        ax |= tab_x[4u * nw_u + j] & masks[5];
        ay |= tab_y[4u * nw_u + j] & masks[5];
        ax |= tab_x[5u * nw_u + j] & masks[6];
        ay |= tab_y[5u * nw_u + j] & masks[6];
        ax |= tab_x[6u * nw_u + j] & masks[7];
        ay |= tab_y[6u * nw_u + j] & masks[7];
        ox[j] = ax;
        oy[j] = ay;
    }
    uECC_vli_sub(ny, curve->p, oy, nw);
    uECC_BARRIER_G(nmask);
    for (j = 0; j < nw_u; ++j) {
        oy[j] ^= (oy[j] ^ ny[j]) & nmask;
    }
}
#else /* !uECC_SELW_TREE && (uECC_MULT_WINDOW == 3) */
static void ct_select_ram_point(uECC_word_t *ox,
                                uECC_word_t *oy,
                                const uECC_word_t *point,
                                const uECC_word_t *tab_x,
                                const uECC_word_t *tab_y,
                                uint8_t idx,
                                uint8_t neg,
                                uECC_Curve curve) {
    uECC_word_t ny[uECC_MAX_WORDS];
    uECC_word_t masks[4];
    uECC_word_t nmask = (uECC_word_t)0 - (uECC_word_t)neg;
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    unsigned nw_u = (unsigned)nw;
    unsigned j;
    uint8_t m;

    for (m = 0; m < 4; ++m) {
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
        ox[j] = ax;
        oy[j] = ay;
    }
    uECC_vli_sub(ny, curve->p, oy, nw);
    uECC_BARRIER_G(nmask);
    for (j = 0; j < nw_u; ++j) {
        oy[j] ^= (oy[j] ^ ny[j]) & nmask;
    }
}
#endif /* uECC_SELW_TREE / uECC_MULT_WINDOW */
#endif /* !asm_ct_select_ram_point */

/* Build Co-Z odd multiples {3P, 5P, ..., (2^w-1)P} into tab_x[]/tab_y[], storing the
   intermediate Z-update deltas in dz[0 .. NUM_PTS-2] and final cumulative Z in z_out.
   Kept out-of-line so its temporaries do not overlap with vli_field_inv_pub() on the stack. */
uECC_NOINLINE
static void precomp_windowed_coz(uECC_word_t *tab_x,
                                 uECC_word_t *tab_y,
                                 uECC_word_t *dz,
                                 uECC_word_t *z_out,
                                 const uECC_word_t *point,
                                 const uECC_word_t *initial_Z,
                                 uECC_Curve curve) {
    uECC_word_t x2[uECC_MAX_WORDS], y2[uECC_MAX_WORDS];
    uECC_word_t px[uECC_MAX_WORDS], py[uECC_MAX_WORDS], sub[uECC_MAX_WORDS];
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    int i;

    uECC_vli_set(x2, point, nw);
    uECC_vli_set(y2, point + nw, nw);
    if (initial_Z) {
        uECC_vli_set(z_out, initial_Z, nw);
        apply_z(x2, y2, z_out, curve);
    } else {
        vli_field_set_one(z_out, curve);
    }
    curve_double_jacobian(x2, y2, z_out, curve); /* (x2, y2, z_out) = 2P */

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

/* Convert {3P, ..., (2^w-1)P} to affine coordinates using a single batch vli_field_inv_pub().
   Kept out-of-line so dz[] and vli_field_inv_pub() do not overlap with the main loop. */
uECC_NOINLINE
static void precomp_windowed(uECC_word_t *tab_x,
                             uECC_word_t *tab_y,
                             const uECC_word_t *point,
                             const uECC_word_t *initial_Z,
                             uECC_Curve curve) {
    uECC_word_t dz[(uECC_MW_NUM_PTS - 1) * uECC_MAX_WORDS];
    uECC_word_t z_inv[uECC_MAX_WORDS];
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    int i;

#if (uECC_PLATFORM == uECC_x86_64) && defined(__GNUC__) && !defined(__clang__)
    z_inv[0] = 0;
#endif
    precomp_windowed_coz(tab_x, tab_y, dz, z_inv, point, initial_Z, curve);
    vli_field_inv_pub(z_inv, curve);
    for (i = uECC_MW_NUM_PTS - 1; i >= 0; --i) {
        unsigned off = (unsigned)i * (unsigned)nw;
        apply_z(tab_x + off, tab_y + off, z_inv, curve);
        if (i > 0) {
            vli_field_mult(z_inv, z_inv, dz + (unsigned)(i - 1) * (unsigned)nw, curve);
        }
    }
}

#if uECC_PUB_INV_DISTINCT
/* Table depends only on the public point; skip initial_Z so batch inversion is public. */
#define precomp_windowed_pub(tab_x, tab_y, point, initial_Z, curve) \
    precomp_windowed((tab_x), (tab_y), (point), 0, (curve))
#else
#define precomp_windowed_pub(tab_x, tab_y, point, initial_Z, curve) \
    precomp_windowed((tab_x), (tab_y), (point), (initial_Z), (curve))
#endif

static uint8_t scalar_bit_pub(const uECC_word_t *k, bitcount_t pos, bitcount_t num_n_bits) {
    if (pos >= num_n_bits) {
        return 0;
    }
    return (uint8_t)vli_bit(k, pos);
}

uECC_NOINLINE
uECC_MAYBE_UNUSED static void EccPoint_mult_windowed_loop(uECC_word_t *result,
                                        uECC_word_t *rz_out,
                                        const uECC_word_t *point,
                                        const uECC_word_t *tab_x,
                                        const uECC_word_t *tab_y,
                                        const uECC_word_t *k_odd,
                                        const uECC_word_t *initial_Z,
                                        uECC_Curve curve) {
    uECC_word_t rx[uECC_MAX_WORDS], ry[uECC_MAX_WORDS], rz[uECC_MAX_WORDS];
    uECC_word_t tx[uECC_MAX_WORDS], ty[uECC_MAX_WORDS];
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    bitcount_t num_n_bits = uECC_CURVE_NUM_N_BITS(curve);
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
        uECC_BARRIER_R(neg);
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
#if asm_double_jacobian_n_brainpool
            if (uECC_IS_BRAINPOOL(curve)) {
                x64_double_jacobian_n_brainpool(rx, ry, rz, uECC_MULT_WINDOW, curve);
            } else
#endif
            {
                for (b = 0; b < uECC_MULT_WINDOW; ++b) {
                    curve_double_jacobian(rx, ry, rz, curve);
                }
            }
            ct_select_ram_point(tx, ty, point, tab_x, tab_y, idx, neg, curve);
            {
                uECC_word_t dbl_mask = jacobian_madd_fast(rx, ry, rz, tx, ty, curve);
                if (j == 0) {
                    ct_select_doubled_affine(rx, ry, rz, tx, ty, dbl_mask, 0, curve);
                }
            }
        }
    }

    uECC_vli_set(result, rx, nw);
    uECC_vli_set(result + nw, ry, nw);
    uECC_vli_set(rz_out, rz, nw);
}

/* Constant-time regular signed-digit windowed Jacobian scalar multiplication (result may overlap point). */
uECC_MAYBE_UNUSED static void EccPoint_mult_windowed(uECC_word_t *result,
                                   const uECC_word_t *point,
                                   const uECC_word_t *scalar,
                                   const uECC_word_t *initial_Z,
                                   uECC_Curve curve) {
    /* Separate X and Y tables keep each array inside a 256-byte PIC18 RAM bank
       (<= 224 bytes for W=4 on <= 256-bit curves; <= 144 bytes for W=3 on 384-bit curves). */
    uECC_word_t tab_x[uECC_MW_NUM_PTS * uECC_MAX_WORDS];
    uECC_word_t tab_y[uECC_MW_NUM_PTS * uECC_MAX_WORDS];
    uECC_word_t k_odd[uECC_MAX_WORDS];
    wordcount_t nnw = (wordcount_t)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));
    uECC_word_t borrow, bmask, even, emask;
    unsigned w, nnw_u = (unsigned)nnw;

    /* Reduce scalar mod n if scalar >= n (handles arbitrary 0 <= scalar < 2n in constant time),
       using tab_x as temporary scratch before precomp_windowed() populates it. */
    k_odd[0] = 0;
    borrow = uECC_vli_sub(k_odd, scalar, curve->n, nnw);
    bmask = (uECC_word_t)0 - borrow;
    uECC_BARRIER_G(bmask);
    for (w = 0; w < nnw_u; ++w) {
        tab_x[w] = (k_odd[w] & (uECC_word_t)~bmask) | (scalar[w] & bmask);
    }

    /* Convert scalar to odd k_odd in [1, n]: if even, use n - k_red and negate final Y. */
    even = (uECC_word_t)((((k_odd[0] & (uECC_word_t)~bmask) | (scalar[0] & bmask)) & 1) ^ 1);
    emask = (uECC_word_t)0 - even;
    uECC_vli_sub(k_odd, curve->n, tab_x, nnw);
    uECC_BARRIER_G(emask);
    for (w = 0; w < nnw_u; ++w) {
        k_odd[w] = (tab_x[w] & (uECC_word_t)~emask) | (k_odd[w] & emask);
    }

    precomp_windowed_pub(tab_x, tab_y, point, initial_Z, curve);
    /* Reuse tab_x as rz_out (tab_x is dead once the loop finishes). */
    EccPoint_mult_windowed_loop(result, tab_x, point, tab_x, tab_y, k_odd, initial_Z, curve);
    {
        wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
        unsigned nw_u = (unsigned)nw;
        uECC_word_t zero_y;
        vli_field_inv(tab_x, curve);
        apply_z(result, result + nw, tab_x, curve);
        zero_y = ct_vli_is_zero_mask(result + nw, nw);
        uECC_vli_sub(k_odd, curve->p, result + nw, nw);
        emask &= (uECC_word_t)~zero_y;
        uECC_BARRIER_G(emask);
        for (w = 0; w < nw_u; ++w) {
            result[nw_u + w] ^= (result[nw_u + w] ^ k_odd[w]) & emask;
        }
        vli_field_point_from_mont(result, curve);
    }
}
#endif /* uECC_MULT_WINDOW */

#if uECC_FIXED_BASE_COMB
#if uECC_COMB_BRANCHLESS
/* Branchless constant-time Jacobian mixed addition for the fixed-base comb loop (used whenever
   uECC_CONSTANT_TIME == 1, or whenever uECC_MULT_WINDOW != 0 already provides jacobian_madd_fast).
   For all outer iterations i >= 1, no exceptional case (Z1 == 0, P == Q, or P == -Q) can occur
   for any valid scalar in [1, n - 1] across all supported curves and comb configurations. During
   the final outer iteration (i == 0), P == +-Q (and Z1 == 0 on a subsequent table addition when
   T >= 2) are handled branchlessly. */
uECC_INLINE void comb_jacobian_madd(uECC_word_t *rx,
                                    uECC_word_t *ry,
                                    uECC_word_t *rz,
                                    const uECC_word_t *tx,
                                    const uECC_word_t *ty,
                                    int is_final_iter,
                                    uECC_Curve curve) {
#if (uECC_FIXED_BASE_COMB >= 2)
    uECC_word_t zmask = is_final_iter ? ct_vli_is_zero_mask(rz, uECC_CURVE_NUM_WORDS(curve)) : 0;
#else
    uECC_word_t zmask = 0;
#endif
    uECC_word_t dbl_mask = jacobian_madd_fast(rx, ry, rz, tx, ty, curve);
    if (is_final_iter) {
#if !uECC_CONSTANT_TIME
        if (dbl_mask | zmask)
#endif
        {
            ct_select_doubled_affine(rx, ry, rz, tx, ty, dbl_mask, zmask, curve);
        }
    }
}
#else /* !uECC_COMB_BRANCHLESS (!uECC_CONSTANT_TIME && !uECC_MULT_WINDOW) */
#if uECC_COMB_SELECT_FAST || (uECC_COMB_TEETH > 4) || (uECC_FIXED_BASE_COMB > 2)
    #define uECC_COMB_MADD_NOINLINE uECC_NOINLINE
#else
    #define uECC_COMB_MADD_NOINLINE
#endif

/* Complete Jacobian mixed addition (used when !uECC_CONSTANT_TIME && !uECC_MULT_WINDOW).
   Adds affine point (x2, y2) into Jacobian point (X1, Y1, Z1). Handles Z1 == 0 and H == 0
   (P == +-Q) so the result is mathematically complete for every scalar in [1, n - 1]. */
#if uECC_MADD_HMV
/* madd-2004-hmv: 8M + 3S, 1 modAdd + 6 modSub, 4 temporaries. */
uECC_COMB_MADD_NOINLINE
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
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    const uECC_word_t *p = curve->p;

    if (uECC_vli_isZero(Z1, nw)) {
        uECC_vli_set(X1, x2, nw);
        uECC_vli_set(Y1, y2, nw);
        vli_field_set_one(Z1, curve);
        return;
    }

#if asm_jacobian_madd_secp256r1 || asm_jacobian_madd_secp256k1 || \
    asm_jacobian_madd_secp384r1 || asm_jacobian_madd_brainpool
    {
        uECC_word_t dbl_mask = 0;
        int handled = 0;
#if asm_jacobian_madd_secp256r1
        if (uECC_IS_SECP256R1(curve)) {
            dbl_mask = x64_jacobian_madd_p256(X1, Y1, Z1, x2, y2);
            handled = 1;
        }
#endif
#if asm_jacobian_madd_secp256k1
        if (!handled && uECC_IS_SECP256K1(curve)) {
            dbl_mask = x64_jacobian_madd_k256(X1, Y1, Z1, x2, y2);
            handled = 1;
        }
#endif
#if asm_jacobian_madd_secp384r1
        if (!handled && uECC_IS_SECP384R1(curve)) {
            dbl_mask = x64_jacobian_madd_p384(X1, Y1, Z1, x2, y2, curve->p);
            handled = 1;
        }
#endif
#if asm_jacobian_madd_brainpool
        if (!handled && uECC_IS_BRAINPOOL(curve)) {
            dbl_mask = x64_jacobian_madd_brainpool(X1, Y1, Z1, x2, y2, curve);
            handled = 1;
        }
#endif
        if (handled) {
            if (dbl_mask) {
                uECC_vli_set(X1, x2, nw);
                uECC_vli_set(Y1, y2, nw);
                vli_field_set_one(Z1, curve);
                curve_double_jacobian(X1, Y1, Z1, curve);
            }
            return;
        }
    }
#endif
    vli_field_square(t1, Z1, curve);          /* t1 = Z1^2 */
    vli_field_mult(t2, t1, Z1, curve);        /* t2 = Z1^3 */
    vli_field_mult(t1, t1, x2, curve);        /* t1 = U2 */
    vli_field_mult(t2, t2, y2, curve);        /* t2 = S2 */
    uECC_vli_modSub(t1, t1, X1, p, nw);       /* t1 = H */
    uECC_vli_modSub(t2, t2, Y1, p, nw);       /* t2 = R */
    if (uECC_vli_isZero(t1, nw)) {
        if (uECC_vli_isZero(t2, nw)) {
            curve_double_jacobian(X1, Y1, Z1, curve);
        } else {
            uECC_vli_clear(Z1, nw);
        }
        return;
    }
    vli_field_mult(Z1, Z1, t1, curve);        /* Z3 = Z1 * H */
    vli_field_square(t3, t1, curve);          /* t3 = H^2 */
    vli_field_mult(t4, t3, t1, curve);        /* t4 = H^3 */
    vli_field_mult(t3, t3, X1, curve);        /* t3 = X1 * H^2 */
    vli_field_square(X1, t2, curve);          /* X1 = R^2 */
    uECC_vli_modSub(X1, X1, t4, p, nw);       /* R^2 - H^3 */
    uECC_vli_modAdd(t1, t3, t3, p, nw);       /* t1 = 2 * X1 * H^2 */
    uECC_vli_modSub(X1, X1, t1, p, nw);       /* X3 */
    uECC_vli_modSub(t3, t3, X1, p, nw);
    vli_field_mult(t3, t3, t2, curve);
    vli_field_mult(t4, t4, Y1, curve);
    uECC_vli_modSub(Y1, t3, t4, p, nw);       /* Y3 */
}
#else
/* madd-2007-bl: 7M + 4S, 5 temporaries. */
uECC_COMB_MADD_NOINLINE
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
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    const uECC_word_t *p = curve->p;

    if (uECC_vli_isZero(Z1, nw)) {
        uECC_vli_set(X1, x2, nw);
        uECC_vli_set(Y1, y2, nw);
        vli_field_set_one(Z1, curve);
        return;
    }

#if asm_jacobian_madd_secp256r1 || asm_jacobian_madd_secp256k1 || \
    asm_jacobian_madd_secp384r1 || asm_jacobian_madd_brainpool
    {
        uECC_word_t dbl_mask = 0;
        int handled = 0;
#if asm_jacobian_madd_secp256r1
        if (uECC_IS_SECP256R1(curve)) {
            dbl_mask = x64_jacobian_madd_p256(X1, Y1, Z1, x2, y2);
            handled = 1;
        }
#endif
#if asm_jacobian_madd_secp256k1
        if (!handled && uECC_IS_SECP256K1(curve)) {
            dbl_mask = x64_jacobian_madd_k256(X1, Y1, Z1, x2, y2);
            handled = 1;
        }
#endif
#if asm_jacobian_madd_secp384r1
        if (!handled && uECC_IS_SECP384R1(curve)) {
            dbl_mask = x64_jacobian_madd_p384(X1, Y1, Z1, x2, y2, curve->p);
            handled = 1;
        }
#endif
#if asm_jacobian_madd_brainpool
        if (!handled && uECC_IS_BRAINPOOL(curve)) {
            dbl_mask = x64_jacobian_madd_brainpool(X1, Y1, Z1, x2, y2, curve);
            handled = 1;
        }
#endif
        if (handled) {
            if (dbl_mask) {
                uECC_vli_set(X1, x2, nw);
                uECC_vli_set(Y1, y2, nw);
                vli_field_set_one(Z1, curve);
                curve_double_jacobian(X1, Y1, Z1, curve);
            }
            return;
        }
    }
#endif
    vli_field_square(t1, Z1, curve);          /* t1 = Z1^2 = Z1Z1 */
    vli_field_mult(t2, x2, t1, curve);        /* t2 = x2 * Z1Z1 = U2 */
    vli_field_mult(t3, y2, Z1, curve);        /* t3 = y2 * Z1 */
    vli_field_mult(t3, t3, t1, curve);        /* t3 = y2 * Z1^3 = S2 */
    uECC_vli_modSub(t2, t2, X1, p, nw);       /* t2 = U2 - X1 = H */
    uECC_vli_modSub(t3, t3, Y1, p, nw);       /* t3 = S2 - Y1 */
    if (uECC_vli_isZero(t2, nw)) {
        if (uECC_vli_isZero(t3, nw)) {
            curve_double_jacobian(X1, Y1, Z1, curve);
        } else {
            uECC_vli_clear(Z1, nw);
        }
        return;
    }
    uECC_vli_modAdd(t3, t3, t3, p, nw);       /* t3 = 2 * (S2 - Y1) = r */
    vli_field_square(t4, t2, curve);          /* t4 = H^2 = HH */
    uECC_vli_modAdd(t5, t4, t4, p, nw);
    uECC_vli_modAdd(t5, t5, t5, p, nw);       /* t5 = 4 * HH = I */
    uECC_vli_modAdd(Z1, Z1, t2, p, nw);       /* Z1 + H */
    vli_field_square(Z1, Z1, curve);          /* (Z1 + H)^2 */
    uECC_vli_modSub(Z1, Z1, t1, p, nw);       /* (Z1 + H)^2 - Z1Z1 */
    uECC_vli_modSub(Z1, Z1, t4, p, nw);       /* Z3 = (Z1 + H)^2 - Z1Z1 - HH */
    vli_field_mult(t1, t2, t5, curve);        /* t1 = H * I = J */
    vli_field_mult(t2, X1, t5, curve);        /* t2 = X1 * I = V */
    vli_field_square(X1, t3, curve);          /* r^2 */
    uECC_vli_modSub(X1, X1, t1, p, nw);       /* r^2 - J */
    uECC_vli_modSub(X1, X1, t2, p, nw);
    uECC_vli_modSub(X1, X1, t2, p, nw);       /* X3 = r^2 - J - 2*V */
    uECC_vli_modSub(t2, t2, X1, p, nw);       /* V - X3 */
    vli_field_mult(t2, t3, t2, curve);        /* r * (V - X3) */
    vli_field_mult(Y1, Y1, t1, curve);        /* Y1 * J */
    uECC_vli_modAdd(Y1, Y1, Y1, p, nw);       /* 2 * Y1 * J */
    uECC_vli_modSub(Y1, t2, Y1, p, nw);       /* Y3 = r*(V - X3) - 2*Y1*J */
}
#endif /* uECC_MADD_HMV */
#undef uECC_COMB_MADD_NOINLINE
#define comb_jacobian_madd(rx, ry, rz, tx, ty, is_final_iter, curve) \
    jacobian_madd((rx), (ry), (rz), (tx), (ty), (curve))
#endif /* uECC_COMB_BRANCHLESS */

#define uECC_COMB_EXTENDED (uECC_COMB_SELECT_FAST || (uECC_COMB_TEETH != 4) || (uECC_FIXED_BASE_COMB > 2))

/* Constant-time selection of entry idx (0..uECC_COMB_PTS-1) from an affine comb table in ROM,
   with constant-time conditional Y negation (neg = 0 or 1). Every entry is read (full linear
   scan, no secret-dependent branch or address). */
#if !asm_ct_select_comb_point
#if uECC_COMB_SELECT_FAST
/* Portable register-accumulated unrolled comb table scan. */
#define uECC_COMB_SELECT_CONTIG 1
#if (uECC_COMB_PTS == 16)
#define uECC_SELC_STEPS_HI \
    uECC_SELC_STEP(8) uECC_SELC_STEP(9) uECC_SELC_STEP(10) uECC_SELC_STEP(11) \
    uECC_SELC_STEP(12) uECC_SELC_STEP(13) uECC_SELC_STEP(14) uECC_SELC_STEP(15)
#else
#define uECC_SELC_STEPS_HI
#endif
#if (uECC_PLATFORM == uECC_msp430) || (uECC_PLATFORM == uECC_pic24) || \
    (uECC_PLATFORM == uECC_dspic33a) || (uECC_PLATFORM == uECC_mips)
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
    uECC_word_t *oy = out + nw_u;
    uint8_t m;

    for (m = 0; m < (uint8_t)uECC_COMB_PTS; ++m) {
        masks[m] = ct_eq_mask(m, idx);
    }
    for (j = 0; j < n2; j += 2) {
        const uECC_word_t *p = tbl + j;
        uECC_word_t mk = masks[0];
        uECC_word_t a0 = uECC_COMB_READ_WORD(p) & mk;
        uECC_word_t a1 = uECC_COMB_READ_WORD(p + 1) & mk;
#define uECC_SELC_STEP(k) \
        p += n2; mk = masks[k]; \
        a0 |= uECC_COMB_READ_WORD(p) & mk; \
        a1 |= uECC_COMB_READ_WORD(p + 1) & mk;
        uECC_SELC_STEP(1) uECC_SELC_STEP(2) uECC_SELC_STEP(3)
        uECC_SELC_STEP(4) uECC_SELC_STEP(5) uECC_SELC_STEP(6) uECC_SELC_STEP(7)
        uECC_SELC_STEPS_HI
#undef uECC_SELC_STEP
        out[j] = a0;
        out[j + 1] = a1;
    }
    uECC_vli_sub(ny, curve->p, oy, nw);
    uECC_BARRIER_G(nmask);
    for (j = 0; j < nw_u; ++j) {
        oy[j] ^= (oy[j] ^ ny[j]) & nmask;
    }
}
#else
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
    uECC_word_t *oy = out + nw_u;
    uint8_t m;

    for (m = 0; m < (uint8_t)uECC_COMB_PTS; ++m) {
        masks[m] = ct_eq_mask(m, idx);
    }
    for (j = 0; j < n2; ++j) {
        const uECC_word_t *p = tbl + j;
        uECC_word_t a = uECC_COMB_READ_WORD(p) & masks[0];
#define uECC_SELC_STEP(k) \
        p += n2; a |= uECC_COMB_READ_WORD(p) & masks[k];
        uECC_SELC_STEP(1) uECC_SELC_STEP(2) uECC_SELC_STEP(3)
        uECC_SELC_STEP(4) uECC_SELC_STEP(5) uECC_SELC_STEP(6) uECC_SELC_STEP(7)
        uECC_SELC_STEPS_HI
#undef uECC_SELC_STEP
        out[j] = a;
    }
    uECC_vli_sub(ny, curve->p, oy, nw);
    uECC_BARRIER_G(nmask);
    for (j = 0; j < nw_u; ++j) {
        oy[j] ^= (oy[j] ^ ny[j]) & nmask;
    }
}
#endif
#undef uECC_SELC_STEPS_HI
#else
#define uECC_COMB_SELECT_CONTIG 0
static void ct_select_comb_point(uECC_word_t *ox,
                                 uECC_word_t *oy,
                                 const uECC_word_t *tbl,
                                 uint8_t idx,
                                 uint8_t neg,
                                 uECC_Curve curve) {
    uECC_word_t ny[uECC_MAX_WORDS];
    uECC_word_t nmask = (uECC_word_t)0 - (uECC_word_t)neg;
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    wordcount_t j;
    uint8_t m;

    uECC_vli_clear(ox, nw);
    uECC_vli_clear(oy, nw);
    for (m = 0; m < (uint8_t)uECC_COMB_PTS; ++m) {
        uECC_word_t mask = ct_eq_mask(m, idx);
        const uECC_word_t *px = tbl + (unsigned)m * 2u * (unsigned)nw;
        const uECC_word_t *py = px + nw;
        for (j = 0; j < nw; ++j) {
            ox[j] |= uECC_COMB_READ_WORD(px + j) & mask;
            oy[j] |= uECC_COMB_READ_WORD(py + j) & mask;
        }
    }
    uECC_vli_sub(ny, curve->p, oy, nw);
    uECC_BARRIER_G(nmask);
    for (j = 0; j < nw; ++j) {
        oy[j] = (oy[j] & (uECC_word_t)~nmask) | (ny[j] & nmask);
    }
}
#endif
#endif /* !asm_ct_select_comb_point */

#if uECC_COMB_SELECT_CONTIG
#define uECC_COMB_SEL(a, b, tbl, idx, neg, c) ct_select_comb_point((a), (tbl), (idx), (neg), (c))
#define uECC_DECL_COMB_XY(buf, x, y, nw) \
    uECC_word_t buf[2 * uECC_MAX_WORDS]; \
    uECC_word_t *x = buf; \
    uECC_word_t *y = buf + (nw)
#else
#define uECC_COMB_SEL(a, b, tbl, idx, neg, c) ct_select_comb_point((a), (b), (tbl), (idx), (neg), (c))
#define uECC_DECL_COMB_XY(buf, x, y, nw) \
    uECC_word_t x[uECC_MAX_WORDS]; \
    uECC_word_t y[uECC_MAX_WORDS]
#endif

/* Returns bit pos of odd scalar k, with the implicit top bit at total_bits = teeth * d equal to 1.
   pos and total_bits are public loop indices. */
static uint8_t comb_bit(const uECC_word_t *k, bitcount_t pos, bitcount_t total_bits) {
    if (pos == total_bits) {
        return 1;
    }
    return (uint8_t)vli_bit(k, pos);
}

#if uECC_COMB_EXTENDED || (uECC_COMB_SELECT_CONTIG && (uECC_FIXED_BASE_COMB >= 2))
/* Table index (0..uECC_COMB_PTS-1) and sign for comb column col. */
static uint8_t comb_index(const uECC_word_t *k,
                          bitcount_t col,
                          bitcount_t d,
                          bitcount_t total_bits,
                          uint8_t *neg) {
    uint8_t b0 = comb_bit(k, (bitcount_t)(col + 1), total_bits);
    uint8_t b1 = comb_bit(k, (bitcount_t)(d + col + 1), total_bits);
    uint8_t b2 = comb_bit(k, (bitcount_t)(2 * d + col + 1), total_bits);
    uint8_t b3 = comb_bit(k, (bitcount_t)(3 * d + col + 1), total_bits);
    uint8_t idx = (uint8_t)((b0 ^ b1) | ((b0 ^ b2) << 1) | ((b0 ^ b3) << 2)
#if (uECC_COMB_TEETH == 5)
                            | ((b0 ^ comb_bit(k, (bitcount_t)(4 * d + col + 1), total_bits)) << 3)
#endif
                            );
    *neg = (uint8_t)(b0 ^ 1);
    return idx;
}
#endif

#if (uECC_COMB_TEETH == 5) || (uECC_FIXED_BASE_COMB > 2)
/* k_odd is zero-padded so comb_bit() can read up to total_bits - 1 (at most 40 bits past n). */
#define uECC_COMB_KPAD (40 / uECC_WORD_BITS + 1)
static void comb_pad_scalar(uECC_word_t *k_odd, wordcount_t w) {
    for (; w < uECC_MAX_WORDS + uECC_COMB_KPAD; ++w) {
        k_odd[w] = 0;
    }
}
#else
#define uECC_COMB_KPAD 0
#define comb_pad_scalar(k_odd, w) ((void)0)
#endif

#if uECC_COMB_EXTENDED || (uECC_COMB_SELECT_CONTIG && (uECC_FIXED_BASE_COMB >= 2))
/* Main comb loop for extended multi-table / 5-tooth / contiguous-select configurations. */
uECC_INLINE void comb_G_loop(uECC_word_t *rx,
                             uECC_word_t *ry,
                             uECC_word_t *rz,
                             const uECC_word_t *k_odd,
                             const uECC_word_t *initial_Z,
                             uECC_Curve curve) {
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    uECC_DECL_COMB_XY(txy, tx, ty, nw);
    bitcount_t d = uECC_CURVE_COMB_D(curve);
    bitcount_t total_bits = (bitcount_t)(d * uECC_COMB_TEETH);
    bitcount_t cols = (bitcount_t)(d / uECC_COMB_TABLES);
    unsigned tbl_words = (unsigned)uECC_COMB_PTS * 2u * (unsigned)nw;
    const uECC_word_t *last_tbl = curve->comb_G + (unsigned)(uECC_COMB_TABLES - 1) * tbl_words;
    uint8_t idx, neg;
    bitcount_t i;

    idx = comb_index(k_odd, (bitcount_t)(d - 1), d, total_bits, &neg);
    uECC_COMB_SEL(rx, ry, last_tbl, idx, neg, curve);
    if (initial_Z) {
        uECC_vli_set(rz, initial_Z, nw);
        apply_z(rx, ry, rz, curve);
    } else {
        vli_field_set_one(rz, curve);
    }
    for (i = (bitcount_t)(cols - 1); i >= 0; --i) {
        const uECC_word_t *tbl = last_tbl;
        bitcount_t col = (bitcount_t)(d - cols + i);
        if (i < (bitcount_t)(cols - 1)) {
            curve_double_jacobian(rx, ry, rz, curve);
        } else {
            tbl -= tbl_words;
            col = (bitcount_t)(col - cols);
        }
        for (; col >= 0; col = (bitcount_t)(col - cols), tbl -= tbl_words) {
            idx = comb_index(k_odd, col, d, total_bits, &neg);
            uECC_COMB_SEL(tx, ty, tbl, idx, neg, curve);
            comb_jacobian_madd(rx, ry, rz, tx, ty, i == 0, curve);
        }
    }
}
#elif (uECC_FIXED_BASE_COMB >= 2)
/* Main comb loop for 2-table 4-tooth portable comb. */
uECC_INLINE void comb_G_loop(uECC_word_t *rx,
                             uECC_word_t *ry,
                             uECC_word_t *rz,
                             const uECC_word_t *k_odd,
                             const uECC_word_t *initial_Z,
                             uECC_Curve curve) {
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    uECC_DECL_COMB_XY(txy, tx, ty, nw);
    bitcount_t d = uECC_CURVE_COMB_D(curve);
    bitcount_t total_bits = (bitcount_t)(d * uECC_COMB_TEETH);
    bitcount_t half = (bitcount_t)(d / 2);
    const uECC_word_t *tbl0 = curve->comb_G;
    const uECC_word_t *tbl1 = tbl0 + 16u * (unsigned)nw;
    bitcount_t i;

    for (i = (bitcount_t)(half - 1); i >= 0; --i) {
        bitcount_t j = (bitcount_t)(i + half);
        uint8_t b0, b1, b2, b3, idx;
        if (i < (bitcount_t)(half - 1)) {
            curve_double_jacobian(rx, ry, rz, curve);
        }
        /* High half column j -> Table 1 */
        b0 = comb_bit(k_odd, (bitcount_t)(j + 1), total_bits);
        b1 = comb_bit(k_odd, (bitcount_t)(d + j + 1), total_bits);
        b2 = comb_bit(k_odd, (bitcount_t)(2 * d + j + 1), total_bits);
        b3 = comb_bit(k_odd, (bitcount_t)(3 * d + j + 1), total_bits);
        idx = (uint8_t)((b0 ^ b1) | ((b0 ^ b2) << 1) | ((b0 ^ b3) << 2));
        if (i == (bitcount_t)(half - 1)) {
            uECC_COMB_SEL(rx, ry, tbl1, idx, (uint8_t)(b0 ^ 1), curve);
            if (initial_Z) {
                uECC_vli_set(rz, initial_Z, nw);
                apply_z(rx, ry, rz, curve);
            } else {
                vli_field_set_one(rz, curve);
            }
        } else {
            uECC_COMB_SEL(tx, ty, tbl1, idx, (uint8_t)(b0 ^ 1), curve);
            comb_jacobian_madd(rx, ry, rz, tx, ty, i == 0, curve);
        }
        /* Low half column i -> Table 0 */
        b0 = comb_bit(k_odd, (bitcount_t)(i + 1), total_bits);
        b1 = comb_bit(k_odd, (bitcount_t)(d + i + 1), total_bits);
        b2 = comb_bit(k_odd, (bitcount_t)(2 * d + i + 1), total_bits);
        b3 = comb_bit(k_odd, (bitcount_t)(3 * d + i + 1), total_bits);
        idx = (uint8_t)((b0 ^ b1) | ((b0 ^ b2) << 1) | ((b0 ^ b3) << 2));
        uECC_COMB_SEL(tx, ty, tbl0, idx, (uint8_t)(b0 ^ 1), curve);
        comb_jacobian_madd(rx, ry, rz, tx, ty, i == 0, curve);
    }
}
#else /* uECC_FIXED_BASE_COMB == 1 */
/* Main comb loop for 1-table 4-tooth comb. */
uECC_INLINE void comb_G_loop(uECC_word_t *rx,
                             uECC_word_t *ry,
                             uECC_word_t *rz,
                             const uECC_word_t *k_odd,
                             const uECC_word_t *initial_Z,
                             uECC_Curve curve) {
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    uECC_DECL_COMB_XY(txy, tx, ty, nw);
    bitcount_t d = uECC_CURVE_COMB_D(curve);
    bitcount_t total_bits = (bitcount_t)(d * uECC_COMB_TEETH);
    const uECC_word_t *tbl0 = curve->comb_G;
    bitcount_t i;

    for (i = (bitcount_t)(d - 1); i >= 0; --i) {
        uint8_t b0 = comb_bit(k_odd, (bitcount_t)(i + 1), total_bits);
        uint8_t b1 = comb_bit(k_odd, (bitcount_t)(d + i + 1), total_bits);
        uint8_t b2 = comb_bit(k_odd, (bitcount_t)(2 * d + i + 1), total_bits);
        uint8_t b3 = comb_bit(k_odd, (bitcount_t)(3 * d + i + 1), total_bits);
        uint8_t idx = (uint8_t)((b0 ^ b1) | ((b0 ^ b2) << 1) | ((b0 ^ b3) << 2));
        if (i == (bitcount_t)(d - 1)) {
            uECC_COMB_SEL(rx, ry, tbl0, idx, (uint8_t)(b0 ^ 1), curve);
            if (initial_Z) {
                uECC_vli_set(rz, initial_Z, nw);
                apply_z(rx, ry, rz, curve);
            } else {
                vli_field_set_one(rz, curve);
            }
        } else {
            curve_double_jacobian(rx, ry, rz, curve);
            uECC_COMB_SEL(tx, ty, tbl0, idx, (uint8_t)(b0 ^ 1), curve);
            comb_jacobian_madd(rx, ry, rz, tx, ty, i == 0, curve);
        }
    }
}
#endif

/* Constant-time fixed-base scalar multiplication result = scalar * G using the precomputed
   signed comb (0 < scalar < n). Applies initial_Z randomization when non-NULL. */
static void EccPoint_mult_comb_G(uECC_word_t *result,
                                 const uECC_word_t *scalar,
                                 const uECC_word_t *initial_Z,
                                 uECC_Curve curve) {
    uECC_word_t k_odd[uECC_MAX_WORDS + uECC_COMB_KPAD];
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    wordcount_t nnw = (wordcount_t)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));
    uECC_DECL_COMB_XY(rxy, rx, ry, nw);
    uECC_word_t rz[uECC_MAX_WORDS];
    uECC_word_t even = (uECC_word_t)((scalar[0] & 1) ^ 1);
    uECC_word_t emask = (uECC_word_t)0 - even;
    wordcount_t w;

    /* Convert scalar to an odd value in [1, n - 1]: if even, use n - scalar and negate final Y. */
    uECC_vli_sub(rx, curve->n, scalar, nnw);
    uECC_BARRIER_G(emask);
    for (w = 0; w < nnw; ++w) {
        k_odd[w] = (scalar[w] & (uECC_word_t)~emask) | (rx[w] & emask);
    }
    comb_pad_scalar(k_odd, w);

    comb_G_loop(rx, ry, rz, k_odd, initial_Z, curve);

    /* Convert from Jacobian to affine and conditionally negate Y if scalar was even. */
    vli_field_inv(rz, curve);
    apply_z(rx, ry, rz, curve);
    uECC_vli_sub(rz, curve->p, ry, nw); /* rz is dead; reuse as negated Y scratch */
    for (w = 0; w < nw; ++w) {
        ry[w] = (ry[w] & (uECC_word_t)~emask) | (rz[w] & emask);
    }
    vli_field_point_from_internal(result, rx, ry, curve);
}
#undef uECC_COMB_KPAD
#undef comb_pad_scalar
#undef uECC_DECL_COMB_XY
#undef uECC_COMB_SEL
#undef uECC_COMB_SELECT_CONTIG
#undef uECC_COMB_EXTENDED
#endif /* uECC_FIXED_BASE_COMB */
#undef uECC_COMB_BRANCHLESS

#if !uECC_MULT_WINDOW
static uECC_word_t regularize_k(const uECC_word_t * const k,
                                uECC_word_t *k0,
                                uECC_word_t *k1,
                                uECC_Curve curve) {
    wordcount_t num_n_words = (wordcount_t)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));
    bitcount_t num_n_bits = uECC_CURVE_NUM_N_BITS(curve);
    /* carry = (k + n >= 2^num_n_bits), combined with '|' rather than '||' so there is no
       branch on the secret carry or bit (the num_n_bits comparison is public). */
    uECC_word_t carry = uECC_vli_add(k0, k, curve->n, num_n_words);
    if (num_n_bits < ((bitcount_t)num_n_words * uECC_WORD_SIZE * 8)) {
        carry |= vli_bit(k0, num_n_bits);
    }
    uECC_vli_add(k1, k0, curve->n, num_n_words);
#if !uECC_PTR_SWAP
    /* Place the regularized scalar in k0 (leaving k1 free for initial_Z) without secret pointers. */
    ct_cswap(k0, k1, (uECC_word_t)(carry ^ 1u), num_n_words);
#endif
    return carry;
}
#endif /* !uECC_MULT_WINDOW */

/* Constant-time generator multiplication result = scalar * G using caller-supplied scratch
   buffers tmp1 (and tmp2 when !uECC_FIXED_BASE_COMB && !uECC_MULT_WINDOW) so sign() reuses
   its own tmp/s buffers without adding stack depth. Returns 0 on RNG failure, 1 otherwise. */
#if uECC_X64_DESKTOP_TABLES && uECC_FIXED_BASE_COMB && (uECC_MULT_WINDOW || uECC_COMB_BRANCHLESS)
#include "asm_x64_desktop.inc"
#endif
#ifndef asm_ecc_mult_G_desktop
    #define asm_ecc_mult_G_desktop 0
#endif

#if uECC_FIXED_BASE_COMB
static int EccPoint_mult_G(uECC_word_t *result,
                           const uECC_word_t *scalar,
                           uECC_word_t *tmp1,
                           uECC_word_t *tmp2,
                           uECC_Curve curve) {
    uECC_word_t *initial_Z = 0;
    (void)tmp2;
#if uECC_CONSTANT_TIME
    if (g_rng_function)
#endif
    {
        if (!uECC_generate_random_int(tmp1, curve->p, uECC_CURVE_NUM_WORDS(curve))) {
            return 0;
        }
        initial_Z = tmp1;
    }
#if asm_ecc_mult_G_desktop
    if (x64_ecc_mult_G_desktop(result, scalar, initial_Z, curve)) {
        return 1;
    }
#endif
    EccPoint_mult_comb_G(result, scalar, initial_Z, curve);
    return 1;
}
#elif uECC_MULT_WINDOW
static int EccPoint_mult_G(uECC_word_t *result,
                           const uECC_word_t *scalar,
                           uECC_word_t *tmp1,
                           uECC_word_t *tmp2,
                           uECC_Curve curve) {
    uECC_word_t *initial_Z = 0;
    (void)tmp2;
#if uECC_CONSTANT_TIME
    if (g_rng_function)
#endif
    {
        if (!uECC_generate_random_int(tmp1, curve->p, uECC_CURVE_NUM_WORDS(curve))) {
            return 0;
        }
        initial_Z = tmp1;
    }
    EccPoint_mult_windowed(result, vli_field_load_G(result, curve), scalar, initial_Z, curve);
    return 1;
}
#else
uECC_INLINE int EccPoint_mult_G(uECC_word_t *result,
                                const uECC_word_t *scalar,
                                uECC_word_t *tmp1,
                                uECC_word_t *tmp2,
                                uECC_Curve curve) {
    uECC_word_t *k_reg, *other;
    uECC_word_t *initial_Z = 0;
    /* Regularize the bitcount for the scalar so that attackers cannot use a side channel
       attack to learn the number of leading zeros. */
#if uECC_PTR_SWAP
    uECC_word_t carry = regularize_k(scalar, tmp1, tmp2, curve);
    select_ptr(carry, tmp1, tmp2, &k_reg, &other);
#else
    (void)regularize_k(scalar, tmp1, tmp2, curve);
    k_reg = tmp1;
    other = tmp2;
#endif
    /* Randomize initial Z for side-channel protection. Required when uECC_CONSTANT_TIME == 0
       so variable-time field arithmetic and modular inversion never operate on unblinded Z. */
#if uECC_CONSTANT_TIME
    if (g_rng_function)
#endif
    {
        if (!uECC_generate_random_int(other, curve->p, uECC_CURVE_NUM_WORDS(curve))) {
            return 0;
        }
        initial_Z = other;
    }
    EccPoint_mult(result, curve->G, k_reg, initial_Z, uECC_CURVE_NUM_N_BITS(curve) + 1, curve);
    return 1;
}
#endif

#if uECC_FIXED_BASE_COMB || uECC_MULT_WINDOW
static uECC_word_t EccPoint_compute_public_key(uECC_word_t *result,
                                               const uECC_word_t *private_key,
                                               uECC_Curve curve) {
    uECC_word_t tmp[uECC_MAX_WORDS];
    if (!EccPoint_mult_G(result, private_key, tmp, 0, curve)) {
        return 0;
    }
    return !EccPoint_isZero(result, curve);
}
#else
static uECC_word_t EccPoint_compute_public_key(uECC_word_t *result,
                                               const uECC_word_t *private_key,
                                               uECC_Curve curve) {
    uECC_word_t tmp1[uECC_MAX_WORDS];
    uECC_word_t tmp2[uECC_MAX_WORDS];
    if (!EccPoint_mult_G(result, private_key, tmp1, tmp2, curve)) {
        return 0;
    }
    return !EccPoint_isZero(result, curve);
}
#endif

#define uECC_LOAD_POINT(pt, bytes_ptr, curve) do { \
    uECC_vli_bytesToNative((pt), (bytes_ptr), uECC_CURVE_NUM_BYTES(curve)); \
    uECC_vli_bytesToNative((pt) + uECC_CURVE_NUM_WORDS(curve), (bytes_ptr) + uECC_CURVE_NUM_BYTES(curve), uECC_CURVE_NUM_BYTES(curve)); \
} while (0)
#define uECC_STORE_POINT_XY(bytes_ptr, x, y, curve) do { \
    uECC_vli_nativeToBytes((bytes_ptr), uECC_CURVE_NUM_BYTES(curve), (x)); \
    uECC_vli_nativeToBytes((bytes_ptr) + uECC_CURVE_NUM_BYTES(curve), uECC_CURVE_NUM_BYTES(curve), (y)); \
} while (0)
#define uECC_STORE_POINT(bytes_ptr, pt, curve) \
    uECC_STORE_POINT_XY((bytes_ptr), (pt), (pt) + uECC_CURVE_NUM_WORDS(curve), (curve))

int uECC_make_key(uint8_t *public_key,
                  uint8_t *private_key,
                  uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    uECC_word_t _private[uECC_MAX_WORDS];
    uECC_word_t _public[uECC_MAX_WORDS * 2];
    uECC_word_t tries;

    for (tries = 0; tries < uECC_RNG_MAX_TRIES; ++tries) {
        if (!uECC_generate_random_int(_private, curve->n, (wordcount_t)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve)))) {
            return 0;
        }

        if (EccPoint_compute_public_key(_public, _private, curve)) {
            uECC_vli_nativeToBytes(private_key, BITS_TO_BYTES(uECC_CURVE_NUM_N_BITS(curve)), _private);
            uECC_STORE_POINT(public_key, _public, curve);
            return 1;
        }
    }
    return 0;
}

#if uECC_USE_SECP256K1_GLV || uECC_USE_SECP256K1_GLV_ECDH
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

#if uECC_USE_SECP256K1_GLV_ECDH
/* ---- Constant-time GLV variable-base scalar multiplication for secp256k1 ---- */

/* Returns all-ones if bit == 1, 0 if bit == 0. uECC_BARRIER_R hides that bit is 0 or 1 so
   compilers cannot turn the negation into a branch or skip instruction (e.g. AVR sbrs). */
static uECC_word_t ct_bit_mask(uECC_word_t bit) {
    uECC_BARRIER_R(bit);
    return (uECC_word_t)((uECC_word_t)0 - bit);
}

/* k = |k| and returns the sign mask (all-ones if k was negative in two's complement). */
static uECC_word_t glv_abs_ct(uECC_word_t *k, uECC_word_t *scratch, wordcount_t nw) {
    uECC_word_t smask = ct_bit_mask((uECC_word_t)(k[nw - 1] >> (uECC_WORD_BITS - 1)));
    wordcount_t i;
    uECC_vli_clear(scratch, nw);
    uECC_vli_sub(scratch, scratch, k, nw);
    for (i = 0; i < nw; ++i) {
        k[i] ^= (k[i] ^ scratch[i]) & smask;
    }
    return smask;
}

/* dst = src & mask (src from ROM/PROGMEM). */
static void glv_load_masked(uECC_word_t *dst, const uECC_word_t *src, uECC_word_t mask, wordcount_t nw) {
    wordcount_t i;
    for (i = 0; i < nw; ++i) {
        dst[i] = uECC_COMB_READ_WORD(src + i) & mask;
    }
}

/* Constant-time GLV decomposition: k == s1*k1 + s2*k2*lambda (mod n) with s1, s2 = +-1
   (returned as masks, all-ones = negative), k1 and k2 odd, and 0 < k1, k2 < 2^130.
   k must not alias k1 or k2. */
uECC_NOINLINE
static void glv_split_ct_secp256k1(uECC_word_t *k1, uECC_word_t *s1m,
                                   uECC_word_t *k2, uECC_word_t *s2m,
                                   const uECC_word_t *k) {
    const wordcount_t nw = num_words_secp256k1;
    const wordcount_t half = (wordcount_t)(num_words_secp256k1 / 2);
    uECC_word_t prod[num_words_secp256k1 * 2];
    uECC_word_t c1[num_words_secp256k1], c2[num_words_secp256k1];
    uECC_word_t rom[num_words_secp256k1];
    uECC_word_t mask;
    wordcount_t i;

    /* c1 = round(k * g1 / 2^384), c2 = round(k * g2 / 2^384); rounding bit added branch-free. */
    glv_load_const(rom, glv_k1_g1, nw);
    uECC_vli_mult(prod, k, rom, nw);
    uECC_vli_clear(c1, nw);
    for (i = 0; i < half; ++i) {
        c1[i] = prod[nw + half + i];
    }
    uECC_vli_clear(rom, nw);
    rom[0] = prod[nw + half - 1] >> (uECC_WORD_BITS - 1);
    uECC_vli_add(c1, c1, rom, nw);

    glv_load_const(rom, glv_k1_g2, nw);
    uECC_vli_mult(prod, k, rom, nw);
    uECC_vli_clear(c2, nw);
    for (i = 0; i < half; ++i) {
        c2[i] = prod[nw + half + i];
    }
    uECC_vli_clear(rom, nw);
    rom[0] = prod[nw + half - 1] >> (uECC_WORD_BITS - 1);
    uECC_vli_add(c2, c2, rom, nw);

    /* k2 = c1 * (-b1) - c2 * a1 and k1 = k - c1 * a1 - c2 * a2 (exact, two's complement). */
    glv_load_const(rom, glv_k1_mb1, nw);
    uECC_vli_mult(prod, c1, rom, nw);
    uECC_vli_set(k2, prod, nw);
    glv_load_const(rom, glv_k1_a1, nw);
    uECC_vli_mult(prod, c2, rom, nw);
    uECC_vli_sub(k2, k2, prod, nw);
    uECC_vli_mult(prod, c1, rom, nw);
    uECC_vli_sub(k1, k, prod, nw);
    glv_load_const(rom, glv_k1_a2, nw);
    uECC_vli_mult(prod, c2, rom, nw);
    uECC_vli_sub(k1, k1, prod, nw);

    /* If k1 is even, add lattice vector (a1, b1) (both odd): flips both parities. */
    mask = ct_bit_mask((uECC_word_t)((k1[0] & 1) ^ 1));
    glv_load_masked(rom, glv_k1_a1, mask, nw);
    uECC_vli_add(k1, k1, rom, nw);
    glv_load_masked(rom, glv_k1_mb1, mask, nw);
    uECC_vli_sub(k2, k2, rom, nw);
    /* If k2 is even, add lattice vector (a2, b2 = a1) (a2 even, a1 odd): flips k2 only. */
    mask = ct_bit_mask((uECC_word_t)((k2[0] & 1) ^ 1));
    glv_load_masked(rom, glv_k1_a2, mask, nw);
    uECC_vli_add(k1, k1, rom, nw);
    glv_load_masked(rom, glv_k1_a1, mask, nw);
    uECC_vli_add(k2, k2, rom, nw);

    *s1m = glv_abs_ct(k1, prod, nw);
    *s2m = glv_abs_ct(k2, prod, nw);
}

#define uECC_GLV_BITS 130
#define uECC_GLV_WINDOWS ((uECC_GLV_BITS + uECC_MULT_WINDOW - 1) / uECC_MULT_WINDOW)

/* Regular signed digit of window j of odd k < 2^(w * nwin): returns the table index and sets
   *neg (0/1). Bit positions are public; the bits themselves are secret. */
static uint8_t glv_digit(const uECC_word_t *k, bitcount_t j, uint8_t *neg) {
    const bitcount_t nbits = (bitcount_t)(uECC_GLV_WINDOWS * uECC_MULT_WINDOW);
    uint8_t c_next = (j == (bitcount_t)(uECC_GLV_WINDOWS - 1))
                         ? 1
                         : scalar_bit_pub(k, (bitcount_t)((j + 1) * uECC_MULT_WINDOW), nbits);
    uint8_t ng = (uint8_t)(c_next ^ 1);
    uint8_t raw = 0;
    int b;
    for (b = 1; b < uECC_MULT_WINDOW; ++b) {
        raw |= (uint8_t)(scalar_bit_pub(k, (bitcount_t)(j * uECC_MULT_WINDOW + b), nbits) << (b - 1));
    }
    uECC_BARRIER_R(ng);
    *neg = ng;
    return (uint8_t)(raw ^ ((uint8_t)(0 - ng) & (uint8_t)uECC_MW_NUM_PTS));
}

uECC_NOINLINE
static void EccPoint_mult_glv_loop(uECC_word_t *result,
                                   uECC_word_t *rz_out,
                                   const uECC_word_t *point,
                                   const uECC_word_t *tab_x,
                                   const uECC_word_t *tab_y,
                                   const uECC_word_t *k1,
                                   uECC_word_t s1m,
                                   const uECC_word_t *k2,
                                   uECC_word_t s2m,
                                   const uECC_word_t *initial_Z,
                                   uECC_Curve curve) {
    uECC_word_t rx[uECC_MAX_WORDS], ry[uECC_MAX_WORDS], rz[uECC_MAX_WORDS];
    uECC_word_t tx[uECC_MAX_WORDS], ty[uECC_MAX_WORDS];
    uECC_word_t beta[num_words_secp256k1];
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    uint8_t sg1 = (uint8_t)(s1m & 1);
    uint8_t sg2 = (uint8_t)(s2m & 1);
    bitcount_t j;

    glv_load_const(beta, glv_k1_beta, num_words_secp256k1);
    for (j = (bitcount_t)(uECC_GLV_WINDOWS - 1); j >= 0; --j) {
        uint8_t n1, n2;
        uint8_t idx1 = glv_digit(k1, j, &n1);
        uint8_t idx2 = glv_digit(k2, j, &n2);
        uECC_word_t m;
        n1 = (uint8_t)(n1 ^ sg1);
        n2 = (uint8_t)(n2 ^ sg2);

        /* += (+-d1) * P */
        if (j == (bitcount_t)(uECC_GLV_WINDOWS - 1)) {
            ct_select_ram_point(rx, ry, point, tab_x, tab_y, idx1, n1, curve);
            if (initial_Z) {
                uECC_vli_set(rz, initial_Z, nw);
                apply_z(rx, ry, rz, curve);
            } else {
                vli_field_set_one(rz, curve);
            }
        } else {
            int b;
            for (b = 0; b < uECC_MULT_WINDOW; ++b) {
                curve_double_jacobian(rx, ry, rz, curve);
            }
            ct_select_ram_point(tx, ty, point, tab_x, tab_y, idx1, n1, curve);
            m = jacobian_madd_fast(rx, ry, rz, tx, ty, curve);
            if (j == 0) {
                ct_select_doubled_affine(rx, ry, rz, tx, ty, m, 0, curve);
            }
        }

        /* += (+-d2) * phi(P) = (+-d2) * lambda * P, phi(x, y) = (beta * x, y). */
        ct_select_ram_point(tx, ty, point, tab_x, tab_y, idx2, n2, curve);
        vli_field_mult(tx, tx, beta, curve);
        if (j == 0) {
            /* Final window: handle R == +-Q (doubling) and R == O after the first add. */
            uECC_word_t zmask = ct_vli_is_zero_mask(rz, nw);
            m = jacobian_madd_fast(rx, ry, rz, tx, ty, curve);
            ct_select_doubled_affine(rx, ry, rz, tx, ty, m, zmask, curve);
        } else {
            (void)jacobian_madd_fast(rx, ry, rz, tx, ty, curve);
        }
    }

    uECC_vli_set(result, rx, nw);
    uECC_vli_set(result + nw, ry, nw);
    uECC_vli_set(rz_out, rz, nw);
}

/* Constant-time GLV windowed scalar multiplication for secp256k1 (result may overlap point). */
static void EccPoint_mult_glv(uECC_word_t *result,
                              const uECC_word_t *point,
                              const uECC_word_t *scalar,
                              const uECC_word_t *initial_Z,
                              uECC_Curve curve) {
    uECC_word_t tab_x[uECC_MW_NUM_PTS * uECC_MAX_WORDS];
    uECC_word_t tab_y[uECC_MW_NUM_PTS * uECC_MAX_WORDS];
    uECC_word_t k1[num_words_secp256k1], k2[num_words_secp256k1];
    uECC_word_t s1m, s2m, borrow, bmask;
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    wordcount_t w;

    /* Reduce scalar mod n if scalar >= n (constant time), into tab_x (scratch until precompute). */
    borrow = uECC_vli_sub(k1, scalar, curve->n, nw);
    bmask = (uECC_word_t)0 - borrow;
    uECC_BARRIER_G(bmask);
    for (w = 0; w < nw; ++w) {
        tab_x[w] = (k1[w] & (uECC_word_t)~bmask) | (scalar[w] & bmask);
    }
    glv_split_ct_secp256k1(k1, &s1m, k2, &s2m, tab_x);

    precomp_windowed_pub(tab_x, tab_y, point, initial_Z, curve);
    EccPoint_mult_glv_loop(result, tab_x, point, tab_x, tab_y, k1, s1m, k2, s2m, initial_Z, curve);
    vli_field_inv(tab_x, curve);
    apply_z(result, result + nw, tab_x, curve);
}
#endif /* uECC_USE_SECP256K1_GLV_ECDH */
#endif /* uECC_USE_SECP256K1_GLV || uECC_USE_SECP256K1_GLV_ECDH */

/* Constant-time variable-base multiplication point = scalar * point with random Z blinding.
   Random Z blinding is mandatory when uECC_CONSTANT_TIME == 0 (fails closed if no RNG is set). */
#if uECC_MULT_WINDOW && uECC_USE_SECP256K1_GLV_ECDH && uECC_ONLY_SECP256K1
static int EccPoint_mult_randomZ(uECC_word_t *point,
                                 uECC_word_t *scalar,
                                 uECC_Curve curve) {
    uECC_word_t tmp[uECC_MAX_WORDS];
    uECC_word_t *initial_Z = 0;
#if uECC_CONSTANT_TIME
    if (g_rng_function)
#endif
    {
        if (!uECC_generate_random_int(tmp, curve->p, uECC_CURVE_NUM_WORDS(curve))) {
            return 0;
        }
        initial_Z = tmp;
    }
    EccPoint_mult_glv(point, point, scalar, initial_Z, curve);
    return 1;
}
#elif uECC_MULT_WINDOW && uECC_USE_SECP256K1_GLV_ECDH
static int EccPoint_mult_randomZ(uECC_word_t *point,
                                 uECC_word_t *scalar,
                                 uECC_Curve curve) {
    uECC_word_t tmp[uECC_MAX_WORDS];
    uECC_word_t *initial_Z = 0;
#if uECC_CONSTANT_TIME
    if (g_rng_function)
#endif
    {
        if (!uECC_generate_random_int(tmp, curve->p, uECC_CURVE_NUM_WORDS(curve))) {
            return 0;
        }
        initial_Z = tmp;
    }
    if (uECC_IS_SECP256K1(curve)) {
        EccPoint_mult_glv(point, point, scalar, initial_Z, curve);
    } else {
        vli_field_point_to_mont(point, curve);
        EccPoint_mult_windowed(point, point, scalar, initial_Z, curve);
    }
    return 1;
}
#elif uECC_MULT_WINDOW
static int EccPoint_mult_randomZ(uECC_word_t *point,
                                 uECC_word_t *scalar,
                                 uECC_Curve curve) {
    uECC_word_t tmp[uECC_MAX_WORDS];
    uECC_word_t *initial_Z = 0;
#if uECC_CONSTANT_TIME
    if (g_rng_function)
#endif
    {
        if (!uECC_generate_random_int(tmp, curve->p, uECC_CURVE_NUM_WORDS(curve))) {
            return 0;
        }
        initial_Z = tmp;
    }
    vli_field_point_to_mont(point, curve);
    EccPoint_mult_windowed(point, point, scalar, initial_Z, curve);
    return 1;
}
#else
static int EccPoint_mult_randomZ(uECC_word_t *point,
                                 uECC_word_t *scalar,
                                 uECC_Curve curve) {
    uECC_word_t tmp[uECC_MAX_WORDS];
    uECC_word_t *k_reg, *other;
    uECC_word_t *initial_Z = 0;
    /* Regularize the bitcount for the private key so that attackers cannot use a side channel
       attack to learn the number of leading zeros. */
#if uECC_PTR_SWAP
    uECC_word_t carry = regularize_k(scalar, scalar, tmp, curve);
    select_ptr(carry, scalar, tmp, &k_reg, &other);
#else
    (void)regularize_k(scalar, scalar, tmp, curve);
    k_reg = scalar;
    other = tmp;
#endif
#if uECC_CONSTANT_TIME
    if (g_rng_function)
#endif
    {
        if (!uECC_generate_random_int(other, curve->p, uECC_CURVE_NUM_WORDS(curve))) {
            return 0;
        }
        initial_Z = other;
    }
    EccPoint_mult(point, point, k_reg, initial_Z, uECC_CURVE_NUM_N_BITS(curve) + 1, curve);
    return 1;
}
#endif

/* Computes result = x^3 + a*x + b (standard form in/out) for all supported Weierstrass curves.
   On Montgomery curves, mx = x * R so MontMul(mx, x) = x^2 and MontMul(x^2 + a, mx) = x^3 + a*x
   directly in standard form without converting 3, b, or the result through the Montgomery domain.
   Caller must have already called uECC_LOAD_CURVE(). result must not overlap x. */
#if uECC_CONST_LOADED_CURVE
#define CURVE_X_SIDE(r, x, c) ((void)(c), curve_x_side_loaded((r), (x)))
uECC_MAYBE_UNUSED static void curve_x_side_loaded(uECC_word_t *result,
                                                  const uECC_word_t *x) {
    #define curve uECC_LOADED_CURVE_PTR
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);
#else
#define CURVE_X_SIDE(r, x, c) curve_x_side_loaded((r), (x), (c))
uECC_MAYBE_UNUSED static void curve_x_side_loaded(uECC_word_t *result,
                                                  const uECC_word_t *x,
                                                  uECC_Curve curve) {
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);
#endif
#if uECC_ALL_MONT_CURVES
    {
        uECC_word_t mx[uECC_MAX_WORDS];
        mont_to_domain(mx, x, curve);
        vli_field_mult(result, mx, x, curve); /* result = x^2 (standard form) */
#elif uECC_USE_MONT
    {
        uECC_word_t mx[uECC_MAX_WORDS];
        const uECC_word_t *x_mul = x;
        if (uECC_IS_MONT_CURVE(curve)) {
            mont_to_domain(mx, x, curve);
            x_mul = mx;
        }
        vli_field_mult(result, x_mul, x, curve); /* result = x^2 (standard form) */
#else
    {
        vli_field_mult(result, x, x, curve);     /* result = x^2 */
#endif
#if uECC_SUPPORTS_BRAINPOOL || uECC_SUPPORTS_A_MINUS_3
        {
            uECC_word_t a_val[uECC_MAX_WORDS];
#if uECC_SUPPORTS_BRAINPOOL
            if (uECC_IS_BRAINPOOL(curve)) {
                mont_load_const(a_val, curve->a_coeff, num_words);
#if uECC_USE_BRAINPOOL_MONT
                vli_field_from_mont(a_val, curve);
#endif
                uECC_vli_modAdd(result, result, a_val, curve->p, num_words);
            } else
#endif
#if uECC_SUPPORTS_A_MINUS_3
            if (!uECC_IS_SECP256K1(curve)) {
                uECC_vli_clear(a_val, num_words);
                a_val[0] = 3;
                uECC_vli_modSub(result, result, a_val, curve->p, num_words); /* x^2 - 3 */
            }
#else
            { (void)a_val; }
#endif
        }
#endif
#if uECC_ALL_MONT_CURVES
        vli_field_mult(result, result, mx, curve);    /* result = (x^2 + a) * x (standard form) */
#elif uECC_USE_MONT
        vli_field_mult(result, result, x_mul, curve); /* result = (x^2 + a) * x (standard form) */
#else
        vli_field_mult(result, result, x, curve);     /* result = (x^2 + a) * x */
#endif
    }
    uECC_vli_modAdd(result, result, curve->b, curve->p, num_words); /* x^3 + a*x + b */
#if uECC_CONST_LOADED_CURVE
    #undef curve
#endif
}

/* Internal point validation on an already-loaded curve (caller called uECC_LOAD_CURVE). */
#if uECC_CONST_LOADED_CURVE
#define VALID_POINT_LOADED(pt, c) ((void)(c), valid_point_internal((pt)))
uECC_NOINLINE static uint8_t valid_point_internal(const uECC_word_t *point) {
    #define curve uECC_LOADED_CURVE_PTR
#else
#define VALID_POINT_LOADED(pt, c) valid_point_internal((pt), (c))
uECC_NOINLINE static uint8_t valid_point_internal(const uECC_word_t *point, uECC_Curve curve) {
#endif
    uECC_word_t tmp1[uECC_MAX_WORDS];
    uECC_word_t tmp2[uECC_MAX_WORDS];
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);
    const uECC_word_t *coord = point;
    uint8_t i;

    /* x and y must be smaller than p. (Infinity (0, 0) also fails y^2 == x^3 + a*x + b
       below because 0 < b < p for all supported short Weierstrass curves.) */
    for (i = 0; ; ++i) {
        if (uECC_vli_cmp_unsafe(curve->p, coord, num_words) != 1) {
            return 0;
        }
        if (i) {
            break;
        }
        coord += num_words;
    }

    /* Use vli_field_mult rather than vli_field_square to avoid inlining a separate square
       implementation into point validation on code-size-constrained targets. */
    vli_field_mult(tmp1, coord, coord, curve);
    vli_field_to_mont(tmp1, curve);
    CURVE_X_SIDE(tmp2, point, curve); /* tmp2 = x^3 + ax + b */

    /* Make sure that y^2 == x^3 + ax + b */
    return (uint8_t)(uECC_vli_cmp_unsafe(tmp1, tmp2, num_words) == 0);
#if uECC_CONST_LOADED_CURVE
    #undef curve
#endif
}

#if uECC_ENABLE_VLI_API
uECC_VLI_API int uECC_valid_point(const uECC_word_t *point, uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    return (int)VALID_POINT_LOADED(point, curve);
}
#endif

int uECC_valid_public_key(const uint8_t *public_key, uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    uECC_word_t _public[uECC_MAX_WORDS * 2];
    uECC_LOAD_POINT(_public, public_key, curve);
    return (int)VALID_POINT_LOADED(_public, curve);
}

int uECC_shared_secret(const uint8_t *public_key,
                       const uint8_t *private_key,
                       uint8_t *secret,
                       uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    uECC_word_t _public[uECC_MAX_WORDS * 2];
    uECC_word_t _private[uECC_MAX_WORDS];
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);
    wordcount_t num_bytes = uECC_CURVE_NUM_BYTES(curve);
    uint8_t ok = 0;

    uECC_vli_bytesToNative(_public, public_key, num_bytes);
    uECC_vli_bytesToNative(_public + num_words, public_key + num_bytes, num_bytes);
    if (VALID_POINT_LOADED(_public, curve)) {
        uECC_vli_bytesToNative(_private, private_key, BITS_TO_BYTES(uECC_CURVE_NUM_N_BITS(curve)));
        if (EccPoint_mult_randomZ(_public, _private, curve) &&
                !EccPoint_isZero(_public, curve)) {
            ok = 1;
        }
    }
    /* Wipe secret on any failure path via the shared uECC_vli_nativeToBytes writeback. */
    if (!ok) {
        uECC_vli_clear(_public, num_words);
    }
    uECC_vli_nativeToBytes(secret, num_bytes, _public);
    return (int)ok;
}

#if uECC_SUPPORT_COMPRESSED_POINT
void uECC_compress(const uint8_t *public_key, uint8_t *compressed, uECC_Curve curve) {
    wordcount_t i;
    (void)curve;
    for (i = 0; i < uECC_CURVE_NUM_BYTES(curve); ++i) {
        compressed[i+1] = public_key[i];
    }
    compressed[0] = (uint8_t)(2u + (public_key[uECC_CURVE_NUM_BYTES(curve) * 2 - 1] & 0x01u));
}

int uECC_decompress(const uint8_t *compressed, uint8_t *public_key, uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    uECC_word_t point[uECC_MAX_WORDS * 2];
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);
    wordcount_t num_bytes = uECC_CURVE_NUM_BYTES(curve);
    uECC_word_t *y = point + num_words;
    uint8_t ok = 0;

    if (compressed[0] == 0x02u || compressed[0] == 0x03u) {
        uECC_vli_bytesToNative(point, compressed + 1, num_bytes);
        if (uECC_vli_cmp_unsafe(curve->p, point, num_words) == 1) {
            CURVE_X_SIDE(y, point, curve);
            curve_mod_sqrt(y, curve);
            if ((y[0] & 0x01) != (compressed[0] & 0x01)) {
                uECC_vli_sub(y, curve->p, y, num_words);
            }
            /* Validates y < p (rejects y == p from p - 0), y^2 == x^3 + ax + b, and y != 0
               (all supported curves have odd prime order, so no point has y == 0). */
            ok = VALID_POINT_LOADED(point, curve);
        }
    }
    /* Zero public_key on failure; clear each coordinate separately to stay within
       asm_avr.inc's unrolled uECC_MAX_WORDS bound. */
    if (!ok) {
        uECC_vli_clear(point, num_words);
        uECC_vli_clear(y, num_words);
    }
    uECC_STORE_POINT_XY(public_key, point, y, curve);
    return (int)ok;
}
#endif /* uECC_SUPPORT_COMPRESSED_POINT */

int uECC_compute_public_key(const uint8_t *private_key, uint8_t *public_key, uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    uECC_word_t _private[uECC_MAX_WORDS];
    uECC_word_t _public[uECC_MAX_WORDS * 2];

    uECC_vli_bytesToNative(_private, private_key, BITS_TO_BYTES(uECC_CURVE_NUM_N_BITS(curve)));

    /* Make sure the private key is in the range [1, n-1]. */
    if (uECC_vli_isZero(_private, (wordcount_t)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve)))) {
        return 0;
    }

    if (uECC_vli_cmp(curve->n, _private, (wordcount_t)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve))) != 1) {
        return 0;
    }

    /* Compute public key. */
    if (!EccPoint_compute_public_key(_public, _private, curve)) {
        return 0;
    }

    uECC_STORE_POINT(public_key, _public, curve);
    return 1;
}


#if uECC_SUPPORTS_ECDSA

/* -------- ECDSA code -------- */

static void bits2int(uECC_word_t *native,
                     const uint8_t *bits,
                     unsigned bits_size,
                     uECC_Curve curve) {
    unsigned num_n_bytes = (unsigned)BITS_TO_BYTES(uECC_CURVE_NUM_N_BITS(curve));
    unsigned num_n_words = (unsigned)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));
    int shift;
    uECC_word_t carry;
    uECC_word_t *ptr;

    if (bits_size > num_n_bytes) {
        bits_size = num_n_bytes;
    }

    uECC_vli_clear(native, (wordcount_t)num_n_words);
    uECC_vli_bytesToNative(native, bits, (int)bits_size);
    if (bits_size * 8 > (unsigned)uECC_CURVE_NUM_N_BITS(curve)) {
        shift = (int)(bits_size * 8 - (unsigned)uECC_CURVE_NUM_N_BITS(curve));
        carry = 0;
        ptr = native + num_n_words;
        while (ptr-- > native) {
            uECC_word_t temp = *ptr;
            *ptr = (temp >> shift) | carry;
            carry = (uECC_word_t)(temp << (uECC_WORD_BITS - shift));
        }
    }

    /* Reduce mod curve->n */
    if (uECC_vli_cmp_unsafe(curve->n, native, (wordcount_t)num_n_words) != 1) {
        uECC_vli_sub(native, native, curve->n, (wordcount_t)num_n_words);
    }
}

#if !uECC_MODN_GENERIC && (uECC_MODN_MULT != 0) && uECC_MODN_RDE
/* Computes s = (r * d + e) / R % n, with r in s (r < R) and d in tmp (d < n), where e =
   bits2int(message_hash): e is added to the product r * d before the Montgomery reduction
   (r * d + e < n * R), which saves a separate reduction and modular addition. tmp is clobbered. */
uECC_NOINLINE
static void ecdsa_sign_rde(uECC_word_t *s,
                           uECC_word_t *tmp,
                           const uint8_t *message_hash,
                           unsigned hash_size,
                           uECC_Curve curve,
                           const uECC_word_t *n_inv) {
    uECC_word_t X[uECC_MODN_X_WORDS];
    wordcount_t num_n_words = (wordcount_t)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));
    uECC_word_t carry;
    uECC_vli_mult(X, s, tmp, num_n_words);             /* r * d */
    bits2int(tmp, message_hash, hash_size, curve);     /* e */
    carry = uECC_vli_add(X, X, tmp, num_n_words);
    uECC_vli_clear(tmp, num_n_words);
    tmp[0] = carry;
    uECC_vli_add(X + num_n_words, X + num_n_words, tmp, num_n_words);
    vli_montRedc(s, X, X, 1, curve->n, n_inv, num_n_words);
}
#endif

/* Computes s = (e + r * d) / k mod n (with blinding of k^-1) and writes it to s. */
#if !uECC_MODN_GENERIC && (uECC_MODN_MULT != 0) && uECC_MODN_RDE
uECC_INLINE void ecdsa_sign_compute_s(uECC_word_t *s,
                                      uECC_word_t *k,
                                      uECC_word_t *tmp,
                                      const uint8_t *private_key,
                                      const uint8_t *message_hash,
                                      unsigned hash_size,
                                      wordcount_t num_n_words,
                                      uECC_Curve curve) {
    MODN_DECL_INV
    MODN_SETUP(curve, num_n_words);
    vli_montMultN(k, k, tmp, curve, num_n_words);      /* k' = rand * k / R */
    vli_montReduceN(k, k, curve, num_n_words);         /* k' = rand * k / R^2 */
    vli_montReduceN(k, k, curve, num_n_words);         /* k' = rand * k / R^3 */
    uECC_vli_modInv(k, k, curve->n, num_n_words);      /* k = R^3 / (rand * k) */
    vli_montMultN(k, k, tmp, curve, num_n_words);      /* k = R^2 / k */
    uECC_vli_bytesToNative(tmp, private_key, BITS_TO_BYTES(uECC_CURVE_NUM_N_BITS(curve))); /* tmp = d */
    ecdsa_sign_rde(s, tmp, message_hash, hash_size, curve, MODN_INV(curve)); /* (e + r * d) / R */
    vli_montMultN(s, s, k, curve, num_n_words);        /* s = (e + r * d) / k */
}
#elif !uECC_MODN_GENERIC
uECC_INLINE void ecdsa_sign_compute_s(uECC_word_t *s,
                                      uECC_word_t *k,
                                      uECC_word_t *tmp,
                                      const uint8_t *private_key,
                                      const uint8_t *message_hash,
                                      unsigned hash_size,
                                      wordcount_t num_n_words,
                                      uECC_Curve curve) {
    MODN_DECL_INV
    /* The arithmetic mod n uses Montgomery multiplication, M(a, b) = a * b / R
       (R = 2^(uECC_WORD_BITS * num_n_words)); the powers of R cancel out cleanly. */
    MODN_SETUP(curve, num_n_words);
    vli_montMultN(k, k, tmp, curve, num_n_words);      /* k' = rand * k / R */
    vli_montReduceN(k, k, curve, num_n_words);         /* k' = rand * k / R^2 */
    vli_montReduceN(k, k, curve, num_n_words);         /* k' = rand * k / R^3 */
    uECC_vli_modInv(k, k, curve->n, num_n_words);      /* k = R^3 / (rand * k) */
    vli_montMultN(k, k, tmp, curve, num_n_words);      /* k = R^2 / k */
    uECC_vli_bytesToNative(tmp, private_key, BITS_TO_BYTES(uECC_CURVE_NUM_N_BITS(curve))); /* tmp = d */
    vli_montMultN(s, s, tmp, curve, num_n_words);      /* s = r * d / R */
    bits2int(tmp, message_hash, hash_size, curve);
    vli_montReduceN(tmp, tmp, curve, num_n_words);     /* tmp = e / R */
    uECC_vli_modAdd(s, tmp, s, curve->n, num_n_words); /* s = (e + r * d) / R */
    vli_montMultN(s, s, k, curve, num_n_words);        /* s = (e + r * d) / k */
}
#else
uECC_INLINE void ecdsa_sign_compute_s(uECC_word_t *s,
                                      uECC_word_t *k,
                                      uECC_word_t *tmp,
                                      const uint8_t *private_key,
                                      const uint8_t *message_hash,
                                      unsigned hash_size,
                                      wordcount_t num_n_words,
                                      uECC_Curve curve) {
    uECC_vli_modMult(k, k, tmp, curve->n, num_n_words); /* k' = rand * k */
    uECC_vli_modInv(k, k, curve->n, num_n_words);       /* k = 1 / k' */
    uECC_vli_modMult(k, k, tmp, curve->n, num_n_words); /* k = 1 / k */
    uECC_vli_bytesToNative(tmp, private_key, BITS_TO_BYTES(uECC_CURVE_NUM_N_BITS(curve))); /* tmp = d */
    uECC_vli_modMult(s, tmp, s, curve->n, num_n_words); /* s = r*d */
    bits2int(tmp, message_hash, hash_size, curve);
    uECC_vli_modAdd(s, tmp, s, curve->n, num_n_words); /* s = e + r*d */
    uECC_vli_modMult(s, s, k, curve->n, num_n_words);  /* s = (e + r*d) / k */
}
#endif

#if uECC_SUPPORT_RECOVER_PUBKEY
#define uECC_RECID_PARAM uint8_t *recovery_id,
#define uECC_RECID_ARG(x) (x),
#else
#define uECC_RECID_PARAM
#define uECC_RECID_ARG(x)
#endif

static int uECC_sign_with_k_internal(const uint8_t *private_key,
                                     const uint8_t *message_hash,
                                     unsigned hash_size,
                                     uECC_word_t *k,
                                     uint8_t *signature,
                                     uECC_RECID_PARAM
                                     uECC_Curve curve) {
    uECC_word_t tmp[uECC_MAX_WORDS];
    uECC_word_t s[uECC_MAX_WORDS];
    uECC_word_t p[uECC_MAX_WORDS * 2];
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);
    wordcount_t num_n_words = (wordcount_t)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));
#if uECC_SUPPORT_RECOVER_PUBKEY
    uint8_t recid;
#endif

    /* Make sure 0 < k < curve->n */
    if (uECC_vli_isZero(k, num_n_words) || uECC_vli_cmp(curve->n, k, num_n_words) != 1) {
        return 0;
    }

    if (!EccPoint_mult_G(p, k, tmp, s, curve)) {
        return 0;
    }

    /* Compute r = x_R mod n and, when recovery is enabled,
       recovery_id = (y_R & 1) | ((x_R >= n) << 1). */
#if uECC_SUPPORT_RECOVER_PUBKEY
    recid = (uint8_t)(p[num_words] & 1);
#endif
    if (uECC_CURVE_NUM_N_BITS(curve) <= (bitcount_t)uECC_CURVE_NUM_BYTES(curve) * 8 &&
        uECC_vli_cmp(curve->n, p, num_words) != 1) {
        uECC_vli_sub(p, p, curve->n, num_words);
#if uECC_SUPPORT_RECOVER_PUBKEY
        recid |= 2;
#endif
    }
    if (uECC_vli_isZero(p, num_words)) {
        return 0;
    }

    /* Blind k before uECC_vli_modInv() to prevent side-channel recovery of k.
       Required when uECC_CONSTANT_TIME == 0 (fail closed if no RNG is set). */
#if uECC_CONSTANT_TIME
    if (!g_rng_function) {
        uECC_vli_clear(tmp, num_n_words);
        tmp[0] = 1;
    } else
#endif
    if (!uECC_generate_random_int(tmp, curve->n, num_n_words)) {
        return 0;
    }

    uECC_vli_set(s, p, num_words);
    if (num_n_words > num_words) {
        uECC_vli_clear(s + num_words, (wordcount_t)(num_n_words - num_words));
    }
    ecdsa_sign_compute_s(s, k, tmp, private_key, message_hash, hash_size, num_n_words, curve);
    if (uECC_vli_isZero(s, num_n_words)) {
        return 0;
    }

    if (uECC_CURVE_NUM_N_BITS(curve) > (bitcount_t)uECC_CURVE_NUM_BYTES(curve) * 8) {
        bitcount_t max_bits = (bitcount_t)uECC_CURVE_NUM_BYTES(curve) * 8;
        wordcount_t w = (wordcount_t)(max_bits >> uECC_WORD_BITS_SHIFT);
        uECC_word_t overflow = s[w] >> (max_bits & uECC_WORD_BITS_MASK);
        while (++w < num_n_words) {
            overflow |= s[w];
        }
        if (overflow) {
            return 0;
        }
    }
    uECC_vli_nativeToBytes(signature, uECC_CURVE_NUM_BYTES(curve), p); /* store r */
    uECC_vli_nativeToBytes(signature + uECC_CURVE_NUM_BYTES(curve), uECC_CURVE_NUM_BYTES(curve), s);
#if uECC_SUPPORT_RECOVER_PUBKEY
    if (recovery_id) {
        *recovery_id = recid;
    }
#endif
    return 1;
}

/* For testing - sign with an explicitly specified k value */
int uECC_sign_with_k(const uint8_t *private_key,
                     const uint8_t *message_hash,
                     unsigned hash_size,
                     const uint8_t *k,
                     uint8_t *signature,
                     uECC_Curve curve);
int uECC_sign_with_k(const uint8_t *private_key,
                     const uint8_t *message_hash,
                     unsigned hash_size,
                     const uint8_t *k,
                     uint8_t *signature,
                     uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    uECC_word_t k2[uECC_MAX_WORDS];
    uECC_vli_clear(k2, (wordcount_t)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve)));
    uECC_vli_bytesToNative(k2, k, BITS_TO_BYTES(uECC_CURVE_NUM_N_BITS(curve)));
    return uECC_sign_with_k_internal(private_key, message_hash, hash_size, k2, signature,
                                     uECC_RECID_ARG(0) curve);
}

#if uECC_SUPPORT_RECOVER_PUBKEY
int uECC_sign_recoverable(const uint8_t *private_key,
                          const uint8_t *message_hash,
                          unsigned hash_size,
                          uint8_t *signature,
                          uint8_t *recovery_id,
                          uECC_Curve curve_in) {
#else
int uECC_sign(const uint8_t *private_key,
              const uint8_t *message_hash,
              unsigned hash_size,
              uint8_t *signature,
              uECC_Curve curve_in) {
#endif
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    uECC_word_t k[uECC_MAX_WORDS];
    uECC_word_t tries;

    for (tries = 0; tries < uECC_RNG_MAX_TRIES; ++tries) {
        if (!uECC_generate_random_int(k, curve->n, (wordcount_t)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve)))) {
            return 0;
        }

        if (uECC_sign_with_k_internal(private_key, message_hash, hash_size, k,
                                      signature, uECC_RECID_ARG(recovery_id) curve)) {
            return 1;
        }
    }
    return 0;
}

#if uECC_SUPPORT_RECOVER_PUBKEY
int uECC_sign(const uint8_t *private_key,
              const uint8_t *message_hash,
              unsigned hash_size,
              uint8_t *signature,
              uECC_Curve curve_in) {
    return uECC_sign_recoverable(private_key, message_hash, hash_size, signature, 0, curve_in);
}
#endif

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

#if uECC_RFC6979_CONFORMANT

/* RFC 6979 Section 2.3.2: decode big-endian bit string (length >= num_n_bytes) to an integer
   by taking the leftmost num_n_bits bits (without reducing modulo curve->n). */
static void rfc6979_bits2int_be(uECC_word_t *native,
                                const uint8_t *bits,
                                unsigned num_n_bytes,
                                uECC_Curve curve) {
    wordcount_t num_n_words = (wordcount_t)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));
    (void)curve;
    uECC_vli_clear(native, num_n_words);
    uECC_vli_bytesToNative(native, bits, (int)num_n_bytes);
    if (num_n_bytes * 8 > (unsigned)uECC_CURVE_NUM_N_BITS(curve)) {
        int shift = (int)(num_n_bytes * 8 - (unsigned)uECC_CURVE_NUM_N_BITS(curve));
        uECC_word_t carry = 0;
        uECC_word_t *ptr = native + num_n_words;
        while (ptr-- > native) {
            uECC_word_t temp = *ptr;
            *ptr = (temp >> shift) | carry;
            carry = (uECC_word_t)(temp << (uECC_WORD_BITS - shift));
        }
    }
}

/* RFC 6979 Section 2.3.4: encode H(m) as num_n_bytes big-endian octets reduced modulo curve->n. */
static void rfc6979_bits2octets(uint8_t *octets,
                                const uint8_t *message_hash,
                                unsigned hash_size,
                                uECC_Curve curve) {
    uECC_word_t z[uECC_MAX_WORDS];
    unsigned num_n_bytes = (unsigned)BITS_TO_BYTES(uECC_CURVE_NUM_N_BITS(curve));
    bits2int(z, message_hash, hash_size, curve);
    uECC_vli_nativeToBytes(octets, (int)num_n_bytes, z);
}

/* Deterministic signing per RFC 6979 Section 3.2.
   Layout of hash_context->tmp: <K> | <V> | (1 byte overlapped 0x00 or 0x01) / <HMAC pad> */
#if uECC_SUPPORT_RECOVER_PUBKEY
int uECC_sign_deterministic_recoverable(const uint8_t *private_key,
                                        const uint8_t *message_hash,
                                        unsigned hash_size,
                                        const uECC_HashContext *hash_context,
                                        uint8_t *signature,
                                        uint8_t *recovery_id,
                                        uECC_Curve curve_in) {
#else
int uECC_sign_deterministic(const uint8_t *private_key,
                            const uint8_t *message_hash,
                            unsigned hash_size,
                            const uECC_HashContext *hash_context,
                            uint8_t *signature,
                            uECC_Curve curve_in) {
#endif
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    uint8_t *K = hash_context->tmp;
    uint8_t *V = K + hash_context->result_size;
    unsigned num_n_bytes = (unsigned)BITS_TO_BYTES(uECC_CURVE_NUM_N_BITS(curve));
    uint8_t octets[uECC_MAX_WORDS * uECC_WORD_SIZE];
    uECC_word_t tries;
    unsigned i;

#if !uECC_CONSTANT_TIME
    if (!g_rng_function) {
        return 0;
    }
#endif

    rfc6979_bits2octets(octets, message_hash, hash_size, curve);

    for (i = 0; i < hash_context->result_size; ++i) {
        V[i] = 0x01;
        K[i] = 0;
    }

    /* K = HMAC_K(V || 0x00 || int2octets(x) || bits2octets(h1)) */
    HMAC_init(hash_context, K);
    V[hash_context->result_size] = 0x00;
    HMAC_update(hash_context, V, hash_context->result_size + 1);
    HMAC_update(hash_context, private_key, num_n_bytes);
    HMAC_update(hash_context, octets, num_n_bytes);
    HMAC_finish(hash_context, K, K);

    update_V(hash_context, K, V);

    /* K = HMAC_K(V || 0x01 || int2octets(x) || bits2octets(h1)) */
    HMAC_init(hash_context, K);
    V[hash_context->result_size] = 0x01;
    HMAC_update(hash_context, V, hash_context->result_size + 1);
    HMAC_update(hash_context, private_key, num_n_bytes);
    HMAC_update(hash_context, octets, num_n_bytes);
    HMAC_finish(hash_context, K, K);

    update_V(hash_context, K, V);

    for (tries = 0; tries < uECC_RNG_MAX_TRIES; ++tries) {
        uECC_word_t T[uECC_MAX_WORDS];
        unsigned t_len = 0;
        while (t_len < num_n_bytes) {
            update_V(hash_context, K, V);
            for (i = 0; i < hash_context->result_size && t_len < num_n_bytes; ++i) {
                octets[t_len++] = V[i];
            }
        }
        rfc6979_bits2int_be(T, octets, num_n_bytes, curve);

        if (uECC_sign_with_k_internal(private_key, message_hash, hash_size, T,
                                      signature, uECC_RECID_ARG(recovery_id) curve)) {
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

#else /* !uECC_RFC6979_CONFORMANT (legacy behavior) */

/* Legacy deterministic signing, similar to RFC 6979. Differences are:
    * Uses curve->num_bytes (not BITS_TO_BYTES(num_n_bits)) of private_key.
    * Uses H(m) directly rather than bits2octets(H(m)) (not reduced modulo curve->n).
    * Generates k (aka T) in native endianness directly rather than big-endian bits2int(T).

   Layout of hash_context->tmp: <K> | <V> | (1 byte overlapped 0x00 or 0x01) / <HMAC pad> */
#if uECC_SUPPORT_RECOVER_PUBKEY
int uECC_sign_deterministic_recoverable(const uint8_t *private_key,
                                        const uint8_t *message_hash,
                                        unsigned hash_size,
                                        const uECC_HashContext *hash_context,
                                        uint8_t *signature,
                                        uint8_t *recovery_id,
                                        uECC_Curve curve_in) {
#else
int uECC_sign_deterministic(const uint8_t *private_key,
                            const uint8_t *message_hash,
                            unsigned hash_size,
                            const uECC_HashContext *hash_context,
                            uint8_t *signature,
                            uECC_Curve curve_in) {
#endif
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    uint8_t *K = hash_context->tmp;
    uint8_t *V = K + hash_context->result_size;
    wordcount_t num_bytes = uECC_CURVE_NUM_BYTES(curve);
    wordcount_t num_n_words = (wordcount_t)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));
    bitcount_t num_n_bits = uECC_CURVE_NUM_N_BITS(curve);
    uECC_word_t tries;
    unsigned i;

#if !uECC_CONSTANT_TIME
    if (!g_rng_function) {
        return 0;
    }
#endif

    for (i = 0; i < hash_context->result_size; ++i) {
        V[i] = 0x01;
        K[i] = 0;
    }

    /* K = HMAC_K(V || 0x00 || private_key || message_hash) */
    HMAC_init(hash_context, K);
    V[hash_context->result_size] = 0x00;
    HMAC_update(hash_context, V, hash_context->result_size + 1);
    HMAC_update(hash_context, private_key, (unsigned)num_bytes);
    HMAC_update(hash_context, message_hash, hash_size);
    HMAC_finish(hash_context, K, K);

    update_V(hash_context, K, V);

    /* K = HMAC_K(V || 0x01 || private_key || message_hash) */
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

        if (uECC_sign_with_k_internal(private_key, message_hash, hash_size, T,
                                      signature, uECC_RECID_ARG(recovery_id) curve)) {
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

#endif /* uECC_RFC6979_CONFORMANT */

#if uECC_SUPPORT_RECOVER_PUBKEY
int uECC_sign_deterministic(const uint8_t *private_key,
                            const uint8_t *message_hash,
                            unsigned hash_size,
                            const uECC_HashContext *hash_context,
                            uint8_t *signature,
                            uECC_Curve curve_in) {
    return uECC_sign_deterministic_recoverable(private_key, message_hash, hash_size,
                                               hash_context, signature, 0, curve_in);
}
#endif

#if uECC_SUPPORT_NORMALIZE_SIGNATURE
int uECC_normalize_signature(uint8_t *signature,
                             uint8_t *recovery_id,
                             uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    uECC_word_t r[uECC_MAX_WORDS];
    uECC_word_t s[uECC_MAX_WORDS];
    uECC_word_t half_n[uECC_MAX_WORDS];
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);
    wordcount_t num_n_words = (wordcount_t)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));

    r[num_n_words - 1] = 0;
    s[num_n_words - 1] = 0;
    uECC_vli_bytesToNative(r, signature, uECC_CURVE_NUM_BYTES(curve));
    uECC_vli_bytesToNative(s, signature + uECC_CURVE_NUM_BYTES(curve), uECC_CURVE_NUM_BYTES(curve));

    if (uECC_vli_isZero(r, num_words) || uECC_vli_isZero(s, num_n_words) ||
            uECC_vli_cmp_unsafe(curve->n, r, num_n_words) != 1 ||
            uECC_vli_cmp_unsafe(curve->n, s, num_n_words) != 1) {
        return 0;
    }

    /* half_n = floor(n / 2). All supported curves have odd prime order n. */
    uECC_vli_set(half_n, curve->n, num_n_words);
    uECC_vli_rshift1(half_n, num_n_words);

    if (uECC_vli_cmp_unsafe(s, half_n, num_n_words) == 1) {
        uECC_vli_sub(s, curve->n, s, num_n_words);
        uECC_vli_nativeToBytes(signature + uECC_CURVE_NUM_BYTES(curve), uECC_CURVE_NUM_BYTES(curve), s);
        if (recovery_id) {
            *recovery_id ^= 1;
        }
    }
    return 1;
}
#endif /* uECC_SUPPORT_NORMALIZE_SIGNATURE */

/* Verification loops start at the point at infinity (z == 0, rx/ry uninitialized);
   skip doubling while z == 0 (public data) so double_jacobian need not check Z1 == 0. */
#define uECC_VERIFY_DBL(rx, ry, z, curve) do { \
        if (!uECC_vli_isZero((z), uECC_CURVE_NUM_WORDS(curve))) { \
            curve_double_jacobian((rx), (ry), (z), (curve)); \
        } \
    } while (0)

static bitcount_t smax(bitcount_t a, bitcount_t b) {
    return (a > b ? a : b);
}

#if (uECC_VERIFY_METHOD == 1) || (uECC_VERIFY_METHOD == 2) || \
    (uECC_USE_SECP256K1_GLV && (uECC_VERIFY_METHOD != 3))
/* Complete affine-to-Jacobian mixed addition R += (+-P) for public verification points.
   Handles R == O (z == 0), R == P (doubling), and R == -P (cancellation to O). */
uECC_NOINLINE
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
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);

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

#if asm_jacobian_madd_secp256r1 || asm_jacobian_madd_secp256k1 || \
    asm_jacobian_madd_secp384r1 || asm_jacobian_madd_brainpool
    {
        uECC_word_t dbl_mask = 0;
        int handled = 0;
#if asm_jacobian_madd_secp256r1
        if (uECC_IS_SECP256R1(curve)) {
            dbl_mask = x64_jacobian_madd_p256(rx, ry, z, tx, ty);
            handled = 1;
        }
#endif
#if asm_jacobian_madd_secp256k1
        if (!handled && uECC_IS_SECP256K1(curve)) {
            dbl_mask = x64_jacobian_madd_k256(rx, ry, z, tx, ty);
            handled = 1;
        }
#endif
#if asm_jacobian_madd_secp384r1
        if (!handled && uECC_IS_SECP384R1(curve)) {
            dbl_mask = x64_jacobian_madd_p384(rx, ry, z, tx, ty, curve->p);
            handled = 1;
        }
#endif
#if asm_jacobian_madd_brainpool
        if (!handled && uECC_IS_BRAINPOOL(curve)) {
            dbl_mask = x64_jacobian_madd_brainpool(rx, ry, z, tx, ty, curve);
            handled = 1;
        }
#endif
        if (handled) {
            if (dbl_mask) {
                uECC_vli_set(rx, tx, num_words);
                uECC_vli_set(ry, ty, num_words);
                vli_field_set_one(z, curve);
                curve_double_jacobian(rx, ry, z, curve);
            }
            return;
        }
    }
#endif
    apply_z(tx, ty, z, curve);
    uECC_vli_modSub(tz, rx, tx, curve->p, num_words); /* Z = x2 - x1 */
    if (uECC_vli_isZero(tz, num_words)) {
        if (uECC_vli_equal(ry, ty, num_words)) {
            curve_double_jacobian(rx, ry, z, curve);
        } else {
            uECC_vli_clear(z, num_words); /* R + (-R) = O */
        }
    } else {
        XYcZ_add(tx, ty, rx, ry, tx, curve);
        vli_field_mult(z, z, tz, curve);
    }
}
#endif

#if ((uECC_VERIFY_METHOD == 1) && uECC_NEED_NON_GLV_VERIFY) || \
    (uECC_USE_SECP256K1_GLV && (uECC_VERIFY_METHOD != 2) && (uECC_VERIFY_METHOD != 3))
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

#if uECC_SUPPORT_RECOVER_PUBKEY
#define uECC_RY_PARAM       uECC_word_t *ry,
#define uECC_RY_ARG(x)      (x),
#define uECC_RY_LOCAL
#define uECC_VERIFY_FN_ATTR uECC_NOINLINE static
#else
#define uECC_RY_PARAM
#define uECC_RY_ARG(x)
#define uECC_RY_LOCAL       uECC_word_t ry[uECC_MAX_WORDS];
#define uECC_VERIFY_FN_ATTR uECC_INLINE
#endif

#if (uECC_VERIFY_METHOD == 1) && uECC_NEED_NON_GLV_VERIFY
/* Computes (rx, *, z) = u1*G + u2*Q in Jacobian coordinates using JSF.
   Kept separate from uECC_verify() so its stack frame (including jsf[]) does not
   overlap with vli_modInv_pub() / vli_field_inv_pub(). Sets z = 0 if the result is the point at infinity. */
uECC_NOINLINE
static void EccPoint_double_mult_jsf(uECC_word_t *rx,
                                     uECC_RY_PARAM
                                     uECC_word_t *z,
                                     const uECC_word_t *u1,
                                     const uECC_word_t *u2,
                                     const uECC_word_t *G,
                                     const uECC_word_t *Q,
                                     const uECC_word_t *sum,
                                     const uECC_word_t *diff,
                                     uECC_Curve curve) {
    uECC_RY_LOCAL
    uint8_t jsf[(uECC_MAX_WORDS * uECC_WORD_BITS) / 2 + 1];
    const uECC_word_t *points[5];
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);
    wordcount_t num_n_words = (wordcount_t)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));
    bitcount_t i;

    points[0] = 0;
    points[1] = G;
    points[2] = Q;
    points[3] = sum;
    points[4] = diff;

    i = jsf_encode(jsf, u1, u2, uECC_CURVE_NUM_N_BITS(curve), num_n_words);
    uECC_vli_clear(z, num_words); /* Start at point at infinity (Z = 0). */

    while (--i >= 0) {
        uint8_t code = (i & 1) ? (uint8_t)(jsf[i >> 1] >> 4)
                               : (uint8_t)(jsf[i >> 1] & 0x0F);
        const uECC_word_t *point = points[code & 7];

        uECC_VERIFY_DBL(rx, ry, z, curve);

        if (point) {
            verify_add_affine(rx, ry, z, point, point + num_words, (code & 8) != 0, curve);
        }
    }
}
#endif /* (uECC_VERIFY_METHOD == 1) && uECC_NEED_NON_GLV_VERIFY */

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
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    int i;

    /* (x2, y2, z_out) = 2P */
    uECC_vli_set(x2, P, nw);
    uECC_vli_set(y2, P + nw, nw);
    vli_field_set_one(z_out, curve);
    curve_double_jacobian(x2, y2, z_out, curve);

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
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    int i;
    for (i = 2; i >= 0; --i) {
        uECC_word_t *dst = tab + (unsigned)(2 * i) * (unsigned)nw;
        apply_z(dst, dst + nw, z_inv, curve);
        if (i > 0) {
            vli_field_mult(z_inv, z_inv, dz + (unsigned)i * (unsigned)nw, curve);
        }
    }
}

/* Precompute affine {3G, 5G, 7G} and {3Q, 5Q, 7Q} using a single batch vli_field_inv_pub().
   Kept out-of-line so dz[] and vli_field_inv_pub() do not overlap with naf[] on the stack.
   Returns 0 if Z_all == 0 (invalid/degenerate Q). */
uECC_NOINLINE
static int precomp_wnaf4_tables(uECC_word_t *tabG,
                                uECC_word_t *tabQ,
                                const uECC_word_t *G,
                                const uECC_word_t *Q,
                                uECC_Curve curve) {
    uECC_word_t dzG[3 * uECC_MAX_WORDS];
    uECC_word_t dzQ[3 * uECC_MAX_WORDS];
    uECC_word_t zG[uECC_MAX_WORDS], zQ[uECC_MAX_WORDS];
    uECC_word_t zAll[uECC_MAX_WORDS], zInv[uECC_MAX_WORDS];
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);

    precomp_odd3_coz(tabG, dzG, zG, G, curve);
    precomp_odd3_coz(tabQ, dzQ, zQ, Q, curve);
    vli_field_mult(zAll, zG, zQ, curve);
    if (uECC_vli_isZero(zAll, nw)) {
        return 0;
    }
    vli_field_inv_pub(zAll, curve);
    vli_field_mult(zInv, zAll, zQ, curve);
    finish_odd3_affine(tabG, dzG, zInv, curve);
    vli_field_mult(zInv, zAll, zG, curve);
    finish_odd3_affine(tabQ, dzQ, zInv, curve);
    return 1;
}

#if uECC_NEED_NON_GLV_VERIFY
uECC_NOINLINE
static void EccPoint_double_mult_wnaf4_loop(uECC_word_t *rx,
                                            uECC_RY_PARAM
                                            uECC_word_t *z,
                                            const uECC_word_t *u1,
                                            const uECC_word_t *u2,
                                            const uECC_word_t *G,
                                            const uECC_word_t *Q,
                                            const uECC_word_t *tabG,
                                            const uECC_word_t *tabQ,
                                            uECC_Curve curve) {
    uECC_RY_LOCAL
    uint8_t naf1[(uECC_MAX_WORDS * uECC_WORD_BITS) / 2 + 1];
    uint8_t naf2[(uECC_MAX_WORDS * uECC_WORD_BITS) / 2 + 1];
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    bitcount_t l1 = wnaf4_encode(naf1, u1, uECC_CURVE_NUM_N_BITS(curve));
    bitcount_t l2 = wnaf4_encode(naf2, u2, uECC_CURVE_NUM_N_BITS(curve));
    bitcount_t i = smax(l1, l2);

    uECC_vli_clear(z, nw);
    while (--i >= 0) {
        uECC_VERIFY_DBL(rx, ry, z, curve);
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

uECC_NOINLINE
static int EccPoint_double_mult_wnaf4(uECC_word_t *rx,
                                      uECC_RY_PARAM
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
    EccPoint_double_mult_wnaf4_loop(rx, uECC_RY_ARG(ry) z, u1, u2, G, Q, tabG, tabQ, curve);
    return 1;
}
#endif /* uECC_NEED_NON_GLV_VERIFY */
#endif /* uECC_VERIFY_METHOD == 2 */

#if (uECC_VERIFY_METHOD == 3)
#define uECC_VERIFY_Q_EXTRA ((1 << (uECC_VERIFY_Q_WINDOW - 2)) - 1) /* 1, 3 or 7 */

/* Complete affine-to-Jacobian mixed addition R += T for public verification points, where
   T = (tx, ty) is an affine point in RAM (clobbered). Handles R == O (z == 0), R == T
   (doubling), and R == -T (cancellation to O). */
uECC_NOINLINE
static void verify_add_affine_ram(uECC_word_t *rx,
                                  uECC_word_t *ry,
                                  uECC_word_t *z,
                                  uECC_word_t *tx,
                                  uECC_word_t *ty,
                                  uECC_Curve curve) {
    uECC_word_t tz[uECC_MAX_WORDS];
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);

    if (uECC_vli_isZero(z, num_words)) {
        uECC_vli_set(rx, tx, num_words);
        uECC_vli_set(ry, ty, num_words);
        vli_field_set_one(z, curve);
        return;
    }

#if asm_jacobian_madd_secp256r1 || asm_jacobian_madd_secp256k1 || \
    asm_jacobian_madd_secp384r1 || asm_jacobian_madd_brainpool
    {
        uECC_word_t dbl_mask = 0;
        int handled = 0;
#if asm_jacobian_madd_secp256r1
        if (uECC_IS_SECP256R1(curve)) {
            dbl_mask = x64_jacobian_madd_p256(rx, ry, z, tx, ty);
            handled = 1;
        }
#endif
#if asm_jacobian_madd_secp256k1
        if (!handled && uECC_IS_SECP256K1(curve)) {
            dbl_mask = x64_jacobian_madd_k256(rx, ry, z, tx, ty);
            handled = 1;
        }
#endif
#if asm_jacobian_madd_secp384r1
        if (!handled && uECC_IS_SECP384R1(curve)) {
            dbl_mask = x64_jacobian_madd_p384(rx, ry, z, tx, ty, curve->p);
            handled = 1;
        }
#endif
#if asm_jacobian_madd_brainpool
        if (!handled && uECC_IS_BRAINPOOL(curve)) {
            dbl_mask = x64_jacobian_madd_brainpool(rx, ry, z, tx, ty, curve);
            handled = 1;
        }
#endif
        if (handled) {
            if (dbl_mask) {
                uECC_vli_set(rx, tx, num_words);
                uECC_vli_set(ry, ty, num_words);
                vli_field_set_one(z, curve);
                curve_double_jacobian(rx, ry, z, curve);
            }
            return;
        }
    }
#endif
    apply_z(tx, ty, z, curve);
    uECC_vli_modSub(tz, rx, tx, curve->p, num_words); /* Z = x2 - x1 */
    if (uECC_vli_isZero(tz, num_words)) {
        if (uECC_vli_equal(ry, ty, num_words)) {
            curve_double_jacobian(rx, ry, z, curve);
        } else {
            uECC_vli_clear(z, num_words); /* R + (-R) = O */
        }
    } else {
        XYcZ_add(tx, ty, rx, ry, tx, curve);
        vli_field_mult(z, z, tz, curve);
    }
}

/* Returns word idx of k (0 outside [0, nwords)). */
static uECC_word_t wmof_word(const uECC_word_t *k, wordcount_t idx, wordcount_t nwords) {
    return (idx >= 0 && idx < nwords) ? k[idx] : 0;
}

/* Left-to-right width-w mutual opposite form (wMOF, Okeya et al., CRYPTO 2004), computed on
   the fly: MOF digit j of k is b(j-1) - b(j). Finds the next nonzero wMOF digit at or below
   MOF position *pos. Returns it (odd, |d| <= 2^(w-1) - 1) and stores its position in *pos, or
   returns 0 and sets *pos = -1 if there is none. */
static int8_t wmof_next(const uECC_word_t *k, bitcount_t *pos, uint8_t w, wordcount_t nwords) {
    bitcount_t i = *pos;
    bitcount_t lo;
    wordcount_t wi;
    uint8_t b;
    unsigned v;
    uint8_t got;
    int d;

    if (i < 0) {
        return 0;
    }
    /* Find the highest j <= i with b(j) != b(j-1): highest set bit of k ^ (k << 1). */
    wi = (wordcount_t)(i >> uECC_WORD_BITS_SHIFT);
    b = (uint8_t)(i & uECC_WORD_BITS_MASK);
    for (;;) {
        uECC_word_t cur = wmof_word(k, wi, nwords);
        uECC_word_t x = (uECC_word_t)(cur ^ ((cur << 1) |
                                             (wmof_word(k, (wordcount_t)(wi - 1), nwords) >>
                                              (uECC_WORD_BITS - 1))));
        uECC_word_t m = (uECC_word_t)((uECC_word_t)1 << b);
        x &= (uECC_word_t)((m << 1) - 1);
        if (x) {
#if (uECC_PLATFORM == uECC_x86_64) && (uECC_WORD_SIZE == 8) && uECC_HAVE_GNU_ASM
            b = (uint8_t)(63 - __builtin_clzll(x));
#else
            while (!(x & m)) {
                m >>= 1;
                --b;
            }
#endif
            break;
        }
        if (wi == 0) {
            *pos = -1;
            return 0;
        }
        --wi;
        b = uECC_WORD_BITS - 1;
    }
    i = (bitcount_t)(((bitcount_t)wi << uECC_WORD_BITS_SHIFT) + b);

    /* v = bits [lo - 1, i] of k (w + 1 bits; zero below bit 0). */
    lo = (bitcount_t)(i - w + 1);
    if (lo > 0) {
        bitcount_t s0 = (bitcount_t)(lo - 1);
        wi = (wordcount_t)(s0 >> uECC_WORD_BITS_SHIFT);
        b = (uint8_t)(s0 & uECC_WORD_BITS_MASK);
        v = 0;
        got = 0;
        while (got <= w) {
            v |= (unsigned)(wmof_word(k, wi, nwords) >> b) << got;
            got = (uint8_t)(got + uECC_WORD_BITS - b);
            b = 0;
            ++wi;
        }
    } else {
        v = (unsigned)k[0] << (1 - lo); /* i < w <= 8, so all bits are in k[0] */
    }
    v &= (2u << w) - 1;
    /* Window value = bits[i..lo] - b(i) * 2^w + b(lo - 1); strip trailing zero digits. */
    d = (int)(v >> 1) + (int)(v & 1) - (int)((v >> w) << w);
    while (!(d & 1)) {
        d /= 2;
        ++lo;
    }
    *pos = lo;
    return (int8_t)d;
}

static void verify_cond_neg(uECC_word_t *y, int neg, uECC_Curve curve) {
    if (neg && !uECC_vli_isZero(y, uECC_CURVE_NUM_WORDS(curve))) {
        uECC_vli_sub(y, curve->p, y, uECC_CURVE_NUM_WORDS(curve));
    }
}

/* Co-Z chain for the Q table: tab[i] = (2i + 3) * Q in Jacobian coordinates, where tab[i] has
   Z = z_i = z_(i-1) * dz_i. Outputs z = z_last and dz[i - 1] = dz_i for i >= 1. */
uECC_NOINLINE
static void precomp_wmof_q_chain(uECC_word_t *tab,
                                 uECC_word_t *dz,
                                 uECC_word_t *z,
                                 const uECC_word_t *Q,
                                 uECC_Curve curve) {
    uECC_word_t x2[uECC_MAX_WORDS], y2[uECC_MAX_WORDS];
    uECC_word_t sub[uECC_MAX_WORDS];
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    uint8_t i;

    /* (x2, y2, z) = 2Q and tab[0] = (Q, z) (Co-Z). */
    uECC_vli_set(x2, Q, nw);
    uECC_vli_set(y2, Q + nw, nw);
    vli_field_set_one(z, curve);
    curve_double_jacobian(x2, y2, z, curve);
    uECC_vli_set(tab, Q, nw);
    uECC_vli_set(tab + nw, Q + nw, nw);
    apply_z(tab, tab + nw, z, curve);

    for (i = 0; i < uECC_VERIFY_Q_EXTRA; ++i) {
        uECC_word_t *dst = tab + (unsigned)i * 2u * (unsigned)nw;
        uECC_word_t *d = (i > 0) ? dz + (unsigned)(i - 1) * (unsigned)nw : sub;
        if (i > 0) {
            uECC_vli_set(dst, dst - 2 * nw, nw);
            uECC_vli_set(dst + nw, dst - nw, nw);
        }
        uECC_vli_modSub(d, dst, x2, curve->p, nw); /* Z multiplier of this Co-Z step */
        vli_field_mult(z, z, d, curve);
        XYcZ_add(x2, y2, dst, dst + nw, sub, curve); /* dst += 2Q */
    }
}

/* Precompute affine tab[i] = (2i + 3) * Q (i = 0 .. uECC_VERIFY_Q_EXTRA - 1) with Co-Z
   additions and a single inversion. Returns 0 if degenerate (invalid Q). */
uECC_NOINLINE
static int precomp_wmof_q_table(uECC_word_t *tab, const uECC_word_t *Q, uECC_Curve curve) {
#if (uECC_VERIFY_Q_EXTRA > 1)
    uECC_word_t dz[(uECC_VERIFY_Q_EXTRA - 1) * uECC_MAX_WORDS];
#else
    uECC_word_t *dz = 0;
#endif
    uECC_word_t z[uECC_MAX_WORDS];
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    uint8_t i;

    precomp_wmof_q_chain(tab, dz, z, Q, curve);
    if (uECC_vli_isZero(z, nw)) {
        return 0;
    }
    vli_field_inv_pub(z, curve);
    for (i = uECC_VERIFY_Q_EXTRA; i-- > 0; ) {
        uECC_word_t *dst = tab + (unsigned)i * 2u * (unsigned)nw;
        apply_z(dst, dst + nw, z, curve);
        if (i > 0) {
            vli_field_mult(z, z, dz + (unsigned)(i - 1) * (unsigned)nw, curve);
        }
    }
    return 1;
}

#if uECC_NEED_NON_GLV_VERIFY
uECC_NOINLINE
static void EccPoint_double_mult_wmof_loop(uECC_word_t *rx,
                                           uECC_RY_PARAM
                                           uECC_word_t *z,
                                           const uECC_word_t *u1,
                                           const uECC_word_t *u2,
                                           const uECC_word_t *Q,
                                           const uECC_word_t *tabQ,
                                           uECC_Curve curve) {
    uECC_RY_LOCAL
    uECC_word_t tx[uECC_MAX_WORDS];
    uECC_word_t ty[uECC_MAX_WORDS];
    const uECC_word_t *tabG = curve->verify_G;
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    wordcount_t nnw = (wordcount_t)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));
    bitcount_t gpos = uECC_CURVE_NUM_N_BITS(curve);
    bitcount_t qpos = uECC_CURVE_NUM_N_BITS(curve);
    int8_t gd = wmof_next(u1, &gpos, uECC_VERIFY_G_WINDOW, nnw);
    int8_t qd = wmof_next(u2, &qpos, uECC_VERIFY_Q_WINDOW, nnw);
    bitcount_t i = smax(gpos, qpos);

    uECC_vli_clear(z, nw); /* Start at point at infinity (Z = 0). */
    for (; i >= 0; --i) {
#if asm_double_jacobian_n_brainpool
        if (uECC_IS_BRAINPOOL(curve)) {
            bitcount_t next = smax(gpos, qpos);
            bitcount_t target = (next >= 0) ? next : (bitcount_t)0;
            if (!uECC_vli_isZero(z, nw)) {
                x64_double_jacobian_n_brainpool(rx, ry, z, (int)(i - target + 1), curve);
            }
            i = target;
        } else
#endif
        {
            uECC_VERIFY_DBL(rx, ry, z, curve);
        }
        if (i == gpos) {
            const uECC_word_t *pt =
                tabG + (unsigned)((gd < 0 ? -gd : gd) >> 1) * 2u * (unsigned)nw;
            wordcount_t j;
            for (j = 0; j < nw; ++j) {
                tx[j] = uECC_COMB_READ_WORD(pt + j);
                ty[j] = uECC_COMB_READ_WORD(pt + nw + j);
            }
            verify_cond_neg(ty, gd < 0, curve);
            verify_add_affine_ram(rx, ry, z, tx, ty, curve);
            --gpos;
            gd = wmof_next(u1, &gpos, uECC_VERIFY_G_WINDOW, nnw);
        }
        if (i == qpos) {
            uint8_t idx = (uint8_t)((qd < 0 ? -qd : qd) >> 1);
            const uECC_word_t *pt =
                (idx == 0) ? Q : (tabQ + (unsigned)(idx - 1) * 2u * (unsigned)nw);
            uECC_vli_set(tx, pt, nw);
            uECC_vli_set(ty, pt + nw, nw);
            verify_cond_neg(ty, qd < 0, curve);
            verify_add_affine_ram(rx, ry, z, tx, ty, curve);
            --qpos;
            qd = wmof_next(u2, &qpos, uECC_VERIFY_Q_WINDOW, nnw);
        }
    }
}

/* Computes (rx, *, z) = u1*G + u2*Q in Jacobian coordinates (z = 0 for infinity).
   Returns 0 if Q is degenerate. */
uECC_NOINLINE
static int EccPoint_double_mult_wmof(uECC_word_t *rx,
                                     uECC_RY_PARAM
                                     uECC_word_t *z,
                                     const uECC_word_t *u1,
                                     const uECC_word_t *u2,
                                     const uECC_word_t *Q,
                                     uECC_Curve curve) {
    uECC_word_t tabQ[uECC_VERIFY_Q_EXTRA * 2 * uECC_MAX_WORDS];

    if (!precomp_wmof_q_table(tabQ, Q, curve)) {
        return 0;
    }
    EccPoint_double_mult_wmof_loop(rx, uECC_RY_ARG(ry) z, u1, u2, Q, tabQ, curve);
    return 1;
}
#endif /* uECC_NEED_NON_GLV_VERIFY */
#endif /* uECC_VERIFY_METHOD == 3 */


#if uECC_USE_SECP256K1_GLV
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

#if (uECC_VERIFY_METHOD == 3)
/* GLV + 4 interleaved on-the-fly wMOF streams: k[0]*G + k[1]*phi(G) (ROM table for G, window
   uECC_VERIFY_G_WINDOW) and k[2]*Q + k[3]*phi(Q) (RAM table for Q, window
   uECC_VERIFY_Q_WINDOW), with phi(x, y) = (beta * x, y) applied on the fly (1 M per add). */
uECC_NOINLINE
static void EccPoint_double_mult_glv_wmof_loop(uECC_word_t *rx,
                                               uECC_RY_PARAM
                                               uECC_word_t *z,
                                               const uECC_word_t *k,
                                               const int *neg,
                                               const uECC_word_t *Q,
                                               const uECC_word_t *tabQ,
                                               uECC_Curve curve) {
    uECC_RY_LOCAL
    uECC_word_t tx[uECC_MAX_WORDS];
    uECC_word_t ty[uECC_MAX_WORDS];
    uECC_word_t beta[num_words_secp256k1];
    const uECC_word_t *tabG = curve->verify_G;
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    bitcount_t pos[4];
    int8_t dig[4];
    bitcount_t i = -1;
    uint8_t st;

    for (st = 0; st < 4; ++st) {
        pos[st] = 128;
        dig[st] = wmof_next(k + (unsigned)st * (unsigned)nw, &pos[st],
                            (st < 2) ? uECC_VERIFY_G_WINDOW : uECC_VERIFY_Q_WINDOW, nw);
        i = smax(i, pos[st]);
    }
    glv_load_const(beta, glv_k1_beta, num_words_secp256k1);
    uECC_vli_clear(z, nw);

    for (; i >= 0; --i) {
        uECC_VERIFY_DBL(rx, ry, z, curve);
        for (st = 0; st < 4; ++st) {
            int8_t d = dig[st];
            uint8_t idx;
            if (i != pos[st]) {
                continue;
            }
            idx = (uint8_t)((d < 0 ? -d : d) >> 1);
            if (st < 2) {
                const uECC_word_t *pt = tabG + (unsigned)idx * 2u * (unsigned)nw;
                wordcount_t j;
                for (j = 0; j < nw; ++j) {
                    tx[j] = uECC_COMB_READ_WORD(pt + j);
                    ty[j] = uECC_COMB_READ_WORD(pt + nw + j);
                }
            } else {
                const uECC_word_t *pt =
                    (idx == 0) ? Q : (tabQ + (unsigned)(idx - 1) * 2u * (unsigned)nw);
                uECC_vli_set(tx, pt, nw);
                uECC_vli_set(ty, pt + nw, nw);
            }
            if (st & 1) {
                vli_field_mult(tx, tx, beta, curve); /* phi */
            }
            verify_cond_neg(ty, (d < 0) ^ neg[st], curve);
            verify_add_affine_ram(rx, ry, z, tx, ty, curve);
            --pos[st];
            dig[st] = wmof_next(k + (unsigned)st * (unsigned)nw, &pos[st],
                                (st < 2) ? uECC_VERIFY_G_WINDOW : uECC_VERIFY_Q_WINDOW, nw);
        }
    }
}

uECC_NOINLINE
static int EccPoint_double_mult_glv(uECC_word_t *rx,
                                    uECC_RY_PARAM
                                    uECC_word_t *z,
                                    const uECC_word_t *u1,
                                    const uECC_word_t *u2,
                                    const uECC_word_t *Q,
                                    uECC_Curve curve) {
    uECC_word_t k[4 * num_words_secp256k1];
    uECC_word_t tabQ[uECC_VERIFY_Q_EXTRA * 2 * uECC_MAX_WORDS];
    int neg[4];

    glv_split_secp256k1(k, &neg[0], k + num_words_secp256k1, &neg[1], u1);
    glv_split_secp256k1(k + 2 * num_words_secp256k1, &neg[2], k + 3 * num_words_secp256k1, &neg[3], u2);
    if (!precomp_wmof_q_table(tabQ, Q, curve)) {
        return 0;
    }
    EccPoint_double_mult_glv_wmof_loop(rx, uECC_RY_ARG(ry) z, k, neg, Q, tabQ, curve);
    return 1;
}
#elif (uECC_VERIFY_METHOD == 2)
uECC_NOINLINE
static void EccPoint_double_mult_glv_wnaf4_loop(uECC_word_t *rx,
                                                uECC_RY_PARAM
                                                uECC_word_t *z,
                                                const uECC_word_t *k1a, int n1a,
                                                const uECC_word_t *k1b, int n1b,
                                                const uECC_word_t *k2a, int n2a,
                                                const uECC_word_t *k2b, int n2b,
                                                const uECC_word_t *Q,
                                                const uECC_word_t *tabG,
                                                const uECC_word_t *tabQ,
                                                uECC_Curve curve) {
    uECC_RY_LOCAL
    uECC_word_t phi_x[uECC_MAX_WORDS], beta[num_words_secp256k1];
    uint8_t nG1[65], nG2[65], nQ1[65], nQ2[65];
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    bitcount_t l1a = wnaf4_encode(nG1, k1a, 128);
    bitcount_t l1b = wnaf4_encode(nG2, k1b, 128);
    bitcount_t l2a = wnaf4_encode(nQ1, k2a, 128);
    bitcount_t l2b = wnaf4_encode(nQ2, k2b, 128);
    bitcount_t i = smax(smax(l1a, l1b), smax(l2a, l2b));

    glv_load_const(beta, glv_k1_beta, num_words_secp256k1);
    uECC_vli_clear(z, nw);

    while (--i >= 0) {
        uECC_VERIFY_DBL(rx, ry, z, curve);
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

uECC_NOINLINE
static int EccPoint_double_mult_glv(uECC_word_t *rx,
                                    uECC_RY_PARAM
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

    EccPoint_double_mult_glv_wnaf4_loop(rx, uECC_RY_ARG(ry) z, k1a, n1a, k1b, n1b, k2a, n2a, k2b, n2b,
                                        Q, tabG, tabQ, curve);
    return 1;
}
#else /* GLV + 2x JSF (when uECC_VERIFY_METHOD == 0 or 1) */
uECC_NOINLINE
static void EccPoint_double_mult_glv_jsf_loop(uECC_word_t *rx,
                                              uECC_RY_PARAM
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
    uECC_RY_LOCAL
    uint8_t jsfG[65], jsfQ[65];
    const uECC_word_t *ptsG[5], *ptsQ[5];
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    bitcount_t lG = jsf_encode(jsfG, k1a, k1b, 128, (wordcount_t)(nw / 2));
    bitcount_t lQ = jsf_encode(jsfQ, k2a, k2b, 128, (wordcount_t)(nw / 2));
    bitcount_t i = smax(lG, lQ);

    ptsG[0] = 0; ptsG[1] = Ga; ptsG[2] = Gb; ptsG[3] = Gsum; ptsG[4] = Gdiff;
    ptsQ[0] = 0; ptsQ[1] = Qa; ptsQ[2] = Qb; ptsQ[3] = Qsum; ptsQ[4] = Qdiff;

    uECC_vli_clear(z, nw);
    while (--i >= 0) {
        uECC_VERIFY_DBL(rx, ry, z, curve);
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

uECC_NOINLINE
static int EccPoint_double_mult_glv(uECC_word_t *rx,
                                    uECC_RY_PARAM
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
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);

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
    vli_modInv_pub(zAll, zAll, curve->p, nw);
    vli_field_mult(z, zAll, zQ, curve);
    apply_z(Gsum, Gsum + nw, z, curve);
    apply_z(Gdiff, Gdiff + nw, z, curve);
    vli_field_mult(z, zAll, zG, curve);
    apply_z(Qsum, Qsum + nw, z, curve);
    apply_z(Qdiff, Qdiff + nw, z, curve);

    EccPoint_double_mult_glv_jsf_loop(rx, uECC_RY_ARG(ry) z, k1a, k1b, k2a, k2b,
                                      Ga, Gb, Gsum, Gdiff, Qa, Qb, Qsum, Qdiff, curve);
    return 1;
}
#endif /* uECC_VERIFY_METHOD == 3 vs 2 vs 0/1 */
#endif /* uECC_USE_SECP256K1_GLV */

/* Computes u1 = e / s mod n and u2 = r / s mod n, using z as scratch. */
#if !uECC_MODN_GENERIC
uECC_VERIFY_FN_ATTR void ecdsa_verify_u1_u2(uECC_word_t *u1,
                                    uECC_word_t *u2,
                                    uECC_word_t *z,
                                    const uECC_word_t *r,
                                    const uECC_word_t *s,
                                    const uint8_t *message_hash,
                                    unsigned hash_size,
                                    wordcount_t num_n_words,
                                    uECC_Curve curve) {
    MODN_DECL_INV
    MODN_SETUP(curve, num_n_words);
    vli_montReduceN(z, s, curve, num_n_words);      /* z = s / R */
    vli_modInv_pub(z, z, curve->n, num_n_words);    /* z = R / s */
    bits2int(u1, message_hash, hash_size, curve);
    vli_montMultN(u1, u1, z, curve, num_n_words);   /* u1 = e / s */
    vli_montMultN(u2, r, z, curve, num_n_words);    /* u2 = r / s */
}
#else
uECC_VERIFY_FN_ATTR void ecdsa_verify_u1_u2(uECC_word_t *u1,
                                    uECC_word_t *u2,
                                    uECC_word_t *z,
                                    const uECC_word_t *r,
                                    const uECC_word_t *s,
                                    const uint8_t *message_hash,
                                    unsigned hash_size,
                                    wordcount_t num_n_words,
                                    uECC_Curve curve) {
    vli_modInv_pub(z, s, curve->n, num_n_words);    /* z = 1/s */
    bits2int(u1, message_hash, hash_size, curve);
    uECC_vli_modMult(u1, u1, z, curve->n, num_n_words); /* u1 = e/s */
    uECC_vli_modMult(u2, r, z, curve->n, num_n_words);  /* u2 = r/s */
}
#endif

#if uECC_NEED_NON_GLV_VERIFY
#if (uECC_VERIFY_METHOD == 3)
uECC_VERIFY_FN_ATTR int EccPoint_verify_non_glv(uECC_word_t *rx,
                                        uECC_RY_PARAM
                                        uECC_word_t *z,
                                        uECC_word_t *u1,
                                        uECC_word_t *u2,
                                        uECC_word_t *Q,
                                        uECC_Curve curve) {
    vli_field_point_to_mont(Q, curve);
    return EccPoint_double_mult_wmof(rx, uECC_RY_ARG(ry) z, u1, u2, Q, curve);
}
#elif (uECC_VERIFY_METHOD == 2)
uECC_VERIFY_FN_ATTR int EccPoint_verify_non_glv(uECC_word_t *rx,
                                        uECC_RY_PARAM
                                        uECC_word_t *z,
                                        uECC_word_t *u1,
                                        uECC_word_t *u2,
                                        uECC_word_t *Q,
                                        uECC_Curve curve) {
    uECC_DECL_FIELD_G(G_pt, curve);
    vli_field_point_to_mont(Q, curve);
    return EccPoint_double_mult_wnaf4(rx, uECC_RY_ARG(ry) z, u1, u2, G_pt, Q, curve);
}
#elif (uECC_VERIFY_METHOD == 1)
uECC_VERIFY_FN_ATTR int EccPoint_verify_non_glv(uECC_word_t *rx,
                                        uECC_RY_PARAM
                                        uECC_word_t *z,
                                        uECC_word_t *u1,
                                        uECC_word_t *u2,
                                        uECC_word_t *Q,
                                        uECC_Curve curve) {
    uECC_word_t sum[uECC_MAX_WORDS * 2];
    uECC_word_t diff[uECC_MAX_WORDS * 2];
    uECC_DECL_FIELD_G(G_pt, curve);
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);
    wordcount_t num_n_words = (wordcount_t)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));

    vli_field_point_to_mont(Q, curve);
    if (uECC_vli_equal(Q, G_pt, num_words)) {
        /* Q == +G or Q == -G: collapse u1*G + u2*Q into u1'*G so x_Q - x_G != 0. */
        if (uECC_vli_equal(Q + num_words, G_pt + num_words, num_words)) {
            uECC_vli_modAdd(u1, u1, u2, curve->n, num_n_words);
        } else {
            uECC_vli_sub(z, curve->p, G_pt + num_words, num_words);
            if (!uECC_vli_equal(Q + num_words, z, num_words)) {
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
        uECC_vli_set(sum, Q, num_words);
        uECC_vli_set(sum + num_words, Q + num_words, num_words);
        uECC_vli_set(diff, G_pt, num_words);
        uECC_vli_set(diff + num_words, G_pt + num_words, num_words);
        uECC_vli_modSub(z, sum, diff, curve->p, num_words); /* z = x_Q - x_G */
        XYcZ_addC(diff, diff + num_words, sum, sum + num_words, z, curve);
        vli_field_inv_pub(z, curve);               /* z = 1 / (x_Q - x_G) */
        apply_z(sum, sum + num_words, z, curve);   /* sum = G + Q */
        apply_z(diff, diff + num_words, z, curve); /* diff = G - Q */
    }
    EccPoint_double_mult_jsf(rx, uECC_RY_ARG(ry) z, u1, u2, G_pt, Q, sum, diff, curve);
    return 1;
}
#else /* uECC_VERIFY_METHOD == 0 */
uECC_VERIFY_FN_ATTR int EccPoint_verify_non_glv(uECC_word_t *rx,
                                        uECC_RY_PARAM
                                        uECC_word_t *z,
                                        uECC_word_t *u1,
                                        uECC_word_t *u2,
                                        uECC_word_t *Q,
                                        uECC_Curve curve) {
    uECC_word_t sum[uECC_MAX_WORDS * 2];
    uECC_RY_LOCAL
    uECC_word_t tx[uECC_MAX_WORDS];
    uECC_word_t ty[uECC_MAX_WORDS];
    uECC_word_t tz[uECC_MAX_WORDS];
    const uECC_word_t *points[4];
    const uECC_word_t *point;
    uECC_DECL_FIELD_G(G_pt, curve);
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);
    wordcount_t num_n_words = (wordcount_t)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));
    bitcount_t num_bits, i;

    vli_field_point_to_mont(Q, curve);
    if (uECC_vli_equal(Q, G_pt, num_words)) {
        /* Q == +G or Q == -G: collapse u1*G + u2*Q into u1'*G so x_Q - x_G != 0. */
        if (uECC_vli_equal(Q + num_words, G_pt + num_words, num_words)) {
            uECC_vli_modAdd(u1, u1, u2, curve->n, num_n_words);
        } else {
            uECC_vli_sub(z, curve->p, G_pt + num_words, num_words);
            if (!uECC_vli_equal(Q + num_words, z, num_words)) {
                return 0;
            }
            uECC_vli_modSub(u1, u1, u2, curve->n, num_n_words);
        }
        uECC_vli_clear(u2, num_n_words);
        if (uECC_vli_isZero(u1, num_n_words)) {
            return 0;
        }
    } else {
        /* Calculate sum = G + Q. */
        uECC_vli_set(sum, Q, num_words);
        uECC_vli_set(sum + num_words, Q + num_words, num_words);
        uECC_vli_set(tx, G_pt, num_words);
        uECC_vli_set(ty, G_pt + num_words, num_words);
        uECC_vli_modSub(z, sum, tx, curve->p, num_words); /* z = x2 - x1 */
        /* Note: safe to use tx for 'sub' param, since tx is not used after XYcZ_add. */
        XYcZ_add(tx, ty, sum, sum + num_words, tx, curve);
        vli_field_inv_pub(z, curve); /* z = 1/z */
        apply_z(sum, sum + num_words, z, curve);
    }

    /* Use Shamir's trick to calculate u1*G + u2*Q */
    points[0] = 0;
    points[1] = G_pt;
    points[2] = Q;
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
        if (!uECC_vli_isZero(z, num_words)) {
            curve_double_jacobian(rx, ry, z, curve);
        }

        index = (uECC_word_t)((!!uECC_vli_testBit(u1, i)) | ((!!uECC_vli_testBit(u2, i)) << 1));
        point = points[index];
        if (point) {
            if (uECC_vli_isZero(z, num_words)) {
                uECC_vli_set(rx, point, num_words);
                uECC_vli_set(ry, point + num_words, num_words);
                vli_field_set_one(z, curve);
            } else {
                uECC_vli_set(tx, point, num_words);
                uECC_vli_set(ty, point + num_words, num_words);
                apply_z(tx, ty, z, curve);
                uECC_vli_modSub(tz, rx, tx, curve->p, num_words); /* Z = x2 - x1 */
                if (uECC_vli_isZero(tz, num_words)) {
                    if (uECC_vli_equal(ry, ty, num_words)) {
                        curve_double_jacobian(rx, ry, z, curve);
                    } else {
                        uECC_vli_clear(z, num_words); /* R + (-R) = O */
                    }
                } else {
                    XYcZ_add(tx, ty, rx, ry, tx, curve);
                    vli_field_mult(z, z, tz, curve);
                }
            }
        }
    }
    return 1;
}
#endif
#endif /* uECC_NEED_NON_GLV_VERIFY */

/* Computes Jacobian (rx, *, z) = u1*G + u2*Q using GLV when enabled for secp256k1. */
#if uECC_USE_SECP256K1_GLV && uECC_ONLY_SECP256K1
#define EccPoint_verify_mult(rx, ry, z, u1, u2, Q, curve) \
    EccPoint_double_mult_glv((rx), uECC_RY_ARG(ry) (z), (u1), (u2), (Q), (curve))
#elif uECC_USE_SECP256K1_GLV
static int EccPoint_verify_mult(uECC_word_t *rx,
                                uECC_RY_PARAM
                                uECC_word_t *z,
                                uECC_word_t *u1,
                                uECC_word_t *u2,
                                uECC_word_t *Q,
                                uECC_Curve curve) {
    if (uECC_IS_SECP256K1(curve)) {
        return EccPoint_double_mult_glv(rx, uECC_RY_ARG(ry) z, u1, u2, Q, curve);
    }
    return EccPoint_verify_non_glv(rx, uECC_RY_ARG(ry) z, u1, u2, Q, curve);
}
#define EccPoint_verify_mult(rx, ry, z, u1, u2, Q, curve) \
    (EccPoint_verify_mult)((rx), uECC_RY_ARG(ry) (z), (u1), (u2), (Q), (curve))
#else
#define EccPoint_verify_mult(rx, ry, z, u1, u2, Q, curve) \
    EccPoint_verify_non_glv((rx), uECC_RY_ARG(ry) (z), (u1), (u2), (Q), (curve))
#endif

#if uECC_VERIFY_NO_FINAL_INV
/* Checks whether Jacobian point (X, Z) has affine x with x mod n == r without computing 1/Z:
   accepts iff Z != 0, r < p, and X == r * Z^2 or (if r + n < p) X == (r + n) * Z^2 (mod p).
   X is clobbered (converted from Montgomery form when uECC_USE_MONT is active). */
uECC_NOINLINE
static int verify_check_jacobian(uECC_word_t *X,
                                 const uECC_word_t *Z,
                                 const uECC_word_t *r,
                                 uECC_Curve curve) {
    uECC_word_t z2[uECC_MAX_WORDS];
    uECC_word_t t[uECC_MAX_WORDS];
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);

    if (uECC_vli_isZero(Z, nw)) {
        return 0;
    }
    /* r >= p can never match x (only possible when n > p, i.e. secp160r1). */
    if (uECC_vli_cmp_unsafe(curve->p, r, nw) != 1) {
        return 0;
    }
    vli_field_square(z2, Z, curve);
    vli_field_mult(t, z2, r, curve); /* Montgomery curves: (Z^2 * R) * r / R = r * Z^2 */
    vli_field_from_mont(X, curve);
    if (uECC_vli_equal(t, X, nw)) {
        return 1;
    }
    /* x in [n, p) reduces to x - n == r: check X == (r + n) * Z^2 when r + n < p. */
    if (uECC_CURVE_NUM_N_BITS(curve) <= (bitcount_t)(uECC_CURVE_NUM_BYTES(curve) * 8) &&
            !uECC_vli_add(t, r, curve->n, nw) && uECC_vli_cmp_unsafe(curve->p, t, nw) == 1) {
        vli_field_mult(t, z2, t, curve);
        return (int)uECC_vli_equal(t, X, nw);
    }
    return 0;
}

#define verify_finish(rx, z, r, scratch_y, curve) \
    verify_check_jacobian((rx), (z), (r), (curve))
#else
uECC_INLINE int verify_finish(uECC_word_t *rx,
                              uECC_word_t *z,
                              const uECC_word_t *r,
                              uECC_word_t *scratch_y,
                              uECC_Curve curve) {
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);
    wordcount_t num_n_words = (wordcount_t)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));

    if (uECC_vli_isZero(z, num_words)) {
        return 0;
    }
    vli_field_inv_pub(z, curve); /* Z = 1/Z */
    apply_z(rx, scratch_y, z, curve);
    vli_field_from_mont(rx, curve);

    /* v = x1 (mod n) */
    if (uECC_vli_cmp_unsafe(curve->n, rx, num_n_words) != 1) {
        uECC_vli_sub(rx, rx, curve->n, num_n_words);
    }
    /* Accept only if v == r. */
    return (int)(uECC_vli_equal(rx, r, num_words));
}
#endif /* uECC_VERIFY_NO_FINAL_INV */

int uECC_verify(const uint8_t *public_key,
                const uint8_t *message_hash,
                unsigned hash_size,
                const uint8_t *signature,
                uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    uECC_word_t u1[uECC_MAX_WORDS], u2[uECC_MAX_WORDS];
    uECC_word_t z[uECC_MAX_WORDS];
    uECC_word_t rx[uECC_MAX_WORDS];
#if uECC_SUPPORT_RECOVER_PUBKEY
    uECC_word_t ry[uECC_MAX_WORDS];
#endif
    uECC_word_t r[uECC_MAX_WORDS], s[uECC_MAX_WORDS];
    uECC_word_t _public[uECC_MAX_WORDS * 2];
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);
    wordcount_t num_n_words = (wordcount_t)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));

    rx[num_n_words - 1] = 0;
    r[num_n_words - 1] = 0;
    s[num_n_words - 1] = 0;

    uECC_vli_bytesToNative(r, signature, uECC_CURVE_NUM_BYTES(curve));
    uECC_vli_bytesToNative(s, signature + uECC_CURVE_NUM_BYTES(curve), uECC_CURVE_NUM_BYTES(curve));

    /* r, s must not be 0. */
    if (uECC_vli_isZero(r, num_words) || uECC_vli_isZero(s, num_words)) {
        return 0;
    }

    /* r, s must be < n. */
    if (uECC_vli_cmp_unsafe(curve->n, r, num_n_words) != 1 ||
            uECC_vli_cmp_unsafe(curve->n, s, num_n_words) != 1) {
        return 0;
    }

    uECC_LOAD_POINT(_public, public_key, curve);
    if (!VALID_POINT_LOADED(_public, curve)) {
        return 0;
    }

    ecdsa_verify_u1_u2(u1, u2, z, r, s, message_hash, hash_size, num_n_words, curve);

    if (!EccPoint_verify_mult(rx, ry, z, u1, u2, _public, curve)) {
        return 0;
    }

    return verify_finish(rx, z, r, u1, curve);
}

#if uECC_SUPPORT_RECOVER_PUBKEY
int uECC_recover_public_key(const uint8_t *message_hash,
                            unsigned hash_size,
                            const uint8_t *signature,
                            uint8_t recovery_id,
                            uint8_t *public_key,
                            uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    uECC_word_t u1[uECC_MAX_WORDS], u2[uECC_MAX_WORDS];
    uECC_word_t z[uECC_MAX_WORDS];
    uECC_word_t rx[uECC_MAX_WORDS], ry[uECC_MAX_WORDS];
    uECC_word_t r[uECC_MAX_WORDS], s[uECC_MAX_WORDS];
    uECC_word_t R[uECC_MAX_WORDS * 2];
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);
    wordcount_t num_n_words = (wordcount_t)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));

    if (recovery_id > 3) {
        return 0;
    }

    r[num_n_words - 1] = 0;
    s[num_n_words - 1] = 0;
    uECC_vli_bytesToNative(r, signature, uECC_CURVE_NUM_BYTES(curve));
    uECC_vli_bytesToNative(s, signature + uECC_CURVE_NUM_BYTES(curve), uECC_CURVE_NUM_BYTES(curve));

    /* r, s must be in [1, n - 1]. */
    if (uECC_vli_isZero(r, num_words) || uECC_vli_isZero(s, num_words) ||
            uECC_vli_cmp_unsafe(curve->n, r, num_n_words) != 1 ||
            uECC_vli_cmp_unsafe(curve->n, s, num_n_words) != 1) {
        return 0;
    }

    /* Reconstruct x_R = r + (recovery_id >= 2 ? n : 0) and check x_R < p. */
    if (recovery_id & 2) {
        if (uECC_CURVE_NUM_N_BITS(curve) > (bitcount_t)uECC_CURVE_NUM_BYTES(curve) * 8 ||
                uECC_vli_add(R, r, curve->n, num_words)) {
            return 0;
        }
    } else {
        uECC_vli_set(R, r, num_words);
    }
    if (uECC_vli_cmp_unsafe(curve->p, R, num_words) != 1) {
        return 0;
    }

    /* Compute y_R = sqrt(x_R^3 + a*x_R + b) mod p and verify quadratic residuosity. */
    CURVE_X_SIDE(rx, R, curve);
    uECC_vli_set(R + num_words, rx, num_words);
    curve_mod_sqrt(R + num_words, curve);
    vli_field_square(z, R + num_words, curve);
    vli_field_to_mont(z, curve);
    if (!uECC_vli_equal(z, rx, num_words) || uECC_vli_isZero(R + num_words, num_words)) {
        return 0;
    }
    if ((R[num_words] & 1) != (recovery_id & 1)) {
        uECC_vli_sub(R + num_words, curve->p, R + num_words, num_words);
    }

    /* Compute Q = (-e * r^-1 mod n) * G + (s * r^-1 mod n) * R. */
    ecdsa_verify_u1_u2(u1, u2, z, s, r, message_hash, hash_size, num_n_words, curve);
    if (!uECC_vli_isZero(u1, num_n_words)) {
        uECC_vli_sub(u1, curve->n, u1, num_n_words);
    }

    if (!EccPoint_verify_mult(rx, ry, z, u1, u2, R, curve) ||
            uECC_vli_isZero(z, num_words)) {
        return 0;
    }

    vli_field_inv_pub(z, curve);
    apply_z(rx, ry, z, curve);
    vli_field_from_mont(rx, curve);
    vli_field_from_mont(ry, curve);
    uECC_vli_nativeToBytes(public_key, uECC_CURVE_NUM_BYTES(curve), rx);
    uECC_vli_nativeToBytes(public_key + uECC_CURVE_NUM_BYTES(curve), uECC_CURVE_NUM_BYTES(curve), ry);
    return 1;
}
#endif /* uECC_SUPPORT_RECOVER_PUBKEY */

#endif /* uECC_SUPPORTS_ECDSA */

#if uECC_ENABLE_VLI_API

unsigned uECC_curve_num_words(uECC_Curve curve) {
    (void)curve;
    return (unsigned)uECC_CURVE_NUM_WORDS(curve);
}

unsigned uECC_curve_num_bytes(uECC_Curve curve) {
    (void)curve;
    return (unsigned)uECC_CURVE_NUM_BYTES(curve);
}

unsigned uECC_curve_num_bits(uECC_Curve curve) {
    (void)curve;
    return (unsigned)uECC_CURVE_NUM_BYTES(curve) * 8;
}

unsigned uECC_curve_num_n_words(uECC_Curve curve) {
    (void)curve;
    return (unsigned)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));
}

unsigned uECC_curve_num_n_bytes(uECC_Curve curve) {
    (void)curve;
    return (unsigned)BITS_TO_BYTES(uECC_CURVE_NUM_N_BITS(curve));
}

unsigned uECC_curve_num_n_bits(uECC_Curve curve) {
    (void)curve;
    return (unsigned)uECC_CURVE_NUM_N_BITS(curve);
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
    curve_mod_sqrt(a, curve);
}
#endif

void uECC_vli_modMult_fast(uECC_word_t *result,
                           const uECC_word_t *left,
                           const uECC_word_t *right,
                           uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    vli_field_mult(result, left, right, curve);
    vli_field_to_mont(result, curve);
}

void uECC_vli_modSquare_fast(uECC_word_t *result,
                             const uECC_word_t *left,
                             uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    vli_field_square(result, left, curve);
    vli_field_to_mont(result, curve);
}

void uECC_vli_mmod_fast(uECC_word_t *result, uECC_word_t *product, uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    (void)curve;
    vli_field_mmod(result, product, curve);
    vli_field_to_mont(result, curve);
}

void uECC_point_add(uECC_word_t *result,
                    const uECC_word_t *P,
                    const uECC_word_t *Q,
                    uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);
    uECC_word_t Px[uECC_MAX_WORDS];
    uECC_word_t Py[uECC_MAX_WORDS];
    uECC_word_t Qx[uECC_MAX_WORDS];
    uECC_word_t Qy[uECC_MAX_WORDS];
    uECC_word_t z[uECC_MAX_WORDS];

    if (EccPoint_isZero(P, curve)) {
        uECC_vli_set(result, Q, (wordcount_t)(2 * num_words));
        return;
    }
    if (EccPoint_isZero(Q, curve)) {
        uECC_vli_set(result, P, (wordcount_t)(2 * num_words));
        return;
    }

    vli_field_point_to_internal(Px, Py, P, curve);
    vli_field_point_to_internal(Qx, Qy, Q, curve);

    if (uECC_vli_equal(Px, Qx, num_words)) {
        if (!uECC_vli_equal(Py, Qy, num_words) || uECC_vli_isZero(Py, num_words)) {
            uECC_vli_clear(result, (wordcount_t)(2 * num_words));
            return;
        }
        vli_field_set_one(z, curve);
        curve_double_jacobian(Px, Py, z, curve);
        if (uECC_vli_isZero(z, num_words)) {
            uECC_vli_clear(result, (wordcount_t)(2 * num_words));
            return;
        }
        vli_field_inv(z, curve);
        apply_z(Px, Py, z, curve);
        vli_field_point_from_internal(result, Px, Py, curve);
        return;
    }

    uECC_vli_modSub(z, Qx, Px, curve->p, num_words);
    vli_field_inv(z, curve);
    /* Safe to pass Px as 'sub' because X1 is not read after sub is written. */
    XYcZ_add(Px, Py, Qx, Qy, Px, curve);
    apply_z(Qx, Qy, z, curve);
    vli_field_point_from_internal(result, Qx, Qy, curve);
}

#if uECC_MULT_WINDOW
void uECC_point_mult(uECC_word_t *result,
                     const uECC_word_t *point,
                     const uECC_word_t *scalar,
                     uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    uECC_word_t tmp[uECC_MAX_WORDS];
    uECC_word_t *initial_Z = 0;
#if uECC_CONSTANT_TIME
    if (g_rng_function &&
        uECC_generate_random_int(tmp, curve->p, uECC_CURVE_NUM_WORDS(curve))) {
        initial_Z = tmp;
    }
#else
    if (!uECC_generate_random_int(tmp, curve->p, uECC_CURVE_NUM_WORDS(curve))) {
        uECC_vli_clear(result, (wordcount_t)(2 * uECC_CURVE_NUM_WORDS(curve)));
        return;
    }
    initial_Z = tmp;
#endif
#if uECC_USE_MONT
    if (uECC_IS_MONT_CURVE(curve)) {
        mont_to_domain(result, point, curve);
        mont_to_domain(result + uECC_CURVE_NUM_WORDS(curve), point + uECC_CURVE_NUM_WORDS(curve), curve);
        EccPoint_mult_windowed(result, result, scalar, initial_Z, curve);
        return;
    }
#endif
    EccPoint_mult_windowed(result, point, scalar, initial_Z, curve);
}
#else
void uECC_point_mult(uECC_word_t *result,
                     const uECC_word_t *point,
                     const uECC_word_t *scalar,
                     uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    uECC_word_t tmp1[uECC_MAX_WORDS];
    uECC_word_t tmp2[uECC_MAX_WORDS];
    uECC_word_t *k, *other;
    uECC_word_t *initial_Z = 0;
#if uECC_PTR_SWAP
    uECC_word_t carry = regularize_k(scalar, tmp1, tmp2, curve);
    select_ptr(carry, tmp1, tmp2, &k, &other);
#else
    (void)regularize_k(scalar, tmp1, tmp2, curve);
    k = tmp1;
    other = tmp2;
#endif
#if uECC_CONSTANT_TIME
    if (g_rng_function &&
        uECC_generate_random_int(other, curve->p, uECC_CURVE_NUM_WORDS(curve))) {
        initial_Z = other;
    }
#else
    if (!uECC_generate_random_int(other, curve->p, uECC_CURVE_NUM_WORDS(curve))) {
        uECC_vli_clear(result, (wordcount_t)(2 * uECC_CURVE_NUM_WORDS(curve)));
        return;
    }
    initial_Z = other;
#endif
    EccPoint_mult(result, point, k, initial_Z, uECC_CURVE_NUM_N_BITS(curve) + 1, curve);
}
#endif

#endif /* uECC_ENABLE_VLI_API */

#endif /* uECC_HAS_WEIERSTRASS */

#if uECC_HAS_ECDSA && (uECC_SUPPORTS_SHA256 || uECC_SUPPORTS_SHA512)
#if uECC_SUPPORTS_SHA512
#define uECC_MAX_SHA_DIGEST_SIZE uECC_SHA512_RESULT_SIZE
#else
#define uECC_MAX_SHA_DIGEST_SIZE uECC_SHA256_RESULT_SIZE
#endif

#if (uECC_PLATFORM == uECC_pic18)
/* XC8's compiled stack limits a single function's locals to one 256-byte bank.
   Share one static union across SHA-256 and SHA-512 signing helpers (PIC18 builds
   are already documented as non-reentrant), saving 245 B RAM when both are enabled. */
static union {
#if uECC_SUPPORTS_SHA256
    uECC_SHA256_HashContext s256;
#endif
#if uECC_SUPPORTS_SHA512
    uECC_SHA512_HashContext s512;
#endif
} uECC_pic18_sha_ctx;
#endif /* uECC_PLATFORM == uECC_pic18 */

uECC_CT_NOINLINE static void uECC_wipe_bytes(void *buf, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)buf;
    while (len--) {
        *p++ = 0;
    }
}

/* Shared raw-message signing core using an already-initialized uECC_HashContext.
   Calls only through hc's callbacks so --gc-sections never cross-couples SHA-256 and SHA-512. */
#if uECC_SUPPORTS_SHA256 && uECC_SUPPORTS_SHA512 && (uECC_PLATFORM != uECC_avr)
uECC_NOINLINE
#endif
static int uECC_sign_with_hc(const uint8_t *private_key,
                             const uint8_t *message,
                             size_t message_size,
                             uECC_HashContext *hc,
                             size_t ctx_size,
                             uint8_t *signature,
                             uECC_RECID_PARAM
                             uECC_Curve curve) {
    uint8_t digest[uECC_MAX_SHA_DIGEST_SIZE];
    int ok;

    while (message_size > 0) {
        unsigned chunk = (message_size > (size_t)(~(unsigned)0))
                             ? (~(unsigned)0)
                             : (unsigned)message_size;
        hc->update_hash(hc, message, chunk);
        message += chunk;
        message_size -= chunk;
    }
    hc->finish_hash(hc, digest);
#if uECC_SUPPORT_RECOVER_PUBKEY
    ok = uECC_sign_deterministic_recoverable(private_key, digest, hc->result_size,
                                             hc, signature, recovery_id, curve);
#else
    ok = uECC_sign_deterministic(private_key, digest, hc->result_size,
                                 hc, signature, curve);
#endif
    uECC_wipe_bytes(hc, ctx_size);
    return ok;
}
#endif /* uECC_HAS_ECDSA && (uECC_SUPPORTS_SHA256 || uECC_SUPPORTS_SHA512) */

#if (uECC_PLATFORM == uECC_x86_64) && uECC_HAVE_GNU_ASM && (uECC_WORD_SIZE == 8) && \
    (uECC_X64_ASM || uECC_X25519_X64_ASM) && (uECC_OPTIMIZATION_LEVEL >= 2) && \
    (uECC_SUPPORTS_SHA256 || uECC_NEED_BUILTIN_SHA512)
#include "asm_x64_sha.inc"
#endif
#ifndef asm_sha256_compress
    #define asm_sha256_compress 0
#endif
#ifndef asm_sha512_compress
    #define asm_sha512_compress 0
#endif

#if uECC_SUPPORTS_SHA256
#include "sha256.inc"
#endif

#if uECC_NEED_BUILTIN_SHA512 || uECC_SUPPORTS_ed25519
#include "sha512.inc"
#endif

#if uECC_SUPPORTS_CURVE25519
#include "x25519.inc"
#endif
