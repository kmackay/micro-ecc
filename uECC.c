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
    #if defined(__GNUC__) || defined(__clang__)
        #define uECC_VLI_MAYBE_UNUSED __attribute__((unused))
    #else
        #define uECC_VLI_MAYBE_UNUSED
    #endif
#endif

#if defined(__GNUC__) || defined(__clang__)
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
        #define uECC_LOOP_BARRIER(x) ((void)0)
    #elif defined(__cplusplus)
        template <typename uECC_T>
        static inline void uECC_barrier_impl_(uECC_T &x) {
            x = static_cast<uECC_T>(x ^ static_cast<uECC_T>(
                static_cast<uECC_T>(0) - static_cast<uECC_T>(uECC_ct_barrier_zero_)));
        }
        #define uECC_BARRIER_R(x) uECC_barrier_impl_(x)
        #define uECC_BARRIER_G(x) uECC_barrier_impl_(x)
        #define uECC_LOOP_BARRIER(x) uECC_barrier_impl_(x)
    #else
        /* ((x) & 0) preserves the exact signedness/width of x while negating the volatile
           byte hides all bit positions (up to 64 bits) from value-range analysis. */
        #define uECC_BARRIER_R(x) do { (x) ^= ((x) & 0) - uECC_ct_barrier_zero_; } while (0)
        #define uECC_BARRIER_G(x) do { (x) ^= ((x) & 0) - uECC_ct_barrier_zero_; } while (0)
        #define uECC_LOOP_BARRIER(x) uECC_BARRIER_R(x)
    #endif
#endif

#include "platform-specific.inc"
#include "optimization-levels.inc"
/* On x86-64 at L2+, stack/code size is unconstrained; let the compiler inline
   hot field/point helpers freely while keeping L1 compact for monotonicity. */
#if ((uECC_PLATFORM == uECC_x86_64) || uECC_ARM64_ASM) && uECC_HAVE_GNU_ASM && (uECC_OPTIMIZATION_LEVEL >= 2)
    #undef uECC_NOINLINE
    #define uECC_NOINLINE
#endif
#if uECC_ONLY_CURVE25519 && !uECC_ENABLE_VLI_API
    #undef uECC_VLI_API
    #define uECC_VLI_API uECC_VLI_MAYBE_UNUSED static
#endif
#if (uECC_WORD_SIZE == 8) && (uECC_DESKTOP_TABLES || (uECC_ED25519_NEED_B_ODD && (uECC_ED25519_VERIFY_WB == 8)))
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

/* Returns all-ones if bit == 1, 0 if bit == 0. uECC_BARRIER_R hides that bit is 0 or 1 so
   compilers cannot turn the negation into a branch or skip instruction (e.g. AVR sbrc/sbrs). */
uECC_INLINE uECC_MAYBE_UNUSED uECC_word_t ct_bit_mask(uECC_word_t bit) {
    uECC_BARRIER_R(bit);
    return (uECC_word_t)((uECC_word_t)0 - bit);
}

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

#if uECC_ONLY_SECP160R1
    #define uECC_IS_SECP160R1(curve) 1
#elif uECC_SUPPORTS_secp160r1
    #define uECC_IS_SECP160R1(curve) ((curve)->curve_id == uECC_CURVE_ID_SECP160R1)
#else
    #define uECC_IS_SECP160R1(curve) 0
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

#if uECC_SUPPORTS_BRAINPOOL && !uECC_SUPPORTS_NIST_A_MINUS_3 && !uECC_SUPPORTS_secp256k1
    #define uECC_IS_BRAINPOOL(curve) 1
#elif uECC_SUPPORTS_BRAINPOOL
    #define uECC_IS_BRAINPOOL(curve) ((curve)->curve_id >= uECC_CURVE_ID_BRAINPOOL_P256R1)
#else
    #define uECC_IS_BRAINPOOL(curve) 0
#endif

#if uECC_PACK32_64
    #if uECC_ONLY_SECP160R1 || uECC_ONLY_SECP224R1
        #define uECC_IS_PACK32_CURVE(curve) 1
    #elif uECC_SUPPORTS_secp160r1 && uECC_SUPPORTS_secp224r1
        #define uECC_IS_PACK32_CURVE(curve) (uECC_IS_SECP160R1(curve) || uECC_IS_SECP224R1(curve))
    #elif uECC_SUPPORTS_secp160r1
        #define uECC_IS_PACK32_CURVE(curve) uECC_IS_SECP160R1(curve)
    #else
        #define uECC_IS_PACK32_CURVE(curve) uECC_IS_SECP224R1(curve)
    #endif
    #if uECC_SUPPORTS_secp160r1 && !uECC_SUPPORTS_secp224r1
        #define uECC_PACK32_N32(curve) 5u
    #elif uECC_SUPPORTS_secp224r1 && !uECC_SUPPORTS_secp160r1
        #define uECC_PACK32_N32(curve) 7u
    #else
        #define uECC_PACK32_N32(curve) (uECC_IS_SECP160R1(curve) ? 5u : 7u)
    #endif
#else
    #define uECC_IS_PACK32_CURVE(curve) 0
#endif

/* Pack variable-length per-curve (p, n, G, b) constant blobs when uECC_COMPACT_TABLES=1
   and eliminating trailing uECC_MAX_WORDS zero padding saves strictly more bytes than the
   pointer descriptors cost (guarantees net ROM reduction across all curve subsets). */
#if uECC_COMPACT_TABLES && uECC_MULTI_CURVE
    #if (uECC_PLATFORM == uECC_pic18)
        #define uECC_CURVE_PTR_COST_PER_CURVE 2
        #define uECC_CURVE_UNPACK_OVERHEAD 150
    #elif (uECC_WORD_SIZE == 1) || (uECC_WORD_SIZE == 2)
        #define uECC_CURVE_PTR_COST_PER_CURVE 8
        #define uECC_CURVE_UNPACK_OVERHEAD 0
    #elif (uECC_WORD_SIZE == 4)
        #define uECC_CURVE_PTR_COST_PER_CURVE 16
        #define uECC_CURVE_UNPACK_OVERHEAD 0
    #else
        #define uECC_CURVE_PTR_COST_PER_CURVE 32
        #define uECC_CURVE_UNPACK_OVERHEAD 0
    #endif
    #define uECC_CURVE_SAVED_BYTES ( \
        (uECC_SUPPORTS_secp160r1 ? ((4 * (uECC_MAX_WORDS - num_words_secp160r1) + (uECC_MAX_WORDS - BITS_TO_WORDS(161))) * uECC_WORD_SIZE) : 0) + \
        (uECC_SUPPORTS_secp192r1 ? (5 * (uECC_MAX_WORDS - num_words_secp192r1) * uECC_WORD_SIZE) : 0) + \
        (uECC_SUPPORTS_secp224r1 ? (5 * (uECC_MAX_WORDS - num_words_secp224r1) * uECC_WORD_SIZE) : 0) + \
        (uECC_SUPPORTS_secp256r1 ? (5 * (uECC_MAX_WORDS - num_words_secp256r1) * uECC_WORD_SIZE) : 0) + \
        (uECC_SUPPORTS_secp256k1 ? (5 * (uECC_MAX_WORDS - num_words_secp256k1) * uECC_WORD_SIZE) : 0) + \
        (uECC_SUPPORTS_secp384r1 ? (5 * (uECC_MAX_WORDS - num_words_secp384r1) * uECC_WORD_SIZE) : 0) + \
        (uECC_SUPPORTS_brainpoolP256r1 ? (5 * (uECC_MAX_WORDS - num_words_brainpoolP256r1) * uECC_WORD_SIZE) : 0) + \
        (uECC_SUPPORTS_brainpoolP384r1 ? (5 * (uECC_MAX_WORDS - num_words_brainpoolP384r1) * uECC_WORD_SIZE) : 0))
    #define uECC_PACK_CURVE_PARAMS \
        (uECC_CURVE_SAVED_BYTES > (uECC_NUM_WEIERSTRASS_CURVES * uECC_CURVE_PTR_COST_PER_CURVE + uECC_CURVE_UNPACK_OVERHEAD))
#else
    #define uECC_PACK_CURVE_PARAMS 0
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
#if uECC_PACK_CURVE_PARAMS && (uECC_PLATFORM != uECC_pic18)
    const uECC_word_t *p;
    const uECC_word_t *n;
    const uECC_word_t *G;
    const uECC_word_t *b;
#elif !((uECC_PLATFORM == uECC_pic18) && uECC_PACK_CURVE_PARAMS)
    uECC_word_t p[uECC_MAX_WORDS];
    uECC_word_t n[uECC_MAX_WORDS];
    uECC_word_t G[uECC_MAX_WORDS * 2];
    uECC_word_t b[uECC_MAX_WORDS];
#endif
#if uECC_FIXED_BASE_COMB
#if uECC_PACK32_64
    const void *comb_G;
#else
    const uECC_word_t *comb_G;
#endif
#endif
#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && !uECC_WEIER_VERIFY_COMB_REUSE
#if uECC_PACK32_64
    const void *verify_G;
#else
    const uECC_word_t *verify_G;
#endif
#endif
#if uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
    void (*mmod_fast)(uECC_word_t *result, uECC_word_t *product);
#endif
#if uECC_MODN_MULT_TABLE
    const uECC_word_t *n_inv; /* 1 / n mod 2^(uECC_WORD_BITS * num_n_words) */
#endif
#if uECC_SUPPORTS_BRAINPOOL
    const uECC_word_t *a_coeff; /* Curve parameter a (standard representation, used at L0 when !uECC_USE_BRAINPOOL_TWIST). */
#endif
#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
    const uECC_word_t *mont_one; /* R mod p */
    const uECC_word_t *mont_r2;  /* R^2 mod p */
    const uECC_word_t *mont_G;   /* (G_x * R, G_y * R) mod p (twisted when uECC_USE_BRAINPOOL_TWIST) */
    uECC_mont_inv_t mont_m0inv;  /* -p^-1 mod 2^W (0 if non-Montgomery or specialized p256) */
#endif
#if uECC_USE_BRAINPOOL_TWIST
    const uECC_word_t *mont_twist; /* [R^2*Z^2, R^2*Z^3, Z^-2, Z^-3] mod p (0 if untwisted) */
#endif
#if (uECC_PLATFORM == uECC_pic18) && uECC_PACK_CURVE_PARAMS
    /* Placed after the shared metadata prefix so load_curve() bulk-copies the prefix once. */
    uECC_word_t p[uECC_MAX_WORDS];
    uECC_word_t n[uECC_MAX_WORDS];
    uECC_word_t G[uECC_MAX_WORDS * 2];
    uECC_word_t b[uECC_MAX_WORDS];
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
    mask = (uECC_word_t)((uECC_word_t)0 - (uECC_word_t)((uECC_word_t)(d - 1) >> (uECC_WORD_BITS - 1)));
    uECC_BARRIER_G(mask);
    return mask;
}
#endif /* uECC_FIXED_BASE_COMB || uECC_MULT_WINDOW */

#if (uECC_PLATFORM == uECC_pic18) && uECC_PACK_CURVE_PARAMS
/* Compact Flash-only curve descriptor for PIC18: stores a single Flash pointer to the tightly
   packed [p | n | G | b] byte blob, unpacked into g_curve_ram by load_curve() so XC8 never sees
   mixed ROM/RAM pointers and all internal code reads fixed-address RAM arrays in g_curve_ram. */
struct uECC_Curve_rom_t {
    wordcount_t num_words;
    wordcount_t num_bytes;
    bitcount_t num_n_bits;
#if uECC_FIXED_BASE_COMB
    bitcount_t comb_d;
#endif
#if uECC_MULTI_CURVE
    uint8_t curve_id;
#endif
#if uECC_FIXED_BASE_COMB
    const uECC_word_t *comb_G;
#endif
#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && !uECC_WEIER_VERIFY_COMB_REUSE
    const uECC_word_t *verify_G;
#endif
#if uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
    void (*mmod_fast)(uECC_word_t *result, uECC_word_t *product);
#endif
#if uECC_MODN_MULT_TABLE
    const uECC_word_t *n_inv;
#endif
#if uECC_SUPPORTS_BRAINPOOL
    const uECC_word_t *a_coeff;
#endif
#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
    const uECC_word_t *mont_one;
    const uECC_word_t *mont_r2;
    const uECC_word_t *mont_G;
    uECC_mont_inv_t mont_m0inv;
#endif
#if uECC_USE_BRAINPOOL_TWIST
    const uECC_word_t *mont_twist;
#endif
    const uECC_word_t *blob;
};
#endif /* uECC_pic18 && uECC_PACK_CURVE_PARAMS */

#if uECC_PACK32_64
/* Unpack a tight 32-bit coordinate (5 uint32_t for secp160r1, 7 uint32_t for secp224r1)
   into 64-bit uECC_word_t words (endian-independent, zero padding in top 32 bits). */
uECC_MAYBE_UNUSED
static void uECC_unpack32_coord(uECC_word_t *dst, const uint32_t *src, unsigned n32) {
    dst[0] = (uint64_t)src[0] | ((uint64_t)src[1] << 32);
    dst[1] = (uint64_t)src[2] | ((uint64_t)src[3] << 32);
    if (n32 == 5u) {
        dst[2] = (uint64_t)src[4];
    } else {
        dst[2] = (uint64_t)src[4] | ((uint64_t)src[5] << 32);
        dst[3] = (uint64_t)src[6];
    }
}

#if uECC_FIXED_BASE_COMB || uECC_WEIER_DESKTOP_ACTIVE
/* Constant-time, cache-safe linear scan over a 32-bit-packed 64-bit table (secp160r1: n32=5,
   secp224r1: n32=7). Unconditionally reads every entry 0..count-1 and blends with ct_eq_mask. */
uECC_CT_NOINLINE uECC_MAYBE_UNUSED
static void ct_select_pack32_point(uECC_word_t *ox,
                                   uECC_word_t *oy,
                                   const uint32_t *tbl,
                                   uint32_t count,
                                   uint8_t idx,
                                   unsigned n32) {
    uint32_t ax[7] = {0, 0, 0, 0, 0, 0, 0};
    uint32_t ay[7] = {0, 0, 0, 0, 0, 0, 0};
    uint32_t m;
    unsigned j;
    unsigned stride = 2u * n32;

    for (m = 0; m < count; ++m) {
        uint32_t mk = (uint32_t)ct_eq_mask((uint8_t)m, idx);
        const uint32_t *px = tbl + (size_t)m * (size_t)stride;
        const uint32_t *py = px + n32;
        for (j = 0; j < n32; ++j) {
            ax[j] |= px[j] & mk;
            ay[j] |= py[j] & mk;
        }
    }
    uECC_unpack32_coord(ox, ax, n32);
    uECC_unpack32_coord(oy, ay, n32);
}
#endif

/* Public-index point load from a comb, verify_G, or desktop ROM table (unpacks 32-bit entries
   for secp160r1/secp224r1 and reads native 64-bit words for all other curves). */
uECC_MAYBE_UNUSED
static void uECC_rom_load_point(uECC_word_t *tx,
                                uECC_word_t *ty,
                                const void *tbl_base,
                                unsigned pt_idx,
                                wordcount_t nw,
                                uECC_Curve curve) {
    (void)curve;
    if (uECC_IS_PACK32_CURVE(curve)) {
        unsigned n32 = uECC_PACK32_N32(curve);
        const uint32_t *pt32 = (const uint32_t *)tbl_base + (size_t)pt_idx * (size_t)(2u * n32);
        uECC_unpack32_coord(tx, pt32, n32);
        uECC_unpack32_coord(ty, pt32 + n32, n32);
    } else {
        const uECC_word_t *pt = (const uECC_word_t *)tbl_base + (size_t)pt_idx * 2u * (size_t)nw;
        wordcount_t j;
        for (j = 0; j < nw; ++j) {
            tx[j] = pt[j];
            ty[j] = pt[nw + j];
        }
    }
}

#if uECC_FIXED_BASE_COMB
/* Returns a pointer to sub-table tbl_idx of curve->comb_G (each sub-table has uECC_COMB_PTS
   entries, 2*n32 uint32_t for packed curves or 2*nw uECC_word_t for standard curves). */
uECC_MAYBE_UNUSED
static const void *uECC_comb_subtable(const void *base,
                                      unsigned tbl_idx,
                                      wordcount_t nw,
                                      uECC_Curve curve) {
    (void)curve;
    if (uECC_IS_PACK32_CURVE(curve)) {
        unsigned n32 = uECC_PACK32_N32(curve);
        return (const uint32_t *)base + (size_t)tbl_idx * (size_t)uECC_COMB_PTS * (size_t)(2u * n32);
    }
    return (const uECC_word_t *)base + (size_t)tbl_idx * (size_t)uECC_COMB_PTS * 2u * (size_t)nw;
}
#endif
#endif /* uECC_PACK32_64 */
#endif /* uECC_HAS_WEIERSTRASS */

#if uECC_SUPPORTS_384 && (uECC_OPTIMIZATION_LEVEL >= 2)
#define uECC_HALF_384_WORDS (24 / uECC_WORD_SIZE)
#define uECC_FULL_384_WORDS (48 / uECC_WORD_SIZE)
#endif

#if uECC_SINGLE_CURVE && (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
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

#if uECC_IS_RISCV_NOMUL_ASM
    #include "asm_riscv_nomul.inc"
#endif

#if (uECC_PLATFORM == uECC_x86_64) && uECC_HAVE_GNU_ASM && (uECC_WORD_SIZE == 8) && \
    (uECC_X64_ASM || uECC_X25519_X64_ASM || uECC_X64_SAFEGCD62 || \
     uECC_X64_DESKTOP_TABLES || uECC_USE_X64_P256_POINT_ASM || \
     uECC_USE_X64_IFMA_WEIER || uECC_USE_X64_FRONTIER_OPT || uECC_USE_X64_SHA512_OPT)
    #include "asm_x64_cpuid.inc"
#endif

#if uECC_USE_X64_IFMA_WEIER && defined(uECC_X64_CAN_IFMA) && uECC_X64_CAN_IFMA && !uECC_USE_UNIFIED_MONT
    #define uECC_ACTIVE_X64_IFMA_WEIER 1
#else
    #define uECC_ACTIVE_X64_IFMA_WEIER 0
#endif

#if (uECC_PLATFORM == uECC_x86_64) && uECC_HAVE_GNU_ASM && (uECC_WORD_SIZE == 8) && uECC_X64_ASM
    #include "asm_x64.inc"
#endif

#if uECC_USE_X64_P256_POINT_ASM
    #include "asm_x64_p256_point.inc"
#endif



#if (uECC_PLATFORM == uECC_arm64) && uECC_HAVE_GNU_ASM && (uECC_WORD_SIZE == 8) && uECC_ARM64_ASM
    #include "asm_arm64.inc"
#endif
#if (defined(__GNUC__) && ((__GNUC__ > 4) || (__GNUC__ == 4 && __GNUC_MINOR__ >= 6))) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
#endif /* (uECC_OPTIMIZATION_LEVEL >= 1) */
/* Default undefined assembly-override and feature-detection macros to 0 for -Wundef cleanliness. */
#ifndef uECC_ACTIVE_X64_IFMA_WEIER
    #define uECC_ACTIVE_X64_IFMA_WEIER 0
#endif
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
#ifndef asm_mont_square
    #define asm_mont_square 0
#endif
#ifndef asm_mont_square_8_only
    #define asm_mont_square_8_only 0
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
#ifndef asm_jacobian_madd_brainpool
    #define asm_jacobian_madd_brainpool 0
#endif
#ifndef asm_s30_update
    #define asm_s30_update 0
#endif
#ifndef asm_s14_update
    #define asm_s14_update 0
#endif

/* Universal hardware CLZ availability for public-scalar wMOF scanning (SZ-14).
   NEVER used on secret-scalar paths. Excludes Thumb-1 Cortex-M0/M0+ (no CLZ instruction). */
#if uECC_HAVE_GNU_ASM && ( \
    (uECC_PLATFORM == uECC_x86_64) || \
    (uECC_PLATFORM == uECC_arm64) || \
    (defined(__ARM_ARCH) && (__ARM_ARCH >= 5) && !defined(__thumb__)) || \
    (defined(__ARM_ARCH_ISA_THUMB) && (__ARM_ARCH_ISA_THUMB >= 2)) || \
    defined(__thumb2__) || \
    (defined(__mips) && (__mips >= 32) && !defined(__mips16)) || \
    (uECC_PLATFORM == uECC_dspic33a) || \
    (defined(__riscv) && defined(__riscv_zbb)))
    #define uECC_HW_CLZ_32 1
#else
    #define uECC_HW_CLZ_32 0
#endif

#if (uECC_WORD_SIZE == 8) && uECC_HAVE_GNU_ASM && ( \
    (uECC_PLATFORM == uECC_x86_64) || \
    (uECC_PLATFORM == uECC_arm64) || \
    (defined(__riscv) && defined(__riscv_zbb)))
    #define uECC_HW_CLZ_64 1
#else
    #define uECC_HW_CLZ_64 0
#endif

#if (uECC_PLATFORM == uECC_pic24) && uECC_HAVE_GNU_ASM
    #define uECC_HW_CLZ_16_PIC24 1
#else
    #define uECC_HW_CLZ_16_PIC24 0
#endif

/* Share word-oriented wMOF scanner between Weierstrass verify and Ed25519 verify on
   confirmed little-endian targets (strict-aliasing-safe, alignment-safe, zero memcpy calls). */
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__) && \
    uECC_HAS_WEIERSTRASS && uECC_HAS_ECDSA && \
    ((uECC_VERIFY_METHOD == 3) || uECC_USE_VERIFY_RECOVERABLE_HALFSIZE) && uECC_SUPPORTS_ed25519
    #define uECC_USE_SHARED_WMOF_LE 1
#else
    #define uECC_USE_SHARED_WMOF_LE 0
#endif

#if uECC_USE_SHARED_WMOF_LE
#if !((uECC_WORD_SIZE == 1) || (uECC_WORD_SIZE == 2) || \
      ((defined(__GNUC__) || defined(__clang__)) && \
       ((uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64) || \
        uECC_IS_ARM32_OR_THUMB2 || (uECC_PLATFORM == uECC_mips))))
uECC_NOINLINE
#endif
static uECC_word_t wmof_word_le(const uint8_t *k, wordcount_t idx, wordcount_t nwords) {
    const uint8_t *p;
    if (idx < 0 || idx >= nwords) {
        return 0;
    }
    p = k + (unsigned)idx * uECC_WORD_SIZE;
#if (uECC_WORD_SIZE == 1)
    return (uECC_word_t)p[0];
#elif (uECC_WORD_SIZE == 2)
    return (uECC_word_t)((uECC_word_t)p[0] | ((uECC_word_t)p[1] << 8));
#elif (defined(__GNUC__) || defined(__clang__)) && \
      ((uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64) || \
       uECC_IS_ARM32_OR_THUMB2 || (uECC_PLATFORM == uECC_mips))
    {
        uECC_word_t w;
        __builtin_memcpy(&w, p, sizeof(w));
        return w;
    }
#else
    {
        uECC_word_t w = 0;
        unsigned j;
        for (j = 0; j < uECC_WORD_SIZE; ++j) {
            w |= (uECC_word_t)p[j] << (j * 8u);
        }
        return w;
    }
#endif
}

#if (uECC_HAS_WEIERSTRASS && uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3)) && uECC_SUPPORTS_ed25519
uECC_NOINLINE
#endif
uECC_MAYBE_UNUSED
static int8_t wmof_next_le(const uint8_t *k, bitcount_t *pos, uint8_t w, wordcount_t nwords) {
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
    wi = (wordcount_t)(i >> uECC_WORD_BITS_SHIFT);
    b = (uint8_t)(i & uECC_WORD_BITS_MASK);
    for (;;) {
        uECC_word_t cur = wmof_word_le(k, wi, nwords);
        uECC_word_t x = (uECC_word_t)(cur ^ ((cur << 1) |
                                             (wmof_word_le(k, (wordcount_t)(wi - 1), nwords) >>
                                              (uECC_WORD_BITS - 1))));
        uECC_word_t m = (uECC_word_t)((uECC_word_t)1 << b);
        x &= (uECC_word_t)((m << 1) - 1);
        if (x) {
#if uECC_HW_CLZ_64
            b = (uint8_t)(63 - __builtin_clzll((unsigned long long)x));
#elif uECC_HW_CLZ_32
            b = (uint8_t)(31 - __builtin_clz((unsigned)x));
#elif uECC_HW_CLZ_16_PIC24
            {
                uint16_t r_;
                __asm__("ff1l %1, %0" : "=r"(r_) : "r"((uint16_t)x) : "cc");
                b = (uint8_t)(16u - r_);
            }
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

    lo = (bitcount_t)(i - w + 1);
    if (lo > 0) {
        bitcount_t s0 = (bitcount_t)(lo - 1);
        wi = (wordcount_t)(s0 >> uECC_WORD_BITS_SHIFT);
        b = (uint8_t)(s0 & uECC_WORD_BITS_MASK);
        v = 0;
        got = 0;
        while (got <= w) {
            v |= (unsigned)(wmof_word_le(k, wi, nwords) >> b) << got;
            got = (uint8_t)(got + uECC_WORD_BITS - b);
            b = 0;
            ++wi;
        }
    } else {
        v = (unsigned)wmof_word_le(k, 0, nwords) << (1 - lo);
    }
    v &= (2u << w) - 1;
    d = (int)(v >> 1) + (int)(v & 1) - (int)((v >> w) << w);
    while (!(d & 1)) {
        d /= 2;
        ++lo;
    }
    *pos = lo;
    return (int8_t)d;
}
#endif /* uECC_USE_SHARED_WMOF_LE */


/* Word multiplication hooks (the platform asm may define them, e.g. as constant-time
   software multiplies on MSP430 without a hardware multiplier). */
#ifndef uECC_MUL_WORD
    #define uECC_MUL_WORD(a, b) ((uECC_dword_t)((uECC_dword_t)(a) * (uECC_dword_t)(b))) /* full product */
#endif
#ifndef uECC_MUL_WORD_LO
    #define uECC_MUL_WORD_LO(a, b) ((uECC_word_t)((0u + (a)) * (b))) /* low word */
#endif
#ifndef uECC_MUL_U32_TO_U64
    #define uECC_MUL_U32_TO_U64(a, b) ((uint64_t)(uint32_t)(a) * (uint32_t)(b))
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
#if (uECC_BRANCHLESS_CARRY < 0) || (uECC_BRANCHLESS_CARRY > 1)
    #error "uECC_BRANCHLESS_CARRY must be 0 or 1"
#endif
#if uECC_CONSTANT_TIME && !uECC_BRANCHLESS_CARRY
    #error "uECC_BRANCHLESS_CARRY=0 cannot be used with uECC_CONSTANT_TIME=1"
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
    return (uECC_word_t)(vli[bit >> uECC_WORD_BITS_SHIFT] & ((uECC_word_t)1 << (bit & uECC_WORD_BITS_MASK)));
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
uECC_VLI_MAYBE_UNUSED uECC_VLI_API void uECC_vli_set(uECC_word_t *dest, const uECC_word_t *src, wordcount_t num_words) {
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
#if uECC_LOW_RAM_CT
    uECC_word_t b = 0, diff = 0;
    uECC_word_t neg, neq;
    wordcount_t i;
#if uECC_ENABLE_VLI_API
    if (num_words <= 0) {
        return 0;
    }
#endif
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
#else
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
#endif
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

#if uECC_LOW_RAM_CT && ( \
    (uECC_USE_MONT_REDC && (!asm_mont_redc || (!asm_mont_mult && (uECC_WORD_SIZE == 8) && SUPPORTS_INT128))) || \
    ((uECC_HAS_WEIERSTRASS || uECC_ENABLE_VLI_API) && uECC_CONSTANT_TIME && \
     (!asm_modAdd || !asm_modSub || uECC_ENABLE_VLI_API || (uECC_HAS_ECDSA && (uECC_OPTIMIZATION_LEVEL == 0)))))
/* Constant-time in-place masked addition: result += (addend & mask) mod 2^(W * num_words).
   mask must be 0 or (uECC_word_t)~0. Zero stack buffer; safe for result == addend. */
uECC_MAYBE_UNUSED uECC_NOINLINE
static void vli_cadd_masked(uECC_word_t *result,
                            const uECC_word_t *addend,
                            uECC_word_t mask,
                            wordcount_t num_words) {
    uECC_word_t carry = 0;
    wordcount_t i;
    uECC_BARRIER_G(mask);
    for (i = 0; i < num_words; ++i) {
        uECC_word_t r = result[i];
        uECC_word_t b = (uECC_word_t)(addend[i] & mask);
        uECC_word_t s1 = (uECC_word_t)(r + b);
        uECC_word_t s2 = (uECC_word_t)(s1 + carry);
        carry = (uECC_word_t)((uECC_word_t)uECC_WORD_LT(s1, r) |
                              (uECC_word_t)uECC_WORD_LT(s2, s1));
        result[i] = s2;
    }
}
#endif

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

    uint64_t i0 = uECC_MUL_U32_TO_U64(a0, b0);
    uint64_t i1 = uECC_MUL_U32_TO_U64(a0, b1);
    uint64_t i2 = uECC_MUL_U32_TO_U64(a1, b0);
    uint64_t i3 = uECC_MUL_U32_TO_U64(a1, b1);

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
        for (i = (wordcount_t)((k + 1) - num_words); i < num_words; ++i) {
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

#if uECC_USE_UNIFIED_MONT
uECC_VLI_MAYBE_UNUSED
#endif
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

    uint64_t i0 = uECC_MUL_U32_TO_U64(a0, b0);
    uint64_t i1 = uECC_MUL_U32_TO_U64(a0, b1);
    uint64_t i2 = uECC_MUL_U32_TO_U64(a1, b0);
    uint64_t i3 = uECC_MUL_U32_TO_U64(a1, b1);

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
#if !uECC_ASM_384_OPT
static uECC_word_t vli_abs_diff_half384(uECC_word_t *dst,
                                        const uECC_word_t *a,
                                        const uECC_word_t *b,
                                        uECC_word_t *alt) {
    uECC_word_t borrow = uECC_vli_sub(dst, a, b, uECC_HALF_384_WORDS);
    uECC_word_t mask = ct_bit_mask(borrow);
    wordcount_t i;
    uECC_vli_sub(alt, b, a, uECC_HALF_384_WORDS);
    for (i = 0; i < uECC_HALF_384_WORDS; ++i) {
        dst[i] = (alt[i] & mask) | (dst[i] & (uECC_word_t)~mask);
    }
    return borrow;
}
#endif

#if !defined(asm_prop_carry_half384)
/* Constant-time carry propagation of carry (in 0..2) into result[3*h .. 4*h-1]. */
static void vli_prop_carry_half384(uECC_word_t *dst, uECC_word_t carry) {
    wordcount_t i;
    for (i = 0; i < uECC_HALF_384_WORDS; ++i) {
        uECC_word_t s = (uECC_word_t)(dst[i] + carry);
        carry = uECC_WORD_LT(s, carry);
        dst[i] = s;
    }
}
#endif
#endif

#if asm_mult_192 || uECC_HAVE_MULT_192
/* Constant-time Karatsuba for 384-bit multiplication (2 * 192 bits). */
uECC_NOINLINE
static void vli_mult_karatsuba_384(uECC_word_t *result,
                                   const uECC_word_t *left,
                                   const uECC_word_t *right) {
    const wordcount_t h = uECC_HALF_384_WORDS;
    const wordcount_t n = uECC_FULL_384_WORDS;
#if uECC_ASM_384_OPT
    /* Low-RAM constant-time additive Karatsuba (96 B scratch vs 192 B):
       (A0 + A1*B)(B0 + B1*B) = P0 + ((A0 + A1)(B0 + B1) - P0 - P2)*B + P2*B^2.
       Eliminates double-subtracts, muxes, and conditional negation carry loops. */
    uECC_word_t P1[uECC_FULL_384_WORDS];
    uECC_word_t M[uECC_FULL_384_WORDS];
    uECC_word_t cA, cB, maskA, maskB, p1_hi, carry;
    wordcount_t i;

    vli_mult_192(result, left, right);                  /* P0 = A0 * B0 */
    vli_mult_192(result + n, left + h, right + h);      /* P2 = A1 * B1 */

    cA = uECC_vli_add(M, left, left + h, h);            /* (cA, S_A) = A0 + A1 */
    cB = uECC_vli_add(M + h, right, right + h, h);      /* (cB, S_B) = B0 + B1 */
    vli_mult_192(P1, M, M + h);                         /* P1 = S_A * S_B */

    maskA = ct_bit_mask(cA);
    maskB = ct_bit_mask(cB);
    p1_hi = (uECC_word_t)(cA & cB);
#if defined(asm_add_masked_half384)
    (void)i;
    p1_hi = (uECC_word_t)(p1_hi + vli_add_masked_half384(P1 + h, M + h, maskA));
    p1_hi = (uECC_word_t)(p1_hi + vli_add_masked_half384(P1 + h, M, maskB));
#else
    for (i = 0; i < h; ++i) {
        M[h + i] &= maskA;                              /* cA ? S_B : 0 */
        M[i] &= maskB;                                  /* cB ? S_A : 0 */
    }
    p1_hi = (uECC_word_t)(p1_hi + uECC_vli_add(P1 + h, P1 + h, M + h, h));
    p1_hi = (uECC_word_t)(p1_hi + uECC_vli_add(P1 + h, P1 + h, M, h));
#endif

#if defined(asm_sub_sum_full384)
    p1_hi = (uECC_word_t)(p1_hi - vli_sub_sum_full384(P1, result, result + n));
#else
    p1_hi = (uECC_word_t)(p1_hi - uECC_vli_sub(P1, P1, result, n));
    p1_hi = (uECC_word_t)(p1_hi - uECC_vli_sub(P1, P1, result + n, n));
#endif

    carry = (uECC_word_t)(p1_hi + uECC_vli_add(result + h, result + h, P1, n));
    vli_prop_carry_half384(result + 3 * h, carry);
#else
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

    mask = ct_bit_mask((uECC_word_t)(sA ^ sB));
    for (i = 0; i < n; ++i) {
        M[i] = (M[i] & mask) | (M_alt[i] & (uECC_word_t)~mask);
    }
    m_hi = (uECC_word_t)(((uECC_word_t)(c0 + c_add) & mask) |
                         ((uECC_word_t)(c0 - b_sub) & (uECC_word_t)~mask));

    carry = (uECC_word_t)(m_hi + uECC_vli_add(result + h, result + h, M, n));
    vli_prop_carry_half384(result + 3 * h, carry);
#endif
}
#endif /* asm_mult_192 || uECC_HAVE_MULT_192 */

#if uECC_SQUARE_FUNC && (asm_square_192 || uECC_HAVE_SQUARE_192)
/* Constant-time subtractive Karatsuba for 384-bit squaring (2 * 192 bits). */
uECC_NOINLINE
static void vli_square_karatsuba_384(uECC_word_t *result,
                                     const uECC_word_t *left) {
    const wordcount_t h = uECC_HALF_384_WORDS;
    const wordcount_t n = uECC_FULL_384_WORDS;
#if uECC_ASM_384_OPT
    /* Low-RAM constant-time additive Karatsuba squaring (72 B scratch vs 120 B):
       (A0 + A1*B)^2 = P0 + ((A0 + A1)^2 - P0 - P2)*B + P2*B^2. */
    uECC_word_t P1[uECC_FULL_384_WORDS];
    uECC_word_t M[uECC_HALF_384_WORDS];
    uECC_word_t cA, maskA, p1_hi, carry;
    wordcount_t i;

    vli_square_192(result, left);                       /* P0 = A0^2 */
    vli_square_192(result + n, left + h);               /* P2 = A1^2 */

    cA = uECC_vli_add(M, left, left + h, h);            /* (cA, S_A) = A0 + A1 */
    vli_square_192(P1, M);                              /* P1 = S_A^2 */

    maskA = ct_bit_mask(cA);
    p1_hi = cA;
#if defined(asm_add_masked_half384)
    (void)i;
    p1_hi = (uECC_word_t)(p1_hi + vli_add_masked_half384(P1 + h, M, maskA));
    p1_hi = (uECC_word_t)(p1_hi + vli_add_masked_half384(P1 + h, M, maskA));
#else
    for (i = 0; i < h; ++i) {
        M[i] &= maskA;                                  /* cA ? S_A : 0 */
    }
    p1_hi = (uECC_word_t)(p1_hi + uECC_vli_add(P1 + h, P1 + h, M, h));
    p1_hi = (uECC_word_t)(p1_hi + uECC_vli_add(P1 + h, P1 + h, M, h));
#endif

#if defined(asm_sub_sum_full384)
    p1_hi = (uECC_word_t)(p1_hi - vli_sub_sum_full384(P1, result, result + n));
#else
    p1_hi = (uECC_word_t)(p1_hi - uECC_vli_sub(P1, P1, result, n));
    p1_hi = (uECC_word_t)(p1_hi - uECC_vli_sub(P1, P1, result + n, n));
#endif

    carry = (uECC_word_t)(p1_hi + uECC_vli_add(result + h, result + h, P1, n));
    vli_prop_carry_half384(result + 3 * h, carry);
#else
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
#endif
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
#if !uECC_LOW_RAM_CT
    uECC_word_t tmp[uECC_MAX_WORDS];
#endif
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

#if uECC_LOW_RAM_CT
    borrow = uECC_vli_sub(result, product + num_words, mod, num_words);
    mask = ct_bit_mask((uECC_word_t)(borrow & (top_carry ^ 1u)));
    vli_cadd_masked(result, mod, mask, num_words);
#else
    borrow = uECC_vli_sub(tmp, product + num_words, mod, num_words);
    mask = ct_bit_mask((uECC_word_t)(borrow & (top_carry ^ 1u)));
    for (i = 0; i < num_words; ++i) {
        result[i] = (uECC_word_t)((product[num_words + i] & mask) |
                                  (tmp[i] & (uECC_word_t)~mask));
    }
#endif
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
#if defined(asm_x64_mont_mult_4_only) && asm_x64_mont_mult_4_only
    if (num_words == 4) {
#if uECC_X64_STATIC_ADX
        x64_mont_mult_4_adx(result, left, right, mod, (uint64_t)m0inv);
#elif uECC_X64_CAN_ADX
        if (uECC_X64_HAS_ADX()) { x64_mont_mult_4_adx(result, left, right, mod, (uint64_t)m0inv); }
        else { x64_mont_mult_4_base(result, left, right, mod, (uint64_t)m0inv); }
#else
        x64_mont_mult_4_base(result, left, right, mod, (uint64_t)m0inv);
#endif
        return;
    }
#endif
#if defined(asm_arm64_mont_mult_4_only) && asm_arm64_mont_mult_4_only
    if (num_words == 4) {
        arm64_mont_mult_4(result, left, right, mod, (uint64_t)m0inv);
        return;
    }
#endif
#if defined(asm_arm64_mont_mult_6_only) && asm_arm64_mont_mult_6_only
    if (num_words == 6) {
        arm64_mont_mult_6(result, left, right, mod, (uint64_t)m0inv);
        return;
    }
#endif
    {
    uint64_t t[uECC_MAX_WORDS + 1];
#if !uECC_LOW_RAM_CT
    uint64_t tmp[uECC_MAX_WORDS];
#endif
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
            p = uECC_MUL_WORD(ai, right[j]) + t[j] + c;
            t[j] = (uint64_t)p;
            c = (uint64_t)(p >> 64);
        }
        p = (uECC_dword_t)t[num_words] + c;
        t[num_words] = (uint64_t)p;
        top = (uint64_t)(p >> 64);

        q = uECC_MUL_WORD_LO(t[0], m0inv);
        p = uECC_MUL_WORD(q, mod[0]) + t[0];
        c = (uint64_t)(p >> 64);
        for (j = 1; j < num_words; ++j) {
            p = uECC_MUL_WORD(q, mod[j]) + t[j] + c;
            t[j - 1] = (uint64_t)p;
            c = (uint64_t)(p >> 64);
        }
        p = (uECC_dword_t)t[num_words] + c;
        t[num_words - 1] = (uint64_t)p;
        t[num_words] = top + (uint64_t)(p >> 64);
    }

#if uECC_LOW_RAM_CT
    borrow = uECC_vli_sub(result, t, mod, num_words);
    mask = ct_bit_mask((uint64_t)(borrow & (t[num_words] ^ 1u)));
    vli_cadd_masked(result, mod, mask, num_words);
#else
    borrow = uECC_vli_sub(tmp, t, mod, num_words);
    mask = ct_bit_mask((uint64_t)(borrow & (t[num_words] ^ 1u)));
    for (i = 0; i < num_words; ++i) {
        result[i] = (t[i] & mask) | (tmp[i] & ~mask);
    }
#endif
    }
}
#undef asm_mont_mult
#define asm_mont_mult 1
#endif /* !asm_mont_mult && (uECC_WORD_SIZE == 8) && SUPPORTS_INT128 */

#if uECC_USE_UNIFIED_MONT
/* Compute -mod^-1 mod 2^W on the fly via Newton-Raphson (mod is odd and public).
   Returns a 32-bit inverse on AVR-MUL and MSP430-MPY32 (whose asm Montgomery engines
   process 32-bit limbs), native word-width inverse on all other targets. */
uECC_MAYBE_UNUSED uECC_NOINLINE
static uECC_mont_inv_t vli_mont_m0inv(const uECC_word_t *mod) {
#if (uECC_WORD_SIZE == 8)
    uint64_t m0 = mod[0];
    uint64_t inv = m0;
    int i;
    if (m0 == (uint64_t)0 - (uint64_t)1) {
        return (uint64_t)1;
    }
    for (i = 0; i < 5; ++i) {
        inv = uECC_MUL_WORD_LO(inv, (uint64_t)2 - uECC_MUL_WORD_LO(m0, inv));
    }
    return (uint64_t)0 - inv;
#elif (uECC_WORD_SIZE == 4)
    uint32_t m0 = mod[0];
    uint32_t inv = m0;
    int i;
    if (m0 == (uint32_t)0xFFFFFFFFu) {
        return (uint32_t)1u;
    }
    for (i = 0; i < 4; ++i) {
        inv = uECC_MUL_WORD_LO(inv, (uint32_t)2u - uECC_MUL_WORD_LO(m0, inv));
    }
    return (uint32_t)0u - inv;
#elif (uECC_WORD_SIZE == 2)
#if (uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT == 32)
    uint32_t m0 = (uint32_t)mod[0] | ((uint32_t)mod[1] << 16);
    uint32_t inv = m0;
    int i;
    if (m0 == (uint32_t)0xFFFFFFFFu) {
        return (uint32_t)1u;
    }
    for (i = 0; i < 4; ++i) {
        inv *= (uint32_t)2u - m0 * inv;
    }
    return (uint32_t)0u - inv;
#else
    uint16_t m0 = mod[0];
    uint16_t inv = m0;
    int i;
    if (m0 == (uint16_t)0xFFFFu) {
        return (uECC_mont_inv_t)1u;
    }
    for (i = 0; i < 3; ++i) {
        inv = uECC_MUL_WORD_LO(inv, (uint16_t)(2u - uECC_MUL_WORD_LO(m0, inv)));
    }
    return (uECC_mont_inv_t)(uint16_t)(0u - inv);
#endif
#else /* uECC_WORD_SIZE == 1 */
#if (uECC_PLATFORM == uECC_avr) && defined(__AVR_HAVE_MUL__) && defined(__AVR_HAVE_MOVW__)
    uint32_t m0 = (uint32_t)mod[0] | ((uint32_t)mod[1] << 8) |
                  ((uint32_t)mod[2] << 16) | ((uint32_t)mod[3] << 24);
    uint32_t inv = m0;
    int i;
    if (m0 == (uint32_t)0xFFFFFFFFu) {
        return (uint32_t)1u;
    }
    for (i = 0; i < 4; ++i) {
        inv *= (uint32_t)2u - m0 * inv;
    }
    return (uint32_t)0u - inv;
#else
    uint8_t m0 = mod[0];
    uint8_t inv = m0;
    if (m0 == (uint8_t)0xFFu) {
        return (uECC_mont_inv_t)1u;
    }
    inv = (uint8_t)((0u + inv) * (uint8_t)(2u - (0u + m0) * inv));
    inv = (uint8_t)((0u + inv) * (uint8_t)(2u - (0u + m0) * inv));
    return (uECC_mont_inv_t)(uint8_t)(0u - inv);
#endif
#endif
}
#endif /* uECC_USE_UNIFIED_MONT */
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
#if uECC_LOW_RAM_CT
    uECC_word_t carry, borrow, mask;
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
#endif
    carry = uECC_vli_add(result, left, right, num_words);
    borrow = uECC_vli_sub(result, result, mod, num_words);
    mask = ct_bit_mask((uECC_word_t)(borrow & (carry ^ 1u)));
    vli_cadd_masked(result, mod, mask, num_words);
#else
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
    mask = ct_bit_mask((uECC_word_t)(carry | (borrow ^ 1u)));
    for (i = 0; i < num_words; ++i) {
        result[i] ^= (result[i] ^ tmp[i]) & mask;
    }
#endif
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
#if uECC_LOW_RAM_CT
    uECC_word_t borrow;
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
#endif
    borrow = uECC_vli_sub(result, left, right, num_words);
    vli_cadd_masked(result, mod, ct_bit_mask(borrow), num_words);
#else
    uECC_word_t tmp[uECC_MAX_WORDS];
    uECC_word_t borrow, mask;
    wordcount_t i;
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
#endif
    borrow = uECC_vli_sub(result, left, right, num_words);
    mask = ct_bit_mask(borrow);
    uECC_vli_add(tmp, result, mod, num_words);
    for (i = 0; i < num_words; ++i) {
        result[i] ^= (result[i] ^ tmp[i]) & mask;
    }
#endif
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
    (uECC_HAS_ECDSA && (uECC_OPTIMIZATION_LEVEL == 0))
/* Computes result = product % mod, where product is 2N words long. */
/* Currently only designed to work for curve->p or curve->n. */
uECC_VLI_API void uECC_vli_mmod(uECC_word_t *result,
                                uECC_word_t *product,
                                const uECC_word_t *mod,
                                wordcount_t num_words) {
    uECC_word_t mod_multiple[2 * uECC_MAX_WORDS];
#if !(uECC_LOW_RAM_CT && uECC_CONSTANT_TIME)
    uECC_word_t tmp[2 * uECC_MAX_WORDS];
#if !(uECC_CONSTANT_TIME && uECC_CACHE_SAFE)
    uECC_word_t *v[2];
#endif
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
#if !(uECC_LOW_RAM_CT && uECC_CONSTANT_TIME) && !(uECC_CONSTANT_TIME && uECC_CACHE_SAFE)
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
    shift = (bitcount_t)((bitcount_t)(num_words * 2 * uECC_WORD_BITS) - mod_bits);
    word_shift = (wordcount_t)(shift / uECC_WORD_BITS);
    bit_shift = (wordcount_t)(shift % uECC_WORD_BITS);
    count = (wordcount_t)(num_words * 2 - word_shift);
    uECC_vli_clear(mod_multiple, word_shift);
    if (bit_shift > 0) {
        for (index = 0; index < (uECC_word_t)count; ++index) {
            mod_multiple[(uECC_word_t)word_shift + index] = (uECC_word_t)((mod[index] << bit_shift) | carry);
            carry = (uECC_word_t)(mod[index] >> (uECC_WORD_BITS - bit_shift));
        }
    } else {
        uECC_vli_set(mod_multiple + word_shift, mod, count);
    }

#if uECC_LOW_RAM_CT && uECC_CONSTANT_TIME
    for (; shift >= 0; --shift) {
        uECC_word_t borrow = 0;
        wordcount_t i;
        for (i = 0; i < num_words * 2; ++i) {
            uECC_word_t a = product[i];
            uECC_word_t b = mod_multiple[i];
            uECC_word_t diff1 = (uECC_word_t)(a - b);
            uECC_word_t diff2 = (uECC_word_t)(diff1 - borrow);
            borrow = (uECC_word_t)((uECC_word_t)uECC_WORD_LT(a, b) |
                                   (uECC_word_t)uECC_WORD_LT(diff1, borrow));
            product[i] = diff2;
        }
        /* Restore product += mod_multiple iff borrow == 1 (cache-safe, zero temp buffer). */
        vli_cadd_masked(product, mod_multiple, ct_bit_mask(borrow),
                        (wordcount_t)(num_words * 2));
        uECC_vli_rshift1(mod_multiple, num_words);
        mod_multiple[num_words - 1] |= (uECC_word_t)(mod_multiple[num_words] << (uECC_WORD_BITS - 1));
        uECC_vli_rshift1(mod_multiple + num_words, num_words);
    }
    uECC_vli_set(result, product, num_words);
#elif uECC_CONSTANT_TIME && uECC_CACHE_SAFE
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
        mod_multiple[num_words - 1] |= (uECC_word_t)(mod_multiple[num_words] << (uECC_WORD_BITS - 1));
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
        mod_multiple[num_words - 1] |= (uECC_word_t)(mod_multiple[num_words] << (uECC_WORD_BITS - 1));
        uECC_vli_rshift1(mod_multiple + num_words, num_words);
    }
    uECC_vli_set(result, v[index], num_words);
#endif
}
#endif /* uECC_ENABLE_VLI_API || L0 || (uECC_HAS_ECDSA && (uECC_OPTIMIZATION_LEVEL == 0)) */

#if uECC_USE_UNIFIED_MONT
/* Shared Montgomery multiply & reduce engine for both field mod-p and ECDSA mod-n:
   reuses the single uECC_vli_mont_redc / uECC_vli_mont_mult kernel and on-the-fly m0inv. */
uECC_NOINLINE
static void vli_montMult_unified(uECC_word_t *result,
                                 const uECC_word_t *left,
                                 const uECC_word_t *right,
                                 const uECC_word_t *mod,
                                 wordcount_t num_words) {
    uECC_mont_inv_t m0inv = vli_mont_m0inv(mod);
#if asm_mont_mult && !asm_mont_mult_8_only
    uECC_vli_mont_mult(result, left, right, mod, m0inv, num_words);
#else
#if asm_mont_mult && asm_mont_mult_8_only
    if (num_words == 8) {
        uECC_vli_mont_mult(result, left, right, mod, m0inv, 8);
        return;
    }
#endif
    {
        uECC_word_t product[2 * uECC_MAX_WORDS];
        uECC_vli_mult(product, left, right, num_words);
        uECC_vli_mont_redc(result, product, mod, m0inv, num_words);
    }
#endif
}

uECC_NOINLINE uECC_MAYBE_UNUSED
static void vli_montReduce_unified(uECC_word_t *result,
                                   const uECC_word_t *left,
                                   const uECC_word_t *mod,
                                   wordcount_t num_words) {
#if asm_mont_mult && !asm_mont_mult_8_only
    uECC_word_t one[uECC_MAX_WORDS];
    uECC_vli_clear(one, num_words);
    one[0] = 1;
    uECC_vli_mont_mult(result, left, one, mod, vli_mont_m0inv(mod), num_words);
#else
    uECC_word_t product[2 * uECC_MAX_WORDS];
    uECC_vli_set(product, left, num_words);
    uECC_vli_clear(product + num_words, num_words);
    uECC_vli_mont_redc(result, product, mod, vli_mont_m0inv(mod), num_words);
#endif
}
#endif /* uECC_USE_UNIFIED_MONT */

#if uECC_HAS_ECDSA && (uECC_OPTIMIZATION_LEVEL >= 1) && uECC_USE_UNIFIED_MONT
#define vli_montMultN(result, left, right, curve, num_n_words) \
    vli_montMult_unified((result), (left), (right), (curve)->n, (num_n_words))
#define vli_montReduceN(result, left, curve, num_n_words) \
    vli_montReduce_unified((result), (left), (curve)->n, (num_n_words))

#elif uECC_HAS_ECDSA && (uECC_OPTIMIZATION_LEVEL >= 1)
/* ---- Montgomery multiplication (used for the arithmetic mod n in ECDSA) ----
   M(a, b) = a * b / R mod n, with R = 2^(uECC_WORD_BITS * num_n_words).
   uECC_MODN_MULT selects the implementation (see optimization-levels.inc):
   0 - word-serial Montgomery multiplication in C (vli_mac).
   2 - full-width Montgomery multiplication on uECC_vli_mult (3 multiplications for M,
       2 for the reduction), with 1 / n mod R precomputed for each curve (ROM). */

#if (uECC_MODN_MULT == 0)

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
    t[num_words - 1] = (uECC_word_t)(t[num_words] + carry);
    t[num_words] = uECC_WORD_LT(t[num_words - 1], carry);
}

/* result = t (num_words + 1 words, t < 2 * mod) reduced mod mod, in constant time. */
static void vli_montFinish(uECC_word_t *result,
                           const uECC_word_t *t,
                           const uECC_word_t *mod,
                           wordcount_t num_words) {
    uECC_word_t borrow = uECC_vli_sub(result, t, mod, num_words);
    uECC_word_t mask = ct_bit_mask((uECC_word_t)(borrow & (t[num_words] ^ 1u))); /* keep t if t < mod */
    wordcount_t i;
    for (i = 0; i < num_words; ++i) {
        result[i] = (uECC_word_t)((t[i] & mask) | (result[i] & (uECC_word_t)~mask));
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
        t[num_words] = (uECC_word_t)(t[num_words] + carry);
        top = uECC_WORD_LT(t[num_words], carry);
        /* t = (t + m * mod) / 2^w; the carry out of t[num_words] becomes the new
           top word. */
        vli_montStep(t, mod, inv, num_words);
        t[num_words] = (uECC_word_t)(t[num_words] + top);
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

#define vli_montMultN(result, left, right, curve, num_n_words) \
    vli_montMult((result), (left), (right), (curve)->n, (num_n_words))
#define vli_montReduceN(result, left, curve, num_n_words) \
    vli_montReduce((result), (left), (curve)->n, (num_n_words))

#else /* uECC_MODN_MULT == 2 */

/* uECC_MODN_RDE - If nonzero, uECC_sign() adds e to r * d before the Montgomery reduction (see
   ecdsa_sign_rde()) instead of reducing e separately: ~0.1-0.2% faster signing, for 70-300 bytes
   of code. */
#ifndef uECC_MODN_RDE
    #define uECC_MODN_RDE 0
#endif
#if (uECC_MODN_RDE < 0) || (uECC_MODN_RDE > 1)
    #error "uECC_MODN_RDE must be 0 or 1"
#endif

/* uECC_MODN_COPY (with uECC_MODN_MULT == 2) - Copies the 1 / n table into RAM for each
   Montgomery reduction (1: on AVR and PIC18, where it is in program memory, which the assembly
   multiplication cannot read), and also n (2: on PIC24, where a multiplication with an operand in
   flash, read through the PSV window, is ~40% slower). */
#ifndef uECC_MODN_COPY
    #if (uECC_PLATFORM == uECC_pic24)
        #define uECC_MODN_COPY 2
    #elif (uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18)
        #define uECC_MODN_COPY 1
    #else
        #define uECC_MODN_COPY 0
    #endif
#endif
#if (uECC_MODN_COPY < 0) || (uECC_MODN_COPY > 2)
    #error "uECC_MODN_COPY must be 0, 1, or 2"
#endif
#if !uECC_MODN_COPY && uECC_MODN_MULT_TABLE && \
    ((uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18))
    #error "uECC_MODN_COPY=0 is not supported on AVR/PIC18 (modn_inv tables are in program memory); use 1"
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
    mask = ct_bit_mask(uECC_vli_sub(result, result, X1 + num_words, num_words));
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

#define vli_montMultN(result, left, right, curve, num_n_words) \
    vli_montMult((result), (left), (right), (curve)->n, (curve)->n_inv, (num_n_words))
#define vli_montReduceN(result, left, curve, num_n_words) \
    vli_montReduce((result), (left), (curve)->n, (curve)->n_inv, (num_n_words))

#endif /* uECC_MODN_MULT == 0 */
#endif /* uECC_HAS_ECDSA && (uECC_OPTIMIZATION_LEVEL >= 1) */

#if uECC_ENABLE_VLI_API || (uECC_HAS_ECDSA && (uECC_OPTIMIZATION_LEVEL == 0))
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
#endif /* uECC_ENABLE_VLI_API || (uECC_HAS_ECDSA && (uECC_OPTIMIZATION_LEVEL == 0)) */

#if uECC_HAS_WEIERSTRASS
#if uECC_USE_UNIFIED_MONT
uECC_NOINLINE uECC_MAYBE_UNUSED
static void vli_field_mmod_unified(uECC_word_t *result,
                                   uECC_word_t *product,
                                   uECC_Curve curve) {
    uECC_vli_mont_redc(result, product, curve->p, vli_mont_m0inv(curve->p),
                       uECC_CURVE_NUM_WORDS(curve));
}
    #define vli_field_mmod(result, product, curve) \
        vli_field_mmod_unified((result), (product), (curve))
#elif (uECC_OPTIMIZATION_LEVEL > 0)
#if uECC_SINGLE_CURVE
    #define vli_field_mmod(result, product, curve) uECC_SINGLE_MMOD_FAST((result), (product))
#else
    #define vli_field_mmod(result, product, curve) (curve)->mmod_fast((result), (product))
#endif
#else
    #define vli_field_mmod(result, product, curve) \
        uECC_vli_mmod((result), (product), (curve)->p, uECC_CURVE_NUM_WORDS(curve))
#endif

#if uECC_USE_MCU_WEIER_FUSED && uECC_MULTI_CURVE
uECC_NOINLINE uECC_MAYBE_UNUSED
static void vli_field_mult_generic(uECC_word_t *result,
                                   const uECC_word_t *left,
                                   const uECC_word_t *right,
                                   uECC_Curve curve) {
    uECC_word_t product[2 * uECC_MAX_WORDS];
    uECC_vli_mult(product, left, right, uECC_CURVE_NUM_WORDS(curve));
    vli_field_mmod(result, product, curve);
}
#endif

#if uECC_USE_UNIFIED_MONT
uECC_NOINLINE
#endif
static void vli_field_mult(uECC_word_t *result,
                           const uECC_word_t *left,
                           const uECC_word_t *right,
                           uECC_Curve curve) {
    (void)curve;
#if uECC_USE_UNIFIED_MONT
    vli_montMult_unified(result, left, right, curve->p, uECC_CURVE_NUM_WORDS(curve));
#else /* !uECC_USE_UNIFIED_MONT */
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
#if uECC_USE_MCU_WEIER_FUSED && uECC_MULTI_CURVE
    vli_field_mult_generic(result, left, right, curve);
#else
    {
        uECC_word_t product[2 * uECC_MAX_WORDS];
        uECC_vli_mult(product, left, right, uECC_CURVE_NUM_WORDS(curve));
        vli_field_mmod(result, product, curve);
    }
#endif
#endif /* uECC_USE_UNIFIED_MONT */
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
#if uECC_USE_MCU_WEIER_FUSED && uECC_MULTI_CURVE
uECC_NOINLINE uECC_MAYBE_UNUSED
static void vli_field_square_generic(uECC_word_t *result,
                                     const uECC_word_t *left,
                                     uECC_Curve curve) {
    uECC_word_t product[2 * uECC_MAX_WORDS];
    uECC_vli_square(product, left, uECC_CURVE_NUM_WORDS(curve));
    vli_field_mmod(result, product, curve);
}
#endif

#if uECC_USE_UNIFIED_MONT
uECC_NOINLINE
#endif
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
#if asm_mont_square && uECC_USE_UNIFIED_MONT
#if !asm_mont_square_8_only || (!uECC_SUPPORTS_160 && !uECC_SUPPORTS_192 && !uECC_SUPPORTS_224 && !uECC_SUPPORTS_384)
    if (1)
#else
    if (uECC_CURVE_NUM_WORDS(curve) == 8)
#endif
    {
        uECC_vli_mont_square(result, left, curve->p, vli_mont_m0inv(curve->p), uECC_CURVE_NUM_WORDS(curve));
        return;
    }
#elif asm_mont_square && uECC_USE_BRAINPOOL_MONT
#if !uECC_SUPPORTS_secp160r1 && !uECC_SUPPORTS_secp192r1 && !uECC_SUPPORTS_secp224r1 && \
    !uECC_SUPPORTS_secp256r1 && !uECC_SUPPORTS_secp256k1 && !uECC_SUPPORTS_secp384r1 && \
    (!asm_mont_square_8_only || !uECC_SUPPORTS_brainpoolP384r1)
    if (1)
#else
    if (curve->mont_m0inv
#if asm_mont_square_8_only
        && (uECC_CURVE_NUM_WORDS(curve) == 8)
#endif
    )
#endif
    {
        uECC_vli_mont_square(result, left, curve->p, curve->mont_m0inv, uECC_CURVE_NUM_WORDS(curve));
        return;
    }
#endif
#if uECC_USE_MCU_WEIER_FUSED && uECC_MULTI_CURVE
    vli_field_square_generic(result, left, curve);
#else
    {
        uECC_word_t product[2 * uECC_MAX_WORDS];
        uECC_vli_square(product, left, uECC_CURVE_NUM_WORDS(curve));
        vli_field_mmod(result, product, curve);
    }
#endif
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
            (uECC_word_t)(mask >> ((bitcount_t)(top_words * uECC_WORD_BITS - num_bits)));
#else
        if (!g_rng_function((uint8_t *)random, (unsigned)(num_words * uECC_WORD_SIZE))) {
            return 0;
        }
        random[num_words - 1] &=
            (uECC_word_t)(mask >> ((bitcount_t)(num_words * uECC_WORD_BITS - num_bits)));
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

#if uECC_PACK_CURVE_PARAMS
static void pic18_copy_rom_bytes(uint8_t *dst, const uint8_t *src, uint8_t n) {
    uint8_t i;
    for (i = 0; i < n; ++i) {
        dst[i] = src[i];
    }
}

static uECC_Curve load_curve(uECC_Curve curve) {
    if (curve != g_curve_loaded && curve != &g_curve_ram) {
        const struct uECC_Curve_rom_t *rom = (const struct uECC_Curve_rom_t *)(const void *)curve;
        const uint8_t *bp = rom->blob;
        uint8_t nw, nnw;
        pic18_copy_rom_bytes((uint8_t *)&g_curve_ram, (const uint8_t *)rom,
                             (uint8_t)((const uint8_t *)&rom->blob - (const uint8_t *)rom));
        nw = (uint8_t)g_curve_ram.num_words;
        nnw = (uint8_t)BITS_TO_WORDS(g_curve_ram.num_n_bits);
        pic18_copy_rom_bytes(g_curve_ram.p, bp, nw);
        bp += nw;
        pic18_copy_rom_bytes(g_curve_ram.n, bp, nnw);
        bp += nnw;
        pic18_copy_rom_bytes(g_curve_ram.G, bp, (uint8_t)(2u * nw));
        bp += (uint8_t)(2u * nw);
        pic18_copy_rom_bytes(g_curve_ram.b, bp, nw);
        g_curve_loaded = curve;
    }
    return &g_curve_ram;
}
#else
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
#endif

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

#if uECC_NEED_JACOBIAN_DBL
/* Modify (x1, y1) => (x1 * z^2, y1 * z^3) */
#if uECC_POINT_VM
uECC_NOINLINE
#endif
static void apply_z(uECC_word_t * X1,
                    uECC_word_t * Y1,
                    const uECC_word_t * const Z,
                    uECC_Curve curve) {
    uECC_word_t t1[uECC_MAX_WORDS];

#if uECC_POINT_VM
    /* regs: 0=X1, 1=Y1, 2=Z, 3=t1 */
    static const uint8_t prog[] uECC_COMB_PROGMEM = {
        uECC_VM_SQR(3, 2),    /* t1 = z^2 */
        uECC_VM_MUL(0, 0, 3), /* X1 = x1 * z^2 */
        uECC_VM_MUL(3, 3, 2), /* t1 = z^3 */
        uECC_VM_MUL(1, 1, 3), /* Y1 = y1 * z^3 */
        uECC_VM_END
    };
    uECC_word_t *regs[4] = {X1, Y1, (uECC_word_t *)Z, t1};
    uECC_point_vm_exec(prog, regs, curve);
#else
    vli_field_square(t1, Z, curve);    /* z^2 */
    vli_field_mult(X1, X1, t1, curve); /* x1 * z^2 */
    vli_field_mult(t1, t1, Z, curve);  /* z^3 */
    vli_field_mult(Y1, Y1, t1, curve); /* y1 * z^3 */
#endif
}
#endif /* uECC_NEED_JACOBIAN_DBL */



#if uECC_MULT_WINDOW || uECC_HAS_ECDSA || uECC_ENABLE_VLI_API
/* Input P = (x1, y1, Z), Q = (x2, y2, Z)
   Output P' = (x1', y1', Z3), P + Q = (x3, y3, Z3)
   or P => P', Q => P + Q
   sub = x1' - x3.
*/
uECC_MAYBE_UNUSED
#if uECC_POINT_VM
uECC_NOINLINE
#endif
static void XYcZ_add(uECC_word_t * X1,
                     uECC_word_t * Y1,
                     uECC_word_t * X2,
                     uECC_word_t * Y2,
                     uECC_word_t * sub,
                     uECC_Curve curve) {
    /* t1 = X1, t2 = Y1, t3 = X2, t4 = Y2 */
    uECC_word_t t5[uECC_MAX_WORDS];
#if uECC_POINT_VM
    /* regs: 0=X1, 1=Y1, 2=X2, 3=Y2, 4=sub, 5=t5 (sub may alias X1) */
    static const uint8_t prog[] uECC_COMB_PROGMEM = {
        uECC_VM_SUB(5, 2, 0), /* t5 = x2 - x1 */
        uECC_VM_SQR(5, 5),    /* t5 = (x2 - x1)^2 = A */
        uECC_VM_MUL(0, 0, 5), /* X1 = x1*A = B */
        uECC_VM_MUL(2, 2, 5), /* X2 = x2*A = C */
        uECC_VM_SUB(3, 3, 1), /* Y2 = y2 - y1 */
        uECC_VM_SQR(5, 3),    /* t5 = (y2 - y1)^2 = D */
        uECC_VM_SUB(5, 5, 0), /* t5 = D - B */
        uECC_VM_SUB(5, 5, 2), /* t5 = D - B - C = x3 */
        uECC_VM_SUB(2, 2, 0), /* X2 = C - B */
        uECC_VM_MUL(1, 1, 2), /* Y1 = y1*(C - B) */
        uECC_VM_SUB(4, 0, 5), /* sub = B - x3 */
        uECC_VM_MUL(3, 3, 4), /* Y2 = (y2 - y1)*(B - x3) */
        uECC_VM_SUB(3, 3, 1), /* Y2 = y3 */
        uECC_VM_SET(2, 5),    /* X2 = x3 */
        uECC_VM_END
    };
    uECC_word_t *regs[6] = {X1, Y1, X2, Y2, sub, t5};
    uECC_point_vm_exec(prog, regs, curve);
#else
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
#endif
}
#endif /* XYcZ_add */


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
    uECC_word_t mask = ct_bit_mask(swap);
    wordcount_t i;
    for (i = 0; i < num_words; ++i) {
        uECC_word_t t = (uECC_word_t)((a[i] ^ b[i]) & mask);
        a[i] = (uECC_word_t)(a[i] ^ t);
        b[i] = (uECC_word_t)(b[i] ^ t);
    }
}
#endif /* !asm_ct_cswap */
#endif /* uECC_PTR_SWAP */

static uECC_word_t ct_vli_is_zero_mask(const uECC_word_t *vli, wordcount_t num_words);

/* Constant-time masked copy: dst = mask ? src : dst (mask must be 0 or all-ones). */
static void hamburg_ct_cmov(uECC_word_t *dst,
                            const uECC_word_t *src,
                            uECC_word_t mask,
                            wordcount_t num_words) {
    wordcount_t i;
    uECC_BARRIER_G(mask);
    for (i = 0; i < num_words; ++i) {
        dst[i] ^= (uECC_word_t)((dst[i] ^ src[i]) & mask);
    }
}

/* Constant-time word-wise AND mask: dst[i] &= mask. */
static void hamburg_ct_and(uECC_word_t *dst,
                           uECC_word_t mask,
                           wordcount_t num_words) {
    wordcount_t i;
    uECC_BARRIER_G(mask);
    for (i = 0; i < num_words; ++i) {
        dst[i] &= mask;
    }
}

/* On desktop 64-bit targets where vli_field_mult/square are inlined asm, keep cold
   setup/finalize calls out-of-line so they do not duplicate ~15 inline copies. */
#if (uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64)
uECC_NOINLINE static void hamburg_mul_cold(uECC_word_t *r,
                                           const uECC_word_t *a,
                                           const uECC_word_t *b,
                                           uECC_Curve curve) {
    vli_field_mult(r, a, b, curve);
}
uECC_NOINLINE static void hamburg_sqr_cold(uECC_word_t *r,
                                           const uECC_word_t *a,
                                           uECC_Curve curve) {
    vli_field_square(r, a, curve);
}
#else
#define hamburg_mul_cold vli_field_mult
#define hamburg_sqr_cold vli_field_square
#endif

/* Compute out = 3 * in mod p using scratch (scratch must not alias in or out; out may alias in). */
static void hamburg_mod_mul3(uECC_word_t *out,
                             const uECC_word_t *in,
                             uECC_word_t *scratch,
                             const uECC_word_t *p,
                             wordcount_t num_words) {
    uECC_vli_modAdd(scratch, in, in, p, num_words);
    uECC_vli_modAdd(out, scratch, in, p, num_words);
}

/* Compute out = 3 * xP^2 + a in internal field domain (standard or Montgomery).
   out, xP, and scratch must not alias each other. */
static void hamburg_tangent_num(uECC_word_t *out,
                                const uECC_word_t *xP,
                                uECC_word_t *scratch,
                                uECC_Curve curve) {
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);
    const uECC_word_t *p = curve->p;
    hamburg_sqr_cold(scratch, xP, curve);                 /* scratch = xP^2 */
    uECC_vli_modAdd(out, scratch, scratch, p, num_words); /* out = 2 * xP^2 */
    uECC_vli_modAdd(out, out, scratch, p, num_words);     /* out = 3 * xP^2 */
#if uECC_SUPPORTS_GENERIC_A
    if (uECC_IS_BRAINPOOL(curve)) {
#if (uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18)
        mont_load_const(scratch, curve->a_coeff, num_words);
        uECC_vli_modAdd(out, out, scratch, p, num_words);
#else
        uECC_vli_modAdd(out, out, curve->a_coeff, p, num_words);
#endif
        return;
    }
#endif
#if uECC_SUPPORTS_A_MINUS_3
    if (!uECC_IS_SECP256K1(curve)) {
        vli_field_set_one(scratch, curve);                /* scratch = 1 */
        uECC_vli_modSub(out, out, scratch, p, num_words);
        uECC_vli_modSub(out, out, scratch, p, num_words);
        uECC_vli_modSub(out, out, scratch, p, num_words); /* out = 3 * xP^2 - 3 */
    }
#endif
}

/* Complete Co-Z Montgomery ladder (Hamburg, TCHES 2020 / ePrint 2020/437):
   State (X0, X1, M, YP) = ((xQ - xP)*Z^2, (xR - xP)*Z^2, m*Z, 2*yP*Z^3) where Q - R = +/-P
   and the line through P, Q (or -Q), -R (or R) has slope m. Each ladder step updates
   (Q, R) -> (Q + R, 2*R) in 8M + 3S + 7A using 6 field registers total (X[2], M, YP, t1, t2).
   Handles all regularized scalars k in 1..n-1 (including 1, n-2, n-1) and xP == 0 in constant time.
   result may overlap point. */

/* Marked uECC_NOINLINE so L3+ single-caller LTO builds do not inline the ladder's
   ~5-word-array frame into uECC_shared_secret() (where it would stay live during
   valid_point_internal()) or upward into callers. */
uECC_NOINLINE
static void EccPoint_mult(uECC_word_t * result,
                          const uECC_word_t * point,
                          const uECC_word_t * scalar,
                          const uECC_word_t * initial_Z,
                          bitcount_t num_bits,
                          uECC_Curve curve) {
    {
    uECC_word_t X[2][uECC_MAX_WORDS];
    uECC_word_t M[uECC_MAX_WORDS];
    uECC_word_t YP[uECC_MAX_WORDS];
    uECC_word_t t1[uECC_MAX_WORDS];
    uECC_word_t t2[uECC_MAX_WORDS];
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);
    const uECC_word_t *p = curve->p;
    bitcount_t i;
    uECC_word_t b;
    uECC_word_t zero_mask;
#if uECC_POINT_VM
    uECC_word_t *vm_regs[6] = {X[0], X[1], M, YP, t1, t2};
#if !uECC_PTR_SWAP
    uECC_word_t prev_b = 1;
#endif
#elif uECC_PTR_SWAP
    uECC_word_t *x_qp, *x_rp;
#else
    uECC_word_t prev_b = 1;
    uECC_word_t *x_qp = X[0];
    uECC_word_t *x_rp = X[1];
#endif

    /* Setup state for (Q = P, R = 2P) at Z0 = 2*yP (tangent line at P):
       M = 3*xP^2 + a, X0 = 0, X1 = M^2 - 3*xP*Z0^2, YP = Z0^4. */
    vli_field_point_to_internal(t1, t2, point, curve);    /* t1 = xP, t2 = yP */
    hamburg_tangent_num(M, t1, X[0], curve);              /* M = 3*xP^2 + a */
#if uECC_POINT_VM
    {
        /* vm_regs: 0=X[0], 1=X[1], 2=M, 3=YP, 4=t1, 5=t2 */
        static const uint8_t prog_init[] uECC_COMB_PROGMEM = {
            uECC_VM_ADD(5, 5, 5), /* t2 = Z0 = 2*yP */
            uECC_VM_SQR(5, 5),    /* t2 = Z0^2 */
            uECC_VM_SQR(3, 5),    /* YP = Z0^4 */
            uECC_VM_MUL(4, 4, 5), /* t1 = xP * Z0^2 */
            uECC_VM_ADD(5, 4, 4), /* t2 = 2 * xP * Z0^2 */
            uECC_VM_ADD(4, 4, 5), /* t1 = 3 * xP * Z0^2 */
            uECC_VM_SQR(1, 2),    /* X[1] = M^2 */
            uECC_VM_SUB(1, 1, 4), /* X[1] = M^2 - 3*xP*Z0^2 */
            uECC_VM_END
        };
        uECC_point_vm_exec(prog_init, vm_regs, curve);
    }
    uECC_vli_clear(X[0], num_words);                      /* X[0] = (x_P - xP) * Z0^2 = 0 */

    /* Apply projective Z blinding when initial_Z is provided. */
    if (initial_Z) {
        static const uint8_t prog_blind[] uECC_COMB_PROGMEM = {
            uECC_VM_MUL(2, 2, 5), /* M * z */
            uECC_VM_SQR(4, 5),    /* z^2 */
            uECC_VM_MUL(1, 1, 4), /* X1 * z^2 */
            uECC_VM_MUL(4, 4, 5), /* z^3 */
            uECC_VM_MUL(3, 3, 4), /* YP * z^3 */
            uECC_VM_END
        };
        vm_regs[5] = (uECC_word_t *)initial_Z;
        uECC_point_vm_exec(prog_blind, vm_regs, curve);
        vm_regs[5] = t2;
    }

    /* Main ladder loop: 8M + 3S + 7A per bit. */
    {
        /* vm_regs: 0=x_qp, 1=x_rp, 2=M, 3=YP, 4=t1, 5=t2 */
        static const uint8_t prog_step[] uECC_COMB_PROGMEM = {
            uECC_VM_MUL(4, 2, 1), /* M1: t1   = M * XRP */
            uECC_VM_ADD(4, 4, 4), /* A1: t1   = 2 * M * XRP */
            uECC_VM_ADD(4, 4, 3), /* A2: t1   = YR = YP + 2 * M * XRP */
            uECC_VM_SUB(0, 0, 1), /* A3: x_qp = E = XQP - XRP */
            uECC_VM_MUL(5, 4, 0), /* M2: t2   = F = YR * E */
            uECC_VM_SQR(0, 0),    /* S1: x_qp = GL = E^2 */
            uECC_VM_MUL(1, 1, 0), /* M3: x_rp = XRP' = XRP * GL */
            uECC_VM_MUL(2, 2, 5), /* M4: M    = M' = M * F */
            uECC_VM_MUL(5, 5, 0), /* M5: t2   = F * GL */
            uECC_VM_MUL(3, 3, 5), /* M6: YP   = YP' = YP * F * GL */
            uECC_VM_SQR(4, 4),    /* S2: t1   = H = YR^2 */
            uECC_VM_ADD(0, 4, 2), /* A4: x_qp = K = H + M' */
            uECC_VM_ADD(5, 0, 2), /* A5: t2   = L = K + M' */
            uECC_VM_SUB(2, 1, 0), /* A6: M    = M'' = XRP' - K */
            uECC_VM_MUL(0, 4, 5), /* M7: x_qp = XSP = H * L */
            uECC_VM_SQR(1, 1),    /* S3: x_rp = XRP'^2 */
            uECC_VM_ADD(1, 1, 3), /* A7: x_rp = XTP = XRP'^2 + YP' */
            uECC_VM_MUL(3, 3, 4), /* M8: YP   = YP'' = YP' * H */
            uECC_VM_END
        };
        for (i = (bitcount_t)(num_bits - 2); i >= 0; --i) {
            b = vli_bit(scalar, i);
#if uECC_PTR_SWAP
            select_ptr(b, X[0], X[1], &vm_regs[0], &vm_regs[1]);
#else
            ct_cswap(X[0], X[1], (uECC_word_t)(prev_b ^ b), num_words);
            prev_b = b;
#endif
            uECC_point_vm_exec(prog_step, vm_regs, curve);
        }
#if uECC_PTR_SWAP
        vm_regs[0] = X[0];
        vm_regs[1] = X[1];
#endif
    }
#else
    uECC_vli_modAdd(t2, t2, t2, p, num_words);            /* t2 = Z0 = 2*yP */
    hamburg_sqr_cold(t2, t2, curve);                      /* t2 = Z0^2 */
    hamburg_sqr_cold(YP, t2, curve);                      /* YP = Z0^4 = 2*yP*Z0^3 */
    hamburg_mul_cold(t1, t1, t2, curve);                  /* t1 = xP * Z0^2 */
    hamburg_mod_mul3(t1, t1, t2, p, num_words);           /* t1 = 3*xP*Z0^2 */
    hamburg_sqr_cold(X[1], M, curve);                     /* X[1] = M^2 */
    uECC_vli_modSub(X[1], X[1], t1, p, num_words);        /* X[1] = (x_{2P} - xP) * Z0^2 */
    uECC_vli_clear(X[0], num_words);                      /* X[0] = (x_P - xP) * Z0^2 = 0 */

    /* Apply projective Z blinding when initial_Z is provided. */
    if (initial_Z) {
        hamburg_mul_cold(M, M, initial_Z, curve);         /* M * z */
        hamburg_sqr_cold(t1, initial_Z, curve);           /* z^2 */
        hamburg_mul_cold(X[1], X[1], t1, curve);          /* X1 * z^2 (X0 == 0) */
        hamburg_mul_cold(t1, t1, initial_Z, curve);       /* z^3 */
        hamburg_mul_cold(YP, YP, t1, curve);              /* YP * z^3 */
    }

    /* Main ladder loop: 8M + 3S + 7A per bit. */
    for (i = (bitcount_t)(num_bits - 2); i >= 0; --i) {
        b = vli_bit(scalar, i);
#if uECC_PTR_SWAP
        select_ptr(b, X[0], X[1], &x_qp, &x_rp);
#else
        ct_cswap(X[0], X[1], (uECC_word_t)(prev_b ^ b), num_words);
        prev_b = b;
#endif
        vli_field_mult(t1, M, x_rp, curve);               /* M1: t1   = M * XRP */
        uECC_vli_modAdd(t1, t1, t1, p, num_words);        /* A1: t1   = 2 * M * XRP */
        uECC_vli_modAdd(t1, t1, YP, p, num_words);        /* A2: t1   = YR = YP + 2 * M * XRP */
        uECC_vli_modSub(x_qp, x_qp, x_rp, p, num_words);  /* A3: x_qp = E = XQP - XRP */
        vli_field_mult(t2, t1, x_qp, curve);              /* M2: t2   = F = YR * E */
        vli_field_square(x_qp, x_qp, curve);              /* S1: x_qp = GL = E^2 */
        vli_field_mult(x_rp, x_rp, x_qp, curve);          /* M3: x_rp = XRP' = XRP * GL */
        vli_field_mult(M, M, t2, curve);                  /* M4: M    = M' = M * F */
        vli_field_mult(t2, t2, x_qp, curve);              /* M5: t2   = F * GL */
        vli_field_mult(YP, YP, t2, curve);                /* M6: YP   = YP' = YP * F * GL */
        vli_field_square(t1, t1, curve);                  /* S2: t1   = H = YR^2 */
        uECC_vli_modAdd(x_qp, t1, M, p, num_words);       /* A4: x_qp = K = H + M' */
        uECC_vli_modAdd(t2, x_qp, M, p, num_words);       /* A5: t2   = L = K + M' */
        uECC_vli_modSub(M, x_rp, x_qp, p, num_words);     /* A6: M    = M'' = XRP' - K */
        vli_field_mult(x_qp, t1, t2, curve);              /* M7: x_qp = XSP = H * L */
        vli_field_square(x_rp, x_rp, curve);              /* S3: x_rp = XRP'^2 */
        uECC_vli_modAdd(x_rp, x_rp, YP, p, num_words);    /* A7: x_rp = XTP = XRP'^2 + YP' */
        vli_field_mult(YP, YP, t1, curve);                /* M8: YP   = YP'' = YP' * H */
    }
#endif

#if !uECC_PTR_SWAP
    ct_cswap(X[0], X[1], (uECC_word_t)(prev_b ^ 1u), num_words);
#endif

    /* Finalize: recover 1/Z and affine (xQ, yQ) = k * P.
       For regularized scalars k in 1..n-1, YP == 0 iff k_reg in {2n-2, 2n-1, 2n, 2n+1}
       (i.e. k in {n-2, n-1, 0, 1}), distinguished in constant time by bits (b1, b0). */
    zero_mask = ct_vli_is_zero_mask(YP, num_words);

#if uECC_SUPPORTS_secp160r1 || uECC_SUPPORTS_secp192r1 || \
    uECC_SUPPORTS_secp256r1 || uECC_SUPPORTS_secp384r1
    {
        uECC_word_t x_is_zero = uECC_vli_isZero(point, num_words);
        if (x_is_zero) {
            /* Input point has xP == 0 (all supported curves admitting xP == 0 have a == -3):
               A4 = X0 * X1 + M * YP = a * Z^4 = -3 * Z^4, so -A4 = 3 * Z^4 and
               1/Z = (3 * YP) / (2 * yP * (-A4)). */
            hamburg_mul_cold(t1, X[0], X[1], curve);      /* t1 = X0 * X1 */
            hamburg_mul_cold(t2, M, YP, curve);           /* t2 = M * YP */
            uECC_vli_modAdd(t1, t1, t2, p, num_words);    /* t1 = A4 = -3 * Z^4 */
            uECC_vli_clear(t2, num_words);
            uECC_vli_modSub(t1, t2, t1, p, num_words);    /* t1 = -A4 = 3 * Z^4 */
            hamburg_mod_mul3(X[1], YP, t2, p, num_words); /* X[1] = num_norm = 3 * YP */
        } else {
            /* xP != 0: C = M^2 - X0 - X1 = 3 * xP * Z^2, so
               1/Z = (2 * yP * C) / (3 * xP * YP). */
            hamburg_sqr_cold(t2, M, curve);               /* t2 = M^2 */
            uECC_vli_modSub(t2, t2, X[0], p, num_words);  /* t2 = M^2 - X0 */
            uECC_vli_modSub(X[1], t2, X[1], p, num_words); /* X[1] = C = M^2 - X0 - X1 */
            vli_field_x_to_internal(t1, point, curve);    /* t1 = xP */
            hamburg_mul_cold(YP, YP, t1, curve);          /* YP = xP * YP */
            hamburg_mod_mul3(YP, YP, t1, p, num_words);   /* YP = D_norm = 3 * xP * YP */
        }
        vli_field_y_to_internal(t2, point + num_words, curve); /* t2 = yP */
        uECC_vli_modAdd(t2, t2, t2, p, num_words);        /* t2 = 2 * yP */
        hamburg_mul_cold(x_is_zero ? YP : X[1], x_is_zero ? t1 : X[1], t2, curve);
    }
#else
    /* xP != 0: C = M^2 - X0 - X1 = 3 * xP * Z^2, so 1/Z = (2 * yP * C) / (3 * xP * YP). */
    hamburg_sqr_cold(t2, M, curve);                       /* t2 = M^2 */
    uECC_vli_modSub(t2, t2, X[0], p, num_words);          /* t2 = M^2 - X0 */
    uECC_vli_modSub(X[1], t2, X[1], p, num_words);        /* X[1] = C = M^2 - X0 - X1 */
    vli_field_x_to_internal(t1, point, curve);            /* t1 = xP */
    hamburg_mul_cold(YP, YP, t1, curve);                  /* YP = xP * YP */
    hamburg_mod_mul3(YP, YP, t1, p, num_words);           /* YP = D_norm = 3 * xP * YP */
    vli_field_y_to_internal(t2, point + num_words, curve); /* t2 = yP */
    uECC_vli_modAdd(t2, t2, t2, p, num_words);            /* t2 = 2 * yP */
    hamburg_mul_cold(X[1], X[1], t2, curve);              /* X[1] = num_norm = 2 * yP * C */
#endif

    {
        uECC_word_t b0 = vli_bit(scalar, 0);
        uECC_word_t b1 = vli_bit(scalar, 1);
        uECC_word_t m_b0, m_b1, is_m2P, is_mP, is_O, clear_dx_mask, keep_res_mask;
        uECC_BARRIER_R(b0);
        uECC_BARRIER_R(b1);
        m_b0 = (uECC_word_t)((uECC_word_t)0 - b0);
        m_b1 = (uECC_word_t)((uECC_word_t)0 - b1);
        is_m2P = (uECC_word_t)(zero_mask & (uECC_word_t)~m_b1 & (uECC_word_t)~m_b0);
        is_mP  = (uECC_word_t)(zero_mask & (uECC_word_t)~m_b1 & m_b0);
        is_O   = (uECC_word_t)(zero_mask & m_b1 & (uECC_word_t)~m_b0);
        clear_dx_mask = (uECC_word_t)~(uECC_word_t)(zero_mask & (uECC_word_t)~is_m2P);
        keep_res_mask = (uECC_word_t)~is_O;

        hamburg_ct_cmov(YP, t2, zero_mask, num_words);    /* denom = zero_mask ? 2*yP : D_norm */
        vli_field_set_one(t1, curve);
        hamburg_ct_cmov(X[1], t1, zero_mask, num_words);  /* num   = zero_mask ? 1    : num_norm */
        vli_field_inv(YP, curve);                         /* YP = 1 / denom (never 0) */
        hamburg_mul_cold(YP, X[1], YP, curve);            /* YP = invZ (or 1 / (2*yP)) */

        vli_field_x_to_internal(X[1], point, curve);      /* X[1] = xP */
        hamburg_tangent_num(t1, X[1], t2, curve);         /* t1 = 3*xP^2 + a */
        hamburg_ct_cmov(M, t1, is_m2P, num_words);        /* M = is_m2P ? (3*xP^2 + a) : M */
        hamburg_mul_cold(M, M, YP, curve);                /* M = m = M/Z (or m0 for -2P) */

#if uECC_POINT_VM
        {
            static const uint8_t prog_fin[] uECC_COMB_PROGMEM = {
                uECC_VM_SQR(3, 3),    /* YP = invZ^2 */
                uECC_VM_MUL(4, 0, 3), /* t1 = normal dx = X0 * invZ^2 */
                uECC_VM_ADD(5, 1, 1), /* t2 = 2*xP */
                uECC_VM_ADD(3, 1, 5), /* YP = 3*xP */
                uECC_VM_SQR(5, 2),    /* t2 = m0^2 */
                uECC_VM_SUB(5, 5, 3), /* t2 = m0^2 - 3*xP */
                uECC_VM_END
            };
            uECC_point_vm_exec(prog_fin, vm_regs, curve);
        }
#else
        hamburg_sqr_cold(YP, YP, curve);                  /* YP = invZ^2 */
        hamburg_mul_cold(t1, X[0], YP, curve);            /* t1 = normal dx = X0 * invZ^2 */
        hamburg_mod_mul3(YP, X[1], t2, p, num_words);     /* YP = 3*xP */
        hamburg_sqr_cold(t2, M, curve);                   /* t2 = m0^2 */
        uECC_vli_modSub(t2, t2, YP, p, num_words);        /* t2 = m0^2 - 3*xP */
#endif
        hamburg_ct_cmov(t1, t2, is_m2P, num_words);       /* t1 = is_m2P ? (m0^2 - 3*xP) : dx */
        hamburg_ct_and(t1, clear_dx_mask, num_words);     /* 0 for +P, -P, O */

        uECC_vli_modAdd(X[0], X[1], t1, p, num_words);    /* X[0] = xQ = xP + dx */
        vli_field_y_to_internal(X[1], point + num_words, curve); /* X[1] = yP */
        hamburg_mul_cold(t2, M, t1, curve);               /* t2 = m * dx */
        uECC_vli_modAdd(t2, t2, X[1], p, num_words);      /* t2 = yQ = yP + m * dx */
        uECC_vli_clear(t1, num_words);
        uECC_vli_modSub(t1, t1, t2, p, num_words);        /* t1 = -yQ mod p */
        hamburg_ct_cmov(t2, t1, is_mP, num_words);        /* negate y for k = n - 1 */
        hamburg_ct_and(X[0], keep_res_mask, num_words);
        hamburg_ct_and(t2, keep_res_mask, num_words);
        vli_field_point_from_internal(result, X[0], t2, curve);
    }
    }
}
#endif /* !uECC_MULT_WINDOW */

#define uECC_COMB_BRANCHLESS uECC_FIXED_BASE_COMB

#if uECC_POINT_VM && (uECC_MULT_WINDOW || uECC_FIXED_BASE_COMB || uECC_WEIER_DESKTOP_ACTIVE)
/* regs pre:  0=X1, 1=Y1, 2=Z1, 3=t1, 4=t2, 5=x2, 6=y2
   regs post: 0=X1, 1=Y1, 2=Z1, 3=t1, 4=t2, 5=t3, 6=t4 */
static const uint8_t prog_madd_pre[] uECC_COMB_PROGMEM = {
    uECC_VM_SQR(3, 2),    /* t1 = Z1^2 */
    uECC_VM_MUL(4, 3, 2), /* t2 = Z1^3 */
    uECC_VM_MUL(3, 3, 5), /* t1 = U2 = x2 * Z1^2 */
    uECC_VM_MUL(4, 4, 6), /* t2 = S2 = y2 * Z1^3 */
    uECC_VM_SUB(3, 3, 0), /* t1 = H = U2 - X1 */
    uECC_VM_SUB(4, 4, 1), /* t2 = R = S2 - Y1 */
    uECC_VM_END
};
static const uint8_t prog_madd_post[] uECC_COMB_PROGMEM = {
    uECC_VM_MUL(2, 2, 3), /* Z3 = Z1 * H */
    uECC_VM_SQR(5, 3),    /* t3 = H^2 */
    uECC_VM_MUL(6, 5, 3), /* t4 = H^3 */
    uECC_VM_MUL(5, 5, 0), /* t3 = X1 * H^2 */
    uECC_VM_SQR(0, 4),    /* X1 = R^2 */
    uECC_VM_SUB(0, 0, 6), /* R^2 - H^3 */
    uECC_VM_ADD(3, 5, 5), /* t1 = 2 * X1 * H^2 */
    uECC_VM_SUB(0, 0, 3), /* X3 = R^2 - H^3 - 2*X1*H^2 */
    uECC_VM_SUB(5, 5, 0), /* t3 = X1 * H^2 - X3 */
    uECC_VM_MUL(5, 5, 4), /* t3 = R * (X1 * H^2 - X3) */
    uECC_VM_MUL(6, 6, 1), /* t4 = Y1 * H^3 */
    uECC_VM_SUB(1, 5, 6), /* Y3 = R * (X1 * H^2 - X3) - Y1 * H^3 */
    uECC_VM_END
};
#endif

#if 1 /* always needed for Hamburg Co-Z / windowed / comb / desktop */
/* Constant-time all-ones mask iff v == 0. */
uECC_INLINE uECC_word_t ct_is_zero_mask(uECC_word_t v) {
    uECC_word_t mask = (uECC_word_t)(ct_is_nonzero_bit(v) - (uECC_word_t)1u);
    uECC_BARRIER_G(mask);
    return mask;
}

#if 1 /* always needed for Hamburg Co-Z / windowed / comb / desktop */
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
#endif

#if uECC_MULT_WINDOW || uECC_COMB_BRANCHLESS || uECC_WEIER_DESKTOP_ACTIVE
#if (uECC_COMB_BRANCHLESS && !uECC_USE_RCB_COMB_ENDGAME && (uECC_FIXED_BASE_COMB >= 2)) || uECC_USE_SECP256K1_GLV_ECDH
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
#if uECC_POINT_VM
    {
        uECC_word_t *regs[7] = {X1, Y1, Z1, t1, t2, (uECC_word_t *)x2, (uECC_word_t *)y2};
        (void)p;
        uECC_point_vm_exec(prog_madd_pre, regs, curve);
        for (i = 0; i < nw; ++i) {
            hs_or |= t1[i] | t2[i];
        }
        regs[5] = t3;
        regs[6] = t4;
        uECC_point_vm_exec(prog_madd_post, regs, curve);
    }
#else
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
#endif
    return ct_is_zero_mask(hs_or);
}

#if uECC_MULT_WINDOW || uECC_WEIER_DESKTOP_ACTIVE || (uECC_COMB_BRANCHLESS && !uECC_USE_RCB_COMB_ENDGAME)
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
#if (uECC_COMB_BRANCHLESS && !uECC_USE_RCB_COMB_ENDGAME && (uECC_FIXED_BASE_COMB >= 2)) || uECC_USE_SECP256K1_GLV_ECDH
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
#endif /* uECC_MULT_WINDOW || uECC_WEIER_DESKTOP_ACTIVE || (uECC_COMB_BRANCHLESS && !uECC_USE_RCB_COMB_ENDGAME) */
#endif /* uECC_MULT_WINDOW || uECC_COMB_BRANCHLESS */

#if uECC_MULT_WINDOW
#define uECC_MW_NUM_PTS ((1 << (uECC_MULT_WINDOW - 1)) - 1) /* 7 for w=4, 15 for w=5 */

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
    nmask = (uECC_word_t)((uECC_word_t)0 - bn);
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
/* Binary tree of constant-time 2:1 selections (8 entries, 3 index bits; uECC_MULT_WINDOW == 4). */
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
    m0 = (uECC_word_t)((uECC_word_t)0 - b0);
    m1 = (uECC_word_t)((uECC_word_t)0 - b1);
    m2 = (uECC_word_t)((uECC_word_t)0 - b2);
    nmask = (uECC_word_t)((uECC_word_t)0 - bn);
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
#undef uECC_CSEL
#else /* !uECC_SELW_TREE && (uECC_MULT_WINDOW == 4) */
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
    uECC_word_t nmask = ct_bit_mask((uECC_word_t)neg);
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
        uint8_t c_next = (uint8_t)((j == (bitcount_t)(num_windows - 1))
                             ? 1u
                             : scalar_bit_pub(k_odd, (bitcount_t)((j + 1) * uECC_MULT_WINDOW), num_n_bits));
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

#if uECC_USE_X64_P256_POINT_ASM
uECC_CT_NOINLINE
static void x64_p256_precomp_windowed(uint64_t *tab,
                                      const uint64_t *point,
                                      const uint64_t *initial_Z,
                                      x64_p256_engine_fn_t engine,
                                      uECC_Curve curve) {
    uint64_t dz[(uECC_MW_NUM_PTS - 1) * 4];
    uint64_t z_inv[4];
    unsigned k;

    for (k = 0; k < 8u; ++k) {
        tab[k] = point[k];
    }
#if uECC_PUB_INV_DISTINCT
    (void)initial_Z;
    x64_p256_precomp_coz(tab + 8, dz, z_inv, tab, 0,
                         (unsigned)uECC_MW_NUM_PTS, engine);
#else
    x64_p256_precomp_coz(tab + 8, dz, z_inv, tab, initial_Z,
                         (unsigned)uECC_MW_NUM_PTS, engine);
#endif
    vli_field_inv_pub(z_inv, curve);
    x64_p256_precomp_apply_z(tab + 8, dz, z_inv,
                             (unsigned)uECC_MW_NUM_PTS, engine);
}

uECC_CT_NOINLINE
static void x64_p256_windowed_loop(uint64_t *rx_out,
                                   uint64_t *ry_out,
                                   uint64_t *rz_out,
                                   const uint64_t *tab,
                                   const uint64_t *k_odd,
                                   const uint64_t *initial_Z,
                                   x64_p256_engine_fn_t engine,
                                   x64_p256_sel_fn_t sel) {
    x64_p256_ws ws __attribute__((aligned(32)));
    const bitcount_t num_windows = (bitcount_t)((256 + uECC_MULT_WINDOW - 1) / uECC_MULT_WINDOW);
    const uint8_t idx_mask = (uint8_t)uECC_MW_NUM_PTS;
    const uint32_t tab_cnt = (uint32_t)(uECC_MW_NUM_PTS + 1);
    bitcount_t j;
    unsigned k;

#if (uECC_MULT_WINDOW == 5)
    /* For W=5 (51*5 = 255), top window bits >= 256 are always 0 so
       top digit is unconditionally +1. Compute 2^W * P = (2^W - 1)P + 1P in 1 madd instead
       of W doublings, preserving initial_Z blinding and 100% constant-time execution. */
    for (k = 0; k < 4u; ++k) {
        ws.X[k] = tab[(size_t)uECC_MW_NUM_PTS * 8u + k];
        ws.Y[k] = tab[(size_t)uECC_MW_NUM_PTS * 8u + 4u + k];
    }
    if (initial_Z) {
        for (k = 0; k < 4u; ++k) {
            ws.Z[k] = initial_Z[k];
        }
        ws.n_dbl = 0ull;
        ws.op = X64_P256_OP_APPLY_ZMUL;
        engine(&ws);
    } else {
        for (k = 0; k < 4u; ++k) {
            ws.Z[k] = x64_p256_mont_one[k];
        }
    }
    for (k = 0; k < 4u; ++k) {
        ws.Qx[k] = tab[k];
        ws.Qy[k] = tab[4u + k];
    }
    ws.n_dbl = 0ull;
    ws.op = X64_P256_OP_DBL_MADD;
    engine(&ws); /* (ws.X, ws.Y, ws.Z) = 2^W * P */

    for (j = (bitcount_t)(num_windows - 2); j >= 0; --j) {
        uint8_t c_next = scalar_bit_pub(k_odd, (bitcount_t)((j + 1) * uECC_MULT_WINDOW), 256);
        uint8_t neg = (uint8_t)(c_next ^ 1u);
        uint8_t raw = 0;
        uint8_t idx;
        int b;

        for (b = 1; b < uECC_MULT_WINDOW; ++b) {
            raw |= (uint8_t)(scalar_bit_pub(k_odd, (bitcount_t)(j * uECC_MULT_WINDOW + b), 256) << (b - 1));
        }
        uECC_BARRIER_R(neg);
        idx = (uint8_t)(raw ^ ((uint8_t)(0u - neg) & idx_mask));

        sel(ws.Qx, tab, tab_cnt, (uint32_t)idx);
        x64_p256_cneg_y(ws.Qy, (uint64_t)neg);
        ws.n_dbl = (j == (bitcount_t)(num_windows - 2)) ? 0ull : (uint64_t)uECC_MULT_WINDOW;
        ws.op = X64_P256_OP_DBL_MADD;
        engine(&ws);
        if (j == 0) {
            x64_p256_ct_finish_madd(&ws, engine,
                                    x64_p256_is_zero_mask(ws.hs_or), 0ull);
        }
    }
#else /* uECC_MULT_WINDOW == 4 */
    {
        uint8_t top_idx = (uint8_t)((k_odd[3] >> 61) & 7u);
        sel(ws.X, tab, tab_cnt, (uint32_t)top_idx);
        if (initial_Z) {
            for (k = 0; k < 4u; ++k) {
                ws.Z[k] = initial_Z[k];
            }
            ws.n_dbl = 0ull;
            ws.op = X64_P256_OP_APPLY_ZMUL;
            engine(&ws);
        } else {
            for (k = 0; k < 4u; ++k) {
                ws.Z[k] = x64_p256_mont_one[k];
            }
        }
    }
    for (j = (bitcount_t)(num_windows - 2); j >= 0; --j) {
        uint8_t c_next = scalar_bit_pub(k_odd, (bitcount_t)((j + 1) * 4), 256);
        uint8_t neg = (uint8_t)(c_next ^ 1u);
        uint8_t raw = 0;
        uint8_t idx;
        int b;

        for (b = 1; b < 4; ++b) {
            raw |= (uint8_t)(scalar_bit_pub(k_odd, (bitcount_t)(j * 4 + b), 256) << (b - 1));
        }
        uECC_BARRIER_R(neg);
        idx = (uint8_t)(raw ^ ((uint8_t)(0u - neg) & idx_mask));

        sel(ws.Qx, tab, tab_cnt, (uint32_t)idx);
        x64_p256_cneg_y(ws.Qy, (uint64_t)neg);
        ws.n_dbl = 4ull;
        ws.op = X64_P256_OP_DBL_MADD;
        engine(&ws);
        if (j == 0) {
            x64_p256_ct_finish_madd(&ws, engine,
                                    x64_p256_is_zero_mask(ws.hs_or), 0ull);
        }
    }
#endif

    for (k = 0; k < 4u; ++k) {
        rx_out[k] = ws.X[k];
        ry_out[k] = ws.Y[k];
        rz_out[k] = ws.Z[k];
    }
    X64_WIPE(ws);
}

uECC_CT_NOINLINE
static void x64_p256_mult_windowed(uECC_word_t *result,
                                   const uECC_word_t *point,
                                   const uECC_word_t *scalar,
                                   const uECC_word_t *initial_Z,
                                   uECC_Curve curve) {
    uint64_t tab[(uECC_MW_NUM_PTS + 1) * 8] __attribute__((aligned(64)));
    uint64_t k_odd[4], rx[4], ry[4], rz[4];
    uint64_t borrow, bmask, even, emask;
    unsigned w;
    x64_p256_engine_fn_t engine = x64_p256_get_engine();
    x64_p256_sel_fn_t sel = x64_p256_get_sel_64b_small();

    k_odd[0] = 0ull;
    borrow = uECC_vli_sub(k_odd, scalar, curve->n, 4);
    bmask = ct_bit_mask(borrow);
    for (w = 0; w < 4u; ++w) {
        tab[w] = (k_odd[w] & ~bmask) | (scalar[w] & bmask);
    }

    even = (tab[0] & 1ull) ^ 1ull;
    emask = ct_bit_mask(even);
    uECC_vli_sub(k_odd, curve->n, tab, 4);
    for (w = 0; w < 4u; ++w) {
        k_odd[w] = (tab[w] & ~emask) | (k_odd[w] & emask);
    }

    x64_p256_precomp_windowed(tab, point, initial_Z, engine, curve);
    x64_p256_windowed_loop(rx, ry, rz, tab, k_odd, initial_Z, engine, sel);
    vli_field_inv(rz, curve);
    x64_p256_finalize_affine(result, rx, ry, rz, even, engine);
    X64_WIPE(k_odd);
}
#endif /* uECC_USE_X64_P256_POINT_ASM */



#if uECC_ACTIVE_X64_IFMA_WEIER
static int x64_ifma_mult_windowed(uECC_word_t *result,
                                  const uECC_word_t *point,
                                  const uECC_word_t *scalar,
                                  const uECC_word_t *initial_Z,
                                  uECC_Curve curve);
#endif

#if uECC_USE_X64_P256_POINT_ASM || uECC_ACTIVE_X64_IFMA_WEIER
uECC_CT_NOINLINE uECC_MAYBE_UNUSED
static void EccPoint_mult_windowed_generic(uECC_word_t *result,
                                           const uECC_word_t *point,
                                           const uECC_word_t *scalar,
                                           const uECC_word_t *initial_Z,
                                           uECC_Curve curve) {
#else
/* Constant-time regular signed-digit windowed Jacobian scalar multiplication (result may overlap point). */
uECC_MAYBE_UNUSED static void EccPoint_mult_windowed(uECC_word_t *result,
                                   const uECC_word_t *point,
                                   const uECC_word_t *scalar,
                                   const uECC_word_t *initial_Z,
                                   uECC_Curve curve) {
#endif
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
    bmask = ct_bit_mask(borrow);
    for (w = 0; w < nnw_u; ++w) {
        tab_x[w] = (k_odd[w] & (uECC_word_t)~bmask) | (scalar[w] & bmask);
    }

    /* Convert scalar to odd k_odd in [1, n]: if even, use n - k_red and negate final Y. */
    even = (uECC_word_t)((((k_odd[0] & (uECC_word_t)~bmask) | (scalar[0] & bmask)) & 1) ^ 1);
    emask = ct_bit_mask(even);
    uECC_vli_sub(k_odd, curve->n, tab_x, nnw);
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
#if uECC_USE_X64_P256_POINT_ASM || uECC_ACTIVE_X64_IFMA_WEIER
uECC_MAYBE_UNUSED static void EccPoint_mult_windowed(uECC_word_t *result,
                                   const uECC_word_t *point,
                                   const uECC_word_t *scalar,
                                   const uECC_word_t *initial_Z,
                                   uECC_Curve curve) {
#if uECC_ACTIVE_X64_IFMA_WEIER
    if (uECC_X64_HAS_IFMA() && x64_ifma_mult_windowed(result, point, scalar, initial_Z, curve)) {
        return;
    }
#endif
#if uECC_USE_X64_P256_POINT_ASM
    if (uECC_IS_SECP256R1(curve)) {
        x64_p256_mult_windowed(result, point, scalar, initial_Z, curve);
        return;
    }
#endif
    EccPoint_mult_windowed_generic(result, point, scalar, initial_Z, curve);
}
#endif
#endif /* uECC_MULT_WINDOW */

#if uECC_FIXED_BASE_COMB
#if uECC_USE_RCB_COMB_ENDGAME
/* Complete projective mixed addition (Renes-Costello-Batina, ePrint 2015/1060) for the fixed-base
   comb final outer iteration (i == 0). Converts Jacobian (X_J, Y_J, Z_J) once to homogeneous
   projective (X_J*Z_J, Y_J, Z_J^3), executes all T endgame affine additions with exception-free
   madd-2015-rcb (Algorithms 2/5/8), and lets EccPoint_mult_comb_G finalize with (X*Z^-1, Y*Z^-1). */
#if uECC_USE_MONT && !uECC_ONLY_SECP256K1
    #define uECC_USE_RCB_B_BUF 1
    #define uECC_RCB_B_BUF_ARG b_buf
#else
    #define uECC_USE_RCB_B_BUF 0
    #define uECC_RCB_B_BUF_ARG ((uECC_word_t *)0)
#endif

/* Keep cold final-iteration RCB calls out-of-line on 32/64-bit targets (mirrors dblu_*_cold;
   uECC_NOINLINE is empty on x86-64/AArch64 L2+ so desktop speed is unaffected while ARM/RV
   never duplicate 15+ inline field-kernel copies inside rcb_proj_madd()). */
#if !uECC_POINT_VM && (uECC_WORD_SIZE >= 4)
uECC_NOINLINE uECC_MAYBE_UNUSED
static void rcb_mul_cold(uECC_word_t *r,
                         const uECC_word_t *a,
                         const uECC_word_t *b,
                         uECC_Curve curve) {
    vli_field_mult(r, a, b, curve);
}
#if uECC_SQUARE_FUNC
uECC_NOINLINE uECC_MAYBE_UNUSED
static void rcb_sqr_cold(uECC_word_t *r,
                         const uECC_word_t *a,
                         uECC_Curve curve) {
    vli_field_square(r, a, curve);
}
#else
#define rcb_sqr_cold(r, a, c) rcb_mul_cold((r), (a), (a), (c))
#endif
uECC_NOINLINE uECC_MAYBE_UNUSED
static void rcb_add_cold(uECC_word_t *r,
                         const uECC_word_t *a,
                         const uECC_word_t *b,
                         const uECC_word_t *p,
                         wordcount_t nw) {
    uECC_vli_modAdd(r, a, b, p, nw);
}
uECC_NOINLINE uECC_MAYBE_UNUSED
static void rcb_sub_cold(uECC_word_t *r,
                         const uECC_word_t *a,
                         const uECC_word_t *b,
                         const uECC_word_t *p,
                         wordcount_t nw) {
    uECC_vli_modSub(r, a, b, p, nw);
}
#else
#define rcb_mul_cold vli_field_mult
#define rcb_sqr_cold vli_field_square
#define rcb_add_cold uECC_vli_modAdd
#define rcb_sub_cold uECC_vli_modSub
#endif

static void comb_jac_to_proj(uECC_word_t *rx,
                             uECC_word_t *ry,
                             uECC_word_t *rz,
                             uECC_word_t *t1,
                             uECC_word_t *t2,
                             uECC_Curve curve) {
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    uECC_word_t z0_mask = ct_vli_is_zero_mask(rz, nw);
    unsigned i, nw_u = (unsigned)nw;

    rcb_sqr_cold(t1, rz, curve);   /* t1 = Z_J^2 */
    rcb_mul_cold(rx, rx, rz, curve); /* X_P = X_J * Z_J (0 if Z_J == 0) */
    rcb_mul_cold(rz, t1, rz, curve); /* Z_P = Z_J^3     (0 if Z_J == 0) */
    vli_field_set_one(t2, curve);      /* t2 = 1 in active domain */
    uECC_BARRIER_G(z0_mask);
    for (i = 0; i < nw_u; ++i) {
        ry[i] ^= (ry[i] ^ t2[i]) & z0_mask;
    }
}

static const uECC_word_t *rcb_prepare_b(uECC_word_t *b_buf,
                                        uECC_word_t *tmp,
                                        uECC_Curve curve) {
    (void)b_buf;
    (void)tmp;
    (void)curve;
#if uECC_ONLY_SECP256K1
    return 0;
#else
#if uECC_SUPPORTS_secp256k1
    if (uECC_IS_SECP256K1(curve)) {
        return 0;
    }
#endif
#if uECC_SUPPORTS_GENERIC_A
#if uECC_SUPPORTS_A_MINUS_3
    if (uECC_IS_BRAINPOOL(curve))
#endif
    {
        wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
        vli_field_to_internal(tmp, curve->b, curve);
        rcb_add_cold(b_buf, tmp, tmp, curve->p, nw);
        rcb_add_cold(b_buf, b_buf, tmp, curve->p, nw);
        return b_buf;
    }
#endif
#if uECC_USE_BRAINPOOL_TWIST
#if uECC_SUPPORTS_NIST_A_MINUS_3
    if (uECC_IS_BRAINPOOL(curve))
#endif
    {
        /* Twisted curve b' = b * Z^6; in Montgomery domain: b'_M = b * Z^6 * R. */
        mont_y_to_domain(b_buf, curve->b, curve);
        mont_from_domain(b_buf, b_buf, curve);
        mont_y_to_domain(b_buf, b_buf, curve);
        return b_buf;
    }
#endif
#if uECC_SUPPORTS_NIST_A_MINUS_3
#if uECC_USE_MONT
    if (uECC_IS_MONT_CURVE(curve)) {
        vli_field_to_internal(b_buf, curve->b, curve);
        return b_buf;
    }
#endif
    return curve->b;
#endif
#endif /* !uECC_ONLY_SECP256K1 */
}

#if uECC_SUPPORTS_secp256k1
/* out = 21 * in (mod p), requires out != in. Domain-agnostic (works in standard and Mont). */
static void rcb_mul21_mod(uECC_word_t *out,
                          const uECC_word_t *in,
                          const uECC_word_t *p,
                          wordcount_t nw) {
    rcb_add_cold(out, in, in, p, nw);   /* 2*in */
    rcb_add_cold(out, out, out, p, nw); /* 4*in */
    rcb_add_cold(out, out, in, p, nw);  /* 5*in */
    rcb_add_cold(out, out, out, p, nw); /* 10*in */
    rcb_add_cold(out, out, out, p, nw); /* 20*in */
    rcb_add_cold(out, out, in, p, nw);  /* 21*in */
}
#endif

/* Complete homogeneous projective mixed addition (X1:Y1:Z1) += (x2:y2:1) (ePrint 2015/1060).
   Handles P == O, P == Q, and P == -Q branchlessly with zero exceptional cases. */
uECC_NOINLINE
static void rcb_proj_madd(uECC_word_t *X1,
                          uECC_word_t *Y1,
                          uECC_word_t *Z1,
                          const uECC_word_t *x2,
                          const uECC_word_t *y2,
                          const uECC_word_t *b_dom,
                          uECC_Curve curve) {
    uECC_word_t t0[uECC_MAX_WORDS];
    uECC_word_t t1[uECC_MAX_WORDS];
    uECC_word_t t2[uECC_MAX_WORDS];
    uECC_word_t t3[uECC_MAX_WORDS];
    uECC_word_t t4[uECC_MAX_WORDS];
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    const uECC_word_t *p = curve->p;
    (void)b_dom;

    /* Common prefix (5M + 6A):
       t0 = X1*x2, t1 = Y1*y2, t3 = X1*y2 + x2*Y1, t4 = Y1 + y2*Z1, Y1 = X1 + x2*Z1. */
    rcb_mul_cold(t0, X1, x2, curve);
    rcb_mul_cold(t1, Y1, y2, curve);
    rcb_add_cold(t3, x2, y2, p, nw);
    rcb_add_cold(t4, X1, Y1, p, nw);
    rcb_mul_cold(t3, t3, t4, curve);
    rcb_add_cold(t4, t0, t1, p, nw);
    rcb_sub_cold(t3, t3, t4, p, nw);
    rcb_mul_cold(t4, y2, Z1, curve);
    rcb_add_cold(t4, t4, Y1, p, nw);
    rcb_mul_cold(Y1, x2, Z1, curve);
    rcb_add_cold(Y1, Y1, X1, p, nw);

    /* Curve-family middle block -> sets X1=X3_pre, t2=Z3_pre, Y1=Y3_pre, t0=A. */
#if uECC_SUPPORTS_secp256k1
#if uECC_SUPPORTS_GENERIC_A || uECC_SUPPORTS_A_MINUS_3
    if (uECC_IS_SECP256K1(curve))
#endif
    {
        /* Algorithm 8 (a = 0, b = 7 -> 3*b = 21 via modAdd only; 11M total). */
        rcb_add_cold(X1, t0, t0, p, nw);
        rcb_add_cold(t0, X1, t0, p, nw);          /* t0 = 3*X1*x2 */
        rcb_mul21_mod(X1, Z1, p, nw);             /* X1 = 21*Z1 */
        rcb_add_cold(t2, t1, X1, p, nw);          /* t2 = Z3_pre = t1 + 21*Z1 */
        rcb_sub_cold(X1, t1, X1, p, nw);          /* X1 = X3_pre = t1 - 21*Z1 */
        rcb_mul21_mod(Z1, Y1, p, nw);             /* Z1 = 21*(X1_old + x2*Z1) */
        uECC_vli_set(Y1, Z1, nw);                 /* Y1 = Y3_pre */
    }
#if uECC_SUPPORTS_GENERIC_A || uECC_SUPPORTS_A_MINUS_3
    else
#endif
#endif
#if uECC_SUPPORTS_GENERIC_A
#if uECC_SUPPORTS_A_MINUS_3
    if (uECC_IS_BRAINPOOL(curve))
#endif
    {
        /* Algorithm 2 (generic a; b_dom = 3*b in active domain, a_coeff = a in active domain). */
#if (uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18)
        uECC_word_t a_ram[uECC_MAX_WORDS];
        const uECC_word_t *a_ptr = a_ram;
        mont_load_const(a_ram, curve->a_coeff, nw);
#else
        const uECC_word_t *a_ptr = curve->a_coeff;
#endif
        rcb_mul_cold(t2, Z1, b_dom, curve);       /* t2 = 3*b*Z1 */
        rcb_mul_cold(X1, Y1, a_ptr, curve);       /* X1 = a*(X1_old + x2*Z1) */
        rcb_add_cold(t2, X1, t2, p, nw);          /* t2 = a*(X1+x2*Z1) + 3*b*Z1 */
        rcb_sub_cold(X1, t1, t2, p, nw);          /* X1 = X3_pre */
        rcb_add_cold(t2, t1, t2, p, nw);          /* t2 = Z3_pre */
        rcb_mul_cold(Y1, Y1, b_dom, curve);       /* Y1 = 3*b*(X1_old + x2*Z1) */
        rcb_mul_cold(Z1, Z1, a_ptr, curve);       /* Z1 = a*Z1 */
        rcb_sub_cold(Z1, t0, Z1, p, nw);          /* Z1 = X1*x2 - a*Z1 */
        rcb_add_cold(t0, t0, t0, p, nw);
        rcb_add_cold(t0, t0, t0, p, nw);
        rcb_sub_cold(t0, t0, Z1, p, nw);          /* t0 = A = 3*X1*x2 + a*Z1 */
        rcb_mul_cold(Z1, Z1, a_ptr, curve);       /* Z1 = a*(X1*x2 - a*Z1) */
        rcb_add_cold(Y1, Y1, Z1, p, nw);          /* Y1 = Y3_pre */
    }
#if uECC_SUPPORTS_A_MINUS_3
    else
#endif
#endif
#if uECC_SUPPORTS_A_MINUS_3
    {
        /* Algorithm 5 (a = -3; b_dom = b in active domain; 11M + 2m_b = 13M total). */
        rcb_mul_cold(X1, Z1, b_dom, curve);       /* X1 = b*Z1 */
        rcb_sub_cold(X1, Y1, X1, p, nw);          /* X1 = (X1_old + x2*Z1) - b*Z1 */
        rcb_add_cold(t2, X1, X1, p, nw);
        rcb_add_cold(X1, X1, t2, p, nw);          /* X1 = 3*(...) */
        rcb_sub_cold(t2, t1, X1, p, nw);          /* t2 = Z3_pre = t1 - X1 */
        rcb_add_cold(X1, t1, X1, p, nw);          /* X1 = X3_pre = t1 + X1 */
        rcb_mul_cold(Y1, Y1, b_dom, curve);       /* Y1 = b*(X1_old + x2*Z1) */
        rcb_add_cold(t1, Z1, Z1, p, nw);
        rcb_add_cold(Z1, t1, Z1, p, nw);          /* Z1 = 3*Z1 */
        rcb_sub_cold(Y1, Y1, Z1, p, nw);
        rcb_sub_cold(Y1, Y1, t0, p, nw);
        rcb_add_cold(t1, Y1, Y1, p, nw);
        rcb_add_cold(Y1, t1, Y1, p, nw);          /* Y1 = Y3_pre */
        rcb_add_cold(t1, t0, t0, p, nw);
        rcb_add_cold(t0, t1, t0, p, nw);
        rcb_sub_cold(t0, t0, Z1, p, nw);          /* t0 = A = 3*X1*x2 - 3*Z1 */
    }
#endif

    /* Common suffix (6M + 3A):
       X3 = t3*X3_pre - t4*Y3_pre, Y3 = X3_pre*Z3_pre + A*Y3_pre, Z3 = t4*Z3_pre + t3*A. */
    rcb_mul_cold(t1, t4, Y1, curve);
    rcb_mul_cold(Z1, t0, Y1, curve);
    rcb_mul_cold(Y1, X1, t2, curve);
    rcb_add_cold(Y1, Y1, Z1, p, nw);
    rcb_mul_cold(X1, X1, t3, curve);
    rcb_sub_cold(X1, X1, t1, p, nw);
    rcb_mul_cold(Z1, t4, t2, curve);
    rcb_mul_cold(t1, t3, t0, curve);
    rcb_add_cold(Z1, Z1, t1, p, nw);
}
#else /* !uECC_USE_RCB_COMB_ENDGAME */
/* Branchless Jacobian mixed addition for the fixed-base comb loop (always branchless for both
   uECC_CONSTANT_TIME == 1 and 0 so no secret scalar collisions ever trigger a high-level branch).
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
    uECC_word_t zmask = (uECC_word_t)(is_final_iter ? ct_vli_is_zero_mask(rz, uECC_CURVE_NUM_WORDS(curve)) : 0u);
#else
    uECC_word_t zmask = 0;
#endif
    uECC_word_t dbl_mask = jacobian_madd_fast(rx, ry, rz, tx, ty, curve);
    if (is_final_iter) {
        ct_select_doubled_affine(rx, ry, rz, tx, ty, dbl_mask, zmask, curve);
    }
}
#endif /* uECC_USE_RCB_COMB_ENDGAME */

#define uECC_COMB_EXTENDED (uECC_COMB_SELECT_FAST || (uECC_COMB_TEETH != 4) || (uECC_FIXED_BASE_COMB > 2))

/* Constant-time selection of entry idx (0..uECC_COMB_PTS-1) from an affine comb table in ROM,
   with constant-time conditional Y negation (neg = 0 or 1). Every entry is read (full linear
   scan, no secret-dependent branch or address). */
#if !asm_ct_select_comb_point
#define uECC_COMB_SELECT_CONTIG 0
static void ct_select_comb_point(uECC_word_t *ox,
                                 uECC_word_t *oy,
#if uECC_PACK32_64
                                 const void *tbl_in,
#else
                                 const uECC_word_t *tbl,
#endif
                                 uint8_t idx,
                                 uint8_t neg,
                                 uECC_Curve curve) {
    uECC_word_t ny[uECC_MAX_WORDS];
    uECC_word_t nmask = ct_bit_mask((uECC_word_t)neg);
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    wordcount_t j;

#if uECC_PACK32_64
    if (uECC_IS_PACK32_CURVE(curve)) {
        ct_select_pack32_point(ox, oy, (const uint32_t *)tbl_in,
                               (uint32_t)uECC_COMB_PTS, idx, uECC_PACK32_N32(curve));
    } else
#endif
    {
#if uECC_PACK32_64
        const uECC_word_t *tbl = (const uECC_word_t *)tbl_in;
#endif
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
    }
    uECC_vli_sub(ny, curve->p, oy, nw);
    uECC_BARRIER_G(nmask);
    for (j = 0; j < nw; ++j) {
        oy[j] = (oy[j] & (uECC_word_t)~nmask) | (ny[j] & nmask);
    }
}
#endif /* !asm_ct_select_comb_point */

#if uECC_COMB_SELECT_CONTIG
#define uECC_COMB_SEL_RAW(a, b, tbl, idx, neg, c) ct_select_comb_point((a), (tbl), (idx), (neg), (c))
#define uECC_DECL_COMB_XY(buf, x, y, nw) \
    uECC_word_t buf[2 * uECC_MAX_WORDS]; \
    uECC_word_t *x = buf; \
    uECC_word_t *y = buf + (nw)
#else
#define uECC_COMB_SEL_RAW(a, b, tbl, idx, neg, c) ct_select_comb_point((a), (b), (tbl), (idx), (neg), (c))
#define uECC_DECL_COMB_XY(buf, x, y, nw) \
    uECC_word_t x[uECC_MAX_WORDS]; \
    uECC_word_t y[uECC_MAX_WORDS]
#endif
#if uECC_USE_UNIFIED_MONT
#define uECC_COMB_SEL(a, b, tbl, idx, neg, c) do { \
    uECC_COMB_SEL_RAW((a), (b), (tbl), (idx), (neg), (c)); \
    mont_rom_point_to_domain((a), (b), (c)); \
} while (0)
#else
#define uECC_COMB_SEL uECC_COMB_SEL_RAW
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
#if uECC_PACK32_64
    unsigned tbl_bytes = (unsigned)uECC_COMB_PTS * (uECC_IS_PACK32_CURVE(curve)
        ? (2u * uECC_PACK32_N32(curve) * 4u)
        : (2u * (unsigned)nw * (unsigned)sizeof(uECC_word_t)));
    const uint8_t *last_tbl = (const uint8_t *)curve->comb_G + (size_t)(uECC_COMB_TABLES - 1) * (size_t)tbl_bytes;
#else
    unsigned tbl_words = (unsigned)uECC_COMB_PTS * 2u * (unsigned)nw;
    const uECC_word_t *last_tbl = curve->comb_G + (unsigned)(uECC_COMB_TABLES - 1) * tbl_words;
#endif
#if uECC_USE_RCB_COMB_ENDGAME
    const uECC_word_t *b_ptr = 0;
#if uECC_USE_RCB_B_BUF
    uECC_word_t b_buf[uECC_MAX_WORDS];
#endif
#endif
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
#if uECC_PACK32_64
        const uint8_t *tbl = last_tbl;
#else
        const uECC_word_t *tbl = last_tbl;
#endif
        bitcount_t col = (bitcount_t)(d - cols + i);
        if (i < (bitcount_t)(cols - 1)) {
            curve_double_jacobian(rx, ry, rz, curve);
#if uECC_USE_RCB_COMB_ENDGAME
            if (i == 0) {
                comb_jac_to_proj(rx, ry, rz, tx, ty, curve);
                b_ptr = rcb_prepare_b(uECC_RCB_B_BUF_ARG, tx, curve);
            }
#endif
        } else {
#if uECC_PACK32_64
            tbl -= tbl_bytes;
#else
            tbl -= tbl_words;
#endif
            col = (bitcount_t)(col - cols);
        }
#if uECC_PACK32_64
        for (; col >= 0; col = (bitcount_t)(col - cols), tbl -= tbl_bytes) {
#else
        for (; col >= 0; col = (bitcount_t)(col - cols), tbl -= tbl_words) {
#endif
            idx = comb_index(k_odd, col, d, total_bits, &neg);
            uECC_COMB_SEL(tx, ty, tbl, idx, neg, curve);
#if uECC_USE_RCB_COMB_ENDGAME
            if (i == 0) {
                rcb_proj_madd(rx, ry, rz, tx, ty, b_ptr, curve);
            } else {
                (void)jacobian_madd_fast(rx, ry, rz, tx, ty, curve);
            }
#else
            comb_jacobian_madd(rx, ry, rz, tx, ty, i == 0, curve);
#endif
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
#if uECC_PACK32_64
    const void *tbl0 = curve->comb_G;
    const void *tbl1 = uECC_comb_subtable(tbl0, 1u, nw, curve);
#else
    const uECC_word_t *tbl0 = curve->comb_G;
    const uECC_word_t *tbl1 = tbl0 + 16u * (unsigned)nw;
#endif
#if uECC_USE_RCB_COMB_ENDGAME
    const uECC_word_t *b_ptr = 0;
#if uECC_USE_RCB_B_BUF
    uECC_word_t b_buf[uECC_MAX_WORDS];
#endif
#endif
    bitcount_t i;

    for (i = (bitcount_t)(half - 1); i >= 0; --i) {
        bitcount_t j = (bitcount_t)(i + half);
        uint8_t b0, b1, b2, b3, idx;
        if (i < (bitcount_t)(half - 1)) {
            curve_double_jacobian(rx, ry, rz, curve);
#if uECC_USE_RCB_COMB_ENDGAME
            if (i == 0) {
                comb_jac_to_proj(rx, ry, rz, tx, ty, curve);
                b_ptr = rcb_prepare_b(uECC_RCB_B_BUF_ARG, tx, curve);
            }
#endif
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
#if uECC_USE_RCB_COMB_ENDGAME
            if (i == 0) {
                rcb_proj_madd(rx, ry, rz, tx, ty, b_ptr, curve);
            } else {
                (void)jacobian_madd_fast(rx, ry, rz, tx, ty, curve);
            }
#else
            comb_jacobian_madd(rx, ry, rz, tx, ty, i == 0, curve);
#endif
        }
        /* Low half column i -> Table 0 */
        b0 = comb_bit(k_odd, (bitcount_t)(i + 1), total_bits);
        b1 = comb_bit(k_odd, (bitcount_t)(d + i + 1), total_bits);
        b2 = comb_bit(k_odd, (bitcount_t)(2 * d + i + 1), total_bits);
        b3 = comb_bit(k_odd, (bitcount_t)(3 * d + i + 1), total_bits);
        idx = (uint8_t)((b0 ^ b1) | ((b0 ^ b2) << 1) | ((b0 ^ b3) << 2));
        uECC_COMB_SEL(tx, ty, tbl0, idx, (uint8_t)(b0 ^ 1), curve);
#if uECC_USE_RCB_COMB_ENDGAME
        if (i == 0) {
            rcb_proj_madd(rx, ry, rz, tx, ty, b_ptr, curve);
        } else {
            (void)jacobian_madd_fast(rx, ry, rz, tx, ty, curve);
        }
#else
        comb_jacobian_madd(rx, ry, rz, tx, ty, i == 0, curve);
#endif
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
#if uECC_PACK32_64
    const void *tbl0 = curve->comb_G;
#else
    const uECC_word_t *tbl0 = curve->comb_G;
#endif
#if uECC_USE_RCB_COMB_ENDGAME
    const uECC_word_t *b_ptr = 0;
#if uECC_USE_RCB_B_BUF
    uECC_word_t b_buf[uECC_MAX_WORDS];
#endif
#endif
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
#if uECC_USE_RCB_COMB_ENDGAME
            if (i == 0) {
                comb_jac_to_proj(rx, ry, rz, tx, ty, curve);
                b_ptr = rcb_prepare_b(uECC_RCB_B_BUF_ARG, tx, curve);
            }
#endif
            uECC_COMB_SEL(tx, ty, tbl0, idx, (uint8_t)(b0 ^ 1), curve);
#if uECC_USE_RCB_COMB_ENDGAME
            if (i == 0) {
                rcb_proj_madd(rx, ry, rz, tx, ty, b_ptr, curve);
            } else {
                (void)jacobian_madd_fast(rx, ry, rz, tx, ty, curve);
            }
#else
            comb_jacobian_madd(rx, ry, rz, tx, ty, i == 0, curve);
#endif
        }
    }
}
#endif

#if uECC_USE_X64_P256_POINT_ASM && !(uECC_X64_DESKTOP_TABLES && uECC_WEIER_DESKTOP_ACTIVE)
uECC_INLINE uint8_t x64_p256_comb_index(const uECC_word_t *k,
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
    *neg = (uint8_t)(b0 ^ 1u);
    return idx;
}

uECC_CT_NOINLINE
static void x64_p256_mult_comb_loop(uint64_t *rx_out,
                                    uint64_t *ry_out,
                                    uint64_t *rz_out,
                                    const uint64_t *k_odd,
                                    const uint64_t *initial_Z,
                                    const uint64_t *comb_G,
                                    bitcount_t d,
                                    x64_p256_engine_fn_t engine,
                                    x64_p256_sel_fn_t sel) {
    x64_p256_ws ws __attribute__((aligned(32)));
    bitcount_t total_bits = (bitcount_t)(d * uECC_COMB_TEETH);
    bitcount_t cols = (bitcount_t)(d / uECC_COMB_TABLES);
    unsigned tbl_words = (unsigned)uECC_COMB_PTS * 8u;
    const uint64_t *last_tbl = comb_G + (size_t)(uECC_COMB_TABLES - 1) * tbl_words;
    uint8_t idx, neg;
    bitcount_t i;
    unsigned w;

    idx = x64_p256_comb_index(k_odd, (bitcount_t)(d - 1), d, total_bits, &neg);
    sel(ws.X, last_tbl, (uint32_t)uECC_COMB_PTS, (uint32_t)idx);
    x64_p256_cneg_y(ws.Y, (uint64_t)neg);
    if (initial_Z) {
        for (w = 0; w < 4u; ++w) {
            ws.Z[w] = initial_Z[w];
        }
        ws.n_dbl = 0ull;
        ws.op = X64_P256_OP_APPLY_ZMUL;
        engine(&ws);
    } else {
        for (w = 0; w < 4u; ++w) {
            ws.Z[w] = x64_p256_mont_one[w];
        }
    }

    for (i = (bitcount_t)(cols - 1); i >= 0; --i) {
        const uint64_t *tbl = last_tbl;
        bitcount_t col = (bitcount_t)(d - cols + i);
        uint64_t first_nd = 0ull;

        if (i < (bitcount_t)(cols - 1)) {
            first_nd = 1ull;
        } else {
            tbl -= tbl_words;
            col = (bitcount_t)(col - cols);
        }
        for (; col >= 0; col = (bitcount_t)(col - cols), tbl -= tbl_words) {
            uint64_t z0_mask = 0ull;
            idx = x64_p256_comb_index(k_odd, col, d, total_bits, &neg);
            sel(ws.Qx, tbl, (uint32_t)uECC_COMB_PTS, (uint32_t)idx);
            x64_p256_cneg_y(ws.Qy, (uint64_t)neg);
#if (uECC_FIXED_BASE_COMB >= 2)
            if (i == 0) {
                z0_mask = x64_p256_is_zero_mask(ws.Z[0] | ws.Z[1] | ws.Z[2] | ws.Z[3]);
            }
#endif
            ws.n_dbl = first_nd;
            ws.op = X64_P256_OP_DBL_MADD;
            first_nd = 0ull;
            engine(&ws);
            if (i == 0) {
                x64_p256_ct_finish_madd(&ws, engine,
                                        x64_p256_is_zero_mask(ws.hs_or), z0_mask);
            }
        }
    }

    for (w = 0; w < 4u; ++w) {
        rx_out[w] = ws.X[w];
        ry_out[w] = ws.Y[w];
        rz_out[w] = ws.Z[w];
    }
    X64_WIPE(ws);
}

uECC_CT_NOINLINE
static void x64_p256_mult_comb_G(uECC_word_t *result,
                                 const uECC_word_t *scalar,
                                 const uECC_word_t *initial_Z,
                                 uECC_Curve curve) {
    uECC_word_t k_odd[uECC_MAX_WORDS + uECC_COMB_KPAD];
    uint64_t rx[4], ry[4], rz[4];
    uint64_t even = (scalar[0] & 1ull) ^ 1ull;
    uint64_t emask = ct_bit_mask(even);
    wordcount_t w;
    x64_p256_engine_fn_t engine = x64_p256_get_engine();
    x64_p256_sel_fn_t sel = x64_p256_get_sel_64b_small();

    uECC_vli_sub(rx, curve->n, scalar, 4);
    for (w = 0; w < 4; ++w) {
        k_odd[w] = (scalar[w] & ~emask) | (rx[w] & emask);
    }
    comb_pad_scalar(k_odd, w);

    x64_p256_mult_comb_loop(rx, ry, rz, k_odd, initial_Z,
                            (const uint64_t *)curve->comb_G, uECC_CURVE_COMB_D(curve), engine, sel);
    vli_field_inv(rz, curve);
    x64_p256_finalize_affine(result, rx, ry, rz, even, engine);
    X64_WIPE(k_odd);
}
#endif /* uECC_USE_X64_P256_POINT_ASM && !(uECC_X64_DESKTOP_TABLES && uECC_WEIER_DESKTOP_ACTIVE) */





#if uECC_ACTIVE_X64_IFMA_WEIER && !(uECC_X64_DESKTOP_TABLES && uECC_WEIER_DESKTOP_ACTIVE) && (uECC_COMB_EXTENDED || (uECC_COMB_SELECT_CONTIG && (uECC_FIXED_BASE_COMB >= 2)))
    #define uECC_IFMA_COMB_ACTIVE 1
static int x64_ifma_mult_comb_G(uECC_word_t *result,
                                const uECC_word_t *scalar,
                                const uECC_word_t *initial_Z,
                                uECC_Curve curve);
#else
    #define uECC_IFMA_COMB_ACTIVE 0
#endif

#if (uECC_USE_X64_P256_POINT_ASM && !(uECC_X64_DESKTOP_TABLES && uECC_WEIER_DESKTOP_ACTIVE)) || uECC_IFMA_COMB_ACTIVE
uECC_CT_NOINLINE uECC_MAYBE_UNUSED
static void EccPoint_mult_comb_G_generic(uECC_word_t *result,
                                         const uECC_word_t *scalar,
                                         const uECC_word_t *initial_Z,
                                         uECC_Curve curve) {
#else
/* Constant-time fixed-base scalar multiplication result = scalar * G using the precomputed
   signed comb (0 < scalar < n). Applies initial_Z randomization when non-NULL. */
static void EccPoint_mult_comb_G(uECC_word_t *result,
                                 const uECC_word_t *scalar,
                                 const uECC_word_t *initial_Z,
                                 uECC_Curve curve) {
#endif
    uECC_word_t k_odd[uECC_MAX_WORDS + uECC_COMB_KPAD];
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    wordcount_t nnw = (wordcount_t)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));
    uECC_DECL_COMB_XY(rxy, rx, ry, nw);
    uECC_word_t rz[uECC_MAX_WORDS];
    uECC_word_t even = (uECC_word_t)((scalar[0] & 1) ^ 1);
    uECC_word_t emask = ct_bit_mask(even);
    wordcount_t w;

    /* Convert scalar to an odd value in [1, n - 1]: if even, use n - scalar and negate final Y. */
    uECC_vli_sub(rx, curve->n, scalar, nnw);
    for (w = 0; w < nnw; ++w) {
        k_odd[w] = (scalar[w] & (uECC_word_t)~emask) | (rx[w] & emask);
    }
    comb_pad_scalar(k_odd, w);

    comb_G_loop(rx, ry, rz, k_odd, initial_Z, curve);

#if uECC_USE_RCB_COMB_ENDGAME
    /* Convert from homogeneous projective (X_P, Y_P, Z_P) directly to affine:
       (X_P * Z_P^-1, Y_P * Z_P^-1), saving 1S + 1M over Jacobian apply_z(). */
    vli_field_inv(rz, curve);
    vli_field_mult(rx, rx, rz, curve);
    vli_field_mult(ry, ry, rz, curve);
#else
    /* Convert from Jacobian to affine and conditionally negate Y if scalar was even. */
    vli_field_inv(rz, curve);
    apply_z(rx, ry, rz, curve);
#endif
    uECC_vli_sub(rz, curve->p, ry, nw); /* rz is dead; reuse as negated Y scratch */
    for (w = 0; w < nw; ++w) {
        ry[w] = (ry[w] & (uECC_word_t)~emask) | (rz[w] & emask);
    }
    vli_field_point_from_internal(result, rx, ry, curve);
}
#if (uECC_USE_X64_P256_POINT_ASM && !(uECC_X64_DESKTOP_TABLES && uECC_WEIER_DESKTOP_ACTIVE)) || uECC_IFMA_COMB_ACTIVE
static void EccPoint_mult_comb_G(uECC_word_t *result,
                                 const uECC_word_t *scalar,
                                 const uECC_word_t *initial_Z,
                                 uECC_Curve curve) {
#if uECC_IFMA_COMB_ACTIVE
    if (uECC_X64_HAS_IFMA() && x64_ifma_mult_comb_G(result, scalar, initial_Z, curve)) {
        return;
    }
#endif
#if uECC_USE_X64_P256_POINT_ASM
    if (uECC_IS_SECP256R1(curve)) {
        x64_p256_mult_comb_G(result, scalar, initial_Z, curve);
        return;
    }
#endif
    EccPoint_mult_comb_G_generic(result, scalar, initial_Z, curve);
}
#endif
#if uECC_USE_RCB_COMB_ENDGAME
#undef uECC_USE_RCB_B_BUF
#undef uECC_RCB_B_BUF_ARG
#endif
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
#if uECC_X64_DESKTOP_TABLES && uECC_WEIER_DESKTOP_ACTIVE
#if uECC_ACTIVE_X64_IFMA_WEIER
static int x64_ifma_mult_G_desktop(uECC_word_t *result,
                                   const uECC_word_t *scalar,
                                   const uECC_word_t *initial_Z,
                                   uECC_Curve curve);
#endif
#include "asm_x64_desktop.inc"
#define uECC_ecc_mult_G_desktop x64_ecc_mult_G_desktop
#define uECC_dtbl_lookup x64_dtbl_lookup
#elif uECC_ARM64_DESKTOP_TABLES && uECC_WEIER_DESKTOP_ACTIVE
#include "asm_arm64_desktop.inc"
#define uECC_ecc_mult_G_desktop arm64_ecc_mult_G_desktop
#define uECC_dtbl_lookup arm64_dtbl_lookup
#endif
#ifndef asm_ecc_mult_G_desktop
    #define asm_ecc_mult_G_desktop 0
#endif
#if uECC_WEIER_VERIFY_COMB_REUSE
#define uECC_X64_DTBL_ALL_CURVES \
    (asm_ecc_mult_G_desktop && (!uECC_SUPPORTS_secp256r1 || uECC_USE_P256_MONT))
#define uECC_WEIER_VERIFY_NEED_COMB (!uECC_X64_DTBL_ALL_CURVES)
#endif
#if uECC_USE_VERIFY_RECOVERABLE_HALFSIZE
#define uECC_HALF_DTBL_ALL_CURVES \
    (asm_ecc_mult_G_desktop && \
     (!uECC_SUPPORTS_secp256r1 || uECC_USE_P256_MONT) && \
     (!uECC_SUPPORTS_BRAINPOOL || uECC_USE_BRAINPOOL_MONT))
#define uECC_HALF_NEED_COMB (!uECC_HALF_DTBL_ALL_CURVES)
#define uECC_HALF_NEED_GENERIC \
    (uECC_SUPPORTS_secp160r1 || uECC_SUPPORTS_secp192r1 || uECC_SUPPORTS_secp224r1 || \
     uECC_SUPPORTS_secp256k1 || uECC_SUPPORTS_brainpoolP256r1 || uECC_SUPPORTS_brainpoolP384r1 || \
     (uECC_SUPPORTS_secp256r1 && !uECC_USE_X64_P256_POINT_ASM) || \
     uECC_SUPPORTS_secp384r1)
#if (uECC_PLATFORM == uECC_pic18) && uECC_SUPPORTS_384
    #define uECC_HALF_Q_WINDOW 3
#else
    #define uECC_HALF_Q_WINDOW 4
#endif
#else
#define uECC_HALF_DTBL_ALL_CURVES 0
#define uECC_HALF_NEED_COMB 0
#define uECC_HALF_NEED_GENERIC 0
#define uECC_HALF_Q_WINDOW 0
#endif
#if uECC_WEIER_VERIFY_COMB_REUSE
    #define uECC_NEED_VERIFY_COMB_DIGIT (uECC_WEIER_VERIFY_NEED_COMB || uECC_HALF_NEED_COMB)
#else
    #define uECC_NEED_VERIFY_COMB_DIGIT uECC_HALF_NEED_COMB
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
    if (uECC_ecc_mult_G_desktop(result, scalar, initial_Z, curve)) {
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
    EccPoint_mult(result, curve->G, k_reg, initial_Z, (bitcount_t)(uECC_CURVE_NUM_N_BITS(curve) + 1), curve);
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

/* Public entry points are marked uECC_NOINLINE so embedded LTO builds (e.g. Arduino
   avr-gcc -flto) do not inline large curve/stack frames into caller functions and pin
   dead buffers on the stack across sibling calls. On x86-64/AArch64 L2+ uECC_NOINLINE
   expands to empty, and non-LTO builds are unaffected. */
uECC_NOINLINE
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

static void glv_mul_shift384(uECC_word_t *out,
                             const uECC_word_t *k,
                             const uECC_word_t *g_rom,
                             uECC_word_t *prod,
                             uECC_word_t *rom) {
    const wordcount_t nw = num_words_secp256k1;
    const wordcount_t half = (wordcount_t)(num_words_secp256k1 / 2);
    wordcount_t i;
    glv_load_const(rom, g_rom, nw);
    uECC_vli_mult(prod, k, rom, nw);
    uECC_vli_clear(out, nw);
    for (i = 0; i < half; ++i) {
        out[i] = prod[nw + half + i];
    }
    uECC_vli_clear(rom, nw);
    rom[0] = prod[nw + half - 1] >> (uECC_WORD_BITS - 1);
    uECC_vli_add(out, out, rom, nw);
}

/* Constant-time GLV lattice reduction core: computes signed two's-complement (k1, k2)
   with k1 + k2*lambda == k (mod n) and |k1|, |k2| < 2^128. */
uECC_NOINLINE uECC_MAYBE_UNUSED
static void glv_split_core_secp256k1(uECC_word_t *k1,
                                     uECC_word_t *k2,
                                     const uECC_word_t *k) {
    const wordcount_t nw = num_words_secp256k1;
    uECC_word_t prod[num_words_secp256k1 * 2];
    uECC_word_t c1[num_words_secp256k1], c2[num_words_secp256k1];
    uECC_word_t rom[num_words_secp256k1];

    glv_mul_shift384(c1, k, glv_k1_g1, prod, rom);
    glv_mul_shift384(c2, k, glv_k1_g2, prod, rom);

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
}

#if uECC_USE_SECP256K1_GLV_ECDH
/* ---- Constant-time GLV variable-base scalar multiplication for secp256k1 ---- */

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
    uECC_word_t rom[num_words_secp256k1];
    uECC_word_t mask;

    glv_split_core_secp256k1(k1, k2, k);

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

    *s1m = glv_abs_ct(k1, rom, nw);
    *s2m = glv_abs_ct(k2, rom, nw);
}

#define uECC_GLV_BITS 130
#define uECC_GLV_WINDOWS ((uECC_GLV_BITS + uECC_MULT_WINDOW - 1) / uECC_MULT_WINDOW)

/* Regular signed digit of window j of odd k < 2^(w * nwin): returns the table index and sets
   *neg (0/1). Bit positions are public; the bits themselves are secret. */
static uint8_t glv_digit(const uECC_word_t *k, bitcount_t j, uint8_t *neg) {
    const bitcount_t nbits = (bitcount_t)(uECC_GLV_WINDOWS * uECC_MULT_WINDOW);
    uint8_t c_next = (uint8_t)((j == (bitcount_t)(uECC_GLV_WINDOWS - 1))
                         ? 1u
                         : scalar_bit_pub(k, (bitcount_t)((j + 1) * uECC_MULT_WINDOW), nbits));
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
#if uECC_USE_UNIFIED_MONT
    vli_field_to_mont(beta, curve);
#endif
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
    bmask = ct_bit_mask(borrow);
    for (w = 0; w < nw; ++w) {
        tab_x[w] = (k1[w] & (uECC_word_t)~bmask) | (scalar[w] & bmask);
    }
    glv_split_ct_secp256k1(k1, &s1m, k2, &s2m, tab_x);

    precomp_windowed_pub(tab_x, tab_y, point, initial_Z, curve);
    EccPoint_mult_glv_loop(result, tab_x, point, tab_x, tab_y, k1, s1m, k2, s2m, initial_Z, curve);
    vli_field_inv(tab_x, curve);
    apply_z(result, result + nw, tab_x, curve);
#if uECC_USE_UNIFIED_MONT
    vli_field_point_from_mont(result, curve);
#endif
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
#if uECC_USE_UNIFIED_MONT
    vli_field_point_to_mont(point, curve);
#endif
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
#if uECC_USE_UNIFIED_MONT
        vli_field_point_to_mont(point, curve);
#endif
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
    EccPoint_mult(point, point, k_reg, initial_Z, (bitcount_t)(uECC_CURVE_NUM_N_BITS(curve) + 1), curve);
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
#if uECC_SUPPORTS_BRAINPOOL || uECC_SUPPORTS_NIST_A_MINUS_3
        {
            uECC_word_t a_val[uECC_MAX_WORDS];
#if uECC_SUPPORTS_BRAINPOOL
            if (uECC_IS_BRAINPOOL(curve)) {
                mont_load_const(a_val, curve->a_coeff, num_words);
                uECC_vli_modAdd(result, result, a_val, curve->p, num_words);
            } else
#endif
#if uECC_SUPPORTS_NIST_A_MINUS_3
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

uECC_NOINLINE
int uECC_valid_public_key(const uint8_t *public_key, uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    uECC_word_t _public[uECC_MAX_WORDS * 2];
    uECC_LOAD_POINT(_public, public_key, curve);
    return (int)VALID_POINT_LOADED(_public, curve);
}

uECC_NOINLINE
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

uECC_NOINLINE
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

uECC_NOINLINE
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

#if (uECC_PLATFORM != uECC_pic18)
uECC_NOINLINE
#endif
static void bits2int_raw(uECC_word_t *native,
                         const uint8_t *bits,
                         unsigned bits_size,
                         uECC_Curve curve) {
    unsigned num_n_bytes = (unsigned)BITS_TO_BYTES(uECC_CURVE_NUM_N_BITS(curve));
    unsigned num_n_words = (unsigned)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));
    int shift;
    uECC_word_t carry;
    uECC_word_t *ptr;
    (void)curve;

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
            *ptr = (uECC_word_t)((temp >> shift) | carry);
            carry = (uECC_word_t)(temp << (uECC_WORD_BITS - shift));
        }
    }
}

#if (uECC_PLATFORM != uECC_pic18)
uECC_NOINLINE
#endif
static void bits2int(uECC_word_t *native,
                     const uint8_t *bits,
                     unsigned bits_size,
                     uECC_Curve curve) {
    wordcount_t num_n_words = (wordcount_t)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));
    bits2int_raw(native, bits, bits_size, curve);
    /* Reduce mod curve->n */
    if (uECC_vli_cmp_unsafe(curve->n, native, num_n_words) != 1) {
        uECC_vli_sub(native, native, curve->n, num_n_words);
    }
}

#if (uECC_OPTIMIZATION_LEVEL >= 1) && !uECC_USE_UNIFIED_MONT && (uECC_MODN_MULT != 0) && uECC_MODN_RDE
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
#if (uECC_OPTIMIZATION_LEVEL >= 1) && !uECC_USE_UNIFIED_MONT && (uECC_MODN_MULT != 0) && uECC_MODN_RDE
uECC_INLINE void ecdsa_sign_compute_s(uECC_word_t *s,
                                      uECC_word_t *k,
                                      uECC_word_t *tmp,
#if uECC_SAFEGCD_HAS_SCALED
                                      uECC_word_t *r_scratch,
#endif
                                      const uint8_t *private_key,
                                      const uint8_t *message_hash,
                                      unsigned hash_size,
                                      wordcount_t num_n_words,
                                      uECC_Curve curve) {
    vli_montMultN(k, k, tmp, curve, num_n_words);      /* k' = rand * k / R */
    vli_montReduceN(k, k, curve, num_n_words);         /* k' = rand * k / R^2 */
#if uECC_SAFEGCD_HAS_SCALED
    if (curve->n[num_n_words - 1] & HIGH_BIT_SET) {
        uECC_vli_clear(r_scratch, num_n_words);
        uECC_vli_sub(r_scratch, r_scratch, curve->n, num_n_words); /* R mod n */
        vli_modInv_scaled(k, k, r_scratch, curve->n, num_n_words); /* k = R^3 / (rand * k) */
    } else {
        vli_montReduceN(k, k, curve, num_n_words);     /* k' = rand * k / R^3 */
        uECC_vli_modInv(k, k, curve->n, num_n_words);  /* k = R^3 / (rand * k) */
    }
#else
    vli_montReduceN(k, k, curve, num_n_words);         /* k' = rand * k / R^3 */
    uECC_vli_modInv(k, k, curve->n, num_n_words);      /* k = R^3 / (rand * k) */
#endif
    vli_montMultN(k, k, tmp, curve, num_n_words);      /* k = R^2 / k */
    uECC_vli_bytesToNative(tmp, private_key, BITS_TO_BYTES(uECC_CURVE_NUM_N_BITS(curve))); /* tmp = d */
    ecdsa_sign_rde(s, tmp, message_hash, hash_size, curve, curve->n_inv); /* (e + r * d) / R */
    vli_montMultN(s, s, k, curve, num_n_words);        /* s = (e + r * d) / k */
}
#elif (uECC_OPTIMIZATION_LEVEL >= 1)
uECC_INLINE void ecdsa_sign_compute_s(uECC_word_t *s,
                                      uECC_word_t *k,
                                      uECC_word_t *tmp,
#if uECC_SAFEGCD_HAS_SCALED
                                      uECC_word_t *r_scratch,
#endif
                                      const uint8_t *private_key,
                                      const uint8_t *message_hash,
                                      unsigned hash_size,
                                      wordcount_t num_n_words,
                                      uECC_Curve curve) {
    /* The arithmetic mod n uses Montgomery multiplication, M(a, b) = a * b / R
       (R = 2^(uECC_WORD_BITS * num_n_words)); the powers of R cancel out cleanly. */
    vli_montMultN(k, k, tmp, curve, num_n_words);      /* k' = rand * k / R */
    vli_montReduceN(k, k, curve, num_n_words);         /* k' = rand * k / R^2 */
#if uECC_SAFEGCD_HAS_SCALED
    if (curve->n[num_n_words - 1] & HIGH_BIT_SET) {
        uECC_vli_clear(r_scratch, num_n_words);
        uECC_vli_sub(r_scratch, r_scratch, curve->n, num_n_words); /* R mod n */
        vli_modInv_scaled(k, k, r_scratch, curve->n, num_n_words); /* k = R^3 / (rand * k) */
    } else {
        vli_montReduceN(k, k, curve, num_n_words);     /* k' = rand * k / R^3 */
        uECC_vli_modInv(k, k, curve->n, num_n_words);  /* k = R^3 / (rand * k) */
    }
#else
    vli_montReduceN(k, k, curve, num_n_words);         /* k' = rand * k / R^3 */
    uECC_vli_modInv(k, k, curve->n, num_n_words);      /* k = R^3 / (rand * k) */
#endif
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
        wordcount_t w;
        for (w = num_words; w < num_n_words; ++w) {
            s[w] = 0;
        }
    }
#if (uECC_OPTIMIZATION_LEVEL >= 1) && uECC_SAFEGCD_HAS_SCALED
    ecdsa_sign_compute_s(s, k, tmp, p + uECC_MAX_WORDS, private_key, message_hash, hash_size, num_n_words, curve);
#else
    ecdsa_sign_compute_s(s, k, tmp, private_key, message_hash, hash_size, num_n_words, curve);
#endif
    if (uECC_vli_isZero(s, num_n_words)) {
        return 0;
    }

    if (uECC_CURVE_NUM_N_BITS(curve) > (bitcount_t)uECC_CURVE_NUM_BYTES(curve) * 8) {
        bitcount_t max_bits = (bitcount_t)((bitcount_t)uECC_CURVE_NUM_BYTES(curve) * 8);
        wordcount_t w = (wordcount_t)(max_bits >> uECC_WORD_BITS_SHIFT);
        uECC_word_t overflow = (uECC_word_t)(s[w] >> (max_bits & uECC_WORD_BITS_MASK));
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
uECC_NOINLINE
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
uECC_NOINLINE
int uECC_sign_recoverable(const uint8_t *private_key,
                          const uint8_t *message_hash,
                          unsigned hash_size,
                          uint8_t *signature,
                          uint8_t *recovery_id,
                          uECC_Curve curve_in) {
#else
uECC_NOINLINE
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

#if uECC_SHA_OPT && (uECC_SUPPORTS_SHA256 || uECC_SUPPORTS_SHA512)
/* Forward declarations for built-in SHA recognition and mandatory secret wipe. */
uECC_CT_NOINLINE static void uECC_wipe_bytes(void *buf, size_t len);
#if uECC_SUPPORTS_SHA256
static void uECC_sha256_hc_init(const uECC_HashContext *base);

/* Precomputed SHA-256 midstates for initial RFC 6979 key K = 0^32:
   SHA256_compress(IV, 0x36^64) and SHA256_compress(IV, 0x5c^64). */
static const uint32_t uECC_sha256_k0_ipad[8] uECC_COMB_PROGMEM = {
    0xF454DEADUL, 0x9725214FUL, 0x90DAF2A0UL, 0xDF1228EAUL,
    0x64E5750FUL, 0xA3924181UL, 0x824A932BUL, 0xF8E04E32UL
};
static const uint32_t uECC_sha256_k0_opad[8] uECC_COMB_PROGMEM = {
    0xD385480FUL, 0x7ABB6477UL, 0x37C9C538UL, 0x5DD82467UL,
    0x8E043A72UL, 0x753434B0UL, 0xDEB82818UL, 0x361D45A6UL
};
#endif
#if uECC_SUPPORTS_SHA512
static void uECC_sha512_hc_init(const uECC_HashContext *base);

/* Precomputed SHA-512 midstates for initial RFC 6979 key K = 0^64:
   SHA512_compress(IV, 0x36^128) and SHA512_compress(IV, 0x5c^128). */
#if (uECC_SHA_COMPACT == 1)
static const uint8_t uECC_sha512_k0_ipad[8][8] uECC_COMB_PROGMEM = {
    { 0xCFu, 0xA9u, 0x6Au, 0x19u, 0xACu, 0xCAu, 0xA8u, 0x1Au },
    { 0x13u, 0xB1u, 0xCBu, 0xFAu, 0x6Fu, 0xC6u, 0x7Bu, 0x15u },
    { 0xFBu, 0x99u, 0x6Du, 0x1Au, 0xB0u, 0x13u, 0x58u, 0x2Fu },
    { 0x82u, 0x82u, 0xD2u, 0x2Eu, 0x12u, 0xA0u, 0x15u, 0x6Bu },
    { 0xA6u, 0x1Fu, 0xD8u, 0x96u, 0xD9u, 0xDCu, 0x1Bu, 0xB3u },
    { 0xC1u, 0x87u, 0xCBu, 0x57u, 0xAFu, 0x61u, 0x19u, 0x15u },
    { 0xC9u, 0x21u, 0x27u, 0x64u, 0x3Au, 0xBAu, 0x05u, 0xDBu },
    { 0x12u, 0x98u, 0x42u, 0xC5u, 0x44u, 0x16u, 0xA1u, 0x3Au }
};
static const uint8_t uECC_sha512_k0_opad[8][8] uECC_COMB_PROGMEM = {
    { 0x5Bu, 0x25u, 0xF7u, 0x03u, 0x2Eu, 0x83u, 0xFEu, 0x1Eu },
    { 0x45u, 0x04u, 0xF6u, 0x32u, 0x3Fu, 0xB3u, 0x9Bu, 0x2Bu },
    { 0xA3u, 0xB0u, 0xC5u, 0x2Eu, 0xF5u, 0x07u, 0xD6u, 0xF9u },
    { 0x3Du, 0xB8u, 0x43u, 0x1Fu, 0x48u, 0xE3u, 0xAFu, 0x11u },
    { 0xB7u, 0x72u, 0xB2u, 0x8Du, 0xABu, 0xE3u, 0xDEu, 0x68u },
    { 0x51u, 0xA8u, 0x60u, 0xF5u, 0x34u, 0xFBu, 0x5Fu, 0x81u },
    { 0x29u, 0x35u, 0x9Au, 0xE1u, 0xD7u, 0x50u, 0x69u, 0xFCu },
    { 0xE6u, 0x0Fu, 0x5Fu, 0x64u, 0xE9u, 0xE1u, 0xF2u, 0x23u }
};
#elif (uECC_SHA_COMPACT == 2)
static const uint16_t uECC_sha512_k0_ipad[8][4] uECC_COMB_PROGMEM = {
    { 0xA9CFu, 0x196Au, 0xCAACu, 0x1AA8u },
    { 0xB113u, 0xFACBu, 0xC66Fu, 0x157Bu },
    { 0x99FBu, 0x1A6Du, 0x13B0u, 0x2F58u },
    { 0x8282u, 0x2ED2u, 0xA012u, 0x6B15u },
    { 0x1FA6u, 0x96D8u, 0xDCD9u, 0xB31Bu },
    { 0x87C1u, 0x57CBu, 0x61AFu, 0x1519u },
    { 0x21C9u, 0x6427u, 0xBA3Au, 0xDB05u },
    { 0x9812u, 0xC542u, 0x1644u, 0x3AA1u }
};
static const uint16_t uECC_sha512_k0_opad[8][4] uECC_COMB_PROGMEM = {
    { 0x255Bu, 0x03F7u, 0x832Eu, 0x1EFEu },
    { 0x0445u, 0x32F6u, 0xB33Fu, 0x2B9Bu },
    { 0xB0A3u, 0x2EC5u, 0x07F5u, 0xF9D6u },
    { 0xB83Du, 0x1F43u, 0xE348u, 0x11AFu },
    { 0x72B7u, 0x8DB2u, 0xE3ABu, 0x68DEu },
    { 0xA851u, 0xF560u, 0xFB34u, 0x815Fu },
    { 0x3529u, 0xE19Au, 0x50D7u, 0xFC69u },
    { 0x0FE6u, 0x645Fu, 0xE1E9u, 0x23F2u }
};
#else
static const uint64_t uECC_sha512_k0_ipad[8] uECC_COMB_PROGMEM = {
    0x1AA8CAAC196AA9CFULL, 0x157BC66FFACBB113ULL, 0x2F5813B01A6D99FBULL, 0x6B15A0122ED28282ULL,
    0xB31BDCD996D81FA6ULL, 0x151961AF57CB87C1ULL, 0xDB05BA3A642721C9ULL, 0x3AA11644C5429812ULL
};
static const uint64_t uECC_sha512_k0_opad[8] uECC_COMB_PROGMEM = {
    0x1EFE832E03F7255BULL, 0x2B9BB33F32F60445ULL, 0xF9D607F52EC5B0A3ULL, 0x11AFE3481F43B83DULL,
    0x68DEE3AB8DB272B7ULL, 0x815FFB34F560A851ULL, 0xFC6950D7E19A3529ULL, 0x23F2E1E9645F0FE6ULL
};
#endif
#endif /* uECC_SUPPORTS_SHA512 */

typedef struct {
    uint8_t mode;  /* 0 = custom callback, 1 = builtin SHA-256, 2 = builtin SHA-512 */
    union {
#if uECC_SUPPORTS_SHA256
        uint32_t s256[2][8]; /* [0] = ipad midstate, [1] = opad midstate */
#endif
#if uECC_SUPPORTS_SHA512
#if (uECC_SHA_COMPACT == 1)
        uint8_t s512[2][8][8];
#elif (uECC_SHA_COMPACT == 2)
        uint16_t s512[2][8][4];
#else
        uint64_t s512[2][8];
#endif
#endif
    } u;
} uECC_hmac_midstate;

#if (uECC_PLATFORM == uECC_pic18)
/* Keep PIC18 uECC_sign_deterministic() well within XC8's 256-byte compiled-stack bank. */
static uECC_hmac_midstate uECC_pic18_hmac_cache;
#endif

uECC_NOINLINE static void uECC_hmac_cache_init(uECC_hmac_midstate *cache,
                                               const uECC_HashContext *hc) {
    cache->mode = 0u;
#if uECC_SUPPORTS_SHA256
    if ((hc->init_hash == &uECC_sha256_hc_init) &&
        (hc->block_size == uECC_SHA256_BLOCK_SIZE) &&
        (hc->result_size == uECC_SHA256_RESULT_SIZE)) {
        unsigned i;
        cache->mode = 1u;
        for (i = 0u; i < 8u; ++i) {
#if (uECC_PLATFORM == uECC_avr)
            cache->u.s256[0][i] = (uint32_t)pgm_read_dword(uECC_sha256_k0_ipad + i);
            cache->u.s256[1][i] = (uint32_t)pgm_read_dword(uECC_sha256_k0_opad + i);
#else
            cache->u.s256[0][i] = uECC_sha256_k0_ipad[i];
            cache->u.s256[1][i] = uECC_sha256_k0_opad[i];
#endif
        }
        return;
    }
#endif
#if uECC_SUPPORTS_SHA512
    if ((hc->init_hash == &uECC_sha512_hc_init) &&
        (hc->block_size == uECC_SHA512_BLOCK_SIZE) &&
        (hc->result_size == uECC_SHA512_RESULT_SIZE)) {
        cache->mode = 2u;
#if (uECC_SHA_COMPACT == 1)
        {
            unsigned w, b;
            for (w = 0u; w < 8u; ++w) {
                uint8_t *d0 = cache->u.s512[0][w];
                uint8_t *d1 = cache->u.s512[1][w];
                for (b = 0u; b < 8u; ++b) {
                    d0[b] = uECC_COMB_READ_BYTE(&uECC_sha512_k0_ipad[w][b]);
                    d1[b] = uECC_COMB_READ_BYTE(&uECC_sha512_k0_opad[w][b]);
                }
            }
        }
#elif (uECC_SHA_COMPACT == 2)
        {
            unsigned w, b;
            for (w = 0u; w < 8u; ++w) {
                uint16_t *d0 = cache->u.s512[0][w];
                uint16_t *d1 = cache->u.s512[1][w];
                for (b = 0u; b < 4u; ++b) {
#if (uECC_PLATFORM == uECC_avr)
                    d0[b] = (uint16_t)pgm_read_word(&uECC_sha512_k0_ipad[w][b]);
                    d1[b] = (uint16_t)pgm_read_word(&uECC_sha512_k0_opad[w][b]);
#else
                    d0[b] = uECC_sha512_k0_ipad[w][b];
                    d1[b] = uECC_sha512_k0_opad[w][b];
#endif
                }
            }
        }
#else
        {
            unsigned i;
            for (i = 0u; i < 8u; ++i) {
#if (uECC_PLATFORM == uECC_avr)
                uint32_t lo0 = pgm_read_dword((const uint8_t *)(uECC_sha512_k0_ipad + i));
                uint32_t hi0 = pgm_read_dword((const uint8_t *)(uECC_sha512_k0_ipad + i) + 4u);
                uint32_t lo1 = pgm_read_dword((const uint8_t *)(uECC_sha512_k0_opad + i));
                uint32_t hi1 = pgm_read_dword((const uint8_t *)(uECC_sha512_k0_opad + i) + 4u);
                cache->u.s512[0][i] = ((uint64_t)hi0 << 32) | lo0;
                cache->u.s512[1][i] = ((uint64_t)hi1 << 32) | lo1;
#else
                cache->u.s512[0][i] = uECC_sha512_k0_ipad[i];
                cache->u.s512[1][i] = uECC_sha512_k0_opad[i];
#endif
            }
        }
#endif
        return;
    }
#endif
}

uECC_NOINLINE static void uECC_hmac_restore_state(const uECC_HashContext *hc,
                                                  const uECC_hmac_midstate *cache,
                                                  unsigned slot) {
#if uECC_SUPPORTS_SHA256
    if (cache->mode == 1u) {
        unsigned i;
        uECC_SHA256_State *st =
            &((uECC_SHA256_HashContext *)(void *)(uintptr_t)(hc))->state_buf;
        for (i = 0u; i < 8u; ++i) {
            st->state[i] = cache->u.s256[slot][i];
        }
        st->blocks_lo = 1u;
        st->blocks_hi = 0u;
        st->buflen = 0u;
        return;
    }
#endif
#if uECC_SUPPORTS_SHA512
    if (cache->mode == 2u) {
#if (uECC_SHA_COMPACT == 1)
        /* Take state_buf.u8 directly (avoids >256 B struct pointer on PIC18 XC8). */
        uECC_SHA512_State8 *st =
            &((uECC_SHA512_HashContext *)(void *)(uintptr_t)(hc))->state_buf.u8;
        unsigned w, b;
        for (w = 0u; w < 8u; ++w) {
            uint8_t *dst = st->state[w];
            const uint8_t *src = cache->u.s512[slot][w];
            for (b = 0u; b < 8u; ++b) {
                dst[b] = src[b];
            }
        }
        st->blocks_lo = 1u;
        st->blocks_hi = 0u;
        st->buflen = 0u;
#elif (uECC_SHA_COMPACT == 2)
        uECC_SHA512_State16 *st =
            &((uECC_SHA512_HashContext *)(void *)(uintptr_t)(hc))->state_buf.u16;
        unsigned w, b;
        for (w = 0u; w < 8u; ++w) {
            uint16_t *dst = st->state[w];
            const uint16_t *src = cache->u.s512[slot][w];
            for (b = 0u; b < 4u; ++b) {
                dst[b] = src[b];
            }
        }
        st->blocks_lo = 1u;
        st->blocks_hi = 0u;
        st->buflen = 0u;
#else
        uECC_SHA512_State64 *st =
            &((uECC_SHA512_HashContext *)(void *)(uintptr_t)(hc))->state_buf.u64;
        unsigned i;
        for (i = 0u; i < 8u; ++i) {
            st->state[i] = cache->u.s512[slot][i];
        }
        st->total_bytes = 128u;
        st->buflen = 0u;
#endif
        return;
    }
#endif
}

/* Precompute and cache inner (K ^ 0x36) and outer (K ^ 0x5c) SHA midstates once per K update. */
uECC_NOINLINE static void HMAC_set_key_cached(uECC_hmac_midstate *cache,
                                              const uECC_HashContext *hash_context,
                                              const uint8_t *K) {
    uint8_t *pad;
    unsigned slot, i;
    if (cache->mode == 0u) {
        return;
    }
    pad = hash_context->tmp + 2u * hash_context->result_size;
    for (slot = 0u; slot < 2u; ++slot) {
        uint8_t x = (slot == 0u) ? 0x36u : 0x5cu;
        for (i = 0u; i < hash_context->result_size; ++i) {
            pad[i] = (uint8_t)(K[i] ^ x);
        }
        for (; i < hash_context->block_size; ++i) {
            pad[i] = x;
        }
        hash_context->init_hash(hash_context);
        hash_context->update_hash(hash_context, pad, hash_context->block_size);
#if uECC_SUPPORTS_SHA256
        if (cache->mode == 1u) {
            /* Cast via non-const (void *) so Harvard compilers (PIC18 XC8) keep a RAM pointer. */
            uECC_SHA256_State *st =
                &((uECC_SHA256_HashContext *)(void *)(uintptr_t)(hash_context))->state_buf;
            for (i = 0u; i < 8u; ++i) {
                cache->u.s256[slot][i] = st->state[i];
            }
        }
#endif
#if uECC_SUPPORTS_SHA512
        if (cache->mode == 2u) {
#if (uECC_SHA_COMPACT == 1)
            uECC_SHA512_State8 *st =
                &((uECC_SHA512_HashContext *)(void *)(uintptr_t)(hash_context))->state_buf.u8;
            unsigned w, b;
            for (w = 0u; w < 8u; ++w) {
                uint8_t *dst = cache->u.s512[slot][w];
                const uint8_t *src = st->state[w];
                for (b = 0u; b < 8u; ++b) {
                    dst[b] = src[b];
                }
            }
#elif (uECC_SHA_COMPACT == 2)
            uECC_SHA512_State16 *st =
                &((uECC_SHA512_HashContext *)(void *)(uintptr_t)(hash_context))->state_buf.u16;
            unsigned w, b;
            for (w = 0u; w < 8u; ++w) {
                uint16_t *dst = cache->u.s512[slot][w];
                const uint16_t *src = st->state[w];
                for (b = 0u; b < 4u; ++b) {
                    dst[b] = src[b];
                }
            }
#else
            uECC_SHA512_State64 *st =
                &((uECC_SHA512_HashContext *)(void *)(uintptr_t)(hash_context))->state_buf.u64;
            for (i = 0u; i < 8u; ++i) {
                cache->u.s512[slot][i] = st->state[i];
            }
#endif
        }
#endif
    }
}

uECC_NOINLINE static void HMAC_init_cached(const uECC_hmac_midstate *cache,
                                           const uECC_HashContext *hash_context,
                                           const uint8_t *K) {
    if (cache->mode != 0u) {
        uECC_hmac_restore_state(hash_context, cache, 0u);
    } else {
        HMAC_init(hash_context, K);
    }
}

uECC_NOINLINE static void HMAC_finish_cached(const uECC_hmac_midstate *cache,
                                             const uECC_HashContext *hash_context,
                                             const uint8_t *K,
                                             uint8_t *result) {
    if (cache->mode != 0u) {
        hash_context->finish_hash(hash_context, result);
        uECC_hmac_restore_state(hash_context, cache, 1u);
        hash_context->update_hash(hash_context, result, hash_context->result_size);
        hash_context->finish_hash(hash_context, result);
    } else {
        HMAC_finish(hash_context, K, result);
    }
}

uECC_NOINLINE static void update_V_cached(const uECC_hmac_midstate *cache,
                                          const uECC_HashContext *hash_context,
                                          uint8_t *K,
                                          uint8_t *V) {
    HMAC_init_cached(cache, hash_context, K);
    HMAC_update(hash_context, V, hash_context->result_size);
    HMAC_finish_cached(cache, hash_context, K, V);
}
#else
/* V = HMAC_K(V) */
static void update_V(const uECC_HashContext *hash_context, uint8_t *K, uint8_t *V) {
    HMAC_init(hash_context, K);
    HMAC_update(hash_context, V, hash_context->result_size);
    HMAC_finish(hash_context, K, V);
}
#endif /* uECC_SHA_OPT && (uECC_SUPPORTS_SHA256 || uECC_SUPPORTS_SHA512) */

#if uECC_RFC6979_CONFORMANT

/* RFC 6979 Section 2.3.2: decode big-endian bit string (length >= num_n_bytes) to an integer
   by taking the leftmost num_n_bits bits (without reducing modulo curve->n). */
static void rfc6979_bits2int_be(uECC_word_t *native,
                                const uint8_t *bits,
                                unsigned num_n_bytes,
                                uECC_Curve curve) {
    bits2int_raw(native, bits, num_n_bytes, curve);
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
uECC_NOINLINE
int uECC_sign_deterministic_recoverable(const uint8_t *private_key,
                                        const uint8_t *message_hash,
                                        unsigned hash_size,
                                        const uECC_HashContext *hash_context,
                                        uint8_t *signature,
                                        uint8_t *recovery_id,
                                        uECC_Curve curve_in) {
#else
uECC_NOINLINE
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

#if uECC_SHA_OPT && (uECC_SUPPORTS_SHA256 || uECC_SUPPORTS_SHA512)
    {
#if (uECC_PLATFORM == uECC_pic18)
        uECC_hmac_midstate *cache = &uECC_pic18_hmac_cache;
#else
        uECC_hmac_midstate cache_buf;
        uECC_hmac_midstate *cache = &cache_buf;
#endif
        int ok = 0;

        uECC_hmac_cache_init(cache, hash_context);
        rfc6979_bits2octets(octets, message_hash, hash_size, curve);

        for (i = 0; i < hash_context->result_size; ++i) {
            V[i] = 0x01;
            K[i] = 0;
        }

        /* K = HMAC_K(V || 0x00 || int2octets(x) || bits2octets(h1)) */
        HMAC_init_cached(cache, hash_context, K);
        V[hash_context->result_size] = 0x00;
        HMAC_update(hash_context, V, hash_context->result_size + 1);
        HMAC_update(hash_context, private_key, num_n_bytes);
        HMAC_update(hash_context, octets, num_n_bytes);
        HMAC_finish_cached(cache, hash_context, K, K);

        HMAC_set_key_cached(cache, hash_context, K);
        update_V_cached(cache, hash_context, K, V);

        /* K = HMAC_K(V || 0x01 || int2octets(x) || bits2octets(h1)) */
        HMAC_init_cached(cache, hash_context, K);
        V[hash_context->result_size] = 0x01;
        HMAC_update(hash_context, V, hash_context->result_size + 1);
        HMAC_update(hash_context, private_key, num_n_bytes);
        HMAC_update(hash_context, octets, num_n_bytes);
        HMAC_finish_cached(cache, hash_context, K, K);

        HMAC_set_key_cached(cache, hash_context, K);
        update_V_cached(cache, hash_context, K, V);

        for (tries = 0; tries < uECC_RNG_MAX_TRIES; ++tries) {
            uECC_word_t T[uECC_MAX_WORDS];
            unsigned t_len = 0;
            while (t_len < num_n_bytes) {
                update_V_cached(cache, hash_context, K, V);
                for (i = 0; i < hash_context->result_size && t_len < num_n_bytes; ++i) {
                    octets[t_len++] = V[i];
                }
            }
            rfc6979_bits2int_be(T, octets, num_n_bytes, curve);

            if (uECC_sign_with_k_internal(private_key, message_hash, hash_size, T,
                                          signature, uECC_RECID_ARG(recovery_id) curve)) {
                uECC_wipe_bytes(T, sizeof(T));
                ok = 1;
                break;
            }
            uECC_wipe_bytes(T, sizeof(T));

            /* K = HMAC_K(V || 0x00) */
            HMAC_init_cached(cache, hash_context, K);
            V[hash_context->result_size] = 0x00;
            HMAC_update(hash_context, V, hash_context->result_size + 1);
            HMAC_finish_cached(cache, hash_context, K, K);

            HMAC_set_key_cached(cache, hash_context, K);
            update_V_cached(cache, hash_context, K, V);
        }
        /* Mandatory secure wipe of cached HMAC ipad/opad midstates and scratch buffers. */
        uECC_wipe_bytes(cache, sizeof(*cache));
        uECC_wipe_bytes(octets, sizeof(octets));
        uECC_wipe_bytes(hash_context->tmp + 2u * hash_context->result_size,
                        hash_context->block_size);
        return ok;
    }
#else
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
#endif
}

#else /* !uECC_RFC6979_CONFORMANT (legacy behavior) */

/* Legacy deterministic signing, similar to RFC 6979. Differences are:
    * Uses curve->num_bytes (not BITS_TO_BYTES(num_n_bits)) of private_key.
    * Uses H(m) directly rather than bits2octets(H(m)) (not reduced modulo curve->n).
    * Generates k (aka T) in native endianness directly rather than big-endian bits2int(T).

   Layout of hash_context->tmp: <K> | <V> | (1 byte overlapped 0x00 or 0x01) / <HMAC pad> */
#if uECC_SUPPORT_RECOVER_PUBKEY
uECC_NOINLINE
int uECC_sign_deterministic_recoverable(const uint8_t *private_key,
                                        const uint8_t *message_hash,
                                        unsigned hash_size,
                                        const uECC_HashContext *hash_context,
                                        uint8_t *signature,
                                        uint8_t *recovery_id,
                                        uECC_Curve curve_in) {
#else
uECC_NOINLINE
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

#if uECC_SHA_OPT && (uECC_SUPPORTS_SHA256 || uECC_SUPPORTS_SHA512)
    {
#if (uECC_PLATFORM == uECC_pic18)
        uECC_hmac_midstate *cache = &uECC_pic18_hmac_cache;
#else
        uECC_hmac_midstate cache_buf;
        uECC_hmac_midstate *cache = &cache_buf;
#endif
        int ok = 0;

        uECC_hmac_cache_init(cache, hash_context);

        for (i = 0; i < hash_context->result_size; ++i) {
            V[i] = 0x01;
            K[i] = 0;
        }

        /* K = HMAC_K(V || 0x00 || private_key || message_hash) */
        HMAC_init_cached(cache, hash_context, K);
        V[hash_context->result_size] = 0x00;
        HMAC_update(hash_context, V, hash_context->result_size + 1);
        HMAC_update(hash_context, private_key, (unsigned)num_bytes);
        HMAC_update(hash_context, message_hash, hash_size);
        HMAC_finish_cached(cache, hash_context, K, K);

        HMAC_set_key_cached(cache, hash_context, K);
        update_V_cached(cache, hash_context, K, V);

        /* K = HMAC_K(V || 0x01 || private_key || message_hash) */
        HMAC_init_cached(cache, hash_context, K);
        V[hash_context->result_size] = 0x01;
        HMAC_update(hash_context, V, hash_context->result_size + 1);
        HMAC_update(hash_context, private_key, (unsigned)num_bytes);
        HMAC_update(hash_context, message_hash, hash_size);
        HMAC_finish_cached(cache, hash_context, K, K);

        HMAC_set_key_cached(cache, hash_context, K);
        update_V_cached(cache, hash_context, K, V);

        for (tries = 0; tries < uECC_RNG_MAX_TRIES; ++tries) {
            uECC_word_t T[uECC_MAX_WORDS];
            uint8_t *T_ptr = (uint8_t *)T;
            wordcount_t T_bytes = 0;
            for (;;) {
                update_V_cached(cache, hash_context, K, V);
                for (i = 0; i < hash_context->result_size; ++i) {
                    T_ptr[T_bytes++] = V[i];
                    if (T_bytes >= num_n_words * uECC_WORD_SIZE) {
                        goto filled_cached;
                    }
                }
            }
        filled_cached:
            if ((bitcount_t)num_n_words * uECC_WORD_SIZE * 8 > num_n_bits) {
                uECC_word_t mask = (uECC_word_t)-1;
                T[num_n_words - 1] &=
                    mask >> ((bitcount_t)(num_n_words * uECC_WORD_SIZE * 8 - num_n_bits));
            }

            if (uECC_sign_with_k_internal(private_key, message_hash, hash_size, T,
                                          signature, uECC_RECID_ARG(recovery_id) curve)) {
                uECC_wipe_bytes(T, sizeof(T));
                ok = 1;
                break;
            }
            uECC_wipe_bytes(T, sizeof(T));

            /* K = HMAC_K(V || 0x00) */
            HMAC_init_cached(cache, hash_context, K);
            V[hash_context->result_size] = 0x00;
            HMAC_update(hash_context, V, hash_context->result_size + 1);
            HMAC_finish_cached(cache, hash_context, K, K);

            HMAC_set_key_cached(cache, hash_context, K);
            update_V_cached(cache, hash_context, K, V);
        }
        /* Mandatory secure wipe of cached HMAC ipad/opad midstates and scratch buffers. */
        uECC_wipe_bytes(cache, sizeof(*cache));
        uECC_wipe_bytes(hash_context->tmp + 2u * hash_context->result_size,
                        hash_context->block_size);
        return ok;
    }
#else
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
                (uECC_word_t)(mask >> ((bitcount_t)(num_n_words * uECC_WORD_SIZE * 8 - num_n_bits)));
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
#endif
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
uECC_NOINLINE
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

#if uECC_NEED_VERIFY_COMB_DIGIT
/* Public comb column digit for odd scalar k (length nnw words, implicit top bit 1 at
   uECC_COMB_TEETH * d, 0 past nnw). Returns comb index (0..uECC_COMB_PTS-1) in low bits
   and sign bit (0x80 if negative, i.e. b0 == 0) in bit 7. */
uECC_NOINLINE
static uint8_t verify_comb_digit(const uECC_word_t *k,
                                 bitcount_t col,
                                 bitcount_t d,
                                 wordcount_t nnw) {
    bitcount_t pos = (bitcount_t)(col + 1);
    bitcount_t total_bits = (bitcount_t)(d * uECC_COMB_TEETH);
    uint8_t bits = 0;
    uint8_t r;
    for (r = 0; r < (uint8_t)uECC_COMB_TEETH; ++r) {
        uint8_t bit;
        wordcount_t wi = (wordcount_t)(pos >> uECC_WORD_BITS_SHIFT);
        if (pos == total_bits) {
            bit = 1;
        } else if (wi >= nnw) {
            bit = 0;
        } else {
            bit = (uint8_t)(((uECC_word_t)(k[wi] >> (pos & uECC_WORD_BITS_MASK))) & 1);
        }
        bits |= (uint8_t)(bit << r);
        pos = (bitcount_t)(pos + d);
        uECC_LOOP_BARRIER(r);
    }
    if (bits & 1u) {
        return (uint8_t)((bits >> 1) ^ (uECC_COMB_PTS - 1));
    }
    return (uint8_t)((bits >> 1) | 0x80u);
}
#endif /* uECC_NEED_VERIFY_COMB_DIGIT */

#if uECC_WEIER_VERIFY_COMB_REUSE
#if asm_ecc_mult_G_desktop && (uECC_VERIFY_METHOD == 3) && uECC_NEED_NON_GLV_VERIFY
/* Returns window 0 of x64_dtbl_<curve> ({1, 3, ..., 127} * G, matching verify_G at wG<=8),
   or NULL if curve has no desktop table (e.g. secp256r1 with uECC_P256_MONTGOMERY=0). */
#if uECC_PACK32_64
static const void *x64_dtbl_verify_G(uECC_Curve curve) {
    uint32_t nw_unused, tc_unused;
    return uECC_dtbl_lookup(curve, &nw_unused, &tc_unused);
}
#else
static const uECC_word_t *x64_dtbl_verify_G(uECC_Curve curve) {
    uint32_t nw_unused, tc_unused;
    return (const uECC_word_t *)uECC_dtbl_lookup(curve, &nw_unused, &tc_unused);
}
#endif
#endif
#endif /* uECC_WEIER_VERIFY_COMB_REUSE */

#if uECC_HALF_NEED_GENERIC && (uECC_HALF_Q_WINDOW == 4)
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

    /* (x2, y2, z_out) = 2P and (px, py, z_out) = P' (Co-Z) */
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
#endif /* uECC_HALF_NEED_GENERIC && (uECC_HALF_Q_WINDOW == 4) */

#if (uECC_VERIFY_METHOD == 3) || uECC_HALF_NEED_GENERIC
/* Complete affine-to-Jacobian mixed addition R += T for public verification points, where
   T = (tx, ty) is an affine point in RAM (clobbered). Handles R == O (z == 0), R == T
   (doubling), and R == -T (cancellation to O). */
#if uECC_MULT_WINDOW || uECC_FIXED_BASE_COMB || uECC_WEIER_DESKTOP_ACTIVE
uECC_NOINLINE
static void verify_add_affine_ram(uECC_word_t *rx,
                                  uECC_word_t *ry,
                                  uECC_word_t *z,
                                  uECC_word_t *tx,
                                  uECC_word_t *ty,
                                  uECC_Curve curve) {
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);
    if (uECC_vli_isZero(z, num_words)) {
        uECC_vli_set(rx, tx, num_words);
        uECC_vli_set(ry, ty, num_words);
        vli_field_set_one(z, curve);
        return;
    }
    if (jacobian_madd_fast(rx, ry, z, tx, ty, curve)) {
        uECC_vli_set(rx, tx, num_words);
        uECC_vli_set(ry, ty, num_words);
        vli_field_set_one(z, curve);
        curve_double_jacobian(rx, ry, z, curve);
    }
}
#else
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
#endif
#endif /* (uECC_VERIFY_METHOD == 3) || uECC_HALF_NEED_GENERIC */

#if (uECC_VERIFY_METHOD == 3) || uECC_USE_VERIFY_RECOVERABLE_HALFSIZE
#if uECC_USE_SHARED_WMOF_LE
static int8_t wmof_next(const uECC_word_t *k, bitcount_t *pos, uint8_t w, wordcount_t nwords) {
    return wmof_next_le((const uint8_t *)k, pos, w, nwords);
}
#else
/* Returns word idx of k (0 outside [0, nwords)). */
static uECC_word_t wmof_word(const uECC_word_t *k, wordcount_t idx, wordcount_t nwords) {
    return (uECC_word_t)((idx >= 0 && idx < nwords) ? k[idx] : 0u);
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
#if uECC_HW_CLZ_64
            b = (uint8_t)(63 - __builtin_clzll((unsigned long long)x));
#elif uECC_HW_CLZ_32
            b = (uint8_t)(31 - __builtin_clz((unsigned)x));
#elif uECC_HW_CLZ_16_PIC24
            {
                uint16_t r_;
                __asm__("ff1l %1, %0" : "=r"(r_) : "r"((uint16_t)x) : "cc");
                b = (uint8_t)(16u - r_);
            }
#elif (((uECC_PLATFORM == uECC_x86_64) || uECC_ARM64_ASM) && (uECC_WORD_SIZE == 8) && uECC_HAVE_GNU_ASM) || \
      (uECC_RV_HAS_ZBB && (uECC_WORD_SIZE == 8))
            b = (uint8_t)(63 - __builtin_clzll(x));
#elif uECC_RV_HAS_ZBB && (uECC_WORD_SIZE == 4)
            b = (uint8_t)(31 - __builtin_clz(x));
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
#endif /* uECC_USE_SHARED_WMOF_LE */

static void verify_cond_neg(uECC_word_t *y, int neg, uECC_Curve curve) {
    if (neg && !uECC_vli_isZero(y, uECC_CURVE_NUM_WORDS(curve))) {
        uECC_vli_sub(y, curve->p, y, uECC_CURVE_NUM_WORDS(curve));
    }
}
#endif /* (uECC_VERIFY_METHOD == 3) || uECC_USE_VERIFY_RECOVERABLE_HALFSIZE */

#if (uECC_VERIFY_METHOD == 3)
#define uECC_VERIFY_Q_EXTRA ((1 << (uECC_VERIFY_Q_WINDOW - 2)) - 1) /* 1, 3 or 7 */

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

#if uECC_USE_X64_P256_POINT_ASM
uECC_CT_NOINLINE
static int x64_p256_precomp_wmof_q(uECC_word_t *tab, const uECC_word_t *Q, uECC_Curve curve) {
#if (uECC_VERIFY_Q_EXTRA > 1)
    uint64_t dz[(uECC_VERIFY_Q_EXTRA - 1) * 4];
#else
    uint64_t *dz = 0;
#endif
    uint64_t z[4];
    x64_p256_engine_fn_t engine = x64_p256_get_engine();

    x64_p256_precomp_coz(tab, dz, z, Q, 0, (unsigned)uECC_VERIFY_Q_EXTRA, engine);
    if ((z[0] | z[1] | z[2] | z[3]) == 0ull) {
        return 0;
    }
    vli_field_inv_pub(z, curve);
    x64_p256_precomp_apply_z(tab, dz, z, (unsigned)uECC_VERIFY_Q_EXTRA, engine);
    return 1;
}

uECC_CT_NOINLINE
static int precomp_wmof_q_table_generic(uECC_word_t *tab, const uECC_word_t *Q, uECC_Curve curve) {
#else
/* Precompute affine tab[i] = (2i + 3) * Q (i = 0 .. uECC_VERIFY_Q_EXTRA - 1) with Co-Z
   additions and a single inversion. Returns 0 if degenerate (invalid Q). */
uECC_NOINLINE
static int precomp_wmof_q_table(uECC_word_t *tab, const uECC_word_t *Q, uECC_Curve curve) {
#endif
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

#if uECC_USE_X64_P256_POINT_ASM
static int precomp_wmof_q_table(uECC_word_t *tab, const uECC_word_t *Q, uECC_Curve curve) {
    if (uECC_IS_SECP256R1(curve)) {
        return x64_p256_precomp_wmof_q(tab, Q, curve);
    }
    return precomp_wmof_q_table_generic(tab, Q, curve);
}
#endif

#if uECC_NEED_NON_GLV_VERIFY
#if uECC_WEIER_VERIFY_COMB_REUSE
#if uECC_USE_X64_P256_POINT_ASM
uECC_CT_NOINLINE
static void x64_p256_verify_wmof_loop(uECC_word_t *rx,
                                      uECC_RY_PARAM
                                      uECC_word_t *z,
                                      uECC_word_t *u1,
                                      const uECC_word_t *u2,
                                      const uECC_word_t *Q,
                                      const uECC_word_t *tabQ,
                                      uECC_Curve curve) {
    x64_p256_ws ws __attribute__((aligned(32)));
    x64_p256_engine_fn_t engine = x64_p256_get_engine();
    bitcount_t qpos = 256;
    int8_t qd = wmof_next(u2, &qpos, uECC_VERIFY_Q_WINDOW, 4);
    int z_zero = 1;
    unsigned k;

    for (k = 0; k < 4u; ++k) {
        ws.X[k] = 0ull;
        ws.Y[k] = 0ull;
        ws.Z[k] = 0ull;
    }
#if asm_ecc_mult_G_desktop
    {
        const uECC_word_t *tabG = (const uECC_word_t *)x64_dtbl_verify_G(curve);
        bitcount_t gpos = 256;
        int8_t gd = wmof_next(u1, &gpos, uECC_VERIFY_G_WINDOW, 4);
        bitcount_t i = smax(gpos, qpos);

        while (i >= 0) {
            bitcount_t next = smax(gpos, qpos);
            int nd;
            if (next < 0) {
                if (!z_zero) {
                    ws.n_dbl = (uint64_t)(i + 1);
                    ws.op = X64_P256_OP_DBL_N;
                    engine(&ws);
                }
                break;
            }
            nd = (int)(i - next + 1);
            i = next;
            if (i == gpos) {
                const uint64_t *pt =
                    tabG + (size_t)((gd < 0 ? -gd : gd) >> 1) * 8u;
                x64_p256_verify_add_pt(&ws, &z_zero, &nd, pt, gd < 0, engine);
                --gpos;
                gd = wmof_next(u1, &gpos, uECC_VERIFY_G_WINDOW, 4);
            }
            if (i == qpos) {
                uint8_t idx = (uint8_t)((qd < 0 ? -qd : qd) >> 1);
                const uint64_t *pt = (idx == 0) ? Q : (tabQ + (size_t)(idx - 1u) * 8u);
                x64_p256_verify_add_pt(&ws, &z_zero, &nd, pt, qd < 0, engine);
                --qpos;
                qd = wmof_next(u2, &qpos, uECC_VERIFY_Q_WINDOW, 4);
            }
            --i;
        }
    }
#else
    {
        bitcount_t d = uECC_CURVE_COMB_D(curve);
        bitcount_t cols = (bitcount_t)(d / uECC_COMB_TABLES);
        unsigned tbl_words = (unsigned)uECC_COMB_PTS * 8u;
        int u1_nz = !uECC_vli_isZero(u1, 4);
        int u1_even = 0;
        bitcount_t i = smax(u1_nz ? (bitcount_t)(cols - 1) : (bitcount_t)-1, qpos);

        if (u1_nz && !(u1[0] & 1u)) {
            u1_even = 1;
            uECC_vli_sub(u1, curve->n, u1, 4);
        }
        while (i >= 0) {
            bitcount_t gnext = u1_nz ? ((i < cols) ? i : (bitcount_t)(cols - 1)) : (bitcount_t)-1;
            bitcount_t next = smax(gnext, qpos);
            int nd;
            if (next < 0) {
                if (!z_zero) {
                    ws.n_dbl = (uint64_t)(i + 1);
                    ws.op = X64_P256_OP_DBL_N;
                    engine(&ws);
                }
                break;
            }
            nd = (int)(i - next + 1);
            i = next;
            if (u1_nz && i < cols) {
                const uint64_t *tbl = (const uint64_t *)curve->comb_G;
                bitcount_t col;
                for (col = i; col < d; col = (bitcount_t)(col + cols), tbl += tbl_words) {
                    uint8_t dig = verify_comb_digit(u1, col, d, 4);
                    int neg = ((dig & 0x80u) != 0) ^ u1_even;
                    const uint64_t *pt = tbl + (size_t)(dig & 0x7fu) * 8u;
                    x64_p256_verify_add_pt(&ws, &z_zero, &nd, pt, neg, engine);
                    uECC_LOOP_BARRIER(col);
                }
            }
            if (i == qpos) {
                uint8_t idx = (uint8_t)((qd < 0 ? -qd : qd) >> 1);
                const uint64_t *pt = (idx == 0) ? Q : (tabQ + (size_t)(idx - 1u) * 8u);
                x64_p256_verify_add_pt(&ws, &z_zero, &nd, pt, qd < 0, engine);
                --qpos;
                qd = wmof_next(u2, &qpos, uECC_VERIFY_Q_WINDOW, 4);
            }
            --i;
        }
    }
#endif
    for (k = 0; k < 4u; ++k) {
        rx[k] = ws.X[k];
#if uECC_SUPPORT_RECOVER_PUBKEY
        ry[k] = ws.Y[k];
#endif
        z[k] = ws.Z[k];
    }
}

uECC_CT_NOINLINE
static void EccPoint_double_mult_wmof_loop_generic(uECC_word_t *rx,
                                                   uECC_RY_PARAM
                                                   uECC_word_t *z,
                                                   uECC_word_t *u1,
                                                   const uECC_word_t *u2,
                                                   const uECC_word_t *Q,
                                                   const uECC_word_t *tabQ,
                                                   uECC_Curve curve) {
#else
uECC_NOINLINE
static void EccPoint_double_mult_wmof_loop(uECC_word_t *rx,
                                           uECC_RY_PARAM
                                           uECC_word_t *z,
                                           uECC_word_t *u1,
                                           const uECC_word_t *u2,
                                           const uECC_word_t *Q,
                                           const uECC_word_t *tabQ,
                                           uECC_Curve curve) {
#endif
    uECC_RY_LOCAL
    uECC_word_t tx[uECC_MAX_WORDS];
    uECC_word_t ty[uECC_MAX_WORDS];
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    wordcount_t nnw = (wordcount_t)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));
    bitcount_t qpos = uECC_CURVE_NUM_N_BITS(curve);
    int8_t qd = wmof_next(u2, &qpos, uECC_VERIFY_Q_WINDOW, nnw);
#if asm_ecc_mult_G_desktop
#if uECC_PACK32_64
    const void *tabG = x64_dtbl_verify_G(curve);
#else
    const uECC_word_t *tabG = x64_dtbl_verify_G(curve);
#endif
#if !uECC_X64_DTBL_ALL_CURVES
    if (tabG)
#endif
    {
        bitcount_t gpos = uECC_CURVE_NUM_N_BITS(curve);
        int8_t gd = wmof_next(u1, &gpos, uECC_VERIFY_G_WINDOW, nnw);
        bitcount_t i = smax(gpos, qpos);

        uECC_vli_clear(z, nw);
        for (; i >= 0; --i) {
            {
                uECC_VERIFY_DBL(rx, ry, z, curve);
            }
            if (i == gpos) {
#if uECC_PACK32_64
                uECC_rom_load_point(tx, ty, tabG, (unsigned)((gd < 0 ? -gd : gd) >> 1), nw, curve);
#else
                const uECC_word_t *pt =
                    tabG + (unsigned)((gd < 0 ? -gd : gd) >> 1) * 2u * (unsigned)nw;
                wordcount_t j;
                for (j = 0; j < nw; ++j) {
                    tx[j] = uECC_COMB_READ_WORD(pt + j);
                    ty[j] = uECC_COMB_READ_WORD(pt + nw + j);
                }
#endif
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
        return;
    }
#endif /* asm_ecc_mult_G_desktop */
#if !uECC_X64_DTBL_ALL_CURVES
    {
        bitcount_t d = uECC_CURVE_COMB_D(curve);
        bitcount_t cols = (bitcount_t)(d / uECC_COMB_TABLES);
        unsigned tbl_words = (unsigned)uECC_COMB_PTS * 2u * (unsigned)nw;
        int u1_nz = !uECC_vli_isZero(u1, nnw);
        int u1_even = 0;
        bitcount_t i = smax(u1_nz ? (bitcount_t)(cols - 1) : (bitcount_t)-1, qpos);

        if (u1_nz && !(u1[0] & 1u)) {
            u1_even = 1;
            uECC_vli_sub(u1, curve->n, u1, nnw);
        }

        uECC_vli_clear(z, nw); /* Start at point at infinity (Z = 0). */
        for (; i >= 0; --i) {
            {
                uECC_VERIFY_DBL(rx, ry, z, curve);
            }
            if (u1_nz && i < cols) {
#if uECC_PACK32_64
                unsigned t_idx = 0u;
                bitcount_t col;
                (void)tbl_words;
                for (col = i; col < d; col = (bitcount_t)(col + cols), ++t_idx) {
                    uint8_t dig = verify_comb_digit(u1, col, d, nnw);
                    int neg = ((dig & 0x80u) != 0) ^ u1_even;
                    const void *tbl = uECC_comb_subtable(curve->comb_G, t_idx, nw, curve);
                    uECC_rom_load_point(tx, ty, tbl, (unsigned)(dig & 0x7fu), nw, curve);
#else
                const uECC_word_t *tbl = curve->comb_G;
                bitcount_t col;
                for (col = i; col < d; col = (bitcount_t)(col + cols), tbl += tbl_words) {
                    uint8_t dig = verify_comb_digit(u1, col, d, nnw);
                    int neg = ((dig & 0x80u) != 0) ^ u1_even;
                    const uECC_word_t *pt = tbl + (unsigned)(dig & 0x7fu) * 2u * (unsigned)nw;
                    wordcount_t j;
                    for (j = 0; j < nw; ++j) {
                        tx[j] = uECC_COMB_READ_WORD(pt + j);
                        ty[j] = uECC_COMB_READ_WORD(pt + nw + j);
                    }
#endif
#if uECC_USE_UNIFIED_MONT
                    mont_rom_point_to_domain(tx, ty, curve);
#endif
                    verify_cond_neg(ty, neg, curve);
                    verify_add_affine_ram(rx, ry, z, tx, ty, curve);
                    uECC_LOOP_BARRIER(col);
                }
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
#endif /* !uECC_X64_DTBL_ALL_CURVES */
}

#if uECC_USE_X64_P256_POINT_ASM
static void EccPoint_double_mult_wmof_loop(uECC_word_t *rx,
                                           uECC_RY_PARAM
                                           uECC_word_t *z,
                                           uECC_word_t *u1,
                                           const uECC_word_t *u2,
                                           const uECC_word_t *Q,
                                           const uECC_word_t *tabQ,
                                           uECC_Curve curve) {
    if (uECC_IS_SECP256R1(curve)) {
        x64_p256_verify_wmof_loop(rx, uECC_RY_ARG(ry) z, u1, u2, Q, tabQ, curve);
        return;
    }
    EccPoint_double_mult_wmof_loop_generic(rx, uECC_RY_ARG(ry) z, u1, u2, Q, tabQ, curve);
}
#endif



/* Computes (rx, *, z) = u1*G + u2*Q in Jacobian coordinates (z = 0 for infinity).
   Returns 0 if Q is degenerate. */
uECC_NOINLINE
#if uECC_ACTIVE_X64_IFMA_WEIER
static int x64_ifma_verify_wmof(int *handled,
                                uECC_word_t *rx,
                                uECC_RY_PARAM
                                uECC_word_t *z,
                                const uECC_word_t *u1,
                                const uECC_word_t *u2,
                                const uECC_word_t *Q,
                                uECC_Curve curve);
#endif

static int EccPoint_double_mult_wmof(uECC_word_t *rx,
                                     uECC_RY_PARAM
                                     uECC_word_t *z,
                                     uECC_word_t *u1,
                                     const uECC_word_t *u2,
                                     const uECC_word_t *Q,
                                     uECC_Curve curve) {
#if uECC_ACTIVE_X64_IFMA_WEIER
    if (uECC_X64_HAS_IFMA()) {
        int handled = 0;
        int ok = x64_ifma_verify_wmof(&handled, rx, uECC_RY_ARG(ry) z, u1, u2, Q, curve);
        if (handled) {
            return ok;
        }
    }
#endif
    {
        uECC_word_t tabQ[uECC_VERIFY_Q_EXTRA * 2 * uECC_MAX_WORDS];

        if (!precomp_wmof_q_table(tabQ, Q, curve)) {
            return 0;
        }
        EccPoint_double_mult_wmof_loop(rx, uECC_RY_ARG(ry) z, u1, u2, Q, tabQ, curve);
        return 1;
    }
}
#else /* !uECC_WEIER_VERIFY_COMB_REUSE */
#if uECC_USE_X64_P256_POINT_ASM
uECC_CT_NOINLINE
static void x64_p256_verify_wmof_loop(uECC_word_t *rx,
                                      uECC_RY_PARAM
                                      uECC_word_t *z,
                                      const uECC_word_t *u1,
                                      const uECC_word_t *u2,
                                      const uECC_word_t *Q,
                                      const uECC_word_t *tabQ,
                                      uECC_Curve curve) {
    x64_p256_ws ws __attribute__((aligned(32)));
    x64_p256_engine_fn_t engine = x64_p256_get_engine();
    const uECC_word_t *tabG = (const uECC_word_t *)curve->verify_G;
    bitcount_t gpos = 256;
    bitcount_t qpos = 256;
    int8_t gd = wmof_next(u1, &gpos, uECC_VERIFY_G_WINDOW, 4);
    int8_t qd = wmof_next(u2, &qpos, uECC_VERIFY_Q_WINDOW, 4);
    bitcount_t i = smax(gpos, qpos);
    int z_zero = 1;
    unsigned k;

    for (k = 0; k < 4u; ++k) {
        ws.X[k] = 0ull;
        ws.Y[k] = 0ull;
        ws.Z[k] = 0ull;
    }
    while (i >= 0) {
        bitcount_t next = smax(gpos, qpos);
        int nd;
        if (next < 0) {
            if (!z_zero) {
                ws.n_dbl = (uint64_t)(i + 1);
                ws.op = X64_P256_OP_DBL_N;
                engine(&ws);
            }
            break;
        }
        nd = (int)(i - next + 1);
        i = next;
        if (i == gpos) {
            const uint64_t *pt =
                tabG + (size_t)((gd < 0 ? -gd : gd) >> 1) * 8u;
            x64_p256_verify_add_pt(&ws, &z_zero, &nd, pt, gd < 0, engine);
            --gpos;
            gd = wmof_next(u1, &gpos, uECC_VERIFY_G_WINDOW, 4);
        }
        if (i == qpos) {
            uint8_t idx = (uint8_t)((qd < 0 ? -qd : qd) >> 1);
            const uint64_t *pt = (idx == 0) ? Q : (tabQ + (size_t)(idx - 1u) * 8u);
            x64_p256_verify_add_pt(&ws, &z_zero, &nd, pt, qd < 0, engine);
            --qpos;
            qd = wmof_next(u2, &qpos, uECC_VERIFY_Q_WINDOW, 4);
        }
        --i;
    }
    for (k = 0; k < 4u; ++k) {
        rx[k] = ws.X[k];
#if uECC_SUPPORT_RECOVER_PUBKEY
        ry[k] = ws.Y[k];
#endif
        z[k] = ws.Z[k];
    }
}

uECC_CT_NOINLINE
static void EccPoint_double_mult_wmof_loop_generic(uECC_word_t *rx,
                                                   uECC_RY_PARAM
                                                   uECC_word_t *z,
                                                   const uECC_word_t *u1,
                                                   const uECC_word_t *u2,
                                                   const uECC_word_t *Q,
                                                   const uECC_word_t *tabQ,
                                                   uECC_Curve curve) {
#else
uECC_NOINLINE
static void EccPoint_double_mult_wmof_loop(uECC_word_t *rx,
                                           uECC_RY_PARAM
                                           uECC_word_t *z,
                                           const uECC_word_t *u1,
                                           const uECC_word_t *u2,
                                           const uECC_word_t *Q,
                                           const uECC_word_t *tabQ,
                                           uECC_Curve curve) {
#endif
    uECC_RY_LOCAL
    uECC_word_t tx[uECC_MAX_WORDS];
    uECC_word_t ty[uECC_MAX_WORDS];
#if uECC_PACK32_64
    const void *tabG = curve->verify_G;
#else
    const uECC_word_t *tabG = curve->verify_G;
#endif
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    wordcount_t nnw = (wordcount_t)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));
    bitcount_t gpos = uECC_CURVE_NUM_N_BITS(curve);
    bitcount_t qpos = uECC_CURVE_NUM_N_BITS(curve);
    int8_t gd = wmof_next(u1, &gpos, uECC_VERIFY_G_WINDOW, nnw);
    int8_t qd = wmof_next(u2, &qpos, uECC_VERIFY_Q_WINDOW, nnw);
    bitcount_t i = smax(gpos, qpos);

    uECC_vli_clear(z, nw); /* Start at point at infinity (Z = 0). */
    for (; i >= 0; --i) {
        {
            uECC_VERIFY_DBL(rx, ry, z, curve);
        }
        if (i == gpos) {
#if uECC_PACK32_64
            uECC_rom_load_point(tx, ty, tabG, (unsigned)((gd < 0 ? -gd : gd) >> 1), nw, curve);
#else
            const uECC_word_t *pt =
                tabG + (unsigned)((gd < 0 ? -gd : gd) >> 1) * 2u * (unsigned)nw;
            wordcount_t j;
            for (j = 0; j < nw; ++j) {
                tx[j] = uECC_COMB_READ_WORD(pt + j);
                ty[j] = uECC_COMB_READ_WORD(pt + nw + j);
            }
#endif
#if uECC_USE_UNIFIED_MONT
            mont_rom_point_to_domain(tx, ty, curve);
#endif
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

#if uECC_USE_X64_P256_POINT_ASM
static void EccPoint_double_mult_wmof_loop(uECC_word_t *rx,
                                           uECC_RY_PARAM
                                           uECC_word_t *z,
                                           const uECC_word_t *u1,
                                           const uECC_word_t *u2,
                                           const uECC_word_t *Q,
                                           const uECC_word_t *tabQ,
                                           uECC_Curve curve) {
    if (uECC_IS_SECP256R1(curve)) {
        x64_p256_verify_wmof_loop(rx, uECC_RY_ARG(ry) z, u1, u2, Q, tabQ, curve);
        return;
    }
    EccPoint_double_mult_wmof_loop_generic(rx, uECC_RY_ARG(ry) z, u1, u2, Q, tabQ, curve);
}
#endif



/* Computes (rx, *, z) = u1*G + u2*Q in Jacobian coordinates (z = 0 for infinity).
   Returns 0 if Q is degenerate. */
uECC_NOINLINE
#if uECC_ACTIVE_X64_IFMA_WEIER
static int x64_ifma_verify_wmof(int *handled,
                                uECC_word_t *rx,
                                uECC_RY_PARAM
                                uECC_word_t *z,
                                const uECC_word_t *u1,
                                const uECC_word_t *u2,
                                const uECC_word_t *Q,
                                uECC_Curve curve);
#endif

static int EccPoint_double_mult_wmof(uECC_word_t *rx,
                                     uECC_RY_PARAM
                                     uECC_word_t *z,
                                     const uECC_word_t *u1,
                                     const uECC_word_t *u2,
                                     const uECC_word_t *Q,
                                     uECC_Curve curve) {
#if uECC_ACTIVE_X64_IFMA_WEIER
    if (uECC_X64_HAS_IFMA()) {
        int handled = 0;
        int ok = x64_ifma_verify_wmof(&handled, rx, uECC_RY_ARG(ry) z, u1, u2, Q, curve);
        if (handled) {
            return ok;
        }
    }
#endif
    {
        uECC_word_t tabQ[uECC_VERIFY_Q_EXTRA * 2 * uECC_MAX_WORDS];

        if (!precomp_wmof_q_table(tabQ, Q, curve)) {
            return 0;
        }
        EccPoint_double_mult_wmof_loop(rx, uECC_RY_ARG(ry) z, u1, u2, Q, tabQ, curve);
        return 1;
    }
}
#endif /* uECC_WEIER_VERIFY_COMB_REUSE */
#endif /* uECC_NEED_NON_GLV_VERIFY */
#endif /* uECC_VERIFY_METHOD == 3 */

#endif /* uECC_SUPPORTS_ECDSA */

#if uECC_ACTIVE_X64_IFMA_WEIER
#include "asm_x64_ifma_weier.inc"
#endif

#if uECC_SUPPORTS_ECDSA


#if uECC_USE_SECP256K1_GLV
/* Split k into k1, k2 with |k1|, |k2| < 2^128 and (-1)^neg1*k1 + (-1)^neg2*k2*lambda == k (mod n). */
static void glv_split_secp256k1(uECC_word_t *k1, int *neg1,
                                uECC_word_t *k2, int *neg2,
                                const uECC_word_t *k) {
    const wordcount_t nw = num_words_secp256k1;
    uECC_word_t zero[num_words_secp256k1];
    uECC_word_t msb_mask = (uECC_word_t)1 << (uECC_WORD_BITS - 1);
    uECC_vli_clear(zero, nw);
    glv_split_core_secp256k1(k1, k2, k);
    *neg2 = (k2[nw - 1] & msb_mask) ? 1 : 0;
    if (*neg2) {
        uECC_vli_sub(k2, zero, k2, nw);
    }
    *neg1 = (k1[nw - 1] & msb_mask) ? 1 : 0;
    if (*neg1) {
        uECC_vli_sub(k1, zero, k1, nw);
    }
}

#if uECC_WEIER_VERIFY_COMB_REUSE && !asm_ecc_mult_G_desktop
/* GLV on Q (k[0]*Q + k[1]*phi(Q), <= 128 doublings) interleaved with comb reuse for u1*G
   in the bottom cols <= 64 iterations (0 extra doublings, 0 verify_G ROM, 1 GLV split). */
uECC_NOINLINE
static void EccPoint_double_mult_glv_wmof_loop(uECC_word_t *rx,
                                               uECC_RY_PARAM
                                               uECC_word_t *z,
                                               uECC_word_t *u1,
                                               const uECC_word_t *k,
                                               const int *neg,
                                               const uECC_word_t *Q,
                                               const uECC_word_t *tabQ,
                                               uECC_Curve curve) {
    uECC_RY_LOCAL
    uECC_word_t tx[uECC_MAX_WORDS];
    uECC_word_t ty[uECC_MAX_WORDS];
    uECC_word_t beta[num_words_secp256k1];
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    bitcount_t d = uECC_CURVE_COMB_D(curve);
    bitcount_t cols = (bitcount_t)(d / uECC_COMB_TABLES);
    unsigned tbl_words = (unsigned)uECC_COMB_PTS * 2u * (unsigned)nw;
    int u1_nz = !uECC_vli_isZero(u1, nw);
    int u1_even = 0;
    bitcount_t pos[2];
    int8_t dig[2];
    bitcount_t i = u1_nz ? (bitcount_t)(cols - 1) : (bitcount_t)-1;
    uint8_t st;

    if (u1_nz && !(u1[0] & 1u)) {
        u1_even = 1;
        uECC_vli_sub(u1, curve->n, u1, nw);
    }
    for (st = 0; st < 2; ++st) {
        pos[st] = 128;
        dig[st] = wmof_next(k + (unsigned)st * (unsigned)nw, &pos[st],
                            uECC_VERIFY_Q_WINDOW, nw);
        i = smax(i, pos[st]);
    }
    glv_load_const(beta, glv_k1_beta, num_words_secp256k1);
#if uECC_USE_UNIFIED_MONT
    vli_field_to_mont(beta, curve);
#endif
    uECC_vli_clear(z, nw);

    for (; i >= 0; --i) {
        uECC_VERIFY_DBL(rx, ry, z, curve);
        if (u1_nz && i < cols) {
            const uECC_word_t *tbl = (const uECC_word_t *)curve->comb_G;
            bitcount_t col;
            for (col = i; col < d; col = (bitcount_t)(col + cols), tbl += tbl_words) {
                uint8_t cdig = verify_comb_digit(u1, col, d, nw);
                int cneg = ((cdig & 0x80u) != 0) ^ u1_even;
                const uECC_word_t *pt = tbl + (unsigned)(cdig & 0x7fu) * 2u * (unsigned)nw;
                wordcount_t j;
                for (j = 0; j < nw; ++j) {
                    tx[j] = uECC_COMB_READ_WORD(pt + j);
                    ty[j] = uECC_COMB_READ_WORD(pt + nw + j);
                }
#if uECC_USE_UNIFIED_MONT
                mont_rom_point_to_domain(tx, ty, curve);
#endif
                verify_cond_neg(ty, cneg, curve);
                verify_add_affine_ram(rx, ry, z, tx, ty, curve);
                uECC_LOOP_BARRIER(col);
            }
        }
        for (st = 0; st < 2; ++st) {
            int8_t dg = dig[st];
            uint8_t idx;
            const uECC_word_t *pt;
            if (i != pos[st]) {
                continue;
            }
            idx = (uint8_t)((dg < 0 ? -dg : dg) >> 1);
            pt = (idx == 0) ? Q : (tabQ + (unsigned)(idx - 1) * 2u * (unsigned)nw);
            uECC_vli_set(tx, pt, nw);
            uECC_vli_set(ty, pt + nw, nw);
            if (st & 1) {
                vli_field_mult(tx, tx, beta, curve); /* phi */
            }
            verify_cond_neg(ty, (dg < 0) ^ neg[st], curve);
            verify_add_affine_ram(rx, ry, z, tx, ty, curve);
            --pos[st];
            dig[st] = wmof_next(k + (unsigned)st * (unsigned)nw, &pos[st],
                                uECC_VERIFY_Q_WINDOW, nw);
        }
    }
}

uECC_NOINLINE
static int EccPoint_double_mult_glv(uECC_word_t *rx,
                                    uECC_RY_PARAM
                                    uECC_word_t *z,
                                    uECC_word_t *u1,
                                    const uECC_word_t *u2,
                                    const uECC_word_t *Q,
                                    uECC_Curve curve) {
    uECC_word_t k[2 * num_words_secp256k1];
    uECC_word_t tabQ[uECC_VERIFY_Q_EXTRA * 2 * uECC_MAX_WORDS];
    int neg[2];

    glv_split_secp256k1(k, &neg[0], k + num_words_secp256k1, &neg[1], u2);
    if (!precomp_wmof_q_table(tabQ, Q, curve)) {
        return 0;
    }
    EccPoint_double_mult_glv_wmof_loop(rx, uECC_RY_ARG(ry) z, u1, k, neg, Q, tabQ, curve);
    return 1;
}
#else /* !uECC_WEIER_VERIFY_COMB_REUSE || asm_ecc_mult_G_desktop */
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
#if uECC_WEIER_VERIFY_COMB_REUSE
    const uECC_word_t *tabG = (const uECC_word_t *)x64_dtbl_secp256k1;
#else
    const uECC_word_t *tabG = (const uECC_word_t *)curve->verify_G;
#endif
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
#if uECC_USE_UNIFIED_MONT
    vli_field_to_mont(beta, curve);
#endif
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
#if uECC_USE_UNIFIED_MONT
                mont_rom_point_to_domain(tx, ty, curve);
#endif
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
#endif /* uECC_WEIER_VERIFY_COMB_REUSE && !asm_ecc_mult_G_desktop */
#endif /* uECC_USE_SECP256K1_GLV */

/* Computes u1 = e / s mod n and u2 = r / s mod n, using z as scratch. */
#if (uECC_OPTIMIZATION_LEVEL >= 1)
uECC_VERIFY_FN_ATTR void ecdsa_verify_u1_u2(uECC_word_t *u1,
                                    uECC_word_t *u2,
                                    uECC_word_t *z,
                                    const uECC_word_t *r,
                                    const uECC_word_t *s,
                                    const uint8_t *message_hash,
                                    unsigned hash_size,
                                    wordcount_t num_n_words,
                                    uECC_Curve curve) {
#if uECC_SAFEGCD_HAS_SCALED
    if (curve->n[num_n_words - 1] & HIGH_BIT_SET) {
        uECC_vli_clear(u1, num_n_words);
        uECC_vli_sub(u1, u1, curve->n, num_n_words);            /* R mod n */
        vli_modInv_pub_scaled(z, s, u1, curve->n, num_n_words); /* z = R / s */
    } else {
        vli_montReduceN(z, s, curve, num_n_words);              /* z = s / R */
        vli_modInv_pub(z, z, curve->n, num_n_words);            /* z = R / s */
    }
#else
    vli_montReduceN(z, s, curve, num_n_words);      /* z = s / R */
    vli_modInv_pub(z, z, curve->n, num_n_words);    /* z = R / s */
#endif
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
#else /* uECC_VERIFY_METHOD == 0 */

#if uECC_VERIFY_NO_GPQ
uECC_VERIFY_FN_ATTR int EccPoint_verify_non_glv(uECC_word_t *rx,
                                        uECC_RY_PARAM
                                        uECC_word_t *z,
                                        uECC_word_t *u1,
                                        uECC_word_t *u2,
                                        uECC_word_t *Q,
                                        uECC_Curve curve) {
    {
    uECC_RY_LOCAL
    uECC_word_t tx[uECC_MAX_WORDS];
    uECC_word_t ty[uECC_MAX_WORDS];
    uECC_word_t tz[uECC_MAX_WORDS];
    uECC_DECL_FIELD_G(G_pt, curve);
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);
    wordcount_t num_n_words = (wordcount_t)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));
    bitcount_t num_bits, i;

    vli_field_point_to_mont(Q, curve);
    uECC_vli_clear(z, num_words);
    num_bits = smax(uECC_vli_numBits(u1, num_n_words),
                    uECC_vli_numBits(u2, num_n_words));

    for (i = (bitcount_t)(num_bits - 1); i >= 0; --i) {
        uint8_t b;
        if (!uECC_vli_isZero(z, num_words)) {
            curve_double_jacobian(rx, ry, z, curve);
        }
        for (b = 0; b < 2u; ++b) {
            if (uECC_vli_testBit(b ? u2 : u1, i)) {
                const uECC_word_t *point = b ? Q : G_pt;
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
    }
    return 1;
    }
}
#else /* !uECC_VERIFY_NO_GPQ */
uECC_VERIFY_FN_ATTR int EccPoint_verify_non_glv(uECC_word_t *rx,
                                        uECC_RY_PARAM
                                        uECC_word_t *z,
                                        uECC_word_t *u1,
                                        uECC_word_t *u2,
                                        uECC_word_t *Q,
                                        uECC_Curve curve) {
    {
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

    point = points[(!!uECC_vli_testBit(u1, (bitcount_t)(num_bits - 1))) |
                   ((!!uECC_vli_testBit(u2, (bitcount_t)(num_bits - 1))) << 1)];
    uECC_vli_set(rx, point, num_words);
    uECC_vli_set(ry, point + num_words, num_words);
    vli_field_set_one(z, curve);

    for (i = (bitcount_t)(num_bits - 2); i >= 0; --i) {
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
}
#endif /* uECC_VERIFY_NO_GPQ */
#endif
#endif /* uECC_NEED_NON_GLV_VERIFY */

/* Computes Jacobian (rx, *, z) = u1*G + u2*Q using GLV when enabled for secp256k1. */
#if uECC_USE_SECP256K1_GLV && uECC_ONLY_SECP256K1
#if uECC_USE_UNIFIED_MONT
static int EccPoint_verify_mult(uECC_word_t *rx,
                                uECC_RY_PARAM
                                uECC_word_t *z,
                                uECC_word_t *u1,
                                uECC_word_t *u2,
                                uECC_word_t *Q,
                                uECC_Curve curve) {
    vli_field_point_to_mont(Q, curve);
    return EccPoint_double_mult_glv(rx, uECC_RY_ARG(ry) z, u1, u2, Q, curve);
}
#define EccPoint_verify_mult(rx, ry, z, u1, u2, Q, curve) \
    (EccPoint_verify_mult)((rx), uECC_RY_ARG(ry) (z), (u1), (u2), (Q), (curve))
#else
#define EccPoint_verify_mult(rx, ry, z, u1, u2, Q, curve) \
    EccPoint_double_mult_glv((rx), uECC_RY_ARG(ry) (z), (u1), (u2), (Q), (curve))
#endif
#elif uECC_USE_SECP256K1_GLV
static int EccPoint_verify_mult(uECC_word_t *rx,
                                uECC_RY_PARAM
                                uECC_word_t *z,
                                uECC_word_t *u1,
                                uECC_word_t *u2,
                                uECC_word_t *Q,
                                uECC_Curve curve) {
    if (uECC_IS_SECP256K1(curve)) {
#if uECC_USE_UNIFIED_MONT
        vli_field_point_to_mont(Q, curve);
#endif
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
    vli_field_x_from_mont(X, curve); /* Twisted Brainpool: (x'*Z^2*R) * Z_iso^-2 / R = x*Z^2 */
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
    vli_field_x_from_mont(rx, curve);

    /* v = x1 (mod n) */
    if (uECC_vli_cmp_unsafe(curve->n, rx, num_n_words) != 1) {
        uECC_vli_sub(rx, rx, curve->n, num_n_words);
    }
    /* Accept only if v == r. */
    return (int)(uECC_vli_equal(rx, r, num_words));
}
#endif /* uECC_VERIFY_NO_FINAL_INV */

uECC_NOINLINE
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

/* Reconstruct affine untwisted R = (x_R, y_R) from (r, recovery_id).
   Returns 1 if R is a valid curve point with matching y_R parity, 0 otherwise. */
uECC_NOINLINE
static int recover_R_point(uECC_word_t *R,
                           const uECC_word_t *r,
                           uint8_t recovery_id,
                           uECC_Curve curve) {
    uECC_word_t tmp[uECC_MAX_WORDS];
    uECC_word_t y2[uECC_MAX_WORDS];
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);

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
    CURVE_X_SIDE(tmp, R, curve);
    uECC_vli_set(R + num_words, tmp, num_words);
    curve_mod_sqrt(R + num_words, curve);
    vli_field_square(y2, R + num_words, curve);
    vli_field_to_mont(y2, curve);
    if (!uECC_vli_equal(y2, tmp, num_words) || uECC_vli_isZero(R + num_words, num_words)) {
        return 0;
    }
    if ((R[num_words] & 1) != (recovery_id & 1)) {
        uECC_vli_sub(R + num_words, curve->p, R + num_words, num_words);
    }
    return 1;
}

uECC_NOINLINE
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

    if (!recover_R_point(R, r, recovery_id, curve)) {
        return 0;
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
    vli_field_x_from_mont(rx, curve);
    vli_field_y_from_mont(ry, curve);
    uECC_vli_nativeToBytes(public_key, uECC_CURVE_NUM_BYTES(curve), rx);
    uECC_vli_nativeToBytes(public_key + uECC_CURVE_NUM_BYTES(curve), uECC_CURVE_NUM_BYTES(curve), ry);
    return 1;
}

#if uECC_USE_VERIFY_RECOVERABLE_HALFSIZE
/* ---- ALGO-14: Antipa 2005 / Pornin 2020/454 Half-Size Recoverable ECDSA Verification ---- */

#define uECC_WEIER_LAT_MAX_WORDS (uECC_MAX_WORDS + 1)

/* Use widening-multiply fused q*2^bs steps on 32-bit targets and 16-bit HW-mult targets. */
#define uECC_WEIER_LAT_MUL_SHL \
    (!((uECC_WORD_SIZE == 8) && SUPPORTS_INT128) && \
     ((uECC_WORD_SIZE == 4) || \
      ((uECC_WORD_SIZE == 2) && \
       ((uECC_PLATFORM != uECC_msp430) || uECC_MSP430_HWMULT))))

static unsigned weier_lat_wbitlen(uECC_word_t w) {
#if (uECC_WORD_SIZE == 8) && (defined(__GNUC__) || defined(__clang__))
    return (unsigned)(64 - __builtin_clzll((unsigned long long)w));
#elif (uECC_WORD_SIZE == 8)
    unsigned b = 1u;
    if (w >= 0x100000000ull) { w >>= 32; b += 32u; }
    if (w >= 0x10000ull)     { w >>= 16; b += 16u; }
    if (w >= 0x100ull)       { w >>= 8;  b += 8u;  }
    if (w >= 0x10ull)        { w >>= 4;  b += 4u;  }
    if (w >= 0x4ull)         { w >>= 2;  b += 2u;  }
    if (w >= 0x2ull)         { b += 1u; }
    return b;
#elif (uECC_WORD_SIZE == 4) && (defined(__GNUC__) || defined(__clang__))
    return (unsigned)(sizeof(unsigned) * 8u - (unsigned)__builtin_clz((unsigned)w));
#elif (uECC_WORD_SIZE == 4)
    unsigned b = 1u;
    if (w >= 0x10000ul) { w >>= 16; b += 16u; }
    if (w >= 0x100ul)   { w >>= 8;  b += 8u;  }
    if (w >= 0x10ul)    { w >>= 4;  b += 4u;  }
    if (w >= 0x4ul)     { w >>= 2;  b += 2u;  }
    if (w >= 0x2ul)     { b += 1u; }
    return b;
#elif (uECC_WORD_SIZE == 2)
    unsigned b = 1u;
    if (w >= 0x100u) { w = (uECC_word_t)(w >> 8); b += 8u; }
    if (w >= 0x10u)  { w = (uECC_word_t)(w >> 4); b += 4u; }
    if (w >= 0x4u)   { w = (uECC_word_t)(w >> 2); b += 2u; }
    if (w >= 0x2u)   { b += 1u; }
    return b;
#else /* uECC_WORD_SIZE == 1 */
    unsigned b = 1u;
    if (w >= 0x10u) { w = (uECC_word_t)(w >> 4); b += 4u; }
    if (w >= 0x4u)  { w = (uECC_word_t)(w >> 2); b += 2u; }
    if (w >= 0x2u)  { b += 1u; }
    return b;
#endif
}

#if !((uECC_WORD_SIZE == 8) && SUPPORTS_INT128)
static unsigned weier_lat_bl32(uint32_t x) {
    if (x == 0u) {
        return 0u;
    }
#if (uECC_WORD_SIZE >= 4) && (defined(__GNUC__) || defined(__clang__))
    return (unsigned)(sizeof(unsigned) * 8u - (unsigned)__builtin_clz((unsigned)x));
#elif (uECC_WORD_SIZE == 4)
    return weier_lat_wbitlen((uECC_word_t)x);
#elif (uECC_WORD_SIZE == 2)
    {
        uint16_t hi = (uint16_t)(x >> 16);
        return hi ? (16u + weier_lat_wbitlen(hi)) : weier_lat_wbitlen((uint16_t)x);
    }
#elif (uECC_WORD_SIZE == 1)
    {
        uint16_t hi = (uint16_t)(x >> 16);
        uint8_t b3 = (uint8_t)(hi >> 8);
        uint8_t b2 = (uint8_t)hi;
        uint8_t b1 = (uint8_t)(x >> 8);
        if (b3) { return 24u + weier_lat_wbitlen(b3); }
        if (b2) { return 16u + weier_lat_wbitlen(b2); }
        if (b1) { return 8u + weier_lat_wbitlen(b1); }
        return weier_lat_wbitlen((uint8_t)x);
    }
#else
    return weier_lat_wbitlen((uECC_word_t)x);
#endif
}
#endif

/* Signed bit-length upper bound in [bl(|x|), bl(|x|) + 1] (0 iff x == 0). */
static unsigned weier_lat_sbitlen(const uECC_word_t *x, unsigned lw) {
    uECC_word_t neg = (uECC_word_t)(x[lw - 1u] >> (uECC_WORD_BITS - 1));
    uECC_word_t mask = (uECC_word_t)((uECC_word_t)0 - neg);
    unsigned i;
    for (i = lw; i > 0u; --i) {
        uECC_word_t w = (uECC_word_t)(x[i - 1u] ^ mask);
        if (w != 0u) {
            return (i - 1u) * (unsigned)uECC_WORD_BITS +
                   weier_lat_wbitlen(w) + (unsigned)neg;
        }
    }
    return (unsigned)neg;
}

#if !((uECC_WORD_SIZE == 8) && SUPPORTS_INT128)
/* Exact signed arithmetic right shift (x >> sh) for sh >= max(0, bu - 14),
   returning a value in [-8192, +16383]. */
static int16_t weier_lat_top14(const uECC_word_t *x, unsigned sh, unsigned lw) {
    unsigned ws = sh / (unsigned)uECC_WORD_BITS;
    unsigned bs = sh % (unsigned)uECC_WORD_BITS;
    uECC_word_t fill = (uECC_word_t)((uECC_word_t)0 - (uECC_word_t)(x[lw - 1u] >> (uECC_WORD_BITS - 1)));
    uint16_t r;
#if (uECC_WORD_SIZE == 8) || (uECC_WORD_SIZE == 4)
    uECC_word_t lo = (ws < lw) ? x[ws] : fill;
    uECC_word_t hi = (ws + 1u < lw) ? x[ws + 1u] : fill;
    uECC_word_t w = (bs == 0u) ? lo : (uECC_word_t)((lo >> bs) | (hi << ((unsigned)uECC_WORD_BITS - bs)));
    r = (uint16_t)w;
#elif (uECC_WORD_SIZE == 2)
    uint16_t lo = (ws < lw) ? x[ws] : fill;
    uint16_t hi = (ws + 1u < lw) ? x[ws + 1u] : fill;
    if (bs == 0u) {
        r = lo;
    } else {
#if uECC_WEIER_LAT_MUL_SHL
        uint16_t rmul = (uint16_t)(1u << (16u - bs));
        r = (uint16_t)((uint16_t)(((uint32_t)lo * rmul) >> 16) | (uint16_t)(hi * rmul));
#else
        r = (uint16_t)((lo >> bs) | (uint16_t)((unsigned)hi << (16u - bs)));
#endif
    }
#else /* uECC_WORD_SIZE == 1 */
    unsigned w0 = (ws < lw) ? (unsigned)x[ws] : (unsigned)fill;
    unsigned w1 = (ws + 1u < lw) ? (unsigned)x[ws + 1u] : (unsigned)fill;
    unsigned w2 = (ws + 2u < lw) ? (unsigned)x[ws + 2u] : (unsigned)fill;
    r = (bs == 0u)
        ? (uint16_t)(w0 | (w1 << 8))
        : (uint16_t)((w0 >> bs) | (w1 << (8u - bs)) | (w2 << (16u - bs)));
#endif
    return (int16_t)r;
}
#endif

#if uECC_WEIER_LAT_MUL_SHL
/* Two's-complement u = do_sub ? (u - mul * (v << (ws*W))) : (u + mul * (v << (ws*W))). */
static void weier_lat_addsub_mul_shl(uECC_word_t *u,
                                     const uECC_word_t *v,
                                     unsigned ws,
                                     uECC_word_t mul,
                                     int do_sub,
                                     unsigned lw) {
    uECC_word_t prev = 0u;
    uECC_word_t cb = 0u;
    unsigned i;

    if (ws >= lw) {
        return;
    }
    for (i = ws; i < lw; ++i) {
        uECC_dword_t prod = (uECC_dword_t)v[i - ws] * (uECC_dword_t)mul + (uECC_dword_t)prev;
        uECC_word_t vw = (uECC_word_t)prod;
        prev = (uECC_word_t)(prod >> uECC_WORD_BITS);
        if (do_sub) {
            uECC_word_t d1 = (uECC_word_t)(u[i] - vw);
            uECC_word_t b1 = (uECC_word_t)(d1 > u[i]);
            uECC_word_t d2 = (uECC_word_t)(d1 - cb);
            cb = (uECC_word_t)(b1 | (uECC_word_t)(d2 > d1));
            u[i] = d2;
        } else {
            uECC_word_t s1 = (uECC_word_t)(u[i] + vw);
            uECC_word_t c1 = (uECC_word_t)(s1 < u[i]);
            uECC_word_t s2 = (uECC_word_t)(s1 + cb);
            cb = (uECC_word_t)(c1 | (uECC_word_t)(s2 < s1));
            u[i] = s2;
        }
    }
}
#else
/* Two's-complement u = do_sub ? (u - (v << s)) : (u + (v << s)). */
static void weier_lat_addsub_shl(uECC_word_t *u,
                                 const uECC_word_t *v,
                                 unsigned s,
                                 int do_sub,
                                 unsigned lw) {
    unsigned ws = s / (unsigned)uECC_WORD_BITS;
    unsigned bs = s % (unsigned)uECC_WORD_BITS;
    uECC_word_t prev_hi = 0u;
    uECC_word_t cb = 0u;
    unsigned i;

    if (ws >= lw) {
        return;
    }
    for (i = ws; i < lw; ++i) {
        uECC_word_t cur = v[i - ws];
        uECC_word_t vw;
        if (bs == 0u) {
            vw = cur;
        } else {
            vw = (uECC_word_t)((cur << bs) | prev_hi);
            prev_hi = (uECC_word_t)(cur >> ((unsigned)uECC_WORD_BITS - bs));
        }
        if (do_sub) {
            uECC_word_t d1 = (uECC_word_t)(u[i] - vw);
            uECC_word_t b1 = (uECC_word_t)(d1 > u[i]);
            uECC_word_t d2 = (uECC_word_t)(d1 - cb);
            cb = (uECC_word_t)(b1 | (uECC_word_t)(d2 > d1));
            u[i] = d2;
        } else {
            uECC_word_t s1 = (uECC_word_t)(u[i] + vw);
            uECC_word_t c1 = (uECC_word_t)(s1 < u[i]);
            uECC_word_t s2 = (uECC_word_t)(s1 + cb);
            cb = (uECC_word_t)(c1 | (uECC_word_t)(s2 < s1));
            u[i] = s2;
        }
    }
}
#endif

static int weier_lat_abs_check(uECC_word_t *a,
                               unsigned *bl_out,
                               const uECC_word_t *x,
                               unsigned lw,
                               unsigned max_bits) {
    uECC_word_t neg = (uECC_word_t)(x[lw - 1u] >> (uECC_WORD_BITS - 1));
    unsigned i;
    if (neg) {
        uECC_word_t carry = 1u;
        for (i = 0u; i < lw; ++i) {
            uECC_word_t inv = (uECC_word_t)(~x[i]);
            uECC_word_t sum = (uECC_word_t)(inv + carry);
            carry = (uECC_word_t)(sum < inv);
            a[i] = sum;
        }
    } else {
        for (i = 0u; i < lw; ++i) {
            a[i] = x[i];
        }
    }
    for (i = lw; i > 0u; --i) {
        uECC_word_t w = a[i - 1u];
        if (w != 0u) {
            *bl_out = (i - 1u) * (unsigned)uECC_WORD_BITS + weier_lat_wbitlen(w);
            return (*bl_out <= max_bits);
        }
    }
    *bl_out = 0u;
    return 1;
}

static void weier_lat_try_cand(uECC_word_t *v0_out,
                               uECC_word_t *v1_out,
                               int *v1_neg_out,
                               unsigned *best_bl,
                               const uECC_word_t *c0,
                               const uECC_word_t *c1,
                               unsigned lw,
                               wordcount_t nnw,
                               unsigned max_bits) {
    uECC_word_t a0[uECC_WEIER_LAT_MAX_WORDS];
    uECC_word_t a1[uECC_WEIER_LAT_MAX_WORDS];
    unsigned bl0, bl1, bl;
    int neg0, neg1;

    if (!weier_lat_abs_check(a0, &bl0, c0, lw, max_bits) || bl0 == 0u) {
        return; /* Require 0 < |v0| <= 2^max_bits < n so v0 != 0 (mod n). */
    }
    if (!weier_lat_abs_check(a1, &bl1, c1, lw, max_bits)) {
        return;
    }
    bl = (bl0 > bl1) ? bl0 : bl1;
    if (bl < *best_bl) {
        neg0 = (int)(c0[lw - 1u] >> (uECC_WORD_BITS - 1));
        neg1 = (int)(c1[lw - 1u] >> (uECC_WORD_BITS - 1));
        uECC_vli_set(v0_out, a0, nnw);
        uECC_vli_set(v1_out, a1, nnw);
        *v1_neg_out = (bl1 != 0u) ? (neg0 ^ neg1) : 0;
        *best_bl = bl;
    }
}

#if (uECC_WORD_SIZE == 8) && SUPPORTS_INT128
static int64_t weier_lat_top64(const uint64_t *x, unsigned sh, unsigned lw) {
    unsigned ws = sh >> 6;
    unsigned bs = sh & 63u;
    uint64_t fill = (uint64_t)0 - (x[lw - 1u] >> 63);
    uint64_t lo = (ws < lw) ? x[ws] : fill;
    uint64_t hi = (ws + 1u < lw) ? x[ws + 1u] : fill;
    uint64_t r = (bs == 0u) ? lo : ((lo >> bs) | (hi << (64u - bs)));
    return (int64_t)r;
}

uECC_CT_NOINLINE
static void weier_lat_lincomb(uint64_t *out,
                              int64_t a, const uint64_t *u,
                              int64_t b, const uint64_t *v,
                              unsigned lw) {
    uECC_sdword_t carry = 0;
    unsigned i;
    for (i = 0u; i < lw; ++i) {
        uECC_sdword_t acc = carry + (uECC_sdword_t)a * (uECC_sdword_t)u[i] +
                                    (uECC_sdword_t)b * (uECC_sdword_t)v[i];
        out[i] = (uint64_t)acc;
        carry = acc >> 64;
    }
}

static unsigned weier_lat_bl64(uint64_t x) {
    if (x == 0ull) {
        return 0u;
    }
#if defined(__GNUC__) || defined(__clang__)
    return (unsigned)(64 - __builtin_clzll((unsigned long long)x));
#else
    return weier_lat_wbitlen(x);
#endif
}

/* 2D Lagrange lattice reduction mod n for 1 <= u2 < n (Pornin 2020/454, Lehmer 2x2).
   Finds v0 > 0 and signed v1 = (-1)^(*v1_neg_out) * |v1| with v0 * u2 == v1 (mod n)
   and max(bl(v0), bl(|v1|)) <= half_bits + 4 < num_n_bits.
   Returns 1 on success, 0 to trigger full-size fallback. */
uECC_CT_NOINLINE
static int weier_lattice_reduce_n(uECC_word_t *v0_out,
                                  uECC_word_t *v1_out,
                                  int *v1_neg_out,
                                  const uECC_word_t *u2,
                                  uECC_Curve curve) {
    uint64_t u0[uECC_WEIER_LAT_MAX_WORDS];
    uint64_t u1[uECC_WEIER_LAT_MAX_WORDS];
    uint64_t v0[uECC_WEIER_LAT_MAX_WORDS];
    uint64_t v1[uECC_WEIER_LAT_MAX_WORDS];
    uint64_t *pu0 = u0, *pu1 = u1, *pv0 = v0, *pv1 = v1;
    unsigned nnw_u = (unsigned)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));
    wordcount_t nnw = (wordcount_t)nnw_u;
    unsigned lw = nnw_u + 1u;
    unsigned half_bits = (unsigned)((uECC_CURVE_NUM_N_BITS(curve) + 1) / 2);
    unsigned max_bits = half_bits + 4u;
    unsigned best_bl = max_bits + 1u;
    unsigned iter, i;

    /* Initial basis of {(c0, c1) : c0 * u2 == c1 (mod n)}: u = (0, n), v = (1, u2). */
    uECC_vli_clear(u0, nnw);
    u0[nnw] = 0ull;
    uECC_vli_set(u1, curve->n, nnw);
    u1[nnw] = 0ull;
    uECC_vli_clear(v0, nnw);
    v0[nnw] = 0ull;
    v0[0] = 1ull;
    uECC_vli_set(v1, u2, nnw);
    v1[nnw] = 0ull;

    for (iter = 0u; iter < 120u; ++iter) {
        unsigned bu0 = weier_lat_sbitlen(pu0, lw);
        unsigned bu1 = weier_lat_sbitlen(pu1, lw);
        unsigned bv0 = weier_lat_sbitlen(pv0, lw);
        unsigned bv1 = weier_lat_sbitlen(pv1, lw);
        unsigned bu = (bu0 > bu1) ? bu0 : bu1;
        unsigned bv = (bv0 > bv1) ? bv0 : bv1;
        unsigned sh;
        int64_t hu0, hu1, hv0, hv1;
        int64_t a00 = 1, a01 = 0, a10 = 0, a11 = 1;
        int did_inner = 0;

        if (bu + 1u < bv) {
            uint64_t *tmp = pu0; pu0 = pv0; pv0 = tmp;
            tmp = pu1; pu1 = pv1; pv1 = tmp;
            { unsigned bt = bu; bu = bv; bv = bt; }
        } else if (bv + 1u >= bu) {
            unsigned mb = (bu > bv) ? bu : bv;
            unsigned sc = (mb > 29u) ? (mb - 29u) : 0u;
            int64_t cu0 = weier_lat_top64(pu0, sc, lw);
            int64_t cu1 = weier_lat_top64(pu1, sc, lw);
            int64_t cv0 = weier_lat_top64(pv0, sc, lw);
            int64_t cv1 = weier_lat_top64(pv1, sc, lw);
            if ((uint64_t)(cu0 * cu0 + cu1 * cu1) < (uint64_t)(cv0 * cv0 + cv1 * cv1)) {
                uint64_t *tmp = pu0; pu0 = pv0; pv0 = tmp;
                tmp = pu1; pu1 = pv1; pv1 = tmp;
                { unsigned bt = bu; bu = bv; bv = bt; }
            }
        }

        if (bv <= half_bits && !uECC_vli_isZero(pv0, (wordcount_t)lw)) {
            break;
        }

        sh = (bu > 58u) ? (bu - 58u) : 0u;
        hu0 = weier_lat_top64(pu0, sh, lw);
        hu1 = weier_lat_top64(pu1, sh, lw);
        hv0 = weier_lat_top64(pv0, sh, lw);
        hv1 = weier_lat_top64(pv1, sh, lw);

        for (;;) {
            uint64_t au0 = (uint64_t)(hu0 < 0 ? -hu0 : hu0);
            uint64_t au1 = (uint64_t)(hu1 < 0 ? -hu1 : hu1);
            uint64_t av0 = (uint64_t)(hv0 < 0 ? -hv0 : hv0);
            uint64_t av1 = (uint64_t)(hv1 < 0 ? -hv1 : hv1);
            uint64_t mu = (au0 > au1) ? au0 : au1;
            uint64_t mv = (av0 > av1) ? av0 : av1;
            unsigned bhu, bhv, su, sv;
            int64_t tu0, tu1, tv0, tv1, p, qs, na00, na01;
            uint64_t ap, nv, q;
            int diff;

            if (mv < (1ull << 30)) {
                break;
            }
            if (mu < mv) {
                int64_t t;
                t = hu0; hu0 = hv0; hv0 = t;
                t = hu1; hu1 = hv1; hv1 = t;
                t = a00; a00 = a10; a10 = t;
                t = a01; a01 = a11; a11 = t;
                { uint64_t mt = mu; mu = mv; mv = mt; }
            }
            bhu = weier_lat_bl64(mu);
            bhv = weier_lat_bl64(mv);
            if (bhv < 30u) {
                break;
            }
            su = (bhu > 29u) ? (bhu - 29u) : 0u;
            sv = (bhv > 29u) ? (bhv - 29u) : 0u;
            tu0 = hu0 >> su; tu1 = hu1 >> su;
            tv0 = hv0 >> sv; tv1 = hv1 >> sv;
            p = tu0 * tv0 + tu1 * tv1;
            nv = (uint64_t)(tv0 * tv0 + tv1 * tv1);
            if (nv == 0ull || p == 0) {
                break;
            }
            ap = (uint64_t)(p < 0 ? -p : p);
            diff = (int)su - (int)sv;
            if (diff <= 0) {
                uint64_t denom = nv << (unsigned)(-diff);
                if ((ap << 1) <= denom + (denom >> 4)) {
                    break;
                }
                q = (ap + (denom >> 1)) / denom;
                if (q == 0ull) { q = 1ull; }
            } else {
                unsigned ab = weier_lat_bl64(ap);
                unsigned k_sh = (ab < 62u) ? (62u - ab) : 0u;
                unsigned s;
                if (k_sh > (unsigned)diff) { k_sh = (unsigned)diff; }
                s = (unsigned)diff - k_sh;
                if (s >= 28u) { break; }
                q = ((ap << k_sh) + (nv >> 1)) / nv;
                if (q == 0ull || (weier_lat_bl64(q) + s) > 27u) { break; }
                q <<= s;
            }
            if (q > (1ull << 27) || (weier_lat_bl64(q) + bhv) > 61u) {
                break;
            }
            qs = (p < 0) ? -(int64_t)q : (int64_t)q;
            na00 = a00 - qs * a10;
            na01 = a01 - qs * a11;
            if ((uint64_t)(na00 < 0 ? -na00 : na00) >= (1ull << 27) ||
                (uint64_t)(na01 < 0 ? -na01 : na01) >= (1ull << 27)) {
                break;
            }
            hu0 -= qs * hv0;
            hu1 -= qs * hv1;
            a00 = na00;
            a01 = na01;
            did_inner = 1;
        }

        if (did_inner) {
            uint64_t nu0[uECC_WEIER_LAT_MAX_WORDS], nu1[uECC_WEIER_LAT_MAX_WORDS];
            uint64_t nv0[uECC_WEIER_LAT_MAX_WORDS], nv1[uECC_WEIER_LAT_MAX_WORDS];
            weier_lat_lincomb(nu0, a00, pu0, a01, pv0, lw);
            weier_lat_lincomb(nu1, a00, pu1, a01, pv1, lw);
            weier_lat_lincomb(nv0, a10, pu0, a11, pv0, lw);
            weier_lat_lincomb(nv1, a10, pu1, a11, pv1, lw);
            for (i = 0u; i < lw; ++i) {
                pu0[i] = nu0[i]; pu1[i] = nu1[i];
                pv0[i] = nv0[i]; pv1[i] = nv1[i];
            }
            continue;
        }

        /* Single exact outer step. */
        {
            unsigned su = (bu > 29u) ? (bu - 29u) : 0u;
            unsigned sv = (bv > 29u) ? (bv - 29u) : 0u;
            int64_t tu0 = weier_lat_top64(pu0, su, lw);
            int64_t tu1 = weier_lat_top64(pu1, su, lw);
            int64_t tv0 = weier_lat_top64(pv0, sv, lw);
            int64_t tv1 = weier_lat_top64(pv1, sv, lw);
            int64_t p = tu0 * tv0 + tu1 * tv1;
            uint64_t nv = (uint64_t)(tv0 * tv0 + tv1 * tv1);
            uint64_t ap, q;
            unsigned s;
            int diff;
            if (nv == 0ull || p == 0) {
                break;
            }
            ap = (uint64_t)(p < 0 ? -p : p);
            diff = (int)su - (int)sv;
            if (diff <= 0) {
                uint64_t denom = nv << (unsigned)(-diff);
                if ((ap << 1) <= denom + (denom >> 4)) {
                    break;
                }
                q = (ap + (denom >> 1)) / denom;
                if (q == 0ull) { q = 1ull; }
                s = 0u;
            } else {
                unsigned ab = weier_lat_bl64(ap);
                unsigned k_sh = (ab < 62u) ? (62u - ab) : 0u;
                uint64_t num;
                if (k_sh > (unsigned)diff) { k_sh = (unsigned)diff; }
                s = (unsigned)diff - k_sh;
                num = ap << k_sh;
                if (s == 0u) {
                    if (num <= (nv >> 1) + (nv >> 4)) { break; }
                    q = (num + (nv >> 1)) / nv;
                    if (q == 0ull) { q = 1ull; }
                } else {
                    q = num / nv;
                    if (q == 0ull) {
                        --s;
                        q = ((num << 1) + (nv >> 1)) / nv;
                        if (q == 0ull) { q = 1ull; }
                    }
                }
            }
            if (q >= (1ull << 28)) {
                unsigned shq = weier_lat_bl64(q) - 27u;
                q >>= shq;
                s += shq;
            }
            if (bv + s + weier_lat_bl64(q) >= lw * 64u - 4u) {
                break;
            }
            {
                uint64_t v0s[uECC_WEIER_LAT_MAX_WORDS], v1s[uECC_WEIER_LAT_MAX_WORDS];
                uint64_t out0[uECC_WEIER_LAT_MAX_WORDS], out1[uECC_WEIER_LAT_MAX_WORDS];
                unsigned ws = s >> 6, bs = s & 63u;
                int64_t qs = (p > 0) ? -(int64_t)q : (int64_t)q;
                uint64_t ph0 = 0ull, ph1 = 0ull;
                for (i = 0u; i < lw; ++i) {
                    if (i < ws) {
                        v0s[i] = 0ull; v1s[i] = 0ull;
                    } else if (bs == 0u) {
                        v0s[i] = pv0[i - ws]; v1s[i] = pv1[i - ws];
                    } else {
                        uint64_t c0 = pv0[i - ws], c1 = pv1[i - ws];
                        v0s[i] = (c0 << bs) | ph0; ph0 = c0 >> (64u - bs);
                        v1s[i] = (c1 << bs) | ph1; ph1 = c1 >> (64u - bs);
                    }
                }
                weier_lat_lincomb(out0, 1, pu0, qs, v0s, lw);
                weier_lat_lincomb(out1, 1, pu1, qs, v1s, lw);
                for (i = 0u; i < lw; ++i) { pu0[i] = out0[i]; pu1[i] = out1[i]; }
            }
        }
    }

    weier_lat_try_cand(v0_out, v1_out, v1_neg_out, &best_bl, pv0, pv1, lw, nnw, max_bits);
    if (best_bl > half_bits) {
        weier_lat_try_cand(v0_out, v1_out, v1_neg_out, &best_bl, pu0, pu1, lw, nnw, max_bits);
        weier_lat_addsub_shl(pu0, pv0, 0u, 0, lw);
        weier_lat_addsub_shl(pu1, pv1, 0u, 0, lw);
        weier_lat_try_cand(v0_out, v1_out, v1_neg_out, &best_bl, pu0, pu1, lw, nnw, max_bits);
        weier_lat_addsub_shl(pu0, pv0, 1u, 1, lw);
        weier_lat_addsub_shl(pu1, pv1, 1u, 1, lw);
        weier_lat_try_cand(v0_out, v1_out, v1_neg_out, &best_bl, pu0, pu1, lw, nnw, max_bits);
    }
    return (best_bl <= max_bits);
}
#else /* !((uECC_WORD_SIZE == 8) && SUPPORTS_INT128) */
/* Portable 2D Lagrange lattice reduction mod n for 1 <= u2 < n (Pornin 2020/454).
   Outlined so its stack frame is reclaimed before MSM (fits PIC18 256 B RAM banks). */
uECC_CT_NOINLINE
static int weier_lattice_reduce_n(uECC_word_t *v0_out,
                                  uECC_word_t *v1_out,
                                  int *v1_neg_out,
                                  const uECC_word_t *u2,
                                  uECC_Curve curve) {
    uECC_word_t u0[uECC_WEIER_LAT_MAX_WORDS];
    uECC_word_t u1[uECC_WEIER_LAT_MAX_WORDS];
    uECC_word_t v0[uECC_WEIER_LAT_MAX_WORDS];
    uECC_word_t v1[uECC_WEIER_LAT_MAX_WORDS];
    uECC_word_t *pu0 = u0, *pu1 = u1, *pv0 = v0, *pv1 = v1;
    unsigned nnw_u = (unsigned)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));
    wordcount_t nnw = (wordcount_t)nnw_u;
    unsigned lw = nnw_u + 1u;
    unsigned half_bits = (unsigned)((uECC_CURVE_NUM_N_BITS(curve) + 1) / 2);
    unsigned max_bits = half_bits + 4u;
    unsigned best_bl = max_bits + 1u;
    unsigned bu, bv, iter;

    /* Initial basis of {(c0, c1) : c0 * u2 == c1 (mod n)}: u = (0, n), v = (1, u2). */
    uECC_vli_clear(u0, nnw);
    u0[nnw] = 0u;
    uECC_vli_set(u1, curve->n, nnw);
    u1[nnw] = 0u;
    uECC_vli_clear(v0, nnw);
    v0[nnw] = 0u;
    v0[0] = 1u;
    uECC_vli_set(v1, u2, nnw);
    v1[nnw] = 0u;

    bu = (unsigned)uECC_CURVE_NUM_N_BITS(curve);
    bv = weier_lat_sbitlen(v1, lw);
    if (bv < 1u) {
        bv = 1u;
    }

    for (iter = 0u; iter < 320u; ++iter) {
        unsigned su, sv, s;
        int16_t hu0, hu1, hv0, hv1;
        int32_t p;
        uint32_t ap, nv, lhs, rhs;
        int diff, d, e;
#if uECC_WEIER_LAT_MUL_SHL
        uint16_t q;
#endif

        if (bu + 1u < bv) {
            uECC_word_t *tmp = pu0; pu0 = pv0; pv0 = tmp;
            tmp = pu1; pu1 = pv1; pv1 = tmp;
            { unsigned bt = bu; bu = bv; bv = bt; }
        }
        su = (bu > 14u) ? (bu - 14u) : 0u;
        sv = (bv > 14u) ? (bv - 14u) : 0u;
        hu0 = weier_lat_top14(pu0, su, lw);
        hu1 = weier_lat_top14(pu1, su, lw);
        hv0 = weier_lat_top14(pv0, sv, lw);
        hv1 = weier_lat_top14(pv1, sv, lw);
        nv = (uint32_t)((int32_t)hv0 * hv0 + (int32_t)hv1 * hv1);
        if (bv + 1u >= bu) {
            uint32_t nu = (uint32_t)((int32_t)hu0 * hu0 + (int32_t)hu1 * hu1);
            int do_swap = (su == sv) ? (nu < nv)
                        : ((su > sv) ? ((nu << 2) < nv) : (nu < (nv << 2)));
            if (do_swap) {
                uECC_word_t *tmp = pu0; pu0 = pv0; pv0 = tmp;
                tmp = pu1; pu1 = pv1; pv1 = tmp;
                { unsigned bt = bu; bu = bv; bv = bt; }
                { unsigned st = su; su = sv; sv = st; }
                { int16_t ht = hu0; hu0 = hv0; hv0 = ht; }
                { int16_t ht = hu1; hu1 = hv1; hv1 = ht; }
                nv = nu;
            }
        }

        if (bv <= half_bits && !uECC_vli_isZero(pv0, (wordcount_t)lw)) {
            break;
        }

        p = (int32_t)hu0 * hv0 + (int32_t)hu1 * hv1;
        if (nv == 0u || p == 0) {
            break;
        }
        ap = (uint32_t)((p < 0) ? -p : p);
        diff = (int)su - (int)sv;
        d = (int)weier_lat_bl32(ap) - (int)weier_lat_bl32(nv);
        e = diff + d;
        if (e < -1) {
            break;
        }
        if (d >= 0) {
            lhs = ap;
            rhs = nv << (unsigned)d;
        } else {
            lhs = ap << (unsigned)(-d);
            rhs = nv;
        }
#if uECC_WEIER_LAT_MUL_SHL
        if (lhs < rhs) {
            lhs <<= 1;
            --e;
        }
        if (e < -1) {
            break;
        }
        if (e == -1) {
            if (lhs > rhs + (rhs >> 3)) {
                q = 1u;
                s = 0u;
            } else {
                break;
            }
        } else {
            unsigned nb = (e < 5) ? (unsigned)e : 5u;
            unsigned j;
            uint32_t rem = lhs - rhs;
            q = 1u;
            for (j = 0u; j < nb; ++j) {
                rem <<= 1;
                q = (uint16_t)(q << 1);
                if (rem >= rhs) {
                    q |= 1u;
                    rem -= rhs;
                }
            }
            if ((rem << 1) >= rhs) {
                ++q;
            }
            s = (unsigned)e - nb;
            while ((q & 1u) == 0u) {
                q >>= 1;
                ++s;
            }
        }
        while (((s & ((unsigned)uECC_WORD_BITS - 1u)) + weier_lat_wbitlen((uECC_word_t)q)) >
               (unsigned)uECC_WORD_BITS) {
            q = (uint16_t)((q + 1u) >> 1);
            ++s;
        }
        if (bv + s + weier_lat_wbitlen((uECC_word_t)q) >=
            lw * (unsigned)uECC_WORD_BITS - 2u) {
            break;
        }
        {
            unsigned ws = s / (unsigned)uECC_WORD_BITS;
            uECC_word_t mul = (uECC_word_t)((uECC_word_t)q << (s % (unsigned)uECC_WORD_BITS));
            weier_lat_addsub_mul_shl(pu0, pv0, ws, mul, (p > 0), lw);
            weier_lat_addsub_mul_shl(pu1, pv1, ws, mul, (p > 0), lw);
        }
#else
        if (e == -1) {
            if (lhs > rhs + (rhs >> 3)) {
                s = 0u;
            } else {
                break;
            }
        } else if (e == 0) {
            s = (lhs >= rhs + (rhs >> 1)) ? 1u : 0u;
        } else {
            if (lhs >= rhs + (rhs >> 1)) {
                s = (unsigned)(e + 1);
            } else if (lhs >= rhs - (rhs >> 2)) {
                s = (unsigned)e;
            } else {
                s = (unsigned)(e - 1);
            }
        }
        if (bv + s >= lw * (unsigned)uECC_WORD_BITS - 2u) {
            break;
        }
        weier_lat_addsub_shl(pu0, pv0, s, (p > 0), lw);
        weier_lat_addsub_shl(pu1, pv1, s, (p > 0), lw);
#endif
        {
            unsigned bu0 = weier_lat_sbitlen(pu0, lw);
            unsigned bu1 = weier_lat_sbitlen(pu1, lw);
            bu = (bu0 > bu1) ? bu0 : bu1;
        }
    }

    weier_lat_try_cand(v0_out, v1_out, v1_neg_out, &best_bl, pv0, pv1, lw, nnw, max_bits);
    if (best_bl > half_bits) {
        weier_lat_try_cand(v0_out, v1_out, v1_neg_out, &best_bl, pu0, pu1, lw, nnw, max_bits);
#if uECC_WEIER_LAT_MUL_SHL
        weier_lat_addsub_mul_shl(pu0, pv0, 0u, (uECC_word_t)1u, 0, lw);
        weier_lat_addsub_mul_shl(pu1, pv1, 0u, (uECC_word_t)1u, 0, lw);
        weier_lat_try_cand(v0_out, v1_out, v1_neg_out, &best_bl, pu0, pu1, lw, nnw, max_bits);
        weier_lat_addsub_mul_shl(pu0, pv0, 0u, (uECC_word_t)2u, 1, lw);
        weier_lat_addsub_mul_shl(pu1, pv1, 0u, (uECC_word_t)2u, 1, lw);
#else
        weier_lat_addsub_shl(pu0, pv0, 0u, 0, lw);
        weier_lat_addsub_shl(pu1, pv1, 0u, 0, lw);
        weier_lat_try_cand(v0_out, v1_out, v1_neg_out, &best_bl, pu0, pu1, lw, nnw, max_bits);
        weier_lat_addsub_shl(pu0, pv0, 1u, 1, lw);
        weier_lat_addsub_shl(pu1, pv1, 1u, 1, lw);
#endif
        weier_lat_try_cand(v0_out, v1_out, v1_neg_out, &best_bl, pu0, pu1, lw, nnw, max_bits);
    }
    return (best_bl <= max_bits);
}
#endif /* (uECC_WORD_SIZE == 8) && SUPPORTS_INT128 */

#if uECC_USE_X64_P256_POINT_ASM && uECC_SUPPORTS_secp256r1
/* Half-size verification [w]G + [v1]Q + [v0]R == O on secp256r1 using x64 P-256 point engine.
   Q and R are already in P-256 Montgomery domain with signs applied (Q = +-Q, R = -R). */
uECC_CT_NOINLINE
static int x64_p256_verify_halfsize(uECC_word_t *w,
                                    const uECC_word_t *v1,
                                    const uECC_word_t *v0,
                                    const uECC_word_t *Q,
                                    const uECC_word_t *R,
                                    uECC_Curve curve) {
    uint64_t tabQ[3 * 8];
    uint64_t tabR[3 * 8];
    uint64_t dzQ[2 * 4], dzR[2 * 4];
    uint64_t zQ[4], zR[4], zAll[4], zInv[4];
    x64_p256_ws ws __attribute__((aligned(32)));
    x64_p256_engine_fn_t engine = x64_p256_get_engine();
    bitcount_t qpos = uECC_vli_numBits(v1, 4);
    bitcount_t rpos = uECC_vli_numBits(v0, 4);
    int8_t qd = wmof_next(v1, &qpos, 4, 4);
    int8_t rd = wmof_next(v0, &rpos, 4, 4);
    int w_nz = !uECC_vli_isZero(w, 4);
    int w_even = 0;
    int z_zero = 1;
    bitcount_t i;

    x64_p256_precomp_coz(tabQ, dzQ, zQ, Q, 0, 3u, engine);
    x64_p256_precomp_coz(tabR, dzR, zR, R, 0, 3u, engine);
    vli_field_mult(zAll, zQ, zR, curve);
    if ((zAll[0] | zAll[1] | zAll[2] | zAll[3]) == 0ull) {
        return 0;
    }
    vli_field_inv_pub(zAll, curve);
    vli_field_mult(zInv, zAll, zR, curve);
    x64_p256_precomp_apply_z(tabQ, dzQ, zInv, 3u, engine);
    vli_field_mult(zInv, zAll, zQ, curve);
    x64_p256_precomp_apply_z(tabR, dzR, zInv, 3u, engine);

    if (w_nz && !(w[0] & 1ull)) {
        w_even = 1;
        uECC_vli_sub(w, curve->n, w, 4);
    }

#if uECC_X64_DESKTOP_TABLES && uECC_WEIER_DESKTOP_ACTIVE
    i = smax(qpos, rpos);
    while (i >= 0) {
        bitcount_t next = smax(qpos, rpos);
        int nd;
        if (next < 0) {
            if (!z_zero) {
                ws.n_dbl = (uint64_t)(i + 1);
                ws.op = X64_P256_OP_DBL_N;
                engine(&ws);
            }
            break;
        }
        nd = (int)(i - next + 1);
        i = next;
        if (i == qpos) {
            uint8_t idx = (uint8_t)((qd < 0 ? -qd : qd) >> 1);
            const uint64_t *pt = (idx == 0) ? Q : (tabQ + (size_t)(idx - 1u) * 8u);
            x64_p256_verify_add_pt(&ws, &z_zero, &nd, pt, qd < 0, engine);
            --qpos;
            qd = wmof_next(v1, &qpos, 4, 4);
        }
        if (i == rpos) {
            uint8_t idx = (uint8_t)((rd < 0 ? -rd : rd) >> 1);
            const uint64_t *pt = (idx == 0) ? R : (tabR + (size_t)(idx - 1u) * 8u);
            x64_p256_verify_add_pt(&ws, &z_zero, &nd, pt, rd < 0, engine);
            --rpos;
            rd = wmof_next(v0, &rpos, 4, 4);
        }
        --i;
    }
    if (w_nz) {
        uint32_t j;
        for (j = 0u; j < uECC_X64_DTBL_W_secp256r1; ++j) {
            unsigned b0 = j * 7u + 1u;
            unsigned wi = b0 >> 6;
            unsigned sh = b0 & 63u;
            uint64_t wv = (wi < 4u) ? (w[wi] >> sh) : 0ull;
            uint8_t raw, c_next, raw_neg, idx;
            int nd = 0;
            const uint64_t *pt;
            if (sh > 58u && (wi + 1u) < 4u) {
                wv |= w[wi + 1u] << (64u - sh);
            }
            raw = (uint8_t)(wv & 63u);
            if (j == uECC_X64_DTBL_W_secp256r1 - 1u) {
                c_next = 1u;
            } else {
                unsigned bc = (j + 1u) * 7u;
                c_next = (uint8_t)((w[bc >> 6] >> (bc & 63u)) & 1u);
            }
            raw_neg = (uint8_t)(c_next ^ 1u);
            idx = (uint8_t)(raw ^ ((uint8_t)(0u - raw_neg) & 63u));
            pt = x64_dtbl_secp256r1 + ((size_t)j * 64u + (size_t)idx) * 8u;
            x64_p256_verify_add_pt(&ws, &z_zero, &nd, pt, (int)(raw_neg ^ (uint8_t)w_even), engine);
        }
    }
#else /* comb_G interleaved in bottom cols iterations */
    {
        bitcount_t d = uECC_CURVE_COMB_D(curve);
        bitcount_t cols = (bitcount_t)(d / uECC_COMB_TABLES);
        unsigned tbl_words = (unsigned)uECC_COMB_PTS * 8u;
        i = smax(w_nz ? (bitcount_t)(cols - 1) : (bitcount_t)-1, smax(qpos, rpos));
        while (i >= 0) {
            bitcount_t gnext = w_nz ? ((i < cols) ? i : (bitcount_t)(cols - 1)) : (bitcount_t)-1;
            bitcount_t next = smax(gnext, smax(qpos, rpos));
            int nd;
            if (next < 0) {
                if (!z_zero) {
                    ws.n_dbl = (uint64_t)(i + 1);
                    ws.op = X64_P256_OP_DBL_N;
                    engine(&ws);
                }
                break;
            }
            nd = (int)(i - next + 1);
            i = next;
            if (w_nz && i < cols) {
                const uint64_t *tbl = (const uint64_t *)curve->comb_G;
                bitcount_t col;
                for (col = i; col < d; col = (bitcount_t)(col + cols), tbl += tbl_words) {
                    uint8_t dig = verify_comb_digit(w, col, d, 4);
                    int neg = ((dig & 0x80u) != 0) ^ w_even;
                    const uint64_t *pt = tbl + (size_t)(dig & 0x7fu) * 8u;
                    x64_p256_verify_add_pt(&ws, &z_zero, &nd, pt, neg, engine);
                }
            }
            if (i == qpos) {
                uint8_t idx = (uint8_t)((qd < 0 ? -qd : qd) >> 1);
                const uint64_t *pt = (idx == 0) ? Q : (tabQ + (size_t)(idx - 1u) * 8u);
                x64_p256_verify_add_pt(&ws, &z_zero, &nd, pt, qd < 0, engine);
                --qpos;
                qd = wmof_next(v1, &qpos, 4, 4);
            }
            if (i == rpos) {
                uint8_t idx = (uint8_t)((rd < 0 ? -rd : rd) >> 1);
                const uint64_t *pt = (idx == 0) ? R : (tabR + (size_t)(idx - 1u) * 8u);
                x64_p256_verify_add_pt(&ws, &z_zero, &nd, pt, rd < 0, engine);
                --rpos;
                rd = wmof_next(v0, &rpos, 4, 4);
            }
            --i;
        }
    }
#endif
    return z_zero;
}
#endif /* uECC_USE_X64_P256_POINT_ASM && uECC_SUPPORTS_secp256r1 */



#if uECC_HALF_NEED_GENERIC
#define uECC_HALF_Q_EXTRA ((1 << (uECC_HALF_Q_WINDOW - 2)) - 1) /* 1 or 3 */

/* Precompute affine odd multiples for both Q and R using a single batch vli_field_inv_pub().
   Kept out-of-line so dz/temp buffers do not overlap with the MSM loop stack frame. */
uECC_NOINLINE
static int precomp_halfsize_qr_tables(uECC_word_t *tabQ,
                                      uECC_word_t *tabR,
                                      const uECC_word_t *Q,
                                      const uECC_word_t *R,
                                      uECC_Curve curve) {
    uECC_word_t zQ[uECC_MAX_WORDS], zR[uECC_MAX_WORDS];
    uECC_word_t zAll[uECC_MAX_WORDS], zInv[uECC_MAX_WORDS];
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
#if (uECC_HALF_Q_WINDOW == 4)
    uECC_word_t dzQ[3 * uECC_MAX_WORDS];
    uECC_word_t dzR[3 * uECC_MAX_WORDS];

    precomp_odd3_coz(tabQ, dzQ, zQ, Q, curve);
    precomp_odd3_coz(tabR, dzR, zR, R, curve);
    vli_field_mult(zAll, zQ, zR, curve);
    if (uECC_vli_isZero(zAll, nw)) {
        return 0;
    }
    vli_field_inv_pub(zAll, curve);
    vli_field_mult(zInv, zAll, zR, curve);
    finish_odd3_affine(tabQ, dzQ, zInv, curve);
    vli_field_mult(zInv, zAll, zQ, curve);
    finish_odd3_affine(tabR, dzR, zInv, curve);
    return 1;
#else /* uECC_HALF_Q_WINDOW == 3: {3Q} and {3R} only (fits PIC18 256 B RAM bank for 384-bit) */
    uECC_word_t x2[uECC_MAX_WORDS], y2[uECC_MAX_WORDS], sub[uECC_MAX_WORDS];
    uint8_t k;

    for (k = 0u; k < 2u; ++k) {
        const uECC_word_t *P = k ? R : Q;
        uECC_word_t *dst = k ? tabR : tabQ;
        uECC_word_t *z_out = k ? zR : zQ;
        uECC_vli_set(x2, P, nw);
        uECC_vli_set(y2, P + nw, nw);
        vli_field_set_one(z_out, curve);
        curve_double_jacobian(x2, y2, z_out, curve);
        uECC_vli_set(dst, P, nw);
        uECC_vli_set(dst + nw, P + nw, nw);
        apply_z(dst, dst + nw, z_out, curve);
        uECC_vli_modSub(sub, dst, x2, curve->p, nw);
        vli_field_mult(z_out, z_out, sub, curve);
        XYcZ_add(x2, y2, dst, dst + nw, sub, curve);
    }
    vli_field_mult(zAll, zQ, zR, curve);
    if (uECC_vli_isZero(zAll, nw)) {
        return 0;
    }
    vli_field_inv_pub(zAll, curve);
    vli_field_mult(zInv, zAll, zR, curve);
    apply_z(tabQ, tabQ + nw, zInv, curve);
    vli_field_mult(zInv, zAll, zQ, curve);
    apply_z(tabR, tabR + nw, zInv, curve);
    return 1;
#endif
}

uECC_NOINLINE
static int EccPoint_verify_halfsize_loop(uECC_word_t *w,
                                         const uECC_word_t *v1,
                                         const uECC_word_t *v0,
                                         const uECC_word_t *Q,
                                         const uECC_word_t *R,
                                         const uECC_word_t *tabQ,
                                         const uECC_word_t *tabR,
                                         uECC_Curve curve) {
    uECC_word_t rx[uECC_MAX_WORDS], ry[uECC_MAX_WORDS], z[uECC_MAX_WORDS];
    uECC_word_t tx[uECC_MAX_WORDS], ty[uECC_MAX_WORDS];
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    wordcount_t nnw = (wordcount_t)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));
    bitcount_t qpos = uECC_vli_numBits(v1, nnw);
    bitcount_t rpos = uECC_vli_numBits(v0, nnw);
    int8_t qd = wmof_next(v1, &qpos, (uint8_t)uECC_HALF_Q_WINDOW, nnw);
    int8_t rd = wmof_next(v0, &rpos, (uint8_t)uECC_HALF_Q_WINDOW, nnw);
    int w_nz = !uECC_vli_isZero(w, nnw);
    int w_even = 0;

    if (w_nz && !(w[0] & 1u)) {
        w_even = 1;
        uECC_vli_sub(w, curve->n, w, nnw);
    }

#if asm_ecc_mult_G_desktop
    {
        uint32_t num_win = 0u, top_cnt = 0u;
#if uECC_PACK32_64
        const void *dtbl = uECC_dtbl_lookup(curve, &num_win, &top_cnt);
#else
        const uint64_t *dtbl = uECC_dtbl_lookup(curve, &num_win, &top_cnt);
#endif
        (void)top_cnt;
#if !uECC_HALF_DTBL_ALL_CURVES
        if (dtbl)
#endif
        {
            bitcount_t i = smax(qpos, rpos);
            uECC_vli_clear(z, nw);
            for (; i >= 0; --i) {
                {
                    uECC_VERIFY_DBL(rx, ry, z, curve);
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
                    qd = wmof_next(v1, &qpos, (uint8_t)uECC_HALF_Q_WINDOW, nnw);
                }
                if (i == rpos) {
                    uint8_t idx = (uint8_t)((rd < 0 ? -rd : rd) >> 1);
                    const uECC_word_t *pt =
                        (idx == 0) ? R : (tabR + (unsigned)(idx - 1) * 2u * (unsigned)nw);
                    uECC_vli_set(tx, pt, nw);
                    uECC_vli_set(ty, pt + nw, nw);
                    verify_cond_neg(ty, rd < 0, curve);
                    verify_add_affine_ram(rx, ry, z, tx, ty, curve);
                    --rpos;
                    rd = wmof_next(v0, &rpos, (uint8_t)uECC_HALF_Q_WINDOW, nnw);
                }
            }
            if (w_nz) {
                uint32_t j;
                unsigned nnw_u = (unsigned)nnw;
                for (j = 0u; j < num_win; ++j) {
                    unsigned b0 = j * 7u + 1u;
                    unsigned wi = b0 >> 6;
                    unsigned sh = b0 & 63u;
                    uint64_t wv = (wi < nnw_u) ? (w[wi] >> sh) : 0ull;
                    uint8_t raw, c_next, raw_neg, idx;
                    if (sh > 58u && (wi + 1u) < nnw_u) {
                        wv |= w[wi + 1u] << (64u - sh);
                    }
                    raw = (uint8_t)(wv & 63u);
                    if (j == num_win - 1u) {
                        c_next = 1u;
                    } else {
                        unsigned bc = (j + 1u) * 7u;
                        c_next = (uint8_t)((w[bc >> 6] >> (bc & 63u)) & 1u);
                    }
                    raw_neg = (uint8_t)(c_next ^ 1u);
                    idx = (uint8_t)(raw ^ ((uint8_t)(0u - raw_neg) & 63u));
#if uECC_PACK32_64
                    {
                        const void *win_ptr = uECC_IS_PACK32_CURVE(curve)
                            ? (const void *)((const uint32_t *)dtbl + (size_t)j * 64u * (size_t)(2u * uECC_PACK32_N32(curve)))
                            : (const void *)((const uint64_t *)dtbl + (size_t)j * 64u * 2u * (size_t)nw);
                        uECC_rom_load_point(tx, ty, win_ptr, (unsigned)idx, nw, curve);
                    }
#else
                    {
                        const uint64_t *pt = dtbl + ((size_t)j * 64u + (size_t)idx) * 2u * (size_t)nw;
                        uECC_vli_set(tx, pt, nw);
                        uECC_vli_set(ty, pt + nw, nw);
                    }
#endif
                    verify_cond_neg(ty, (int)(raw_neg ^ (uint8_t)w_even), curve);
                    verify_add_affine_ram(rx, ry, z, tx, ty, curve);
                }
            }
            return (int)uECC_vli_isZero(z, nw);
        }
    }
#endif /* asm_ecc_mult_G_desktop */
#if !uECC_HALF_DTBL_ALL_CURVES
    {
        bitcount_t d = uECC_CURVE_COMB_D(curve);
        bitcount_t cols = (bitcount_t)(d / uECC_COMB_TABLES);
        unsigned tbl_words = (unsigned)uECC_COMB_PTS * 2u * (unsigned)nw;
        bitcount_t i = smax(w_nz ? (bitcount_t)(cols - 1) : (bitcount_t)-1, smax(qpos, rpos));

        uECC_vli_clear(z, nw);
        for (; i >= 0; --i) {
            {
                uECC_VERIFY_DBL(rx, ry, z, curve);
            }
            if (w_nz && i < cols) {
#if uECC_PACK32_64
                unsigned t_idx = 0u;
                bitcount_t col;
                (void)tbl_words;
                for (col = i; col < d; col = (bitcount_t)(col + cols), ++t_idx) {
                    uint8_t dig = verify_comb_digit(w, col, d, nnw);
                    int neg = ((dig & 0x80u) != 0) ^ w_even;
                    const void *tbl = uECC_comb_subtable(curve->comb_G, t_idx, nw, curve);
                    uECC_rom_load_point(tx, ty, tbl, (unsigned)(dig & 0x7fu), nw, curve);
#else
                const uECC_word_t *tbl = curve->comb_G;
                bitcount_t col;
                for (col = i; col < d; col = (bitcount_t)(col + cols), tbl += tbl_words) {
                    uint8_t dig = verify_comb_digit(w, col, d, nnw);
                    int neg = ((dig & 0x80u) != 0) ^ w_even;
                    const uECC_word_t *pt = tbl + (unsigned)(dig & 0x7fu) * 2u * (unsigned)nw;
                    wordcount_t j;
                    for (j = 0; j < nw; ++j) {
                        tx[j] = uECC_COMB_READ_WORD(pt + j);
                        ty[j] = uECC_COMB_READ_WORD(pt + nw + j);
                    }
#endif
#if uECC_USE_UNIFIED_MONT
                    mont_rom_point_to_domain(tx, ty, curve);
#endif
                    verify_cond_neg(ty, neg, curve);
                    verify_add_affine_ram(rx, ry, z, tx, ty, curve);
                    uECC_LOOP_BARRIER(col);
                }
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
                qd = wmof_next(v1, &qpos, (uint8_t)uECC_HALF_Q_WINDOW, nnw);
            }
            if (i == rpos) {
                uint8_t idx = (uint8_t)((rd < 0 ? -rd : rd) >> 1);
                const uECC_word_t *pt =
                    (idx == 0) ? R : (tabR + (unsigned)(idx - 1) * 2u * (unsigned)nw);
                uECC_vli_set(tx, pt, nw);
                uECC_vli_set(ty, pt + nw, nw);
                verify_cond_neg(ty, rd < 0, curve);
                verify_add_affine_ram(rx, ry, z, tx, ty, curve);
                --rpos;
                rd = wmof_next(v0, &rpos, (uint8_t)uECC_HALF_Q_WINDOW, nnw);
            }
        }
        return (int)uECC_vli_isZero(z, nw);
    }
#endif /* !uECC_HALF_DTBL_ALL_CURVES */
}

uECC_NOINLINE
static int EccPoint_verify_halfsize_generic(uECC_word_t *w,
                                            const uECC_word_t *v1,
                                            const uECC_word_t *v0,
                                            const uECC_word_t *Q,
                                            const uECC_word_t *R,
                                            uECC_Curve curve) {
    uECC_word_t tabQ[uECC_HALF_Q_EXTRA * 2 * uECC_MAX_WORDS];
    uECC_word_t tabR[uECC_HALF_Q_EXTRA * 2 * uECC_MAX_WORDS];

    if (!precomp_halfsize_qr_tables(tabQ, tabR, Q, R, curve)) {
        return 0;
    }
    return EccPoint_verify_halfsize_loop(w, v1, v0, Q, R, tabQ, tabR, curve);
}
#endif /* uECC_HALF_NEED_GENERIC */

static int EccPoint_verify_halfsize(uECC_word_t *w,
                                    const uECC_word_t *v1,
                                    const uECC_word_t *v0,
                                    const uECC_word_t *Q,
                                    const uECC_word_t *R,
                                    uECC_Curve curve) {
#if uECC_ACTIVE_X64_IFMA_WEIER && (uECC_SUPPORTS_secp384r1 || uECC_SUPPORTS_brainpoolP384r1)
    if (uECC_X64_HAS_IFMA()) {
        int handled = 0;
        int ok = x64_ifma_verify_halfsize(&handled, w, v1, v0, Q, R, curve);
        if (handled) {
            return ok;
        }
    }
#endif
#if uECC_USE_X64_P256_POINT_ASM && uECC_SUPPORTS_secp256r1
    if (uECC_IS_SECP256R1(curve)) {
        return x64_p256_verify_halfsize(w, v1, v0, Q, R, curve);
    }
#endif
#if uECC_HALF_NEED_GENERIC
    return EccPoint_verify_halfsize_generic(w, v1, v0, Q, R, curve);
#else
    (void)w; (void)v1; (void)v0; (void)Q; (void)R; (void)curve;
    return 0;
#endif
}
#endif /* uECC_USE_VERIFY_RECOVERABLE_HALFSIZE */

uECC_NOINLINE
int uECC_verify_recoverable(const uint8_t *public_key,
                            const uint8_t *message_hash,
                            unsigned hash_size,
                            const uint8_t *signature,
                            uint8_t recovery_id,
                            uECC_Curve curve_in) {
    uECC_Curve curve = uECC_LOAD_CURVE(curve_in);
    uECC_word_t u1[uECC_MAX_WORDS], u2[uECC_MAX_WORDS];
    uECC_word_t z[uECC_MAX_WORDS];
    uECC_word_t r[uECC_MAX_WORDS], s[uECC_MAX_WORDS];
    uECC_word_t _public[uECC_MAX_WORDS * 2];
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

    uECC_LOAD_POINT(_public, public_key, curve);
    if (!VALID_POINT_LOADED(_public, curve)) {
        return 0;
    }

    if (!recover_R_point(R, r, recovery_id, curve)) {
        return 0;
    }

#if uECC_USE_VERIFY_RECOVERABLE_HALFSIZE
#if uECC_USE_SECP256K1_GLV
    /* When GLV endomorphism is active (L6 secp256k1), EccPoint_double_mult_glv already
       splits both scalars to 128 bits with 1-mul phi(Q) and zero Lagrange/R-table work. */
    if (uECC_IS_SECP256K1(curve)) {
        ecdsa_verify_u1_u2(u1, u2, z, r, s, message_hash, hash_size, num_n_words, curve);
    } else
#endif
    {
        int v1_neg = 0;
#if (uECC_OPTIMIZATION_LEVEL >= 1)
        /* Compute z = R_n^2 / s (mod n) so u2 = r / s and w = (v0 * e) / s cancel R_n cleanly. */
        vli_montReduceN(u1, s, curve, num_n_words);                  /* u1 = s / R_n */
#if uECC_SAFEGCD_HAS_SCALED
        if (curve->n[num_n_words - 1] & HIGH_BIT_SET) {
            uECC_vli_clear(u2, num_n_words);
            uECC_vli_sub(u2, u2, curve->n, num_n_words);             /* R_n mod n */
            vli_modInv_pub_scaled(z, u1, u2, curve->n, num_n_words); /* z = R_n^2 / s */
        } else {
            vli_montReduceN(u1, u1, curve, num_n_words);             /* u1 = s / R_n^2 */
            vli_modInv_pub(z, u1, curve->n, num_n_words);            /* z = R_n^2 / s */
        }
#else
        vli_montReduceN(u1, u1, curve, num_n_words);                 /* u1 = s / R_n^2 */
        vli_modInv_pub(z, u1, curve->n, num_n_words);                /* z = R_n^2 / s */
#endif
        vli_montMultN(u2, r, z, curve, num_n_words);                 /* u2 = r * R_n / s */
        vli_montReduceN(u2, u2, curve, num_n_words);                 /* u2 = r / s */
#else
        vli_modInv_pub(z, s, curve->n, num_n_words);                 /* z = 1 / s */
        uECC_vli_modMult(u2, r, z, curve->n, num_n_words);           /* u2 = r / s */
#endif

        /* Reuse r (v0) and s (v1) buffers for the reduced half-size scalars. */
        if (weier_lattice_reduce_n(r, s, &v1_neg, u2, curve)) {
            bits2int(u1, message_hash, hash_size, curve);
#if (uECC_OPTIMIZATION_LEVEL >= 1)
            vli_montMultN(u1, u1, r, curve, num_n_words);            /* e * v0 / R_n */
            vli_montMultN(u1, u1, z, curve, num_n_words);            /* w = e * v0 / s */
#else
            uECC_vli_modMult(u1, u1, z, curve->n, num_n_words);      /* e / s */
            uECC_vli_modMult(u1, u1, r, curve->n, num_n_words);      /* w = e * v0 / s */
#endif
            vli_field_point_to_mont(_public, curve);
            vli_field_point_to_mont(R, curve);
            verify_cond_neg(_public + num_words, v1_neg, curve);
            verify_cond_neg(R + num_words, 1, curve);
            return EccPoint_verify_halfsize(u1, s, r, _public, R, curve);
        }

        /* Rare fallback if Lagrange fails to meet the half-size bound: compute u1 = e / s. */
        bits2int(u1, message_hash, hash_size, curve);
#if (uECC_OPTIMIZATION_LEVEL >= 1)
        vli_montMultN(u1, u1, z, curve, num_n_words);                /* e * R_n / s */
        vli_montReduceN(u1, u1, curve, num_n_words);                 /* u1 = e / s */
#else
        uECC_vli_modMult(u1, u1, z, curve->n, num_n_words);          /* u1 = e / s */
#endif
    }
#else
    ecdsa_verify_u1_u2(u1, u2, z, r, s, message_hash, hash_size, num_n_words, curve);
#endif /* uECC_USE_VERIFY_RECOVERABLE_HALFSIZE */

    /* Baseline / fallback verification: check Jacobian [u1]G + [u2]Q == R (0 final inversion). */
    {
        uECC_word_t rx[uECC_MAX_WORDS], ry[uECC_MAX_WORDS];
        if (!EccPoint_verify_mult(rx, ry, z, u1, u2, _public, curve) ||
                uECC_vli_isZero(z, num_words)) {
            return 0;
        }
        vli_field_point_to_mont(R, curve);
        apply_z(R, R + num_words, z, curve);
        return (int)(uECC_vli_equal(rx, R, num_words) &&
                     uECC_vli_equal(ry, R + num_words, num_words));
    }
}
#endif /* uECC_SUPPORT_RECOVER_PUBKEY */

#endif /* uECC_SUPPORTS_ECDSA */

#if uECC_ENABLE_VLI_API

unsigned uECC_curve_num_words(uECC_Curve curve) {
#if (uECC_PLATFORM == uECC_pic18) && uECC_PACK_CURVE_PARAMS
    curve = uECC_LOAD_CURVE(curve);
#else
    (void)curve;
#endif
    return (unsigned)uECC_CURVE_NUM_WORDS(curve);
}

unsigned uECC_curve_num_bytes(uECC_Curve curve) {
#if (uECC_PLATFORM == uECC_pic18) && uECC_PACK_CURVE_PARAMS
    curve = uECC_LOAD_CURVE(curve);
#else
    (void)curve;
#endif
    return (unsigned)uECC_CURVE_NUM_BYTES(curve);
}

unsigned uECC_curve_num_bits(uECC_Curve curve) {
#if (uECC_PLATFORM == uECC_pic18) && uECC_PACK_CURVE_PARAMS
    curve = uECC_LOAD_CURVE(curve);
#else
    (void)curve;
#endif
    return (unsigned)uECC_CURVE_NUM_BYTES(curve) * 8;
}

unsigned uECC_curve_num_n_words(uECC_Curve curve) {
#if (uECC_PLATFORM == uECC_pic18) && uECC_PACK_CURVE_PARAMS
    curve = uECC_LOAD_CURVE(curve);
#else
    (void)curve;
#endif
    return (unsigned)BITS_TO_WORDS(uECC_CURVE_NUM_N_BITS(curve));
}

unsigned uECC_curve_num_n_bytes(uECC_Curve curve) {
#if (uECC_PLATFORM == uECC_pic18) && uECC_PACK_CURVE_PARAMS
    curve = uECC_LOAD_CURVE(curve);
#else
    (void)curve;
#endif
    return (unsigned)BITS_TO_BYTES(uECC_CURVE_NUM_N_BITS(curve));
}

unsigned uECC_curve_num_n_bits(uECC_Curve curve) {
#if (uECC_PLATFORM == uECC_pic18) && uECC_PACK_CURVE_PARAMS
    curve = uECC_LOAD_CURVE(curve);
#else
    (void)curve;
#endif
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
#if uECC_USE_UNIFIED_MONT
    uECC_vli_mmod(result, product, curve->p, uECC_CURVE_NUM_WORDS(curve));
#else
    vli_field_mmod(result, product, curve);
    vli_field_to_mont(result, curve);
#endif
}

uECC_NOINLINE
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
uECC_NOINLINE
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
        mont_x_to_domain(result, point, curve);
        mont_y_to_domain(result + uECC_CURVE_NUM_WORDS(curve), point + uECC_CURVE_NUM_WORDS(curve), curve);
        EccPoint_mult_windowed(result, result, scalar, initial_Z, curve);
        return;
    }
#endif
    EccPoint_mult_windowed(result, point, scalar, initial_Z, curve);
}
#else
uECC_NOINLINE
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
    EccPoint_mult(result, point, k, initial_Z, (bitcount_t)(uECC_CURVE_NUM_N_BITS(curve) + 1), curve);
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

#if (defined(__GNUC__) && ((__GNUC__ > 4) || (__GNUC__ == 4 && __GNUC_MINOR__ >= 6))) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Woverlength-strings"
#elif defined(__GNUC__) && ((__GNUC__ > 4) || (__GNUC__ == 4 && __GNUC_MINOR__ >= 2))
#pragma GCC diagnostic ignored "-Woverlength-strings"
#endif
#if (uECC_PLATFORM == uECC_x86_64) && uECC_HAVE_GNU_ASM && (uECC_WORD_SIZE == 8) && \
    (((uECC_X64_ASM || uECC_X25519_X64_ASM) && (uECC_OPTIMIZATION_LEVEL >= 2)) || \
     uECC_USE_X64_SHA512_OPT) && \
    (uECC_SUPPORTS_SHA256 || uECC_NEED_BUILTIN_SHA512)
#include "asm_x64_sha.inc"
#elif (uECC_PLATFORM == uECC_arm64) && uECC_HAVE_GNU_ASM && uECC_ARM64_SHA_ASM && \
    (uECC_OPTIMIZATION_LEVEL >= 1) && (uECC_SUPPORTS_SHA256 || uECC_NEED_BUILTIN_SHA512)
#include "asm_arm64_sha.inc"
#elif uECC_EMBEDDED_SHA_ASM && (uECC_OPTIMIZATION_LEVEL >= 1) && \
    (uECC_SUPPORTS_SHA256 || uECC_NEED_BUILTIN_SHA512)
#if (uECC_PLATFORM == uECC_msp430) && uECC_HAVE_GNU_ASM
#include "asm_msp430_sha.inc"
#elif (uECC_PLATFORM == uECC_pic18)
#include "asm_pic18_sha.inc"
#elif (uECC_IS_ARM32_OR_THUMB2 || uECC_IS_ARM_THUMB) && uECC_HAVE_GNU_ASM
#if uECC_USE_ARM_NEON && uECC_NEED_BUILTIN_SHA512
#define uECC_ASM_ARM_NEON_SHA512 1
#include "asm_arm_neon.inc"
#undef uECC_ASM_ARM_NEON_SHA512
#endif
#include "asm_arm_sha.inc"
#elif (uECC_PLATFORM == uECC_avr) && uECC_HAVE_GNU_ASM
#include "asm_avr_sha.inc"
#endif
#elif uECC_USE_ARM_NEON && uECC_NEED_BUILTIN_SHA512
#define uECC_ASM_ARM_NEON_SHA512 1
#include "asm_arm_neon.inc"
#undef uECC_ASM_ARM_NEON_SHA512
#endif
#if (defined(__GNUC__) && ((__GNUC__ > 4) || (__GNUC__ == 4 && __GNUC_MINOR__ >= 6))) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
#ifndef asm_sha256_compress
    #define asm_sha256_compress 0
#endif
#ifndef asm_sha256_need_c_fallback
    #define asm_sha256_need_c_fallback 0
#endif
#ifndef asm_sha512_compress
    #define asm_sha512_compress 0
#endif
#ifndef asm_sha512_need_c_fallback
    #define asm_sha512_need_c_fallback 0
#endif

#if uECC_SUPPORTS_SHA256 && uECC_NEED_BUILTIN_SHA512
#include "sha512.inc"
#include "sha256.inc"
#else
#if uECC_SUPPORTS_SHA256
#include "sha256.inc"
#endif

#if uECC_NEED_BUILTIN_SHA512 || uECC_SUPPORTS_ed25519
#include "sha512.inc"
#endif
#endif

#if uECC_SUPPORTS_CURVE25519
#include "x25519.inc"
#endif
