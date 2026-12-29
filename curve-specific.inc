/* Copyright 2015, Kenneth MacKay. Licensed under the BSD 2-clause license. */

#ifndef _UECC_CURVE_SPECIFIC_H_
#define _UECC_CURVE_SPECIFIC_H_

/* A curve and its prime p, for use in curve-specific code. On PIC18 these refer to the RAM copy of
   the curve parameters (see load_curve() in uECC.c), which holds this curve whenever its
   curve-specific functions run. */
#if (uECC_PLATFORM == uECC_pic18)
    #define CURVE_PTR(curve) (&g_curve_ram)
#else
    #define CURVE_PTR(curve) (&curve_##curve)
#endif
#define CURVE_P(curve) (CURVE_PTR(curve)->p)

/* In multi-curve builds (uECC_MULTI_CURVE), the curve structures point to mmod_fast through
   CURVE_FN() (single-curve builds omit mmod_fast and call uECC_SINGLE_MMOD_FAST directly).
   On PIC18, XC8 v3.10 can allocate local variables of a function called through a pointer on top
   of its own parameters, so multi-curve PIC18 builds point to wrappers without local variables
   (defined with MMOD_FAST_WRAPPER) that call the real functions directly. */
#if (uECC_PLATFORM == uECC_pic18) && uECC_MULTI_CURVE
    #define CURVE_FN(fn) (&fn##_indirect)
    #define MMOD_FAST_WRAPPER(fn) \
        static void fn##_indirect(uECC_word_t *result, uECC_word_t *product) { \
            fn(result, product); \
        }
#else
    #define CURVE_FN(fn) (&fn)
    #define MMOD_FAST_WRAPPER(fn)
#endif

#if (uECC_WORD_SIZE == 1)
    #define BYTES_TO_WORDS_8(a, b, c, d, e, f, g, h) \
        0x##a, 0x##b, 0x##c, 0x##d, 0x##e, 0x##f, 0x##g, 0x##h
    #define BYTES_TO_WORDS_4(a, b, c, d) 0x##a, 0x##b, 0x##c, 0x##d
#elif (uECC_WORD_SIZE == 2)
    #define BYTES_TO_WORDS_8(a, b, c, d, e, f, g, h) 0x##b##a, 0x##d##c, 0x##f##e, 0x##h##g
    #define BYTES_TO_WORDS_4(a, b, c, d) 0x##b##a, 0x##d##c
#elif (uECC_WORD_SIZE == 4)
    #define BYTES_TO_WORDS_8(a, b, c, d, e, f, g, h) 0x##d##c##b##a, 0x##h##g##f##e
    #define BYTES_TO_WORDS_4(a, b, c, d) 0x##d##c##b##a
#elif (uECC_WORD_SIZE == 8)
    #define BYTES_TO_WORDS_8(a, b, c, d, e, f, g, h) 0x##h##g##f##e##d##c##b##a##ull
    #define BYTES_TO_WORDS_4(a, b, c, d) 0x##d##c##b##a##ull
#endif /* uECC_WORD_SIZE */

#include "comb_tables.inc"
#if uECC_FIXED_BASE_COMB
#if uECC_SINGLE_CURVE
    #if uECC_SUPPORTS_secp160r1
        #define uECC_CURVE_COMB_D(curve) ((bitcount_t)uECC_COMB_D_secp160r1)
    #elif uECC_SUPPORTS_secp192r1
        #define uECC_CURVE_COMB_D(curve) ((bitcount_t)uECC_COMB_D_secp192r1)
    #elif uECC_SUPPORTS_secp224r1
        #define uECC_CURVE_COMB_D(curve) ((bitcount_t)uECC_COMB_D_secp224r1)
    #elif uECC_SUPPORTS_secp256r1
        #define uECC_CURVE_COMB_D(curve) ((bitcount_t)uECC_COMB_D_secp256r1)
    #elif uECC_SUPPORTS_secp256k1
        #define uECC_CURVE_COMB_D(curve) ((bitcount_t)uECC_COMB_D_secp256k1)
    #elif uECC_SUPPORTS_secp384r1
        #define uECC_CURVE_COMB_D(curve) ((bitcount_t)uECC_COMB_D_secp384r1)
    #elif uECC_SUPPORTS_brainpoolP256r1
        #define uECC_CURVE_COMB_D(curve) ((bitcount_t)uECC_COMB_D_brainpoolP256r1)
    #elif uECC_SUPPORTS_brainpoolP384r1
        #define uECC_CURVE_COMB_D(curve) ((bitcount_t)uECC_COMB_D_brainpoolP384r1)
    #endif
#else
    #define uECC_CURVE_COMB_D(curve) ((curve)->comb_d)
#endif
#endif /* uECC_FIXED_BASE_COMB */
#include "verify_tables.inc"

#if uECC_USE_P256_MONT
/* Montgomery domain constants for secp256r1 (R = 2^256 mod p). */
static void vli_mmod_fast_secp256r1(uECC_word_t *result, uECC_word_t *product);
MMOD_FAST_WRAPPER(vli_mmod_fast_secp256r1)

static const uECC_word_t p256_mont_one[num_words_secp256r1] uECC_COMB_PROGMEM = {
    BYTES_TO_WORDS_8(01, 00, 00, 00, 00, 00, 00, 00),
    BYTES_TO_WORDS_8(00, 00, 00, 00, FF, FF, FF, FF),
    BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
    BYTES_TO_WORDS_8(FE, FF, FF, FF, 00, 00, 00, 00)
};
static const uECC_word_t p256_mont_r2[num_words_secp256r1] uECC_COMB_PROGMEM = {
    BYTES_TO_WORDS_8(03, 00, 00, 00, 00, 00, 00, 00),
    BYTES_TO_WORDS_8(FF, FF, FF, FF, FB, FF, FF, FF),
    BYTES_TO_WORDS_8(FE, FF, FF, FF, FF, FF, FF, FF),
    BYTES_TO_WORDS_8(FD, FF, FF, FF, 04, 00, 00, 00)
};
static const uECC_word_t p256_mont_G[num_words_secp256r1 * 2] uECC_COMB_PROGMEM = {
    BYTES_TO_WORDS_8(3C, 14, A9, 18, D4, 30, E7, 79),
    BYTES_TO_WORDS_8(01, B6, ED, 5F, FC, 95, BA, 75),
    BYTES_TO_WORDS_8(10, 25, 62, 77, 2B, 73, FB, 79),
    BYTES_TO_WORDS_8(C6, 55, 37, A5, 76, 5F, 90, 18),

    BYTES_TO_WORDS_8(0A, 56, 95, CE, 57, 53, F2, DD),
    BYTES_TO_WORDS_8(5C, E4, 19, BA, E4, B8, 4A, 8B),
    BYTES_TO_WORDS_8(25, F3, 21, DD, 88, 86, E8, D2),
    BYTES_TO_WORDS_8(85, 5D, 88, 25, 18, FF, 71, 85)
};
#endif /* uECC_USE_P256_MONT */

#if (uECC_USE_MONT && !uECC_USE_UNIFIED_MONT) || uECC_SUPPORTS_BRAINPOOL
static void mont_load_const(uECC_word_t *dst, const uECC_word_t *src, wordcount_t nw) {
    wordcount_t i;
    for (i = 0; i < nw; ++i) {
        dst[i] = uECC_COMB_READ_WORD(src + i);
    }
}
#endif

#if uECC_USE_UNIFIED_MONT
/* Unified generic Montgomery domain helpers for ALL enabled Weierstrass curves
   with on-the-fly R mod p and R^2 mod p (zero static mont_one/mont_r2/mont_G ROM tables). */
#define uECC_IS_MONT_CURVE(curve) 1

/* Computes r = R mod mod = 2^(W * nw) mod mod for any odd modulus mod of any bit width
   (including secp160r1 and secp224r1 on 64-bit where R / p ~= 2^32). Constant-time
   because loop bounds depend only on public mod. */
uECC_NOINLINE
static void vli_mont_compute_r1(uECC_word_t *r, const uECC_word_t *mod, wordcount_t nw) {
    bitcount_t b = uECC_vli_numBits(mod, nw);
    bitcount_t top = (bitcount_t)(b - 1);
    bitcount_t total = (bitcount_t)((unsigned)nw * (unsigned)uECC_WORD_BITS);
    bitcount_t i;
    uECC_vli_clear(r, nw);
    r[top >> uECC_WORD_BITS_SHIFT] = (uECC_word_t)((uECC_word_t)1u << (top & uECC_WORD_BITS_MASK));
    for (i = top; i < total; ++i) {
        uECC_vli_modAdd(r, r, r, mod, nw);
    }
}

/* Computes r = R^2 mod curve->p = 2^(2 * W * nw) mod p in (W*nw/32) doublings + 5 squarings.
   All supported Weierstrass primes satisfy (W * nw) % 32 == 0 across WS in {1, 2, 4, 8}. */
uECC_NOINLINE
static void vli_mont_compute_r2(uECC_word_t *r, uECC_Curve curve) {
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    unsigned k = ((unsigned)nw * (unsigned)uECC_WORD_BITS) >> 5;
    unsigned i;
    vli_mont_compute_r1(r, curve->p, nw);
    for (i = 0; i < k; ++i) {
        uECC_vli_modAdd(r, r, r, curve->p, nw);
    }
    for (i = 0; i < 5u; ++i) {
        vli_field_square(r, r, curve);
    }
}

uECC_NOINLINE uECC_MAYBE_UNUSED
static void mont_to_domain(uECC_word_t *dst, const uECC_word_t *src, uECC_Curve curve) {
    uECC_word_t r2[uECC_MAX_WORDS];
    vli_mont_compute_r2(r2, curve);
    vli_field_mult(dst, src, r2, curve);
}

uECC_NOINLINE uECC_MAYBE_UNUSED
static void mont_from_domain(uECC_word_t *dst, const uECC_word_t *src, uECC_Curve curve) {
    vli_montReduce_unified(dst, src, curve->p, uECC_CURVE_NUM_WORDS(curve));
}

#if uECC_USE_BRAINPOOL_TWIST
#if (uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18)
uECC_NOINLINE
static void mont_mul_const(uECC_word_t *dst, const uECC_word_t *src,
                           const uECC_word_t *rom_const, uECC_Curve curve) {
    uECC_word_t c[uECC_MAX_WORDS];
    mont_load_const(c, rom_const, uECC_CURVE_NUM_WORDS(curve));
    vli_field_mult(dst, src, c, curve);
}
#else
uECC_NOINLINE
static void mont_mul_const(uECC_word_t *dst, const uECC_word_t *src,
                           const uECC_word_t *rom_const, uECC_Curve curve) {
    vli_field_mult(dst, src, rom_const, curve);
}
#endif

uECC_MAYBE_UNUSED
static void mont_x_to_domain(uECC_word_t *dst, const uECC_word_t *src, uECC_Curve curve) {
    if (uECC_IS_BRAINPOOL(curve)) {
        mont_mul_const(dst, src, curve->mont_twist, curve);
    } else {
        mont_to_domain(dst, src, curve);
    }
}

uECC_MAYBE_UNUSED
static void mont_y_to_domain(uECC_word_t *dst, const uECC_word_t *src, uECC_Curve curve) {
    if (uECC_IS_BRAINPOOL(curve)) {
        mont_mul_const(dst, src, curve->mont_twist + (unsigned)uECC_CURVE_NUM_WORDS(curve), curve);
    } else {
        mont_to_domain(dst, src, curve);
    }
}

uECC_MAYBE_UNUSED
static void mont_x_from_domain(uECC_word_t *dst, const uECC_word_t *src, uECC_Curve curve) {
    if (uECC_IS_BRAINPOOL(curve)) {
        mont_mul_const(dst, src, curve->mont_twist + 2u * (unsigned)uECC_CURVE_NUM_WORDS(curve), curve);
    } else {
        mont_from_domain(dst, src, curve);
    }
}

uECC_MAYBE_UNUSED
static void mont_y_from_domain(uECC_word_t *dst, const uECC_word_t *src, uECC_Curve curve) {
    if (uECC_IS_BRAINPOOL(curve)) {
        mont_mul_const(dst, src, curve->mont_twist + 3u * (unsigned)uECC_CURVE_NUM_WORDS(curve), curve);
    } else {
        mont_from_domain(dst, src, curve);
    }
}
#else /* !uECC_USE_BRAINPOOL_TWIST */
#define mont_x_to_domain   mont_to_domain
#define mont_y_to_domain   mont_to_domain
#define mont_x_from_domain mont_from_domain
#define mont_y_from_domain mont_from_domain
#endif /* uECC_USE_BRAINPOOL_TWIST */

/* Converts a point (src_x, src_y) into internal Montgomery domain (computing R^2 once).
   Safe when dx == src and dy == src + nw. */
uECC_NOINLINE uECC_MAYBE_UNUSED
static void mont_point_to_domain(uECC_word_t *dx, uECC_word_t *dy,
                                 const uECC_word_t *src, uECC_Curve curve) {
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
#if uECC_USE_BRAINPOOL_TWIST
    if (uECC_IS_BRAINPOOL(curve)) {
        mont_mul_const(dx, src, curve->mont_twist, curve);
        mont_mul_const(dy, src + nw, curve->mont_twist + (unsigned)nw, curve);
        return;
    }
#endif
    {
        uECC_word_t r2[uECC_MAX_WORDS];
        vli_mont_compute_r2(r2, curve);
        vli_field_mult(dx, src, r2, curve);
        vli_field_mult(dy, src + nw, r2, curve);
    }
}

#if uECC_FIXED_BASE_COMB || (uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3))
/* Converts standard-domain ROM comb/verify table points into Montgomery domain;
   Brainpool ROM tables are already stored in Montgomery (and twisted when active) form. */
uECC_NOINLINE uECC_MAYBE_UNUSED
static void mont_rom_point_to_domain(uECC_word_t *x, uECC_word_t *y, uECC_Curve curve) {
    if (!uECC_IS_BRAINPOOL(curve)) {
        uECC_word_t r2[uECC_MAX_WORDS];
        vli_mont_compute_r2(r2, curve);
        vli_field_mult(x, x, r2, curve);
        vli_field_mult(y, y, r2, curve);
    }
}
#endif

#define vli_field_to_mont(vli, curve) mont_to_domain((vli), (vli), (curve))
#define vli_field_from_mont(vli, curve) mont_from_domain((vli), (vli), (curve))
#define vli_field_x_from_mont(vli, curve) mont_x_from_domain((vli), (vli), (curve))
#define vli_field_y_from_mont(vli, curve) mont_y_from_domain((vli), (vli), (curve))
#define vli_field_to_internal(dst, src, curve) mont_to_domain((dst), (src), (curve))
#define vli_field_from_internal(dst, src, curve) mont_from_domain((dst), (src), (curve))
#define vli_field_x_to_internal(dst, src, curve) mont_x_to_domain((dst), (src), (curve))
#define vli_field_y_to_internal(dst, src, curve) mont_y_to_domain((dst), (src), (curve))

#define vli_field_point_to_internal(dx, dy, src, curve) \
    mont_point_to_domain((dx), (dy), (src), (curve))

#define vli_field_point_from_internal(dst, sx, sy, curve) do { \
    wordcount_t fm_nw_ = uECC_CURVE_NUM_WORDS(curve); \
    mont_x_from_domain((dst), (sx), (curve)); \
    mont_y_from_domain((dst) + fm_nw_, (sy), (curve)); \
} while (0)

#define vli_field_point_to_mont(pt, curve) do { \
    wordcount_t fm_nw_ = uECC_CURVE_NUM_WORDS(curve); \
    mont_point_to_domain((pt), (pt) + fm_nw_, (pt), (curve)); \
} while (0)

#define vli_field_point_from_mont(pt, curve) do { \
    wordcount_t fm_nw_ = uECC_CURVE_NUM_WORDS(curve); \
    mont_x_from_domain((pt), (pt), (curve)); \
    mont_y_from_domain((pt) + fm_nw_, (pt) + fm_nw_, (curve)); \
} while (0)

uECC_MAYBE_UNUSED uECC_INLINE
const uECC_word_t *vli_field_load_G(uECC_word_t *buf, uECC_Curve curve) {
    mont_point_to_domain(buf, buf + uECC_CURVE_NUM_WORDS(curve), curve->G, curve);
    return buf;
}
#define uECC_DECL_FIELD_G(var, curve) \
    uECC_word_t var##_ram[2 * uECC_MAX_WORDS]; \
    const uECC_word_t *var = vli_field_load_G(var##_ram, (curve))

#elif uECC_USE_P256_MONT && !uECC_USE_BRAINPOOL_MONT
/* Dedicated zero-overhead secp256r1 Montgomery domain helpers when Brainpool is disabled. */
#define uECC_IS_MONT_CURVE(curve) uECC_IS_SECP256R1(curve)

#define p256_load_const mont_load_const
#define mont_to_domain p256_to_mont

#if (uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18)
uECC_NOINLINE
static void p256_to_mont(uECC_word_t *dst, const uECC_word_t *src, uECC_Curve curve) {
    uECC_word_t r2[num_words_secp256r1];
    p256_load_const(r2, p256_mont_r2, num_words_secp256r1);
    vli_field_mult(dst, src, r2, curve);
}
#else
uECC_NOINLINE
static void p256_to_mont(uECC_word_t *dst, const uECC_word_t *src, uECC_Curve curve) {
    vli_field_mult(dst, src, p256_mont_r2, curve);
}
#endif

#if uECC_USE_MCU_WEIER_FUSED && asm_field_mult_secp256r1
static const uECC_word_t p256_const_one[num_words_secp256r1] uECC_COMB_PROGMEM = { 1 };
uECC_NOINLINE
static void p256_from_mont(uECC_word_t *dst, const uECC_word_t *src) {
    vli_field_mult_secp256r1(dst, src, p256_const_one);
}
#else
uECC_NOINLINE
static void p256_from_mont(uECC_word_t *dst, const uECC_word_t *src) {
    uECC_word_t product[2 * num_words_secp256r1];
    uECC_vli_set(product, src, num_words_secp256r1);
    uECC_vli_clear(product + num_words_secp256r1, num_words_secp256r1);
    vli_mmod_fast_secp256r1(dst, product);
}
#endif

#define vli_field_to_mont(vli, curve) do { \
    if (uECC_IS_MONT_CURVE(curve)) { \
        p256_to_mont((vli), (vli), (curve)); \
    } \
} while (0)

#define vli_field_from_mont(vli, curve) do { \
    if (uECC_IS_MONT_CURVE(curve)) { \
        p256_from_mont((vli), (vli)); \
    } \
} while (0)

#define vli_field_to_internal(dst, src, curve) do { \
    if (uECC_IS_MONT_CURVE(curve)) { \
        p256_to_mont((dst), (src), (curve)); \
    } else { \
        uECC_vli_set((dst), (src), uECC_CURVE_NUM_WORDS(curve)); \
    } \
} while (0)

#define vli_field_from_internal(dst, src, curve) do { \
    if (uECC_IS_MONT_CURVE(curve)) { \
        p256_from_mont((dst), (src)); \
    } else { \
        uECC_vli_set((dst), (src), uECC_CURVE_NUM_WORDS(curve)); \
    } \
} while (0)

#define vli_field_point_to_internal(dx, dy, src, curve) do { \
    wordcount_t fm_nw_ = uECC_CURVE_NUM_WORDS(curve); \
    if (uECC_IS_MONT_CURVE(curve)) { \
        p256_to_mont((dx), (src), (curve)); \
        p256_to_mont((dy), (src) + fm_nw_, (curve)); \
    } else { \
        uECC_vli_set((dx), (src), fm_nw_); \
        uECC_vli_set((dy), (src) + fm_nw_, fm_nw_); \
    } \
} while (0)

#define vli_field_point_from_internal(dst, sx, sy, curve) do { \
    wordcount_t fm_nw_ = uECC_CURVE_NUM_WORDS(curve); \
    if (uECC_IS_MONT_CURVE(curve)) { \
        p256_from_mont((dst), (sx)); \
        p256_from_mont((dst) + fm_nw_, (sy)); \
    } else { \
        uECC_vli_set((dst), (sx), fm_nw_); \
        uECC_vli_set((dst) + fm_nw_, (sy), fm_nw_); \
    } \
} while (0)

#define vli_field_point_to_mont(pt, curve) do { \
    if (uECC_IS_MONT_CURVE(curve)) { \
        p256_to_mont((pt), (pt), (curve)); \
        p256_to_mont((pt) + num_words_secp256r1, (pt) + num_words_secp256r1, (curve)); \
    } \
} while (0)

#define vli_field_point_from_mont(pt, curve) do { \
    if (uECC_IS_MONT_CURVE(curve)) { \
        p256_from_mont((pt), (pt)); \
        p256_from_mont((pt) + num_words_secp256r1, (pt) + num_words_secp256r1); \
    } \
} while (0)

#define vli_field_x_to_internal vli_field_to_internal
#define vli_field_y_to_internal vli_field_to_internal
#define vli_field_x_from_mont   vli_field_from_mont
#define vli_field_y_from_mont   vli_field_from_mont
#define mont_x_to_domain        mont_to_domain
#define mont_y_to_domain        mont_to_domain

#if (uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18)
uECC_MAYBE_UNUSED uECC_INLINE const uECC_word_t *vli_field_load_G(uECC_word_t *buf, uECC_Curve curve) {
    if (uECC_IS_MONT_CURVE(curve)) {
        p256_load_const(buf, p256_mont_G, 2 * num_words_secp256r1);
        return buf;
    }
    return curve->G;
}
#define uECC_DECL_FIELD_G(var, curve) \
    uECC_word_t var##_ram[2 * num_words_secp256r1]; \
    const uECC_word_t *var = (uECC_IS_MONT_CURVE(curve) \
        ? (p256_load_const(var##_ram, p256_mont_G, 2 * num_words_secp256r1), (const uECC_word_t *)var##_ram) \
        : (curve)->G)
#else
#define vli_field_load_G(buf, curve) (uECC_IS_MONT_CURVE(curve) ? p256_mont_G : (curve)->G)
#define uECC_DECL_FIELD_G(var, curve) \
    const uECC_word_t *var = (uECC_IS_MONT_CURVE(curve) ? p256_mont_G : (curve)->G)
#endif

#elif uECC_USE_BRAINPOOL_MONT
/* Generalized curve-parameterized Montgomery domain helpers (supports Brainpool P256r1,
   Brainpool P384r1, and secp256r1 in any combination). */
#if uECC_ALL_MONT_CURVES
    #define uECC_IS_MONT_CURVE(curve) 1
#else
    #define uECC_IS_MONT_CURVE(curve) ((curve)->mont_one != 0)
#endif

#if uECC_USE_BRAINPOOL_TWIST
#if (uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18)
uECC_NOINLINE
static void mont_mul_const(uECC_word_t *dst, const uECC_word_t *src,
                           const uECC_word_t *rom_const, uECC_Curve curve) {
    uECC_word_t c[uECC_MAX_WORDS];
    mont_load_const(c, rom_const, uECC_CURVE_NUM_WORDS(curve));
    vli_field_mult(dst, src, c, curve);
}
#else
uECC_NOINLINE
static void mont_mul_const(uECC_word_t *dst, const uECC_word_t *src,
                           const uECC_word_t *rom_const, uECC_Curve curve) {
    vli_field_mult(dst, src, rom_const, curve);
}
#endif

uECC_MAYBE_UNUSED
static void mont_to_domain(uECC_word_t *dst, const uECC_word_t *src, uECC_Curve curve) {
    mont_mul_const(dst, src, curve->mont_r2, curve);
}

uECC_NOINLINE uECC_MAYBE_UNUSED
static void mont_from_domain(uECC_word_t *dst, const uECC_word_t *src, uECC_Curve curve) {
    uECC_word_t product[2 * uECC_MAX_WORDS];
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    (void)curve;
    uECC_vli_set(product, src, nw);
    uECC_vli_clear(product + nw, nw);
    vli_field_mmod(dst, product, curve);
}

/* Fused RFC 5639 twist/untwist Montgomery entry/exit for point coordinates (0 extra M).
   Use unsigned offset arithmetic so 3u * 48u = 144u never overflows int8_t wordcount_t on 8-bit MCUs. */
uECC_MAYBE_UNUSED
static void mont_x_to_domain(uECC_word_t *dst, const uECC_word_t *src, uECC_Curve curve) {
#if !uECC_USE_P256_MONT
    mont_mul_const(dst, src, curve->mont_twist, curve);
#else
    mont_mul_const(dst, src,
                   uECC_IS_BRAINPOOL(curve) ? curve->mont_twist : curve->mont_r2,
                   curve);
#endif
}

uECC_MAYBE_UNUSED
static void mont_y_to_domain(uECC_word_t *dst, const uECC_word_t *src, uECC_Curve curve) {
    unsigned nw = (unsigned)uECC_CURVE_NUM_WORDS(curve);
#if !uECC_USE_P256_MONT
    mont_mul_const(dst, src, curve->mont_twist + nw, curve);
#else
    mont_mul_const(dst, src,
                   uECC_IS_BRAINPOOL(curve) ? (curve->mont_twist + nw) : curve->mont_r2,
                   curve);
#endif
}

uECC_MAYBE_UNUSED
static void mont_x_from_domain(uECC_word_t *dst, const uECC_word_t *src, uECC_Curve curve) {
    unsigned off = 2u * (unsigned)uECC_CURVE_NUM_WORDS(curve);
#if !uECC_USE_P256_MONT
    mont_mul_const(dst, src, curve->mont_twist + off, curve);
#else
    if (uECC_IS_BRAINPOOL(curve)) {
        mont_mul_const(dst, src, curve->mont_twist + off, curve);
    } else {
        mont_from_domain(dst, src, curve);
    }
#endif
}

uECC_MAYBE_UNUSED
static void mont_y_from_domain(uECC_word_t *dst, const uECC_word_t *src, uECC_Curve curve) {
    unsigned off = 3u * (unsigned)uECC_CURVE_NUM_WORDS(curve);
#if !uECC_USE_P256_MONT
    mont_mul_const(dst, src, curve->mont_twist + off, curve);
#else
    if (uECC_IS_BRAINPOOL(curve)) {
        mont_mul_const(dst, src, curve->mont_twist + off, curve);
    } else {
        mont_from_domain(dst, src, curve);
    }
#endif
}

#define vli_field_to_mont(vli, curve) do { \
    if (uECC_IS_MONT_CURVE(curve)) { \
        mont_to_domain((vli), (vli), (curve)); \
    } \
} while (0)

#define vli_field_from_mont(vli, curve) do { \
    if (uECC_IS_MONT_CURVE(curve)) { \
        mont_from_domain((vli), (vli), (curve)); \
    } \
} while (0)

#define vli_field_x_from_mont(vli, curve) do { \
    if (uECC_IS_MONT_CURVE(curve)) { \
        mont_x_from_domain((vli), (vli), (curve)); \
    } \
} while (0)

#define vli_field_y_from_mont(vli, curve) do { \
    if (uECC_IS_MONT_CURVE(curve)) { \
        mont_y_from_domain((vli), (vli), (curve)); \
    } \
} while (0)

#define vli_field_to_internal(dst, src, curve) do { \
    if (uECC_IS_MONT_CURVE(curve)) { \
        mont_to_domain((dst), (src), (curve)); \
    } else { \
        uECC_vli_set((dst), (src), uECC_CURVE_NUM_WORDS(curve)); \
    } \
} while (0)

#define vli_field_from_internal(dst, src, curve) do { \
    if (uECC_IS_MONT_CURVE(curve)) { \
        mont_from_domain((dst), (src), (curve)); \
    } else { \
        uECC_vli_set((dst), (src), uECC_CURVE_NUM_WORDS(curve)); \
    } \
} while (0)

#define vli_field_x_to_internal(dst, src, curve) do { \
    if (uECC_IS_MONT_CURVE(curve)) { \
        mont_x_to_domain((dst), (src), (curve)); \
    } else { \
        uECC_vli_set((dst), (src), uECC_CURVE_NUM_WORDS(curve)); \
    } \
} while (0)

#define vli_field_y_to_internal(dst, src, curve) do { \
    if (uECC_IS_MONT_CURVE(curve)) { \
        mont_y_to_domain((dst), (src), (curve)); \
    } else { \
        uECC_vli_set((dst), (src), uECC_CURVE_NUM_WORDS(curve)); \
    } \
} while (0)

#define vli_field_point_to_internal(dx, dy, src, curve) do { \
    wordcount_t fm_nw_ = uECC_CURVE_NUM_WORDS(curve); \
    if (uECC_IS_MONT_CURVE(curve)) { \
        mont_x_to_domain((dx), (src), (curve)); \
        mont_y_to_domain((dy), (src) + fm_nw_, (curve)); \
    } else { \
        uECC_vli_set((dx), (src), fm_nw_); \
        uECC_vli_set((dy), (src) + fm_nw_, fm_nw_); \
    } \
} while (0)

#define vli_field_point_from_internal(dst, sx, sy, curve) do { \
    wordcount_t fm_nw_ = uECC_CURVE_NUM_WORDS(curve); \
    if (uECC_IS_MONT_CURVE(curve)) { \
        mont_x_from_domain((dst), (sx), (curve)); \
        mont_y_from_domain((dst) + fm_nw_, (sy), (curve)); \
    } else { \
        uECC_vli_set((dst), (sx), fm_nw_); \
        uECC_vli_set((dst) + fm_nw_, (sy), fm_nw_); \
    } \
} while (0)

#define vli_field_point_to_mont(pt, curve) do { \
    if (uECC_IS_MONT_CURVE(curve)) { \
        wordcount_t fm_nw_ = uECC_CURVE_NUM_WORDS(curve); \
        mont_x_to_domain((pt), (pt), (curve)); \
        mont_y_to_domain((pt) + fm_nw_, (pt) + fm_nw_, (curve)); \
    } \
} while (0)

#define vli_field_point_from_mont(pt, curve) do { \
    if (uECC_IS_MONT_CURVE(curve)) { \
        wordcount_t fm_nw_ = uECC_CURVE_NUM_WORDS(curve); \
        mont_x_from_domain((pt), (pt), (curve)); \
        mont_y_from_domain((pt) + fm_nw_, (pt) + fm_nw_, (curve)); \
    } \
} while (0)
#else /* !uECC_USE_BRAINPOOL_TWIST */
#if (uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18)
uECC_NOINLINE
static void mont_to_domain(uECC_word_t *dst, const uECC_word_t *src, uECC_Curve curve) {
    uECC_word_t r2[uECC_MAX_WORDS];
    mont_load_const(r2, curve->mont_r2, uECC_CURVE_NUM_WORDS(curve));
    vli_field_mult(dst, src, r2, curve);
}
#else
uECC_NOINLINE
static void mont_to_domain(uECC_word_t *dst, const uECC_word_t *src, uECC_Curve curve) {
    vli_field_mult(dst, src, curve->mont_r2, curve);
}
#endif

uECC_NOINLINE
static void mont_from_domain(uECC_word_t *dst, const uECC_word_t *src, uECC_Curve curve) {
    uECC_word_t product[2 * uECC_MAX_WORDS];
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    (void)curve;
    uECC_vli_set(product, src, nw);
    uECC_vli_clear(product + nw, nw);
    vli_field_mmod(dst, product, curve);
}

#define vli_field_to_mont(vli, curve) do { \
    if (uECC_IS_MONT_CURVE(curve)) { \
        mont_to_domain((vli), (vli), (curve)); \
    } \
} while (0)

#define vli_field_from_mont(vli, curve) do { \
    if (uECC_IS_MONT_CURVE(curve)) { \
        mont_from_domain((vli), (vli), (curve)); \
    } \
} while (0)

#define vli_field_to_internal(dst, src, curve) do { \
    if (uECC_IS_MONT_CURVE(curve)) { \
        mont_to_domain((dst), (src), (curve)); \
    } else { \
        uECC_vli_set((dst), (src), uECC_CURVE_NUM_WORDS(curve)); \
    } \
} while (0)

#define vli_field_from_internal(dst, src, curve) do { \
    if (uECC_IS_MONT_CURVE(curve)) { \
        mont_from_domain((dst), (src), (curve)); \
    } else { \
        uECC_vli_set((dst), (src), uECC_CURVE_NUM_WORDS(curve)); \
    } \
} while (0)

#define vli_field_point_to_internal(dx, dy, src, curve) do { \
    wordcount_t fm_nw_ = uECC_CURVE_NUM_WORDS(curve); \
    if (uECC_IS_MONT_CURVE(curve)) { \
        mont_to_domain((dx), (src), (curve)); \
        mont_to_domain((dy), (src) + fm_nw_, (curve)); \
    } else { \
        uECC_vli_set((dx), (src), fm_nw_); \
        uECC_vli_set((dy), (src) + fm_nw_, fm_nw_); \
    } \
} while (0)

#define vli_field_point_from_internal(dst, sx, sy, curve) do { \
    wordcount_t fm_nw_ = uECC_CURVE_NUM_WORDS(curve); \
    if (uECC_IS_MONT_CURVE(curve)) { \
        mont_from_domain((dst), (sx), (curve)); \
        mont_from_domain((dst) + fm_nw_, (sy), (curve)); \
    } else { \
        uECC_vli_set((dst), (sx), fm_nw_); \
        uECC_vli_set((dst) + fm_nw_, (sy), fm_nw_); \
    } \
} while (0)

#define vli_field_point_to_mont(pt, curve) do { \
    if (uECC_IS_MONT_CURVE(curve)) { \
        wordcount_t fm_nw_ = uECC_CURVE_NUM_WORDS(curve); \
        mont_to_domain((pt), (pt), (curve)); \
        mont_to_domain((pt) + fm_nw_, (pt) + fm_nw_, (curve)); \
    } \
} while (0)

#define vli_field_point_from_mont(pt, curve) do { \
    if (uECC_IS_MONT_CURVE(curve)) { \
        wordcount_t fm_nw_ = uECC_CURVE_NUM_WORDS(curve); \
        mont_from_domain((pt), (pt), (curve)); \
        mont_from_domain((pt) + fm_nw_, (pt) + fm_nw_, (curve)); \
    } \
} while (0)

#define vli_field_x_to_internal vli_field_to_internal
#define vli_field_y_to_internal vli_field_to_internal
#define vli_field_x_from_mont   vli_field_from_mont
#define vli_field_y_from_mont   vli_field_from_mont
#define mont_x_to_domain        mont_to_domain
#define mont_y_to_domain        mont_to_domain
#endif /* uECC_USE_BRAINPOOL_TWIST */

#if (uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18)
uECC_MAYBE_UNUSED uECC_INLINE const uECC_word_t *vli_field_load_G(uECC_word_t *buf, uECC_Curve curve) {
    if (uECC_IS_MONT_CURVE(curve)) {
        mont_load_const(buf, curve->mont_G, (wordcount_t)(2 * uECC_CURVE_NUM_WORDS(curve)));
        return buf;
    }
    return curve->G;
}
#define uECC_DECL_FIELD_G(var, curve) \
    uECC_word_t var##_ram[2 * uECC_MAX_WORDS]; \
    const uECC_word_t *var = (uECC_IS_MONT_CURVE(curve) \
        ? (mont_load_const(var##_ram, (curve)->mont_G, (wordcount_t)(2 * uECC_CURVE_NUM_WORDS(curve))), (const uECC_word_t *)var##_ram) \
        : (curve)->G)
#else
#define vli_field_load_G(buf, curve) (uECC_IS_MONT_CURVE(curve) ? (curve)->mont_G : (curve)->G)
#define uECC_DECL_FIELD_G(var, curve) \
    const uECC_word_t *var = (uECC_IS_MONT_CURVE(curve) ? (curve)->mont_G : (curve)->G)
#endif

#else /* !uECC_USE_MONT */
#define vli_field_to_mont(vli, curve) ((void)0)
#define vli_field_from_mont(vli, curve) ((void)0)
#define vli_field_to_internal(dst, src, curve) uECC_vli_set((dst), (src), uECC_CURVE_NUM_WORDS(curve))
#define vli_field_from_internal(dst, src, curve) uECC_vli_set((dst), (src), uECC_CURVE_NUM_WORDS(curve))
#define vli_field_point_to_internal(dx, dy, src, curve) do { \
    uECC_vli_set((dx), (src), uECC_CURVE_NUM_WORDS(curve)); \
    uECC_vli_set((dy), (src) + uECC_CURVE_NUM_WORDS(curve), uECC_CURVE_NUM_WORDS(curve)); \
} while (0)
#define vli_field_point_from_internal(dst, sx, sy, curve) do { \
    uECC_vli_set((dst), (sx), uECC_CURVE_NUM_WORDS(curve)); \
    uECC_vli_set((dst) + uECC_CURVE_NUM_WORDS(curve), (sy), uECC_CURVE_NUM_WORDS(curve)); \
} while (0)
#define vli_field_point_to_mont(pt, curve) ((void)0)
#define vli_field_point_from_mont(pt, curve) ((void)0)
#define vli_field_x_to_internal vli_field_to_internal
#define vli_field_y_to_internal vli_field_to_internal
#define vli_field_x_from_mont   vli_field_from_mont
#define vli_field_y_from_mont   vli_field_from_mont
#define vli_field_load_G(buf, curve) ((curve)->G)
#define uECC_DECL_FIELD_G(var, curve) const uECC_word_t *var = (curve)->G
#endif /* uECC_USE_MONT */

#if uECC_USE_MONT
    #define uECC_MONT_NOINLINE uECC_NOINLINE
#else
    #define uECC_MONT_NOINLINE
#endif

uECC_MONT_NOINLINE
static void vli_field_set_one(uECC_word_t *z, uECC_Curve curve) {
    (void)curve;
#if uECC_USE_UNIFIED_MONT
    vli_mont_compute_r1(z, curve->p, uECC_CURVE_NUM_WORDS(curve));
#else
#if uECC_USE_BRAINPOOL_MONT
    if (uECC_IS_MONT_CURVE(curve)) {
        mont_load_const(z, curve->mont_one, uECC_CURVE_NUM_WORDS(curve));
        return;
    }
#elif uECC_USE_P256_MONT
    if (uECC_IS_MONT_CURVE(curve)) {
        p256_load_const(z, p256_mont_one, num_words_secp256r1);
        return;
    }
#endif
    uECC_vli_clear(z, uECC_CURVE_NUM_WORDS(curve));
    z[0] = 1;
#endif
}

/* Inversions of public data (verification, ECDH window table) use vli_field_inv_pub(). */
#define uECC_NEED_FIELD_INV_PUB (uECC_MULT_WINDOW || (uECC_HAS_ECDSA && ((uECC_VERIFY_METHOD == 3) || uECC_NEED_NON_GLV_VERIFY || !uECC_VERIFY_NO_FINAL_INV)))
#if 1 /* always needed for Hamburg Co-Z / windowed / comb / verify / VLI API */
uECC_MONT_NOINLINE
uECC_MAYBE_UNUSED static void vli_field_inv(uECC_word_t *z, uECC_Curve curve) {
#if uECC_USE_UNIFIED_MONT
#if uECC_SAFEGCD_HAS_SCALED
    uECC_word_t r2[uECC_MAX_WORDS];
    vli_mont_compute_r2(r2, curve);
    vli_modInv_scaled(z, z, r2, curve->p, uECC_CURVE_NUM_WORDS(curve));
#else
    mont_from_domain(z, z, curve);
    uECC_vli_modInv(z, z, curve->p, uECC_CURVE_NUM_WORDS(curve));
    mont_to_domain(z, z, curve);
#endif
#else
#if uECC_USE_BRAINPOOL_MONT
    if (uECC_IS_MONT_CURVE(curve)) {
#if uECC_SAFEGCD_HAS_SCALED
        /* Direct Montgomery inversion: (x * R)^-1 * R^2 = x^-1 * R (mod p), saving 2M. */
        vli_modInv_scaled_pgm(z, z, curve->mont_r2, curve->p, uECC_CURVE_NUM_WORDS(curve));
#else
        mont_from_domain(z, z, curve);
        uECC_vli_modInv(z, z, curve->p, uECC_CURVE_NUM_WORDS(curve));
        mont_to_domain(z, z, curve);
#endif
        return;
    }
#elif uECC_USE_P256_MONT
    if (uECC_IS_MONT_CURVE(curve)) {
#if uECC_SAFEGCD_HAS_SCALED
        vli_modInv_scaled_pgm(z, z, p256_mont_r2, curve->p, num_words_secp256r1);
#else
        p256_from_mont(z, z);
        uECC_vli_modInv(z, z, curve->p, num_words_secp256r1);
        p256_to_mont(z, z, curve);
#endif
        return;
    }
#endif
    uECC_vli_modInv(z, z, curve->p, uECC_CURVE_NUM_WORDS(curve));
#endif
}
#endif

#if uECC_PUB_INV_DISTINCT
#if uECC_NEED_FIELD_INV_PUB
uECC_MONT_NOINLINE
uECC_MAYBE_UNUSED static void vli_field_inv_pub(uECC_word_t *z, uECC_Curve curve) {
#if uECC_USE_UNIFIED_MONT
#if uECC_SAFEGCD_HAS_SCALED
    uECC_word_t r2[uECC_MAX_WORDS];
    vli_mont_compute_r2(r2, curve);
    vli_modInv_pub_scaled(z, z, r2, curve->p, uECC_CURVE_NUM_WORDS(curve));
#else
    mont_from_domain(z, z, curve);
    vli_modInv_pub(z, z, curve->p, uECC_CURVE_NUM_WORDS(curve));
    mont_to_domain(z, z, curve);
#endif
#else
#if uECC_USE_BRAINPOOL_MONT
    if (uECC_IS_MONT_CURVE(curve)) {
#if uECC_SAFEGCD_HAS_SCALED
        vli_modInv_pub_scaled_pgm(z, z, curve->mont_r2, curve->p, uECC_CURVE_NUM_WORDS(curve));
#else
        mont_from_domain(z, z, curve);
        vli_modInv_pub(z, z, curve->p, uECC_CURVE_NUM_WORDS(curve));
        mont_to_domain(z, z, curve);
#endif
        return;
    }
#elif uECC_USE_P256_MONT
    if (uECC_IS_MONT_CURVE(curve)) {
#if uECC_SAFEGCD_HAS_SCALED
        vli_modInv_pub_scaled_pgm(z, z, p256_mont_r2, curve->p, num_words_secp256r1);
#else
        p256_from_mont(z, z);
        vli_modInv_pub(z, z, curve->p, num_words_secp256r1);
        p256_to_mont(z, z, curve);
#endif
        return;
    }
#endif
    vli_modInv_pub(z, z, curve->p, uECC_CURVE_NUM_WORDS(curve));
#endif
}
#endif
#else
    #define vli_field_inv_pub vli_field_inv
#endif
#undef uECC_MONT_NOINLINE

#define uECC_NEED_JACOBIAN_DBL \
    (uECC_MULT_WINDOW || \
     uECC_FIXED_BASE_COMB || uECC_HAS_ECDSA || uECC_ENABLE_VLI_API)

#if uECC_NEED_JACOBIAN_DBL && (((!uECC_DBL_3M5S) && uECC_SUPPORTS_A_MINUS_3) || \
    uECC_SUPPORTS_secp256k1)
/* a = a / 2 mod p (a < p, p odd), constant time. */
#if !asm_modHalf
static void vli_modHalf(uECC_word_t *a,
                        uECC_word_t *scratch,
                        const uECC_word_t *p,
                        wordcount_t num_words) {
    uECC_word_t bit = a[0] & 1;
    uECC_word_t mask, carry;
    unsigned i, nw_u = (unsigned)num_words;
    uECC_BARRIER_R(bit);
    mask = (uECC_word_t)((uECC_word_t)0 - bit);
    for (i = 0; i < nw_u; ++i) {
        scratch[i] = p[i] & mask;
    }
    carry = uECC_vli_add(a, a, scratch, num_words);
    uECC_vli_rshift1(a, num_words);
    a[num_words - 1] |= (uECC_word_t)(carry << (uECC_WORD_BITS - 1));
}
#endif /* !asm_modHalf */
#endif

#if uECC_POINT_VM
/* Compact 2-byte-per-instruction register-file bytecode VM for Weierstrass point arithmetic.
   Instruction format:
     byte 0: [op:4 | dst:4]   (0x00 terminates execution; valid ops are 1..15)
     byte 1: [src1:4 | src2:4]
   Operates directly over caller-provided pointer register file regs[N] (zero copy-in/out). */
#define uECC_VM_NEED_SET     (uECC_MULT_WINDOW || uECC_HAS_ECDSA || uECC_ENABLE_VLI_API)
#define uECC_VM_NEED_HALF     (uECC_NEED_JACOBIAN_DBL &&      (((!uECC_DBL_3M5S) && uECC_SUPPORTS_A_MINUS_3) || uECC_SUPPORTS_secp256k1))

enum {
    uECC_VM_OP_END = 0,
    uECC_VM_OP_ADD,
    uECC_VM_OP_SUB,
    uECC_VM_OP_MUL,
#if uECC_SQUARE_FUNC
    uECC_VM_OP_SQR,
#endif
#if uECC_VM_NEED_SET
    uECC_VM_OP_SET,
#endif
#if uECC_VM_NEED_HALF
    uECC_VM_OP_HALF,
#endif
    uECC_VM_OP_COUNT
};

#define uECC_VM_INS(op, d, s1, s2)     (uint8_t)((((unsigned)(op)) << 4) | (unsigned)(d)),     (uint8_t)((((unsigned)(s1)) << 4) | (unsigned)(s2))
#define uECC_VM_ADD(d, a, b)  uECC_VM_INS(uECC_VM_OP_ADD,  (d), (a), (b))
#define uECC_VM_SUB(d, a, b)  uECC_VM_INS(uECC_VM_OP_SUB,  (d), (a), (b))
#define uECC_VM_MUL(d, a, b)  uECC_VM_INS(uECC_VM_OP_MUL,  (d), (a), (b))
#if uECC_SQUARE_FUNC
#define uECC_VM_SQR(d, a)     uECC_VM_INS(uECC_VM_OP_SQR,  (d), (a), 0u)
#else
#define uECC_VM_SQR(d, a)     uECC_VM_INS(uECC_VM_OP_MUL,  (d), (a), (a))
#endif
#if uECC_VM_NEED_SET
#define uECC_VM_SET(d, a)     uECC_VM_INS(uECC_VM_OP_SET,  (d), (a), 0u)
#endif
#if uECC_VM_NEED_HALF
#define uECC_VM_HALF(d, scr)  uECC_VM_INS(uECC_VM_OP_HALF, (d), (scr), 0u)
#endif
#define uECC_VM_END           0x00u

uECC_MAYBE_UNUSED uECC_NOINLINE
static void uECC_point_vm_exec(const uint8_t *pc,
                               uECC_word_t *const *regs,
                               uECC_Curve curve) {
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);
    const uECC_word_t *p = curve->p;
    for (;;) {
        uint8_t b0 = uECC_COMB_READ_BYTE(pc);
        uint8_t b1;
        uECC_word_t *rd;
        uECC_word_t *r1;
        const uECC_word_t *r2;
        if (b0 == 0u) {
            return;
        }
        b1 = uECC_COMB_READ_BYTE(pc + 1);
        pc += 2;
        rd = regs[b0 & 0x0Fu];
        r1 = regs[b1 >> 4];
        r2 = regs[b1 & 0x0Fu];
        switch (b0 >> 4) {
            case uECC_VM_OP_ADD:
                uECC_vli_modAdd(rd, r1, r2, p, num_words);
                break;
            case uECC_VM_OP_SUB:
                uECC_vli_modSub(rd, r1, r2, p, num_words);
                break;
            case uECC_VM_OP_MUL:
                vli_field_mult(rd, r1, r2, curve);
                break;
#if uECC_SQUARE_FUNC
            case uECC_VM_OP_SQR:
                vli_field_square(rd, r1, curve);
                break;
#endif
#if uECC_VM_NEED_SET
            case uECC_VM_OP_SET:
                uECC_vli_set(rd, r1, num_words);
                break;
#endif
#if uECC_VM_NEED_HALF
            case uECC_VM_OP_HALF:
                vli_modHalf(rd, r1, p, num_words);
                break;
#endif
            default:
                break;
        }
    }
}
#endif /* uECC_POINT_VM */

#if uECC_NEED_JACOBIAN_DBL && uECC_SUPPORTS_A_MINUS_3
#if uECC_DBL_3M5S
/* dbl-2001-b (a = -3): 3M + 5S, 7 modAdd + 7 modSub, no halving, no copies.
   Z1 == 0 maps to Z3 == 0 (callers with uninitialized X1/Y1 skip when Z1 == 0). */
#if uECC_POINT_VM
uECC_NOINLINE
#endif
static void double_jacobian_default(uECC_word_t * X1,
                                    uECC_word_t * Y1,
                                    uECC_word_t * Z1,
                                    uECC_Curve curve) {
    uECC_word_t t1[uECC_MAX_WORDS];
    uECC_word_t t2[uECC_MAX_WORDS];
#if !uECC_POINT_VM
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);
    const uECC_word_t *p = curve->p;
#endif

#if asm_double_jacobian_secp256r1
    if (uECC_IS_SECP256R1(curve)) {
        x64_double_jacobian_p256(X1, Y1, Z1);
        return;
    }
#endif
#if asm_double_jacobian_secp384r1
    if (uECC_IS_SECP384R1(curve)) {
        x64_double_jacobian_p384(X1, Y1, Z1, curve->p);
        return;
    }
#endif
#if uECC_POINT_VM
    {
        /* regs: 0=X1, 1=Y1, 2=Z1, 3=t1, 4=t2 */
        static const uint8_t prog[] uECC_COMB_PROGMEM = {
            uECC_VM_SQR(3, 2),    /* t1 = delta = z1^2 */
            uECC_VM_SQR(4, 1),    /* t2 = gamma = y1^2 */
            uECC_VM_ADD(2, 1, 2), /* z1 = y1 + z1 */
            uECC_VM_SQR(2, 2),    /* z1 = (y1 + z1)^2 */
            uECC_VM_SUB(2, 2, 4),
            uECC_VM_SUB(2, 2, 3), /* z3 = 2*y1*z1 */
            uECC_VM_ADD(1, 0, 3), /* y1 = x1 + delta */
            uECC_VM_SUB(3, 0, 3), /* t1 = x1 - delta */
            uECC_VM_MUL(1, 1, 3), /* y1 = x1^2 - delta^2 */
            uECC_VM_ADD(3, 1, 1),
            uECC_VM_ADD(1, 1, 3), /* y1 = alpha = 3*(x1^2 - delta^2) */
            uECC_VM_ADD(4, 4, 4), /* t2 = 2*gamma */
            uECC_VM_MUL(3, 0, 4), /* t1 = 2*beta = 2*x1*gamma */
            uECC_VM_ADD(3, 3, 3), /* t1 = 4*beta */
            uECC_VM_SQR(0, 1),    /* x1 = alpha^2 */
            uECC_VM_SUB(0, 0, 3),
            uECC_VM_SUB(0, 0, 3), /* x3 = alpha^2 - 8*beta */
            uECC_VM_SUB(3, 3, 0), /* t1 = 4*beta - x3 */
            uECC_VM_MUL(3, 1, 3), /* t1 = alpha*(4*beta - x3) */
            uECC_VM_SQR(4, 4),    /* t2 = 4*gamma^2 */
            uECC_VM_ADD(4, 4, 4), /* t2 = 8*gamma^2 */
            uECC_VM_SUB(1, 3, 4), /* y3 = alpha*(4*beta - x3) - 8*gamma^2 */
            uECC_VM_END
        };
        uECC_word_t *regs[5] = {X1, Y1, Z1, t1, t2};
        uECC_point_vm_exec(prog, regs, curve);
    }
#else
    vli_field_square(t1, Z1, curve);           /* t1 = delta = z1^2 */
    vli_field_square(t2, Y1, curve);           /* t2 = gamma = y1^2 */
    uECC_vli_modAdd(Z1, Y1, Z1, p, num_words); /* z1 = y1 + z1 */
    vli_field_square(Z1, Z1, curve);           /* z1 = (y1 + z1)^2 */
    uECC_vli_modSub(Z1, Z1, t2, p, num_words);
    uECC_vli_modSub(Z1, Z1, t1, p, num_words); /* z3 = (y1 + z1)^2 - gamma - delta = 2*y1*z1 */
    uECC_vli_modAdd(Y1, X1, t1, p, num_words); /* y1 = x1 + delta */
    uECC_vli_modSub(t1, X1, t1, p, num_words); /* t1 = x1 - delta */
    vli_field_mult(Y1, Y1, t1, curve);         /* y1 = x1^2 - delta^2 */
    uECC_vli_modAdd(t1, Y1, Y1, p, num_words);
    uECC_vli_modAdd(Y1, Y1, t1, p, num_words); /* y1 = alpha = 3*(x1^2 - delta^2) */
    uECC_vli_modAdd(t2, t2, t2, p, num_words); /* t2 = 2*gamma */
    vli_field_mult(t1, X1, t2, curve);         /* t1 = 2*beta = 2*x1*gamma */
    uECC_vli_modAdd(t1, t1, t1, p, num_words); /* t1 = 4*beta */
    vli_field_square(X1, Y1, curve);           /* x1 = alpha^2 */
    uECC_vli_modSub(X1, X1, t1, p, num_words);
    uECC_vli_modSub(X1, X1, t1, p, num_words); /* x3 = alpha^2 - 8*beta */
    uECC_vli_modSub(t1, t1, X1, p, num_words); /* t1 = 4*beta - x3 */
    vli_field_mult(t1, Y1, t1, curve);         /* t1 = alpha*(4*beta - x3) */
    vli_field_square(t2, t2, curve);           /* t2 = 4*gamma^2 */
    uECC_vli_modAdd(t2, t2, t2, p, num_words); /* t2 = 8*gamma^2 */
    uECC_vli_modSub(Y1, t1, t2, p, num_words); /* y3 = alpha*(4*beta - x3) - 8*gamma^2 */
#endif
}
#else
/* Reordered 4M + 4S so that x3, y3, z3 are produced in place (no trailing copies).
   Z1 == 0 maps to Z3 == 0 (callers with uninitialized X1/Y1 skip when Z1 == 0). */
#if uECC_POINT_VM
uECC_NOINLINE
#endif
static void double_jacobian_default(uECC_word_t * X1,
                                    uECC_word_t * Y1,
                                    uECC_word_t * Z1,
                                    uECC_Curve curve) {
    uECC_word_t t4[uECC_MAX_WORDS];
    uECC_word_t t5[uECC_MAX_WORDS];
#if !uECC_POINT_VM
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);
    const uECC_word_t *p = curve->p;
#endif

#if asm_double_jacobian_secp256r1
    if (uECC_IS_SECP256R1(curve)) {
        x64_double_jacobian_p256(X1, Y1, Z1);
        return;
    }
#endif
#if asm_double_jacobian_secp384r1
    if (uECC_IS_SECP384R1(curve)) {
        x64_double_jacobian_p384(X1, Y1, Z1, curve->p);
        return;
    }
#endif
#if uECC_POINT_VM
    {
        /* regs: 0=X1, 1=Y1, 2=Z1, 3=t4, 4=t5 */
        static const uint8_t prog[] uECC_COMB_PROGMEM = {
            uECC_VM_SQR(3, 2),    /* t4 = z1^2 */
            uECC_VM_ADD(4, 0, 3), /* t5 = x1 + z1^2 */
            uECC_VM_SUB(3, 0, 3), /* t4 = x1 - z1^2 */
            uECC_VM_MUL(4, 4, 3), /* t5 = x1^2 - z1^4 */
            uECC_VM_ADD(3, 4, 4), /* t4 = 2*(x1^2 - z1^4) */
            uECC_VM_ADD(4, 4, 3), /* t5 = 3*(x1^2 - z1^4) */
            uECC_VM_HALF(4, 3),   /* t5 = B = 3/2*(x1^2 - z1^4) */
            uECC_VM_MUL(2, 1, 2), /* z3 = y1*z1 */
            uECC_VM_SQR(1, 1),    /* y1 = y1^2 */
            uECC_VM_MUL(3, 0, 1), /* t4 = A = x1*y1^2 */
            uECC_VM_SQR(1, 1),    /* y1 = y1^4 */
            uECC_VM_SQR(0, 4),    /* x1 = B^2 */
            uECC_VM_SUB(0, 0, 3),
            uECC_VM_SUB(0, 0, 3), /* x3 = B^2 - 2A */
            uECC_VM_SUB(3, 3, 0), /* t4 = A - x3 */
            uECC_VM_MUL(3, 4, 3), /* t4 = B * (A - x3) */
            uECC_VM_SUB(1, 3, 1), /* y3 = B * (A - x3) - y1^4 */
            uECC_VM_END
        };
        uECC_word_t *regs[5] = {X1, Y1, Z1, t4, t5};
        uECC_point_vm_exec(prog, regs, curve);
    }
#else
    vli_field_square(t4, Z1, curve);           /* t4 = z1^2 */
    uECC_vli_modAdd(t5, X1, t4, p, num_words); /* t5 = x1 + z1^2 */
    uECC_vli_modSub(t4, X1, t4, p, num_words); /* t4 = x1 - z1^2 */
    vli_field_mult(t5, t5, t4, curve);         /* t5 = x1^2 - z1^4 */
    uECC_vli_modAdd(t4, t5, t5, p, num_words); /* t4 = 2*(x1^2 - z1^4) */
    uECC_vli_modAdd(t5, t5, t4, p, num_words); /* t5 = 3*(x1^2 - z1^4) */
    vli_modHalf(t5, t4, p, num_words);         /* t5 = B = 3/2*(x1^2 - z1^4) */
    vli_field_mult(Z1, Y1, Z1, curve);         /* z3 = y1*z1 */
    vli_field_square(Y1, Y1, curve);           /* y1 = y1^2 */
    vli_field_mult(t4, X1, Y1, curve);         /* t4 = A = x1*y1^2 */
    vli_field_square(Y1, Y1, curve);           /* y1 = y1^4 */
    vli_field_square(X1, t5, curve);           /* x1 = B^2 */
    uECC_vli_modSub(X1, X1, t4, p, num_words);
    uECC_vli_modSub(X1, X1, t4, p, num_words); /* x3 = B^2 - 2A */
    uECC_vli_modSub(t4, t4, X1, p, num_words); /* t4 = A - x3 */
    vli_field_mult(t4, t5, t4, curve);         /* t4 = B * (A - x3) */
    uECC_vli_modSub(Y1, t4, Y1, p, num_words); /* y3 = B * (A - x3) - y1^4 */
#endif
}
#endif

#endif /* uECC_SUPPORTS_secp... */

#if uECC_NEED_JACOBIAN_DBL && uECC_SUPPORTS_GENERIC_A
/* General-a Jacobian doubling (dbl-2007-bl: 2M + 8S, 3 temporaries, constant-time, no halvings).
   Works identically in standard form (L0) and Montgomery domain (L1+, with a_coeff = a * R mod p).
   Z1 == 0 maps to Z3 == 0. */
#if uECC_POINT_VM
uECC_NOINLINE
#endif
static void double_jacobian_generic_a(uECC_word_t * X1,
                                      uECC_word_t * Y1,
                                      uECC_word_t * Z1,
                                      uECC_Curve curve) {
#if uECC_POINT_VM
    uECC_word_t t1[uECC_MAX_WORDS];
    uECC_word_t t2[uECC_MAX_WORDS];
    uECC_word_t t3[uECC_MAX_WORDS];
    /* regs: 0=X1, 1=Y1, 2=Z1, 3=t1, 4=t2, 5=t3, 6=a_coeff (t3 preloaded on AVR/PIC18) */
    static const uint8_t prog[] uECC_COMB_PROGMEM = {
        uECC_VM_SQR(3, 2),    /* t1 = ZZ = Z1^2 */
        uECC_VM_SQR(4, 1),    /* t2 = YY = Y1^2 */
        uECC_VM_ADD(2, 1, 2), /* Z1 = Y1 + Z1 */
        uECC_VM_SQR(2, 2),    /* Z1 = (Y1 + Z1)^2 */
        uECC_VM_SUB(2, 2, 4),
        uECC_VM_SUB(2, 2, 3), /* Z3 = 2*Y1*Z1 */
        uECC_VM_SQR(3, 3),    /* t1 = Z1^4 */
        uECC_VM_MUL(3, 3, 6), /* t1 = a * Z1^4 */
        uECC_VM_SQR(5, 0),    /* t3 = XX = X1^2 */
        uECC_VM_ADD(1, 5, 5), /* Y1 = 2*XX */
        uECC_VM_ADD(1, 1, 5), /* Y1 = 3*XX */
        uECC_VM_ADD(1, 1, 3), /* Y1 = M = 3*XX + a*Z1^4 */
        uECC_VM_ADD(3, 0, 4), /* t1 = X1 + YY */
        uECC_VM_SQR(3, 3),    /* t1 = (X1 + YY)^2 */
        uECC_VM_SUB(3, 3, 5), /* t1 = (X1 + YY)^2 - XX */
        uECC_VM_SQR(4, 4),    /* t2 = YYYY = YY^2 */
        uECC_VM_SUB(3, 3, 4), /* t1 = 2*X1*YY */
        uECC_VM_ADD(3, 3, 3), /* t1 = S = 4*X1*YY */
        uECC_VM_SQR(0, 1),    /* X1 = M^2 */
        uECC_VM_SUB(0, 0, 3),
        uECC_VM_SUB(0, 0, 3), /* X3 = M^2 - 2*S */
        uECC_VM_SUB(3, 3, 0), /* t1 = S - X3 */
        uECC_VM_MUL(1, 1, 3), /* Y1 = M * (S - X3) */
        uECC_VM_ADD(4, 4, 4), /* t2 = 2*YYYY */
        uECC_VM_ADD(4, 4, 4), /* t2 = 4*YYYY */
        uECC_VM_ADD(4, 4, 4), /* t2 = 8*YYYY */
        uECC_VM_SUB(1, 1, 4), /* Y3 = M * (S - X3) - 8*YYYY */
        uECC_VM_END
    };
#if (uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18)
    uECC_word_t *regs[7] = {X1, Y1, Z1, t1, t2, t3, t3};
    mont_load_const(t3, curve->a_coeff, uECC_CURVE_NUM_WORDS(curve));
#else
    uECC_word_t *regs[7] = {X1, Y1, Z1, t1, t2, t3, (uECC_word_t *)curve->a_coeff};
#endif
    uECC_point_vm_exec(prog, regs, curve);
#else
    uECC_word_t t1[uECC_MAX_WORDS];
    uECC_word_t t2[uECC_MAX_WORDS];
    uECC_word_t t3[uECC_MAX_WORDS];
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);
    const uECC_word_t *p = curve->p;

    vli_field_square(t1, Z1, curve);           /* t1 = ZZ = Z1^2 */
    vli_field_square(t2, Y1, curve);           /* t2 = YY = Y1^2 */
    uECC_vli_modAdd(Z1, Y1, Z1, p, num_words); /* Z1 = Y1 + Z1 */
    vli_field_square(Z1, Z1, curve);           /* Z1 = (Y1 + Z1)^2 */
    uECC_vli_modSub(Z1, Z1, t2, p, num_words);
    uECC_vli_modSub(Z1, Z1, t1, p, num_words); /* Z3 = 2*Y1*Z1 */

    vli_field_square(t1, t1, curve);           /* t1 = Z1^4 */
#if (uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18)
    mont_load_const(t3, curve->a_coeff, num_words);
    vli_field_mult(t1, t1, t3, curve);         /* t1 = a * Z1^4 */
#else
    vli_field_mult(t1, t1, curve->a_coeff, curve); /* t1 = a * Z1^4 */
#endif
    vli_field_square(t3, X1, curve);           /* t3 = XX = X1^2 */
    uECC_vli_modAdd(Y1, t3, t3, p, num_words); /* Y1 = 2*XX */
    uECC_vli_modAdd(Y1, Y1, t3, p, num_words); /* Y1 = 3*XX */
    uECC_vli_modAdd(Y1, Y1, t1, p, num_words); /* Y1 = M = 3*XX + a*Z1^4 */

    uECC_vli_modAdd(t1, X1, t2, p, num_words); /* t1 = X1 + YY */
    vli_field_square(t1, t1, curve);           /* t1 = (X1 + YY)^2 */
    uECC_vli_modSub(t1, t1, t3, p, num_words); /* t1 = (X1 + YY)^2 - XX */
    vli_field_square(t2, t2, curve);           /* t2 = YYYY = YY^2 */
    uECC_vli_modSub(t1, t1, t2, p, num_words); /* t1 = 2*X1*YY */
    uECC_vli_modAdd(t1, t1, t1, p, num_words); /* t1 = S = 4*X1*YY */

    vli_field_square(X1, Y1, curve);           /* X1 = M^2 */
    uECC_vli_modSub(X1, X1, t1, p, num_words);
    uECC_vli_modSub(X1, X1, t1, p, num_words); /* X3 = M^2 - 2*S */

    uECC_vli_modSub(t1, t1, X1, p, num_words); /* t1 = S - X3 */
    vli_field_mult(Y1, Y1, t1, curve);         /* Y1 = M * (S - X3) */
    uECC_vli_modAdd(t2, t2, t2, p, num_words); /* t2 = 2*YYYY */
    uECC_vli_modAdd(t2, t2, t2, p, num_words); /* t2 = 4*YYYY */
    uECC_vli_modAdd(t2, t2, t2, p, num_words); /* t2 = 8*YYYY */
    uECC_vli_modSub(Y1, Y1, t2, p, num_words); /* Y3 = M * (S - X3) - 8*YYYY */
#endif
}

#endif /* uECC_SUPPORTS_GENERIC_A */

#if uECC_NEED_MOD_SQRT
#if uECC_SUPPORTS_secp160r1 || uECC_SUPPORTS_secp192r1 || \
    uECC_SUPPORTS_secp256r1 || uECC_SUPPORTS_secp256k1 || uECC_SUPPORTS_secp384r1 || \
    uECC_SUPPORTS_BRAINPOOL
#if uECC_MODSQRT_ADDCHAIN

#if uECC_ONLY_SECP160R1
    #define uECC_IS_SECP160R1(curve) 1
#elif uECC_SUPPORTS_secp160r1
    #define uECC_IS_SECP160R1(curve) ((curve)->curve_id == uECC_CURVE_ID_SECP160R1)
#else
    #define uECC_IS_SECP160R1(curve) 0
#endif

#if uECC_ONLY_SECP192R1
    #define uECC_IS_SECP192R1(curve) 1
#elif uECC_SUPPORTS_secp192r1
    #define uECC_IS_SECP192R1(curve) ((curve)->curve_id == uECC_CURVE_ID_SECP192R1)
#else
    #define uECC_IS_SECP192R1(curve) 0
#endif

#if uECC_SUPPORTS_brainpoolP256r1 && !uECC_MULTI_CURVE
    #define uECC_IS_BRAINPOOL_P256R1(curve) 1
#elif uECC_SUPPORTS_brainpoolP256r1
    #define uECC_IS_BRAINPOOL_P256R1(curve) ((curve)->curve_id == uECC_CURVE_ID_BRAINPOOL_P256R1)
#else
    #define uECC_IS_BRAINPOOL_P256R1(curve) 0
#endif

#if uECC_SUPPORTS_brainpoolP384r1 && !uECC_MULTI_CURVE
    #define uECC_IS_BRAINPOOL_P384R1(curve) 1
#elif uECC_SUPPORTS_brainpoolP384r1
    #define uECC_IS_BRAINPOOL_P384R1(curve) ((curve)->curve_id == uECC_CURVE_ID_BRAINPOOL_P384R1)
#else
    #define uECC_IS_BRAINPOOL_P384R1(curve) 0
#endif

/* Square a n times (n >= 1) in curve's active field domain; safe when r == a. */
static void mod_sqrt_sq_n(uECC_word_t *r,
                          const uECC_word_t *a,
                          unsigned n,
                          uECC_Curve curve) {
    vli_field_square(r, a, curve);
    while (--n > 0u) {
        vli_field_square(r, r, curve);
    }
}

#if uECC_SUPPORTS_secp160r1 || uECC_SUPPORTS_secp192r1 || uECC_SUPPORTS_secp256r1
/* Compute r = a^(2^k - 1) for power-of-2 k >= 2 (e.g. 32 or 128), using scratch t. */
static void mod_sqrt_pow2k_m1(uECC_word_t *r,
                              uECC_word_t *t,
                              const uECC_word_t *a,
                              unsigned k,
                              uECC_Curve curve) {
    unsigned s;
    uECC_vli_set(r, a, uECC_CURVE_NUM_WORDS(curve));
    for (s = 1u; s < k; s <<= 1) {
        mod_sqrt_sq_n(t, r, s, curve);
        vli_field_mult(r, r, t, curve);
    }
}
#endif

#if uECC_SUPPORTS_secp160r1
/* secp160r1: (p + 1) / 4 = (2^129 - 1) * 2^29 -> 157S + 8M (was 158S + 129M). */
static void mod_sqrt_secp160r1(uECC_word_t *a, uECC_Curve curve) {
    uECC_word_t r[num_words_secp160r1];
    uECC_word_t t[num_words_secp160r1];
    vli_field_to_mont(a, curve);
    mod_sqrt_pow2k_m1(r, t, a, 128u, curve);
    vli_field_square(r, r, curve);
    vli_field_mult(r, r, a, curve);
    mod_sqrt_sq_n(r, r, 29u, curve);
    vli_field_from_internal(a, r, curve);
}
#endif

#if uECC_SUPPORTS_secp192r1
/* secp192r1: (p + 1) / 4 = (2^128 - 1) * 2^62 -> 189S + 7M (was 190S + 128M). */
static void mod_sqrt_secp192r1(uECC_word_t *a, uECC_Curve curve) {
    uECC_word_t r[num_words_secp192r1];
    uECC_word_t t[num_words_secp192r1];
    vli_field_to_mont(a, curve);
    mod_sqrt_pow2k_m1(r, t, a, 128u, curve);
    mod_sqrt_sq_n(r, r, 62u, curve);
    vli_field_from_internal(a, r, curve);
}
#endif

#if uECC_SUPPORTS_secp256r1
/* secp256r1: (p + 1) / 4 = (((2^32 - 1) * 2^32 + 1) * 2^96 + 1) * 2^94 -> 253S + 7M (was 254S + 34M). */
static void mod_sqrt_secp256r1(uECC_word_t *a, uECC_Curve curve) {
    uECC_word_t r[num_words_secp256r1];
    uECC_word_t t[num_words_secp256r1];
    vli_field_to_mont(a, curve);
    mod_sqrt_pow2k_m1(r, t, a, 32u, curve);
    mod_sqrt_sq_n(r, r, 32u, curve);
    vli_field_mult(r, r, a, curve);
    mod_sqrt_sq_n(r, r, 96u, curve);
    vli_field_mult(r, r, a, curve);
    mod_sqrt_sq_n(r, r, 94u, curve);
    vli_field_from_internal(a, r, curve);
}
#endif

#if uECC_SUPPORTS_secp256k1
/* secp256k1: (p + 1) / 4 = (((2^223 - 1) * 2^23 + (2^22 - 1)) * 2^6 + 3) * 2^2 -> 253S + 13M (was 254S + 247M). */
uECC_NOINLINE static void mod_sqrt_secp256k1(uECC_word_t *a, uECC_Curve curve) {
    uECC_word_t x2[num_words_secp256k1];
    uECC_word_t x3[num_words_secp256k1];
    uECC_word_t x22[num_words_secp256k1];
    uECC_word_t x44[num_words_secp256k1];
    uECC_word_t x88[num_words_secp256k1];
    uECC_word_t r[num_words_secp256k1];
    vli_field_to_mont(a, curve);
    vli_field_square(x2, a, curve);
    vli_field_mult(x2, x2, a, curve);         /* a^(2^2 - 1) */
    vli_field_square(x3, x2, curve);
    vli_field_mult(x3, x3, a, curve);         /* a^(2^3 - 1) */
    mod_sqrt_sq_n(r, x3, 3u, curve);
    vli_field_mult(r, r, x3, curve);          /* a^(2^6 - 1) */
    mod_sqrt_sq_n(r, r, 3u, curve);
    vli_field_mult(r, r, x3, curve);          /* a^(2^9 - 1) */
    mod_sqrt_sq_n(r, r, 2u, curve);
    vli_field_mult(r, r, x2, curve);          /* a^(2^11 - 1) */
    mod_sqrt_sq_n(x22, r, 11u, curve);
    vli_field_mult(x22, x22, r, curve);       /* a^(2^22 - 1) */
    mod_sqrt_sq_n(x44, x22, 22u, curve);
    vli_field_mult(x44, x44, x22, curve);     /* a^(2^44 - 1) */
    mod_sqrt_sq_n(x88, x44, 44u, curve);
    vli_field_mult(x88, x88, x44, curve);     /* a^(2^88 - 1) */
    mod_sqrt_sq_n(r, x88, 88u, curve);
    vli_field_mult(r, r, x88, curve);         /* a^(2^176 - 1) */
    mod_sqrt_sq_n(r, r, 44u, curve);
    vli_field_mult(r, r, x44, curve);         /* a^(2^220 - 1) */
    mod_sqrt_sq_n(r, r, 3u, curve);
    vli_field_mult(r, r, x3, curve);          /* a^(2^223 - 1) */
    mod_sqrt_sq_n(r, r, 23u, curve);
    vli_field_mult(r, r, x22, curve);
    mod_sqrt_sq_n(r, r, 6u, curve);
    vli_field_mult(r, r, x2, curve);
    mod_sqrt_sq_n(r, r, 2u, curve);
    vli_field_from_internal(a, r, curve);
}
#endif

#if uECC_SUPPORTS_secp384r1
/* secp384r1: (p + 1) / 4 = (((2^255 - 1) * 2^33 + (2^32 - 1)) * 2^64 + 1) * 2^30 -> 383S + 13M (was 382S + 288M). */
uECC_NOINLINE static void mod_sqrt_secp384r1(uECC_word_t *a, uECC_Curve curve) {
    uECC_word_t t0[num_words_secp384r1];
    uECC_word_t t1[num_words_secp384r1];
    uECC_word_t t2[num_words_secp384r1];
    uECC_word_t r[num_words_secp384r1];
    vli_field_to_mont(a, curve);
    vli_field_square(t0, a, curve);
    vli_field_mult(t0, t0, a, curve);         /* t0 = a^(2^2 - 1) */
    vli_field_square(t1, t0, curve);
    vli_field_mult(t1, t1, a, curve);         /* t1 = a^(2^3 - 1) */
    mod_sqrt_sq_n(r, t1, 3u, curve);
    vli_field_mult(r, r, t1, curve);          /* r  = a^(2^6 - 1) */
    mod_sqrt_sq_n(t2, r, 6u, curve);
    vli_field_mult(t2, t2, r, curve);         /* t2 = a^(2^12 - 1) */
    mod_sqrt_sq_n(r, t2, 3u, curve);
    vli_field_mult(t1, t1, r, curve);         /* t1 = a^(2^15 - 1) */
    mod_sqrt_sq_n(t2, t1, 15u, curve);
    vli_field_mult(t2, t2, t1, curve);        /* t2 = a^(2^30 - 1) */
    mod_sqrt_sq_n(r, t2, 2u, curve);
    vli_field_mult(t0, t0, r, curve);         /* t0 = a^(2^32 - 1) */
    mod_sqrt_sq_n(r, t2, 30u, curve);
    vli_field_mult(r, r, t2, curve);          /* r  = a^(2^60 - 1) */
    mod_sqrt_sq_n(t2, r, 60u, curve);
    vli_field_mult(t2, t2, r, curve);         /* t2 = a^(2^120 - 1) */
    mod_sqrt_sq_n(r, t2, 120u, curve);
    vli_field_mult(r, r, t2, curve);          /* r  = a^(2^240 - 1) */
    mod_sqrt_sq_n(r, r, 15u, curve);
    vli_field_mult(r, r, t1, curve);          /* r  = a^(2^255 - 1) */
    mod_sqrt_sq_n(r, r, 33u, curve);
    vli_field_mult(r, r, t0, curve);          /* r  = a^((2^255 - 1)*2^33 + 2^32 - 1) */
    mod_sqrt_sq_n(r, r, 64u, curve);
    vli_field_mult(r, r, a, curve);
    mod_sqrt_sq_n(r, r, 30u, curve);
    vli_field_from_internal(a, r, curve);
}
#endif

#if uECC_SUPPORTS_BRAINPOOL
/* Execute a fixed-exponent sliding-window chain encoded as bytes (sq << 3) | odd_idx
   where odd_idx == 0 refers to a and odd_idx >= 1 refers to odd[(odd_idx - 1) * nw] = a^(2*odd_idx + 1).
   Table-driven by public prime p only (constant-time in a). */
static void mod_sqrt_windowed_run(uECC_word_t *a,
                                  uECC_word_t *r,
                                  uECC_word_t *odd,
                                  unsigned num_extra_odds,
                                  const uint8_t *steps,
                                  unsigned num_steps,
                                  unsigned tail_sq,
                                  uECC_Curve curve) {
    wordcount_t nw = uECC_CURVE_NUM_WORDS(curve);
    unsigned k;
    uint8_t b0;

    vli_field_to_mont(a, curve);
    /* Build odd powers a^3, a^5, ..., a^(2*num_extra_odds + 1) using r temporarily for a^2. */
    vli_field_square(r, a, curve);
    vli_field_mult(odd, r, a, curve); /* a^3 */
    for (k = 1u; k < num_extra_odds; ++k) {
        vli_field_mult(odd + k * (unsigned)nw, odd + (k - 1u) * (unsigned)nw, r, curve);
    }

    b0 = uECC_COMB_READ_BYTE(steps);
    if ((b0 & 7u) == 0u) {
        uECC_vli_set(r, a, nw);
    } else {
        uECC_vli_set(r, odd + ((unsigned)(b0 & 7u) - 1u) * (unsigned)nw, nw);
    }
    for (k = 1u; k < num_steps; ++k) {
        uint8_t b = uECC_COMB_READ_BYTE(steps + k);
        unsigned sq = (unsigned)(b >> 3);
        unsigned idx = (unsigned)(b & 7u);
        mod_sqrt_sq_n(r, r, sq, curve);
        vli_field_mult(r, r, (idx == 0u) ? a : (odd + (idx - 1u) * (unsigned)nw), curve);
    }
    if (tail_sq > 0u) {
        mod_sqrt_sq_n(r, r, tail_sq, curve);
    }
    vli_field_from_internal(a, r, curve);
}
#endif

#if uECC_SUPPORTS_brainpoolP256r1
#if (uECC_WORD_SIZE >= 4)
/* Sliding-window w=4 chain for brainpoolP256r1 (p+1)/4: 252S + 59M (was 254S + 127M). */
static const uint8_t mod_sqrt_bp256_steps[53] uECC_COMB_PROGMEM = {
    0x02u, 0x2Cu, 0x27u, 0x25u, 0x22u, 0x2Fu, 0x25u, 0x23u, 0x10u, 0x47u, 0x23u, 0x22u,
    0x2Cu, 0x25u, 0x11u, 0x47u, 0x24u, 0x24u, 0x08u, 0x42u, 0x2Cu, 0x44u, 0x26u, 0x08u,
    0x43u, 0x3Eu, 0x23u, 0x34u, 0x25u, 0x08u, 0x33u, 0x2Fu, 0x26u, 0x08u, 0x20u, 0x3Fu,
    0x22u, 0x2Cu, 0x21u, 0x20u, 0x52u, 0x30u, 0x64u, 0x1Au, 0x18u, 0x4Bu, 0x10u, 0x3Fu,
    0x25u, 0x23u, 0x2Au, 0x36u, 0x1Bu
};
#define MOD_SQRT_BP256_ODDS 7u
#define MOD_SQRT_BP256_TAIL 1u
#else
/* Sliding-window w=3 chain for brainpoolP256r1 (p+1)/4: 252S + 65M, 128 B stack. */
static const uint8_t mod_sqrt_bp256_steps[63] uECC_COMB_PROGMEM = {
    0x02u, 0x10u, 0x2Bu, 0x1Bu, 0x19u, 0x22u, 0x23u, 0x11u, 0x19u, 0x23u, 0x10u, 0x3Bu,
    0x1Au, 0x11u, 0x22u, 0x10u, 0x21u, 0x23u, 0x08u, 0x3Bu, 0x11u, 0x21u, 0x21u, 0x42u,
    0x10u, 0x18u, 0x28u, 0x2Bu, 0x19u, 0x43u, 0x29u, 0x22u, 0x11u, 0x18u, 0x21u, 0x23u,
    0x33u, 0x23u, 0x1Bu, 0x19u, 0x20u, 0x33u, 0x1Au, 0x22u, 0x18u, 0x21u, 0x20u, 0x52u,
    0x30u, 0x48u, 0x21u, 0x10u, 0x18u, 0x4Bu, 0x10u, 0x33u, 0x11u, 0x19u, 0x23u, 0x2Au,
    0x21u, 0x23u, 0x08u
};
#define MOD_SQRT_BP256_ODDS 3u
#define MOD_SQRT_BP256_TAIL 1u
#endif
uECC_NOINLINE static void mod_sqrt_brainpoolP256r1(uECC_word_t *a, uECC_Curve curve) {
    uECC_word_t r[num_words_brainpoolP256r1];
    uECC_word_t odd[MOD_SQRT_BP256_ODDS * num_words_brainpoolP256r1];
    mod_sqrt_windowed_run(a, r, odd, MOD_SQRT_BP256_ODDS,
                          mod_sqrt_bp256_steps,
                          (unsigned)sizeof(mod_sqrt_bp256_steps),
                          MOD_SQRT_BP256_TAIL, curve);
}
#undef MOD_SQRT_BP256_ODDS
#undef MOD_SQRT_BP256_TAIL
#endif

#if uECC_SUPPORTS_brainpoolP384r1
#if (uECC_WORD_SIZE >= 4)
/* Sliding-window w=4 chain for brainpoolP384r1 (p+1)/4: 382S + 84M (was 382S + 183M). */
static const uint8_t mod_sqrt_bp384_steps[78] uECC_COMB_PROGMEM = {
    0x00u, 0x29u, 0x35u, 0x24u, 0x3Fu, 0x10u, 0x42u, 0x10u, 0x29u, 0x2Bu, 0x46u, 0x1Au,
    0x2Au, 0x5Fu, 0x2Du, 0x1Au, 0x2Eu, 0x1Bu, 0x2Fu, 0x11u, 0x2Au, 0x3Bu, 0x21u, 0x18u,
    0x43u, 0x2Fu, 0x08u, 0x32u, 0x2Cu, 0x2Fu, 0x23u, 0x20u, 0x44u, 0x1Bu, 0x2Eu, 0x22u,
    0x10u, 0x32u, 0x2Eu, 0x2Eu, 0x4Cu, 0x2Du, 0x33u, 0x2Eu, 0x31u, 0x35u, 0x27u, 0x26u,
    0x25u, 0x08u, 0x20u, 0x3Cu, 0x33u, 0x2Du, 0x36u, 0x2Bu, 0x2Cu, 0x11u, 0x2Au, 0x21u,
    0x18u, 0x53u, 0x10u, 0x3Eu, 0x2Bu, 0x29u, 0x3Bu, 0x10u, 0x33u, 0x7Cu, 0x24u, 0x08u,
    0x20u, 0x4Fu, 0x26u, 0x08u, 0x32u, 0x10u
};
#define MOD_SQRT_BP384_ODDS 7u
#define MOD_SQRT_BP384_TAIL 0u
#elif (uECC_PLATFORM == uECC_pic18)
/* Sliding-window w=2 chain for brainpoolP384r1 (p+1)/4: 382S + 125M, 96 B stack (< 256 B PIC18 bank). */
static const uint8_t mod_sqrt_bp384_steps[125] uECC_COMB_PROGMEM = {
    0x00u, 0x29u, 0x18u, 0x19u, 0x08u, 0x18u, 0x29u, 0x11u, 0x10u, 0x30u, 0x10u, 0x10u,
    0x29u, 0x21u, 0x08u, 0x31u, 0x19u, 0x10u, 0x18u, 0x10u, 0x49u, 0x11u, 0x10u, 0x19u,
    0x08u, 0x10u, 0x19u, 0x19u, 0x11u, 0x19u, 0x11u, 0x11u, 0x18u, 0x10u, 0x31u, 0x08u,
    0x21u, 0x18u, 0x39u, 0x08u, 0x19u, 0x11u, 0x08u, 0x20u, 0x10u, 0x10u, 0x18u, 0x19u,
    0x11u, 0x19u, 0x08u, 0x20u, 0x28u, 0x21u, 0x11u, 0x19u, 0x10u, 0x10u, 0x10u, 0x10u,
    0x20u, 0x10u, 0x19u, 0x10u, 0x19u, 0x10u, 0x30u, 0x18u, 0x10u, 0x19u, 0x29u, 0x08u,
    0x19u, 0x10u, 0x31u, 0x18u, 0x19u, 0x11u, 0x11u, 0x11u, 0x19u, 0x19u, 0x08u, 0x20u,
    0x20u, 0x18u, 0x29u, 0x08u, 0x10u, 0x19u, 0x21u, 0x10u, 0x21u, 0x08u, 0x10u, 0x21u,
    0x08u, 0x18u, 0x10u, 0x21u, 0x18u, 0x49u, 0x08u, 0x10u, 0x29u, 0x10u, 0x21u, 0x08u,
    0x29u, 0x31u, 0x08u, 0x10u, 0x29u, 0x08u, 0x60u, 0x21u, 0x21u, 0x20u, 0x39u, 0x11u,
    0x11u, 0x19u, 0x20u, 0x10u, 0x10u
};
#define MOD_SQRT_BP384_ODDS 1u
#define MOD_SQRT_BP384_TAIL 0u
#else
/* Sliding-window w=3 chain for brainpoolP384r1 (p+1)/4: 382S + 93M, 192 B stack. */
static const uint8_t mod_sqrt_bp384_steps[91] uECC_COMB_PROGMEM = {
    0x00u, 0x29u, 0x2Au, 0x11u, 0x18u, 0x33u, 0x1Au, 0x42u, 0x10u, 0x29u, 0x2Bu, 0x31u,
    0x19u, 0x10u, 0x2Au, 0x53u, 0x1Au, 0x23u, 0x22u, 0x1Au, 0x1Bu, 0x23u, 0x1Bu, 0x2Au,
    0x3Bu, 0x21u, 0x18u, 0x43u, 0x23u, 0x11u, 0x32u, 0x10u, 0x2Au, 0x1Bu, 0x23u, 0x20u,
    0x28u, 0x2Bu, 0x1Au, 0x1Au, 0x22u, 0x10u, 0x32u, 0x19u, 0x22u, 0x1Au, 0x30u, 0x2Au,
    0x19u, 0x33u, 0x19u, 0x10u, 0x31u, 0x2Au, 0x1Bu, 0x1Bu, 0x1Au, 0x1Au, 0x11u, 0x20u,
    0x20u, 0x18u, 0x33u, 0x22u, 0x08u, 0x21u, 0x10u, 0x2Bu, 0x10u, 0x2Bu, 0x2Au, 0x21u,
    0x18u, 0x53u, 0x10u, 0x29u, 0x10u, 0x2Bu, 0x29u, 0x3Bu, 0x10u, 0x33u, 0x60u, 0x21u,
    0x21u, 0x20u, 0x43u, 0x1Bu, 0x19u, 0x32u, 0x10u
};
#define MOD_SQRT_BP384_ODDS 3u
#define MOD_SQRT_BP384_TAIL 0u
#endif
uECC_NOINLINE static void mod_sqrt_brainpoolP384r1(uECC_word_t *a, uECC_Curve curve) {
    uECC_word_t r[num_words_brainpoolP384r1];
    uECC_word_t odd[MOD_SQRT_BP384_ODDS * num_words_brainpoolP384r1];
    mod_sqrt_windowed_run(a, r, odd, MOD_SQRT_BP384_ODDS,
                          mod_sqrt_bp384_steps,
                          (unsigned)sizeof(mod_sqrt_bp384_steps),
                          MOD_SQRT_BP384_TAIL, curve);
}
#undef MOD_SQRT_BP384_ODDS
#undef MOD_SQRT_BP384_TAIL
#endif

static void mod_sqrt_default(uECC_word_t *a, uECC_Curve curve) {
#if uECC_SUPPORTS_secp160r1
    if (uECC_IS_SECP160R1(curve)) {
        mod_sqrt_secp160r1(a, curve);
        return;
    }
#endif
#if uECC_SUPPORTS_secp192r1
    if (uECC_IS_SECP192R1(curve)) {
        mod_sqrt_secp192r1(a, curve);
        return;
    }
#endif
#if uECC_SUPPORTS_secp256r1
    if (uECC_IS_SECP256R1(curve)) {
        mod_sqrt_secp256r1(a, curve);
        return;
    }
#endif
#if uECC_SUPPORTS_secp256k1
    if (uECC_IS_SECP256K1(curve)) {
        mod_sqrt_secp256k1(a, curve);
        return;
    }
#endif
#if uECC_SUPPORTS_secp384r1
    if (uECC_IS_SECP384R1(curve)) {
        mod_sqrt_secp384r1(a, curve);
        return;
    }
#endif
#if uECC_SUPPORTS_brainpoolP256r1
    if (uECC_IS_BRAINPOOL_P256R1(curve)) {
        mod_sqrt_brainpoolP256r1(a, curve);
        return;
    }
#endif
#if uECC_SUPPORTS_brainpoolP384r1
    if (uECC_IS_BRAINPOOL_P384R1(curve)) {
        mod_sqrt_brainpoolP384r1(a, curve);
        return;
    }
#endif
}

#else /* !uECC_MODSQRT_ADDCHAIN */
/* Compute a = sqrt(a) (mod curve->p). */
static void mod_sqrt_default(uECC_word_t *a, uECC_Curve curve) {
    bitcount_t i;
    uECC_word_t p1[uECC_MAX_WORDS];
    uECC_word_t l_result[uECC_MAX_WORDS];
    wordcount_t num_words = uECC_CURVE_NUM_WORDS(curve);

    /* When curve->p == 3 (mod 4), we can compute
       sqrt(a) = a^((curve->p + 1) / 4) (mod curve->p). */
    vli_field_to_mont(a, curve);
    vli_field_set_one(l_result, curve);
    uECC_vli_clear(p1, num_words);
    p1[0] = 1;
    uECC_vli_add(p1, curve->p, p1, num_words); /* p1 = curve->p + 1 */
    for (i = (bitcount_t)(uECC_vli_numBits(p1, num_words) - 1); i > 1; --i) {
        vli_field_square(l_result, l_result, curve);
        if (uECC_vli_testBit(p1, i)) {
            vli_field_mult(l_result, l_result, a, curve);
        }
    }
    vli_field_from_internal(a, l_result, curve);
}
#endif /* uECC_MODSQRT_ADDCHAIN */
#endif /* uECC_SUPPORTS_secp... || uECC_SUPPORTS_BRAINPOOL */
#endif /* uECC_NEED_MOD_SQRT */

#if (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT && ((uECC_WORD_SIZE == 4) || (uECC_WORD_SIZE == 8))
/* 32-bit constant-time fast reductions. Each vli_mmod_fast first folds the high
   half of the product into the low half with 64-bit column accumulators, giving
   r + c * 2^N (N = 32 * num_words). With d = 2^N - p (small and sparse),
   fold(r, c) computes r + c * d and returns the new carry. One more fold leaves
   r + c2 * 2^N with c2 in {-1, 0, 1} and a value in (-p, 2p).

   Since the result fits in N bits, folding -1 adds p and folding +1 subtracts p.
   MMOD_FINISH folds s = (c2 | 1) (c2, or 1 if c2 == 0); if c2 was 0 and that
   fold did not carry (that is, r < p), it undoes it by folding -1. */
#define MMOD_FINISH(fold, r, c) do { \
    int32_t c2_ = fold((r), (int64_t)(c)); \
    int32_t s_ = c2_ | 1; \
    int32_t k_, t_, u_; \
    uint32_t tu_, neg_; \
    uECC_BARRIER_G(s_); \
    k_ = fold((r), s_); \
    t_ = c2_ | k_; \
    tu_ = (uint32_t)t_; \
    neg_ = (uint32_t)0 - tu_; \
    uECC_BARRIER_R(neg_); \
    u_ = (int32_t)(((tu_ | neg_) >> 31) - 1u); \
    uECC_BARRIER_G(u_); \
    fold((r), u_); \
} while (0)
#endif /* (uECC_OPTIMIZATION_LEVEL > 0) && ((WORD_SIZE == 4) || (WORD_SIZE == 8)) */

#if (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT && (uECC_WORD_SIZE == 1) && \
    ((uECC_SUPPORTS_secp160r1 && !asm_mmod_fast_secp160r1) || \
     (uECC_SUPPORTS_secp192r1 && !asm_mmod_fast_secp192r1) || \
     (uECC_SUPPORTS_secp224r1 && !asm_mmod_fast_secp224r1) || \
     (uECC_SUPPORTS_secp256r1 && !asm_mmod_fast_secp256r1 && !uECC_USE_P256_MONT) || \
     (uECC_SUPPORTS_secp256k1 && !asm_mmod_fast_secp256k1) || \
     (uECC_SUPPORTS_secp384r1 && !asm_mmod_fast_secp384r1))
/* vli_mmod_columns8 and vli_mmod_fold_select8 are only used by the NIST
   (secp192r1 / secp224r1 / secp256r1 / secp384r1) C reductions. */
#define uECC_MMOD8_NIST_C ((uECC_SUPPORTS_secp192r1 && !asm_mmod_fast_secp192r1) || \
                           (uECC_SUPPORTS_secp224r1 && !asm_mmod_fast_secp224r1) || \
                           (uECC_SUPPORTS_secp256r1 && !asm_mmod_fast_secp256r1 && !uECC_USE_P256_MONT) || \
                           (uECC_SUPPORTS_secp384r1 && !asm_mmod_fast_secp384r1))
/* 8-bit constant-time fast reductions. All shifts in the NIST reductions are
   whole 32-bit words, so the reduction can be computed one byte column at a
   time with a 16-bit accumulator: byte b of the result receives byte (b & 3)
   of each 32-bit source word listed for its word column (b >> 2). */

/* Computes result = low half of product plus/minus the high-half words listed
   in terms, one 32-bit word column at a time (with a 16-bit accumulator per byte).
   terms: for each 32-bit result word, the list of source words to add
   (0..11) or subtract (0x80 | word), terminated by 0xFF; words with
   coefficient 2 or 3 are listed 2 or 3 times. Returns the (small, signed)
   carry out of the top byte. */
#if uECC_MMOD8_NIST_C
static int16_t vli_mmod_columns8(uint8_t *result,
                                 const uint8_t *product,
                                 const uint8_t *terms,
                                 wordcount_t num_bytes) {
    int16_t carry = 0;
    wordcount_t w;
    for (w = 0; w < num_bytes; w = (wordcount_t)(w + 4)) {
        int16_t a0 = product[w] + carry;
        int16_t a1 = product[w + 1];
        int16_t a2 = product[w + 2];
        int16_t a3 = product[w + 3];
        uint8_t e;
        while ((e = *terms++) != 0xFF) {
            const uint8_t *src = product + num_bytes + 4 * (e & 0x7F);
            if (e & 0x80) {
                a0 -= src[0]; a1 -= src[1]; a2 -= src[2]; a3 -= src[3];
            } else {
                a0 += src[0]; a1 += src[1]; a2 += src[2]; a3 += src[3];
            }
        }
        result[w] = (uint8_t)a0;
        a1 += a0 >> 8;
        result[w + 1] = (uint8_t)a1;
        a2 += a1 >> 8;
        result[w + 2] = (uint8_t)a2;
        a3 += a2 >> 8;
        result[w + 3] = (uint8_t)a3;
        carry = a3 >> 8;
    }
    return carry;
}
#endif /* uECC_MMOD8_NIST_C */

/* Adds p (c2 < 0), subtracts p (c2 > 0, or c2 == 0 and r >= p) or adds 0.
   r + c2 * 2^N is in (-p, 2p), c2 in {-1, 0, 1}; cmp is the borrow of r - p
   (0 or -1), computed by the caller during its last pass over r. */
static void vli_mmod_select8(uint8_t *r, int8_t c2, int8_t cmp, const uint8_t *p,
                             wordcount_t num_bytes) {
    uint16_t sum;
    uint8_t ge, neg, pos, m, s;
    wordcount_t b;
    uint8_t c2u = (uint8_t)c2;
    uECC_BARRIER_R(c2u);
    ge = (uint8_t)~(uint8_t)cmp;             /* 0xFF if r >= p */
    neg = (uint8_t)(0 - (c2u >> 7));         /* 0xFF if c2 < 0 */
    pos = (uint8_t)(0 - ((uint8_t)(0 - c2u) >> 7)); /* 0xFF if c2 > 0 */
    s = (uint8_t)(pos | ((uint8_t)~(neg | pos) & ge)); /* subtract p */
    m = (uint8_t)(neg | s);                  /* add or subtract p */
    uECC_BARRIER_G(s);
    uECC_BARRIER_G(m);
    sum = s & 1;                             /* r + ~p + 1 = r - p */
    for (b = 0; b < num_bytes; ++b) {
        sum = (uint16_t)(sum + r[b] + (uint8_t)((p[b] & m) ^ s));
        r[b] = (uint8_t)sum;
        sum >>= 8;
    }
}

/* r += c * d, where d = sum(digits[w] * 2^(32 w)) with digits in {-1, 0, 1},
   then the final reduction (see vli_mmod_select8). */
#if uECC_MMOD8_NIST_C
static void vli_mmod_fold_select8(uint8_t *r, int16_t c, const int8_t *digits,
                                  const uint8_t *p, wordcount_t num_bytes) {
    int16_t acc = 0;
    int16_t cmp = 0;
    wordcount_t b;
    for (b = 0; b < num_bytes; ++b) {
        acc += r[b];
        if ((b & 3) == 0) {
            int8_t d = digits[b >> 2];
            if (d > 0) {
                acc += c;
            } else if (d < 0) {
                acc -= c;
            }
        }
        r[b] = (uint8_t)acc;
        acc >>= 8;
        cmp = (int16_t)(cmp + (int16_t)r[b] - (int16_t)p[b]); /* Track the borrow of r - p. */
        cmp >>= 8;
    }
    vli_mmod_select8(r, (int8_t)acc, (int8_t)cmp, p, num_bytes);
}

/* Computes result = product % p, given the terms and digits tables (see above). */
#define MMOD_NIST(result, product, terms, digits, p, num_bytes) do { \
    int16_t c_ = vli_mmod_columns8((result), (product), (terms), (num_bytes)); \
    vli_mmod_fold_select8((result), c_, (digits), (p), (num_bytes)); \
} while (0)
#endif /* uECC_MMOD8_NIST_C */
#undef uECC_MMOD8_NIST_C
#endif /* (uECC_OPTIMIZATION_LEVEL > 0) && (uECC_WORD_SIZE == 1) && C reduction needed */

#if (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT && (uECC_WORD_SIZE == 2) && \
    ((uECC_SUPPORTS_secp160r1 && !asm_mmod_fast_secp160r1) || \
     (uECC_SUPPORTS_secp192r1 && !asm_mmod_fast_secp192r1) || \
     (uECC_SUPPORTS_secp224r1 && !asm_mmod_fast_secp224r1) || \
     (uECC_SUPPORTS_secp256r1 && !asm_mmod_fast_secp256r1 && !uECC_USE_P256_MONT) || \
     (uECC_SUPPORTS_secp256k1 && !asm_mmod_fast_secp256k1) || \
     (uECC_SUPPORTS_secp384r1 && !asm_mmod_fast_secp384r1))
/* vli_mmod_columns16 and vli_mmod_fold_select16 are only used by the NIST
   (secp192r1 / secp224r1 / secp256r1 / secp384r1) C reductions. */
#define uECC_MMOD16_NIST_C ((uECC_SUPPORTS_secp192r1 && !asm_mmod_fast_secp192r1) || \
                            (uECC_SUPPORTS_secp224r1 && !asm_mmod_fast_secp224r1) || \
                            (uECC_SUPPORTS_secp256r1 && !asm_mmod_fast_secp256r1 && !uECC_USE_P256_MONT) || \
                            (uECC_SUPPORTS_secp384r1 && !asm_mmod_fast_secp384r1))
/* 16-bit constant-time fast reductions. Same approach as the 8-bit versions above,
   with 16-bit columns and 32-bit accumulators (two columns per 32-bit word). */
#if uECC_MMOD16_NIST_C
/* See vli_mmod_columns8. */
static int32_t vli_mmod_columns16(uint16_t *result,
                                  const uint16_t *product,
                                  const uint8_t *terms,
                                  wordcount_t num_words) {
    int32_t carry = 0;
    wordcount_t w;
    for (w = 0; w < num_words; w = (wordcount_t)(w + 2)) {
        int32_t a0 = product[w] + carry;
        int32_t a1 = product[w + 1];
        uint8_t e;
        while ((e = *terms++) != 0xFF) {
            const uint16_t *src = product + num_words + 2 * (e & 0x7F);
            if (e & 0x80) {
                a0 -= src[0]; a1 -= src[1];
            } else {
                a0 += src[0]; a1 += src[1];
            }
        }
        result[w] = (uint16_t)a0;
        a1 += a0 >> 16;
        result[w + 1] = (uint16_t)a1;
        carry = a1 >> 16;
    }
    return carry;
}
#endif /* uECC_MMOD16_NIST_C */

/* See vli_mmod_select8. */
static void vli_mmod_select16(uint16_t *r, int16_t c2, int16_t cmp, const uint16_t *p,
                              wordcount_t num_words) {
    uint32_t sum;
    uint16_t ge, neg, pos, m, s;
    wordcount_t i;
    uint16_t c2u = (uint16_t)c2;
    uECC_BARRIER_R(c2u);
    ge = (uint16_t)~(uint16_t)cmp;             /* 0xFFFF if r >= p */
    neg = (uint16_t)(0 - (c2u >> 15));         /* 0xFFFF if c2 < 0 */
    pos = (uint16_t)(0 - ((uint16_t)(0 - c2u) >> 15)); /* 0xFFFF if c2 > 0 */
    s = (uint16_t)(pos | ((uint16_t)~(neg | pos) & ge)); /* subtract p */
    m = (uint16_t)(neg | s);                   /* add or subtract p */
    uECC_BARRIER_G(s);
    uECC_BARRIER_G(m);
    sum = s & 1;                               /* r + ~p + 1 = r - p */
    for (i = 0; i < num_words; ++i) {
        sum += (uint32_t)r[i] + (uint16_t)((p[i] & m) ^ s);
        r[i] = (uint16_t)sum;
        sum >>= 16;
    }
}

#if uECC_MMOD16_NIST_C
/* See vli_mmod_fold_select8. */
static void vli_mmod_fold_select16(uint16_t *r, int32_t c, const int8_t *digits,
                                   const uint16_t *p, wordcount_t num_words) {
    int32_t acc = 0;
    int32_t cmp = 0;
    wordcount_t i;
    for (i = 0; i < num_words; ++i) {
        acc += r[i];
        if ((i & 1) == 0) {
            int8_t d = digits[i >> 1];
            if (d > 0) {
                acc += c;
            } else if (d < 0) {
                acc -= c;
            }
        }
        r[i] = (uint16_t)acc;
        acc >>= 16;
        cmp += (int32_t)r[i] - p[i];           /* Track the borrow of r - p. */
        cmp >>= 16;
    }
    vli_mmod_select16(r, (int16_t)acc, (int16_t)cmp, p, num_words);
}

#define MMOD_NIST(result, product, terms, digits, p, num_words) do { \
    int32_t c_ = vli_mmod_columns16((result), (product), (terms), (num_words)); \
    vli_mmod_fold_select16((result), c_, (digits), (p), (num_words)); \
} while (0)
#endif /* uECC_MMOD16_NIST_C */
#undef uECC_MMOD16_NIST_C
#endif /* (uECC_OPTIMIZATION_LEVEL > 0) && (uECC_WORD_SIZE == 2) && C reduction needed */

#if uECC_SUPPORTS_secp160r1

#if (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
static void vli_mmod_fast_secp160r1(uECC_word_t *result, uECC_word_t *product);
MMOD_FAST_WRAPPER(vli_mmod_fast_secp160r1)
#endif

/* 1 / n mod 2^(uECC_WORD_BITS * num_n_words), for uECC_MODN_MULT == 2. */
#if uECC_MODN_MULT_TABLE
static const uECC_word_t modn_inv_secp160r1[] uECC_COMB_PROGMEM = {
    BYTES_TO_WORDS_8(67, E9, 92, CF, C5, 2D, 59, 36),
    BYTES_TO_WORDS_8(81, C0, 2C, B4, 96, 4E, D7, 6F),
#if (uECC_WORD_SIZE == 1)
    BYTES_TO_WORDS_4(A7, C1, 88, DF), 0x71
#else
    BYTES_TO_WORDS_8(A7, C1, 88, DF, 71, E0, 89, B0)
#endif
};
#endif

#if uECC_PACK_CURVE_PARAMS
static const uECC_word_t curve_blob_secp160r1[] = {
    /* p */
    BYTES_TO_WORDS_8(FF, FF, FF, 7F, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_4(FF, FF, FF, FF),
    /* n */
    BYTES_TO_WORDS_8(57, 22, 75, CA, D3, AE, 27, F9),
        BYTES_TO_WORDS_8(C8, F4, 01, 00, 00, 00, 00, 00),
#if (uECC_WORD_SIZE == 1)
        BYTES_TO_WORDS_4(00, 00, 00, 00), 0x01,
#elif (uECC_WORD_SIZE == 2)
        BYTES_TO_WORDS_4(00, 00, 00, 00), 0x0001u,
#else
        BYTES_TO_WORDS_8(00, 00, 00, 00, 01, 00, 00, 00),
#endif
    /* G */
    BYTES_TO_WORDS_8(82, FC, CB, 13, B9, 8B, C3, 68),
        BYTES_TO_WORDS_8(89, 69, 64, 46, 28, 73, F5, 8E),
        BYTES_TO_WORDS_4(68, B5, 96, 4A),

        BYTES_TO_WORDS_8(32, FB, C5, 7A, 37, 51, 23, 04),
        BYTES_TO_WORDS_8(12, C9, DC, 59, 7D, 94, 68, 31),
        BYTES_TO_WORDS_4(55, 28, A6, 23),
    /* b */
    BYTES_TO_WORDS_8(45, FA, 65, C5, AD, D4, D4, 81),
        BYTES_TO_WORDS_8(9F, F8, AC, 65, 8B, 7A, BD, 54),
        BYTES_TO_WORDS_4(FC, BE, 97, 1C)
};
#if (uECC_PLATFORM == uECC_pic18)
static const struct uECC_Curve_rom_t curve_secp160r1 = {
    num_words_secp160r1,
    num_bytes_secp160r1,
    161, /* num_n_bits */
#if uECC_FIXED_BASE_COMB
    uECC_COMB_D_secp160r1,
#endif
#if uECC_MULTI_CURVE
    uECC_CURVE_ID_SECP160R1
#endif
#if uECC_FIXED_BASE_COMB
    , comb_G_secp160r1
#endif
#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && !uECC_WEIER_VERIFY_COMB_REUSE
    , verify_G_secp160r1
#endif
#if uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
    , CURVE_FN(vli_mmod_fast_secp160r1)
#endif
#if uECC_MODN_MULT_TABLE
    , modn_inv_secp160r1
#endif
#if uECC_SUPPORTS_BRAINPOOL
    , 0
#endif
#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
    , 0, 0, 0, 0
#endif
#if uECC_USE_BRAINPOOL_TWIST
    , 0
#endif
    , curve_blob_secp160r1
};

uECC_Curve uECC_secp160r1(void) { return (uECC_Curve)(const void *)&curve_secp160r1; }
#else
static const struct uECC_Curve_t curve_secp160r1 = {
    num_words_secp160r1,
    num_bytes_secp160r1,
    161, /* num_n_bits */
#if uECC_FIXED_BASE_COMB
    uECC_COMB_D_secp160r1,
#endif
#if uECC_MULTI_CURVE
    uECC_CURVE_ID_SECP160R1,
#endif
    curve_blob_secp160r1,
    curve_blob_secp160r1 + num_words_secp160r1,
    curve_blob_secp160r1 + num_words_secp160r1 + BITS_TO_WORDS(161),
    curve_blob_secp160r1 + 3 * num_words_secp160r1 + BITS_TO_WORDS(161)
#if uECC_FIXED_BASE_COMB
    , comb_G_secp160r1
#endif
#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && !uECC_WEIER_VERIFY_COMB_REUSE
    , verify_G_secp160r1
#endif
#if uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
    , CURVE_FN(vli_mmod_fast_secp160r1)
#endif
#if uECC_MODN_MULT_TABLE
    , modn_inv_secp160r1
#endif
#if uECC_SUPPORTS_BRAINPOOL
    , 0
#endif
#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
    , 0, 0, 0, 0
#endif
#if uECC_USE_BRAINPOOL_TWIST
    , 0
#endif
};

uECC_Curve uECC_secp160r1(void) { return &curve_secp160r1; }
#endif
#else
static const struct uECC_Curve_t curve_secp160r1 = {
    num_words_secp160r1,
    num_bytes_secp160r1,
    161, /* num_n_bits */
#if uECC_FIXED_BASE_COMB
    uECC_COMB_D_secp160r1,
#endif
#if uECC_MULTI_CURVE
    uECC_CURVE_ID_SECP160R1,
#endif
    { BYTES_TO_WORDS_8(FF, FF, FF, 7F, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_4(FF, FF, FF, FF) },
    { BYTES_TO_WORDS_8(57, 22, 75, CA, D3, AE, 27, F9),
        BYTES_TO_WORDS_8(C8, F4, 01, 00, 00, 00, 00, 00),
#if (uECC_WORD_SIZE == 1)
        BYTES_TO_WORDS_4(00, 00, 00, 00), 0x01 },
#else
        BYTES_TO_WORDS_8(00, 00, 00, 00, 01, 00, 00, 00) },
#endif
    { BYTES_TO_WORDS_8(82, FC, CB, 13, B9, 8B, C3, 68),
        BYTES_TO_WORDS_8(89, 69, 64, 46, 28, 73, F5, 8E),
        BYTES_TO_WORDS_4(68, B5, 96, 4A),

        BYTES_TO_WORDS_8(32, FB, C5, 7A, 37, 51, 23, 04),
        BYTES_TO_WORDS_8(12, C9, DC, 59, 7D, 94, 68, 31),
        BYTES_TO_WORDS_4(55, 28, A6, 23) },
    { BYTES_TO_WORDS_8(45, FA, 65, C5, AD, D4, D4, 81),
        BYTES_TO_WORDS_8(9F, F8, AC, 65, 8B, 7A, BD, 54),
        BYTES_TO_WORDS_4(FC, BE, 97, 1C) }
#if uECC_FIXED_BASE_COMB
    , comb_G_secp160r1
#endif
#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && !uECC_WEIER_VERIFY_COMB_REUSE
    , verify_G_secp160r1
#endif
#if uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
    , CURVE_FN(vli_mmod_fast_secp160r1)
#endif
#if uECC_MODN_MULT_TABLE
    , modn_inv_secp160r1
#endif
#if uECC_SUPPORTS_BRAINPOOL
    , 0
#endif
#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
    , 0, 0, 0, 0
#endif
#if uECC_USE_BRAINPOOL_TWIST
    , 0
#endif
};

uECC_Curve uECC_secp160r1(void) { return &curve_secp160r1; }
#endif

#if uECC_MMOD_COMPACT && !uECC_ASM_MMOD && !uECC_USE_UNIFIED_MONT && (uECC_WORD_SIZE == 4)
/* Smaller, variable-time reduction (uECC_MMOD_COMPACT; level 1 on ARM). */
static void omega_mult_secp160r1(uECC_word_t *result, const uECC_word_t *right);
static void vli_mmod_fast_secp160r1(uECC_word_t *result, uECC_word_t *product) {
    uECC_word_t tmp[2 * num_words_secp160r1];
    uECC_word_t carry;

    uECC_vli_clear(tmp, num_words_secp160r1);
    uECC_vli_clear(tmp + num_words_secp160r1, num_words_secp160r1);

    omega_mult_secp160r1(tmp, product + num_words_secp160r1); /* (Rq, q) = q * c */

    carry = uECC_vli_add(result, product, tmp, num_words_secp160r1); /* (C, r) = r + q */
    uECC_vli_clear(product, num_words_secp160r1);
    omega_mult_secp160r1(product, tmp + num_words_secp160r1); /* Rq*c */
    carry += uECC_vli_add(result, result, product, num_words_secp160r1); /* (C1, r) = r + Rq*c */

    while (carry || uECC_vli_cmp_unsafe(CURVE_P(secp160r1), result, num_words_secp160r1) != 1) {
        carry -= uECC_vli_sub(result, result, CURVE_P(secp160r1), num_words_secp160r1);
    }
}
static void omega_mult_secp160r1(uint32_t *result, const uint32_t *right) {
    uint32_t carry;
    unsigned i;

    /* Multiply by (2^31 + 1). */
    uECC_vli_set(result + 1, right, num_words_secp160r1); /* 2^32 */
    uECC_vli_rshift1(result + 1, num_words_secp160r1); /* 2^31 */
    result[0] = right[0] << 31; /* get last bit from shift */

    carry = uECC_vli_add(result, result, right, num_words_secp160r1); /* 2^31 + 1 */
    for (i = num_words_secp160r1; carry; ++i) {
        uint64_t sum = (uint64_t)result[i] + carry;
        result[i] = (uint32_t)sum;
        carry = (uint32_t)(sum >> 32);
    }
}
#undef asm_mmod_fast_secp160r1
#define asm_mmod_fast_secp160r1 1 /* skip the constant-time C version below */
#endif

#if (uECC_OPTIMIZATION_LEVEL > 0 && !asm_mmod_fast_secp160r1 && !uECC_USE_UNIFIED_MONT)
/* Computes result = product % curve_p
    see http://www.isys.uni-klu.ac.at/PDF/2001-0126-MT.pdf page 354

    Note that this only works if log2(omega) < log2(p) / 2 */
#if (uECC_WORD_SIZE == 4) || (uECC_WORD_SIZE == 8)
/* r += c * (2^31 + 1), where 2^160 = 2^31 + 1 (mod p). Returns the carry. */
static int32_t mmod_fold_secp160r1(uint32_t *r, int64_t c) {
    /* Split c * 2^31 = (c & 1) * 2^31 + floor(c / 2) * 2^32 so compilers cannot fold
       c + (c << 31) into a 64-bit multiply (__aeabi_lmul) on ARM Thumb-1. */
    uint64_t cu = (uint64_t)c;
    int64_t c_lo = (int64_t)((cu & 1ull) << 31);
    int64_t c_hi = (int64_t)((cu >> 1) | (cu & ((uint64_t)1u << 63)));
    int64_t acc;
    acc = (int64_t)r[0] + c + c_lo;             r[0] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)r[1] + c_hi;                r[1] = (uint32_t)acc; acc >>= 32;
    acc += r[2];                                r[2] = (uint32_t)acc; acc >>= 32;
    acc += r[3];                                r[3] = (uint32_t)acc; acc >>= 32;
    acc += r[4];                                r[4] = (uint32_t)acc; acc >>= 32;
    return (int32_t)acc;
}

static void vli_mmod_fast_secp160r1_32(uint32_t *result, const uint32_t *product) {
    const uint32_t a0 = product[5], a1 = product[6], a2 = product[7],
                   a3 = product[8], a4 = product[9];
    uint64_t acc;
    uint32_t c;

    /* result = lo + hi + hi * 2^31; the part above 2^160 goes in c. */
    acc = (uint64_t)product[0] + a0 + (uint32_t)(a0 << 31);
    result[0] = (uint32_t)acc; acc >>= 32;
    acc += (uint64_t)product[1] + a1 + ((a1 << 31) | (a0 >> 1));
    result[1] = (uint32_t)acc; acc >>= 32;
    acc += (uint64_t)product[2] + a2 + ((a2 << 31) | (a1 >> 1));
    result[2] = (uint32_t)acc; acc >>= 32;
    acc += (uint64_t)product[3] + a3 + ((a3 << 31) | (a2 >> 1));
    result[3] = (uint32_t)acc; acc >>= 32;
    acc += (uint64_t)product[4] + a4 + ((a4 << 31) | (a3 >> 1));
    result[4] = (uint32_t)acc; acc >>= 32;
    c = (uint32_t)acc + (a4 >> 1);

    MMOD_FINISH(mmod_fold_secp160r1, result, c);
}

#if (uECC_WORD_SIZE == 4)
static void vli_mmod_fast_secp160r1(uint32_t *result, uint32_t *product) {
    vli_mmod_fast_secp160r1_32(result, product);
}
#else /* uECC_WORD_SIZE == 8 */
static void vli_mmod_fast_secp160r1(uint64_t *result, uint64_t *product) {
    uint32_t p32[10];
    uint32_t r32[5];
    unsigned i;
    for (i = 0; i < 5; ++i) {
        p32[2 * i] = (uint32_t)product[i];
        p32[2 * i + 1] = (uint32_t)(product[i] >> 32);
    }
    vli_mmod_fast_secp160r1_32(r32, p32);
    result[0] = (uint64_t)r32[0] | ((uint64_t)r32[1] << 32);
    result[1] = (uint64_t)r32[2] | ((uint64_t)r32[3] << 32);
    result[2] = (uint64_t)r32[4];
}
#endif /* uECC_WORD_SIZE == 4 / 8 */
#elif uECC_WORD_SIZE == 2
/* Word i of x * 2^15 (x has n words, i in [0, n]). */
#define SHL15_SECP160R1(x, i, n) \
    ((uint16_t)(((i) < (n) ? (uint32_t)(x)[i] << 15 : 0) | ((i) > 0 ? (x)[(i) - 1] >> 1 : 0)))

/* Same approach as the 32-bit version, one 16-bit column at a time: hi * 2^31 is
   hi * 2^15 shifted up 1 word. */
static void vli_mmod_fast_secp160r1(uint16_t *result, uint16_t *product) {
    const uint16_t *hi = product + 10;
    const uint16_t *p = CURVE_P(secp160r1);
    uint16_t c[2];
    uint32_t acc;
    int32_t cmp = 0;
    uint8_t i;

    /* result = lo + hi + hi * 2^31 (2^160 = 2^31 + 1 (mod p)); carry -> c. */
    acc = (uint32_t)product[0] + hi[0];
    result[0] = (uint16_t)acc;
    acc >>= 16;
    for (i = 1; i < 10; ++i) {
        acc += (uint32_t)product[i] + hi[i] + SHL15_SECP160R1(hi, i - 1, 10);
        result[i] = (uint16_t)acc;
        acc >>= 16;
    }
    for (i = 10; i < 12; ++i) {
        acc += SHL15_SECP160R1(hi, i - 1, 10);
        c[i - 10] = (uint16_t)acc;
        acc >>= 16;
    }

    /* Fold the carry the same way, tracking the borrow of r - p. */
    acc = 0;
    for (i = 0; i < 10; ++i) {
        acc += result[i];
        if (i < 2) {
            acc += c[i];
        }
        if (i >= 1 && i < 4) {
            acc += SHL15_SECP160R1(c, i - 1, 2);
        }
        result[i] = (uint16_t)acc;
        acc >>= 16;
        cmp += (int32_t)result[i] - p[i];
        cmp >>= 16;
    }
    vli_mmod_select16(result, (int16_t)acc, (int16_t)cmp, p, 10);
}
#else /* uECC_WORD_SIZE == 1 */
/* Same approach as the 32-bit version, one byte column at a time: hi * 2^31 is hi * 2^7
   shifted up 3 bytes, and byte j of x * 2^7 is (x[j] << 7) | (x[j - 1] >> 1), where 'prev'
   carries x[j - 1] from one column to the next. (The loop bodies avoid conditional
   expressions: XC8 v3.10 at -O2 placed a temporary for one on top of the live 'result'
   pointer.) */
static void vli_mmod_fast_secp160r1(uint8_t *result, uint8_t *product) {
    const uint8_t *hi = product + 20;
    const uint8_t *p = CURVE_P(secp160r1);
    uint8_t c[8];  /* carry word (bytes 0-3, rest zero) */
    uint8_t s[8];  /* c * 2^31 (bytes 3-7) */
    uint16_t acc = 0;
    int16_t cmp = 0;
    uint8_t prev = 0;
    uint8_t x;
    uint8_t b;

    /* result = lo + hi + hi * 2^31 (2^160 = 2^31 + 1 (mod p)); carry -> c. */
    for (b = 0; b < 3; ++b) {
        acc = (uint16_t)(acc + product[b] + hi[b]);
        result[b] = (uint8_t)acc;
        acc >>= 8;
    }
    for (b = 3; b < 20; ++b) {
        x = hi[b - 3];
        acc = (uint16_t)(acc + product[b] + hi[b] + (uint8_t)((x << 7) | (prev >> 1)));
        prev = x;
        result[b] = (uint8_t)acc;
        acc >>= 8;
    }
    for (b = 0; b < 3; ++b) {
        x = hi[b + 17];
        acc += (uint8_t)((x << 7) | (prev >> 1));
        prev = x;
        c[b] = (uint8_t)acc;
        acc >>= 8;
    }
    c[3] = (uint8_t)(acc + (prev >> 1));

    /* Fold the carry the same way, tracking the borrow of r - p. */
    prev = 0;
    for (b = 0; b < 3; ++b) {
        s[b] = 0;
        c[b + 4] = 0;
    }
    for (b = 0; b < 4; ++b) {
        s[b + 3] = (uint8_t)((c[b] << 7) | (prev >> 1));
        prev = c[b];
    }
    s[7] = (uint8_t)(prev >> 1);
    c[7] = 0;
    acc = 0;
    for (b = 0; b < 20; ++b) {
        acc += result[b];
        if (b < 8) {
            acc = (uint16_t)(acc + c[b] + s[b]);
        }
        result[b] = (uint8_t)acc;
        acc >>= 8;
        cmp = (int16_t)(cmp + (int16_t)result[b] - (int16_t)p[b]);
        cmp >>= 8;
    }
    vli_mmod_select8(result, (int8_t)acc, (int8_t)cmp, p, 20);
}
#endif

#endif /* (uECC_OPTIMIZATION_LEVEL > 0 && !asm_mmod_fast_secp160r1) */

#endif /* uECC_SUPPORTS_secp160r1 */

#if uECC_SUPPORTS_secp192r1

#if (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
static void vli_mmod_fast_secp192r1(uECC_word_t *result, uECC_word_t *product);
MMOD_FAST_WRAPPER(vli_mmod_fast_secp192r1)
#endif

/* 1 / n mod 2^(uECC_WORD_BITS * num_n_words), for uECC_MODN_MULT == 2. */
#if uECC_MODN_MULT_TABLE
static const uECC_word_t modn_inv_secp192r1[] uECC_COMB_PROGMEM = {
    BYTES_TO_WORDS_8(D1, 30, 24, F2, F8, 8D, D9, 77),
    BYTES_TO_WORDS_8(71, 6B, 62, 48, 63, E5, 61, 61),
    BYTES_TO_WORDS_8(08, 3C, B3, 33, BE, 37, 9C, 70)
};
#endif

#if uECC_PACK_CURVE_PARAMS
static const uECC_word_t curve_blob_secp192r1[] = {
    /* p */
    BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FE, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
    /* n */
    BYTES_TO_WORDS_8(31, 28, D2, B4, B1, C9, 6B, 14),
        BYTES_TO_WORDS_8(36, F8, DE, 99, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
    /* G */
    BYTES_TO_WORDS_8(12, 10, FF, 82, FD, 0A, FF, F4),
        BYTES_TO_WORDS_8(00, 88, A1, 43, EB, 20, BF, 7C),
        BYTES_TO_WORDS_8(F6, 90, 30, B0, 0E, A8, 8D, 18),

        BYTES_TO_WORDS_8(11, 48, 79, 1E, A1, 77, F9, 73),
        BYTES_TO_WORDS_8(D5, CD, 24, 6B, ED, 11, 10, 63),
        BYTES_TO_WORDS_8(78, DA, C8, FF, 95, 2B, 19, 07),
    /* b */
    BYTES_TO_WORDS_8(B1, B9, 46, C1, EC, DE, B8, FE),
        BYTES_TO_WORDS_8(49, 30, 24, 72, AB, E9, A7, 0F),
        BYTES_TO_WORDS_8(E7, 80, 9C, E5, 19, 05, 21, 64)
};
#if (uECC_PLATFORM == uECC_pic18)
static const struct uECC_Curve_rom_t curve_secp192r1 = {
    num_words_secp192r1,
    num_bytes_secp192r1,
    192, /* num_n_bits */
#if uECC_FIXED_BASE_COMB
    uECC_COMB_D_secp192r1,
#endif
#if uECC_MULTI_CURVE
    uECC_CURVE_ID_SECP192R1
#endif
#if uECC_FIXED_BASE_COMB
    , comb_G_secp192r1
#endif
#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && !uECC_WEIER_VERIFY_COMB_REUSE
    , verify_G_secp192r1
#endif
#if uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
    , CURVE_FN(vli_mmod_fast_secp192r1)
#endif
#if uECC_MODN_MULT_TABLE
    , modn_inv_secp192r1
#endif
#if uECC_SUPPORTS_BRAINPOOL
    , 0
#endif
#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
    , 0, 0, 0, 0
#endif
#if uECC_USE_BRAINPOOL_TWIST
    , 0
#endif
    , curve_blob_secp192r1
};

uECC_Curve uECC_secp192r1(void) { return (uECC_Curve)(const void *)&curve_secp192r1; }
#else
static const struct uECC_Curve_t curve_secp192r1 = {
    num_words_secp192r1,
    num_bytes_secp192r1,
    192, /* num_n_bits */
#if uECC_FIXED_BASE_COMB
    uECC_COMB_D_secp192r1,
#endif
#if uECC_MULTI_CURVE
    uECC_CURVE_ID_SECP192R1,
#endif
    curve_blob_secp192r1,
    curve_blob_secp192r1 + num_words_secp192r1,
    curve_blob_secp192r1 + num_words_secp192r1 + num_words_secp192r1,
    curve_blob_secp192r1 + 3 * num_words_secp192r1 + num_words_secp192r1
#if uECC_FIXED_BASE_COMB
    , comb_G_secp192r1
#endif
#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && !uECC_WEIER_VERIFY_COMB_REUSE
    , verify_G_secp192r1
#endif
#if uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
    , CURVE_FN(vli_mmod_fast_secp192r1)
#endif
#if uECC_MODN_MULT_TABLE
    , modn_inv_secp192r1
#endif
#if uECC_SUPPORTS_BRAINPOOL
    , 0
#endif
#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
    , 0, 0, 0, 0
#endif
#if uECC_USE_BRAINPOOL_TWIST
    , 0
#endif
};

uECC_Curve uECC_secp192r1(void) { return &curve_secp192r1; }
#endif
#else
static const struct uECC_Curve_t curve_secp192r1 = {
    num_words_secp192r1,
    num_bytes_secp192r1,
    192, /* num_n_bits */
#if uECC_FIXED_BASE_COMB
    uECC_COMB_D_secp192r1,
#endif
#if uECC_MULTI_CURVE
    uECC_CURVE_ID_SECP192R1,
#endif
    { BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FE, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF) },
    { BYTES_TO_WORDS_8(31, 28, D2, B4, B1, C9, 6B, 14),
        BYTES_TO_WORDS_8(36, F8, DE, 99, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF) },
    { BYTES_TO_WORDS_8(12, 10, FF, 82, FD, 0A, FF, F4),
        BYTES_TO_WORDS_8(00, 88, A1, 43, EB, 20, BF, 7C),
        BYTES_TO_WORDS_8(F6, 90, 30, B0, 0E, A8, 8D, 18),

        BYTES_TO_WORDS_8(11, 48, 79, 1E, A1, 77, F9, 73),
        BYTES_TO_WORDS_8(D5, CD, 24, 6B, ED, 11, 10, 63),
        BYTES_TO_WORDS_8(78, DA, C8, FF, 95, 2B, 19, 07) },
    { BYTES_TO_WORDS_8(B1, B9, 46, C1, EC, DE, B8, FE),
        BYTES_TO_WORDS_8(49, 30, 24, 72, AB, E9, A7, 0F),
        BYTES_TO_WORDS_8(E7, 80, 9C, E5, 19, 05, 21, 64) }
#if uECC_FIXED_BASE_COMB
    , comb_G_secp192r1
#endif
#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && !uECC_WEIER_VERIFY_COMB_REUSE
    , verify_G_secp192r1
#endif
#if uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
    , CURVE_FN(vli_mmod_fast_secp192r1)
#endif
#if uECC_MODN_MULT_TABLE
    , modn_inv_secp192r1
#endif
#if uECC_SUPPORTS_BRAINPOOL
    , 0
#endif
#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
    , 0, 0, 0, 0
#endif
#if uECC_USE_BRAINPOOL_TWIST
    , 0
#endif
};

uECC_Curve uECC_secp192r1(void) { return &curve_secp192r1; }
#endif

#if uECC_MMOD_COMPACT && !uECC_ASM_MMOD && !uECC_USE_UNIFIED_MONT && (uECC_WORD_SIZE == 4)
/* Smaller, variable-time reduction (uECC_MMOD_COMPACT; level 1 on ARM). */
static void vli_mmod_fast_secp192r1(uint32_t *result, uint32_t *product) {
    uint32_t tmp[num_words_secp192r1];
    int carry;

    uECC_vli_set(result, product, num_words_secp192r1);

    uECC_vli_set(tmp, &product[6], num_words_secp192r1);
    carry = (int)uECC_vli_add(result, result, tmp, num_words_secp192r1);

    tmp[0] = tmp[1] = 0;
    tmp[2] = product[6];
    tmp[3] = product[7];
    tmp[4] = product[8];
    tmp[5] = product[9];
    carry += (int)uECC_vli_add(result, result, tmp, num_words_secp192r1);

    tmp[0] = tmp[2] = product[10];
    tmp[1] = tmp[3] = product[11];
    tmp[4] = tmp[5] = 0;
    carry += (int)uECC_vli_add(result, result, tmp, num_words_secp192r1);

    while (carry || uECC_vli_cmp_unsafe(CURVE_P(secp192r1), result, num_words_secp192r1) != 1) {
        carry -= (int)uECC_vli_sub(result, result, CURVE_P(secp192r1), num_words_secp192r1);
    }
}
#undef asm_mmod_fast_secp192r1
#define asm_mmod_fast_secp192r1 1 /* skip the constant-time C version below */
#endif

#if (uECC_OPTIMIZATION_LEVEL > 0 && !asm_mmod_fast_secp192r1 && !uECC_USE_UNIFIED_MONT)
/* Computes result = product % curve_p.
   See algorithm 5 and 6 from http://www.isys.uni-klu.ac.at/PDF/2001-0126-MT.pdf */
#if (uECC_WORD_SIZE == 1) || (uECC_WORD_SIZE == 2)
/* Sums the terms column by column, then folds the carry using digits
   (see vli_mmod_columns8 and vli_mmod_fold_select8). */
static void vli_mmod_fast_secp192r1(uECC_word_t *result, uECC_word_t *product) {
    static const uint8_t terms[] = {
        0, 4, 0xFF,
        1, 5, 0xFF,
        2, 0, 4, 0xFF,
        3, 1, 5, 0xFF,
        4, 2, 0xFF,
        5, 3, 0xFF };
    static const int8_t digits[] = { 1, 0, 1, 0, 0, 0 }; /* 2^192 = 2^64 + 1 */
    MMOD_NIST(result, product, terms, digits, CURVE_P(secp192r1), num_words_secp192r1);
}
#else /* (uECC_WORD_SIZE == 4) || (uECC_WORD_SIZE == 8) */
/* r += c * (2^64 + 1), where 2^192 = 2^64 + 1 (mod p). Returns the carry. */
static int32_t mmod_fold_secp192r1(uint32_t *r, int64_t c) {
    int64_t acc;
    acc = (int64_t)r[0] + c; r[0] = (uint32_t)acc; acc >>= 32;
    acc += r[1];             r[1] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)r[2] + c; r[2] = (uint32_t)acc; acc >>= 32;
    acc += r[3];              r[3] = (uint32_t)acc; acc >>= 32;
    acc += r[4];              r[4] = (uint32_t)acc; acc >>= 32;
    acc += r[5];             r[5] = (uint32_t)acc; acc >>= 32;
    return (int32_t)acc;
}

/* result = lo + hi * (2^64 + 1), computed column by column, then MMOD_FINISH. */
static void vli_mmod_fast_secp192r1_32(uint32_t *result, const uint32_t *product) {
    const uint32_t a0 = product[6], a1 = product[7], a2 = product[8],
                   a3 = product[9], a4 = product[10], a5 = product[11];
    uint64_t acc;
    uint32_t c;

    acc = (uint64_t)product[0] + a0 + a4;
    result[0] = (uint32_t)acc; acc >>= 32;
    acc += (uint64_t)product[1] + a1 + a5;
    result[1] = (uint32_t)acc; acc >>= 32;
    acc += (uint64_t)product[2] + a2 + a0 + a4;
    result[2] = (uint32_t)acc; acc >>= 32;
    acc += (uint64_t)product[3] + a3 + a1 + a5;
    result[3] = (uint32_t)acc; acc >>= 32;
    acc += (uint64_t)product[4] + a4 + a2;
    result[4] = (uint32_t)acc; acc >>= 32;
    acc += (uint64_t)product[5] + a5 + a3;
    result[5] = (uint32_t)acc; acc >>= 32;
    c = (uint32_t)acc;

    MMOD_FINISH(mmod_fold_secp192r1, result, c);
}

#if (uECC_WORD_SIZE == 4)
static void vli_mmod_fast_secp192r1(uint32_t *result, uint32_t *product) {
    vli_mmod_fast_secp192r1_32(result, product);
}
#else /* uECC_WORD_SIZE == 8 */
static void vli_mmod_fast_secp192r1(uint64_t *result, uint64_t *product) {
    uint32_t p32[12];
    uint32_t r32[6];
    unsigned i;
    for (i = 0; i < 6; ++i) {
        p32[2 * i] = (uint32_t)product[i];
        p32[2 * i + 1] = (uint32_t)(product[i] >> 32);
    }
    vli_mmod_fast_secp192r1_32(r32, p32);
    for (i = 0; i < 3; ++i) {
        result[i] = (uint64_t)r32[2 * i] | ((uint64_t)r32[2 * i + 1] << 32);
    }
}
#endif /* uECC_WORD_SIZE == 4 / 8 */
#endif /* uECC_WORD_SIZE */
#endif /* (uECC_OPTIMIZATION_LEVEL > 0 && !asm_mmod_fast_secp192r1) */

#endif /* uECC_SUPPORTS_secp192r1 */

#if uECC_SUPPORTS_secp224r1

#if (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
static void vli_mmod_fast_secp224r1(uECC_word_t *result, uECC_word_t *product);
MMOD_FAST_WRAPPER(vli_mmod_fast_secp224r1)
#endif

/* 1 / n mod 2^(uECC_WORD_BITS * num_n_words), for uECC_MODN_MULT == 2. */
#if uECC_MODN_MULT_TABLE
static const uECC_word_t modn_inv_secp224r1[] uECC_COMB_PROGMEM = {
    BYTES_TO_WORDS_8(15, 3D, E0, 95, 8F, BD, 1D, 29),
    BYTES_TO_WORDS_8(80, A7, 9D, 92, C9, 4C, 21, D6),
    BYTES_TO_WORDS_8(7A, BB, DA, C7, 13, 93, 15, 27),
#if (uECC_WORD_SIZE == 8)
    BYTES_TO_WORDS_8(AF, 53, 9E, 07, 7F, C8, AD, DF)
#else
    BYTES_TO_WORDS_4(AF, 53, 9E, 07)
#endif
};
#endif

#if uECC_PACK_CURVE_PARAMS
static const uECC_word_t curve_blob_secp224r1[] = {
    /* p */
    BYTES_TO_WORDS_8(01, 00, 00, 00, 00, 00, 00, 00),
        BYTES_TO_WORDS_8(00, 00, 00, 00, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_4(FF, FF, FF, FF),
    /* n */
    BYTES_TO_WORDS_8(3D, 2A, 5C, 5C, 45, 29, DD, 13),
        BYTES_TO_WORDS_8(3E, F0, B8, E0, A2, 16, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_4(FF, FF, FF, FF),
    /* G */
    BYTES_TO_WORDS_8(21, 1D, 5C, 11, D6, 80, 32, 34),
        BYTES_TO_WORDS_8(22, 11, C2, 56, D3, C1, 03, 4A),
        BYTES_TO_WORDS_8(B9, 90, 13, 32, 7F, BF, B4, 6B),
        BYTES_TO_WORDS_4(BD, 0C, 0E, B7),

        BYTES_TO_WORDS_8(34, 7E, 00, 85, 99, 81, D5, 44),
        BYTES_TO_WORDS_8(64, 47, 07, 5A, A0, 75, 43, CD),
        BYTES_TO_WORDS_8(E6, DF, 22, 4C, FB, 23, F7, B5),
        BYTES_TO_WORDS_4(88, 63, 37, BD),
    /* b */
    BYTES_TO_WORDS_8(B4, FF, 55, 23, 43, 39, 0B, 27),
        BYTES_TO_WORDS_8(BA, D8, BF, D7, B7, B0, 44, 50),
        BYTES_TO_WORDS_8(56, 32, 41, F5, AB, B3, 04, 0C),
        BYTES_TO_WORDS_4(85, 0A, 05, B4)
};
#if (uECC_PLATFORM == uECC_pic18)
static const struct uECC_Curve_rom_t curve_secp224r1 = {
    num_words_secp224r1,
    num_bytes_secp224r1,
    224, /* num_n_bits */
#if uECC_FIXED_BASE_COMB
    uECC_COMB_D_secp224r1,
#endif
#if uECC_MULTI_CURVE
    uECC_CURVE_ID_SECP224R1
#endif
#if uECC_FIXED_BASE_COMB
    , comb_G_secp224r1
#endif
#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && !uECC_WEIER_VERIFY_COMB_REUSE
    , verify_G_secp224r1
#endif
#if uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
    , CURVE_FN(vli_mmod_fast_secp224r1)
#endif
#if uECC_MODN_MULT_TABLE
    , modn_inv_secp224r1
#endif
#if uECC_SUPPORTS_BRAINPOOL
    , 0
#endif
#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
    , 0, 0, 0, 0
#endif
#if uECC_USE_BRAINPOOL_TWIST
    , 0
#endif
    , curve_blob_secp224r1
};

uECC_Curve uECC_secp224r1(void) { return (uECC_Curve)(const void *)&curve_secp224r1; }
#else
static const struct uECC_Curve_t curve_secp224r1 = {
    num_words_secp224r1,
    num_bytes_secp224r1,
    224, /* num_n_bits */
#if uECC_FIXED_BASE_COMB
    uECC_COMB_D_secp224r1,
#endif
#if uECC_MULTI_CURVE
    uECC_CURVE_ID_SECP224R1,
#endif
    curve_blob_secp224r1,
    curve_blob_secp224r1 + num_words_secp224r1,
    curve_blob_secp224r1 + num_words_secp224r1 + num_words_secp224r1,
    curve_blob_secp224r1 + 3 * num_words_secp224r1 + num_words_secp224r1
#if uECC_FIXED_BASE_COMB
    , comb_G_secp224r1
#endif
#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && !uECC_WEIER_VERIFY_COMB_REUSE
    , verify_G_secp224r1
#endif
#if uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
    , CURVE_FN(vli_mmod_fast_secp224r1)
#endif
#if uECC_MODN_MULT_TABLE
    , modn_inv_secp224r1
#endif
#if uECC_SUPPORTS_BRAINPOOL
    , 0
#endif
#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
    , 0, 0, 0, 0
#endif
#if uECC_USE_BRAINPOOL_TWIST
    , 0
#endif
};

uECC_Curve uECC_secp224r1(void) { return &curve_secp224r1; }
#endif
#else
static const struct uECC_Curve_t curve_secp224r1 = {
    num_words_secp224r1,
    num_bytes_secp224r1,
    224, /* num_n_bits */
#if uECC_FIXED_BASE_COMB
    uECC_COMB_D_secp224r1,
#endif
#if uECC_MULTI_CURVE
    uECC_CURVE_ID_SECP224R1,
#endif
    { BYTES_TO_WORDS_8(01, 00, 00, 00, 00, 00, 00, 00),
        BYTES_TO_WORDS_8(00, 00, 00, 00, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_4(FF, FF, FF, FF) },
    { BYTES_TO_WORDS_8(3D, 2A, 5C, 5C, 45, 29, DD, 13),
        BYTES_TO_WORDS_8(3E, F0, B8, E0, A2, 16, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_4(FF, FF, FF, FF) },
    { BYTES_TO_WORDS_8(21, 1D, 5C, 11, D6, 80, 32, 34),
        BYTES_TO_WORDS_8(22, 11, C2, 56, D3, C1, 03, 4A),
        BYTES_TO_WORDS_8(B9, 90, 13, 32, 7F, BF, B4, 6B),
        BYTES_TO_WORDS_4(BD, 0C, 0E, B7),

        BYTES_TO_WORDS_8(34, 7E, 00, 85, 99, 81, D5, 44),
        BYTES_TO_WORDS_8(64, 47, 07, 5A, A0, 75, 43, CD),
        BYTES_TO_WORDS_8(E6, DF, 22, 4C, FB, 23, F7, B5),
        BYTES_TO_WORDS_4(88, 63, 37, BD) },
    { BYTES_TO_WORDS_8(B4, FF, 55, 23, 43, 39, 0B, 27),
        BYTES_TO_WORDS_8(BA, D8, BF, D7, B7, B0, 44, 50),
        BYTES_TO_WORDS_8(56, 32, 41, F5, AB, B3, 04, 0C),
        BYTES_TO_WORDS_4(85, 0A, 05, B4) }
#if uECC_FIXED_BASE_COMB
    , comb_G_secp224r1
#endif
#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && !uECC_WEIER_VERIFY_COMB_REUSE
    , verify_G_secp224r1
#endif
#if uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
    , CURVE_FN(vli_mmod_fast_secp224r1)
#endif
#if uECC_MODN_MULT_TABLE
    , modn_inv_secp224r1
#endif
#if uECC_SUPPORTS_BRAINPOOL
    , 0
#endif
#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
    , 0, 0, 0, 0
#endif
#if uECC_USE_BRAINPOOL_TWIST
    , 0
#endif
};

uECC_Curve uECC_secp224r1(void) { return &curve_secp224r1; }
#endif


#if uECC_NEED_MOD_SQRT
/* Constant-time conditional field multiply mod p224: if (mask == ~0), dst = dst * factor.
   scratch must not alias dst or factor. */
uECC_NOINLINE
static void mod_sqrt_secp224r1_cmul(uECC_word_t *dst,
                                    const uECC_word_t *factor,
                                    uECC_word_t *scratch,
                                    uECC_word_t mask) {
    wordcount_t i;
    vli_field_mult(scratch, dst, factor, CURVE_PTR(secp224r1));
    for (i = 0; i < num_words_secp224r1; ++i) {
        dst[i] ^= (dst[i] ^ scratch[i]) & mask;
    }
}

/* Computes result = base^(2^127 - 1) mod p224 (126 squarings, 12 multiplies).
   result and scratch must not alias base or each other. */
static void mod_sqrt_secp224r1_pow_2_127_m1(uECC_word_t *result,
                                            const uECC_word_t *base,
                                            uECC_word_t *scratch) {
    bitcount_t step, k, n = 1;
    uECC_vli_set(result, base, num_words_secp224r1);
    for (step = 0; step < 6; ++step) {
        uECC_vli_set(scratch, result, num_words_secp224r1);
        for (k = 0; k < n; ++k) {
            vli_field_square(scratch, scratch, CURVE_PTR(secp224r1));
        }
        vli_field_mult(result, scratch, result, CURVE_PTR(secp224r1)); /* 2^(2n) - 1 */
        vli_field_square(result, result, CURVE_PTR(secp224r1));
        vli_field_mult(result, result, base, CURVE_PTR(secp224r1));    /* 2^(2n+1) - 1 */
        n = (bitcount_t)(2 * n + 1);
    }
}

/* Compute a = sqrt(a) (mod p224) via deterministic, constant-time 2-level Tonelli-Shanks.
   p224 - 1 = 2^96 * (2^128 - 1), and z = 11 is the smallest quadratic non-residue mod p224.
   Succeeds for every quadratic residue a in [0, p224 - 1] (including 0, 1, and p224 - 1)
   with zero input-dependent branches and no modular inversion. */
uECC_NOINLINE static void mod_sqrt_secp224r1(uECC_word_t *a, uECC_Curve curve) {
    uECC_word_t t[num_words_secp224r1];
    uECC_word_t c_cur[num_words_secp224r1];
    uECC_word_t g_blk12[num_words_secp224r1];
    uECC_word_t t_blk[num_words_secp224r1];
    uECC_word_t g_blk[num_words_secp224r1];
    uECC_word_t tmp[num_words_secp224r1];
#if uECC_USE_UNIFIED_MONT
    uECC_word_t one_mont[num_words_secp224r1];
#endif
    bitcount_t pos, k, j;
    (void)curve; /* Required by the curve_mod_sqrt signature. */

#if uECC_USE_UNIFIED_MONT
    vli_field_set_one(one_mont, CURVE_PTR(secp224r1));
    vli_field_to_mont(a, CURVE_PTR(secp224r1));
#endif
    /* u = a^(2^127 - 1) in t_blk, r = u * a = a^(2^127) in a, t = r * u = a^(2^128 - 1). */
    mod_sqrt_secp224r1_pow_2_127_m1(t_blk, a, tmp);
    vli_field_mult(a, a, t_blk, CURVE_PTR(secp224r1));
    vli_field_mult(t, a, t_blk, CURVE_PTR(secp224r1));

    /* c_cur = 11^(2^128 - 1) mod p224 (primitive 2^96-th root of unity). */
    uECC_vli_clear(t_blk, num_words_secp224r1);
    t_blk[0] = 11;
#if uECC_USE_UNIFIED_MONT
    vli_field_to_mont(t_blk, CURVE_PTR(secp224r1));
#endif
    mod_sqrt_secp224r1_pow_2_127_m1(c_cur, t_blk, tmp);
    vli_field_square(c_cur, c_cur, CURVE_PTR(secp224r1));
    vli_field_mult(c_cur, c_cur, t_blk, CURVE_PTR(secp224r1));

    /* g_blk12 = c_cur^(2^84) (primitive 2^12-th root of unity). */
    uECC_vli_set(g_blk12, c_cur, num_words_secp224r1);
    for (k = 0; k < 84; ++k) {
        vli_field_square(g_blk12, g_blk12, CURVE_PTR(secp224r1));
    }

    /* Solve t * (c_cur^2)^e == 1 in 8 blocks (7 x 12 bits + 1 x 11 bits = 95 bits). */
    for (pos = 0; pos < 95; pos = (bitcount_t)(pos + 12)) {
        bitcount_t w = (95 - pos >= 12) ? 12 : (bitcount_t)(95 - pos);
        bitcount_t shift = (bitcount_t)((95 - pos) - w);

        uECC_vli_set(t_blk, t, num_words_secp224r1);
        for (k = 0; k < shift; ++k) {
            vli_field_square(t_blk, t_blk, CURVE_PTR(secp224r1));
        }
        uECC_vli_set(g_blk, g_blk12, num_words_secp224r1);
        if (w < 12) {
            vli_field_square(g_blk, g_blk, CURVE_PTR(secp224r1));
        }

        for (j = 0; j < w; ++j) {
            uECC_word_t diff, nonzero, mask;
            wordcount_t wi;

            uECC_vli_set(tmp, t_blk, num_words_secp224r1);
            for (k = 0; k < w - 1 - j; ++k) {
                vli_field_square(tmp, tmp, CURVE_PTR(secp224r1));
            }

            /* Constant-time mask = ~0 iff tmp != 1 (in internal domain). */
#if uECC_USE_UNIFIED_MONT
            diff = 0;
            for (wi = 0; wi < num_words_secp224r1; ++wi) {
                diff |= tmp[wi] ^ one_mont[wi];
            }
#else
            diff = tmp[0] ^ (uECC_word_t)1;
            for (wi = 1; wi < num_words_secp224r1; ++wi) {
                diff |= tmp[wi];
            }
#endif
            nonzero = ct_is_nonzero_bit(diff);
            mask = ct_bit_mask(nonzero);

            mod_sqrt_secp224r1_cmul(t_blk, g_blk, tmp, mask);
            mod_sqrt_secp224r1_cmul(a, c_cur, tmp, mask);
            vli_field_square(c_cur, c_cur, CURVE_PTR(secp224r1));
            mod_sqrt_secp224r1_cmul(t, c_cur, tmp, mask);
            vli_field_square(g_blk, g_blk, CURVE_PTR(secp224r1));
        }
    }
#if uECC_USE_UNIFIED_MONT
    vli_field_from_mont(a, CURVE_PTR(secp224r1));
#endif
}
#endif /* uECC_NEED_MOD_SQRT */

#if uECC_MMOD_COMPACT && !uECC_ASM_MMOD && !uECC_USE_UNIFIED_MONT && (uECC_WORD_SIZE == 4)
/* Smaller, variable-time reduction (uECC_MMOD_COMPACT; level 1 on ARM). */
static void vli_mmod_fast_secp224r1(uint32_t *result, uint32_t *product)
{
    uint32_t tmp[num_words_secp224r1];
    int carry;

    /* t */
    uECC_vli_set(result, product, num_words_secp224r1);

    /* s1 */
    tmp[0] = tmp[1] = tmp[2] = 0;
    tmp[3] = product[7];
    tmp[4] = product[8];
    tmp[5] = product[9];
    tmp[6] = product[10];
    carry = (int)uECC_vli_add(result, result, tmp, num_words_secp224r1);

    /* s2 */
    tmp[3] = product[11];
    tmp[4] = product[12];
    tmp[5] = product[13];
    tmp[6] = 0;
    carry += (int)uECC_vli_add(result, result, tmp, num_words_secp224r1);

    /* d1 */
    tmp[0] = product[7];
    tmp[1] = product[8];
    tmp[2] = product[9];
    tmp[3] = product[10];
    tmp[4] = product[11];
    tmp[5] = product[12];
    tmp[6] = product[13];
    carry -= (int)uECC_vli_sub(result, result, tmp, num_words_secp224r1);

    /* d2 */
    tmp[0] = product[11];
    tmp[1] = product[12];
    tmp[2] = product[13];
    tmp[3] = tmp[4] = tmp[5] = tmp[6] = 0;
    carry -= (int)uECC_vli_sub(result, result, tmp, num_words_secp224r1);

    if (carry < 0) {
        do {
            carry += (int)uECC_vli_add(result, result, CURVE_P(secp224r1), num_words_secp224r1);
        } while (carry < 0);
    } else {
        while (carry || uECC_vli_cmp_unsafe(CURVE_P(secp224r1), result, num_words_secp224r1) != 1) {
            carry -= (int)uECC_vli_sub(result, result, CURVE_P(secp224r1), num_words_secp224r1);
        }
    }
}
#undef asm_mmod_fast_secp224r1
#define asm_mmod_fast_secp224r1 1 /* skip the constant-time C version below */
#endif

#if (uECC_OPTIMIZATION_LEVEL > 0 && !asm_mmod_fast_secp224r1 && !uECC_USE_UNIFIED_MONT)
/* Computes result = product % curve_p
   from http://www.nsa.gov/ia/_files/nist-routines.pdf */
#if (uECC_WORD_SIZE == 1) || (uECC_WORD_SIZE == 2)
/* Sums the terms column by column, then folds the carry using digits
   (see vli_mmod_columns8 and vli_mmod_fold_select8). */
static void vli_mmod_fast_secp224r1(uECC_word_t *result, uECC_word_t *product) {
    static const uint8_t terms[] = {
        0x80 | 0, 0x80 | 4, 0xFF,
        0x80 | 1, 0x80 | 5, 0xFF,
        0x80 | 2, 0x80 | 6, 0xFF,
        0, 4, 0x80 | 3, 0xFF,
        1, 5, 0x80 | 4, 0xFF,
        2, 6, 0x80 | 5, 0xFF,
        3, 0x80 | 6, 0xFF };
    static const int8_t digits[] = { -1, 0, 0, 1, 0, 0, 0 }; /* 2^224 = 2^96 - 1 */
    MMOD_NIST(result, product, terms, digits, CURVE_P(secp224r1), num_words_secp224r1);
}
#else /* (uECC_WORD_SIZE == 4) || (uECC_WORD_SIZE == 8) */
/* r += c * (2^96 - 1), where 2^224 = 2^96 - 1 (mod p). Returns the carry. */
static int32_t mmod_fold_secp224r1(uint32_t *r, int64_t c) {
    int64_t acc;
    acc = (int64_t)r[0] - c; r[0] = (uint32_t)acc; acc >>= 32;
    acc += r[1];             r[1] = (uint32_t)acc; acc >>= 32;
    acc += r[2];             r[2] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)r[3] + c; r[3] = (uint32_t)acc; acc >>= 32;
    acc += r[4];             r[4] = (uint32_t)acc; acc >>= 32;
    acc += r[5];             r[5] = (uint32_t)acc; acc >>= 32;
    acc += r[6];             r[6] = (uint32_t)acc; acc >>= 32;
    return (int32_t)acc;
}

/* t + s1 + s2 - d1 - d2, from http://www.nsa.gov/ia/_files/nist-routines.pdf */
static void vli_mmod_fast_secp224r1_32(uint32_t *result, const uint32_t *product) {
    const uint32_t a0 = product[7], a1 = product[8], a2 = product[9],
                   a3 = product[10], a4 = product[11], a5 = product[12],
                   a6 = product[13];
    int64_t acc;
    int32_t c;

    acc = (int64_t)product[0] - a0 - a4;
    result[0] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)product[1] - a1 - a5;
    result[1] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)product[2] - a2 - a6;
    result[2] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)product[3] + a0 + a4 - a3;
    result[3] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)product[4] + a1 + a5 - a4;
    result[4] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)product[5] + a2 + a6 - a5;
    result[5] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)product[6] + a3 - a6;
    result[6] = (uint32_t)acc; acc >>= 32;
    c = (int32_t)acc;

    MMOD_FINISH(mmod_fold_secp224r1, result, c);
}

#if (uECC_WORD_SIZE == 4)
static void vli_mmod_fast_secp224r1(uint32_t *result, uint32_t *product) {
    vli_mmod_fast_secp224r1_32(result, product);
}
#else /* uECC_WORD_SIZE == 8 */
static void vli_mmod_fast_secp224r1(uint64_t *result, uint64_t *product) {
    uint32_t p32[14];
    uint32_t r32[7];
    unsigned i;
    for (i = 0; i < 7; ++i) {
        p32[2 * i] = (uint32_t)product[i];
        p32[2 * i + 1] = (uint32_t)(product[i] >> 32);
    }
    vli_mmod_fast_secp224r1_32(r32, p32);
    result[0] = (uint64_t)r32[0] | ((uint64_t)r32[1] << 32);
    result[1] = (uint64_t)r32[2] | ((uint64_t)r32[3] << 32);
    result[2] = (uint64_t)r32[4] | ((uint64_t)r32[5] << 32);
    result[3] = (uint64_t)r32[6];
}
#endif /* uECC_WORD_SIZE == 4 / 8 */
#endif /* uECC_WORD_SIZE */
#endif /* (uECC_OPTIMIZATION_LEVEL > 0 && !asm_mmod_fast_secp224r1) */

#endif /* uECC_SUPPORTS_secp224r1 */

#if uECC_SUPPORTS_secp256r1

#if (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_P256_MONT && !uECC_USE_UNIFIED_MONT
static void vli_mmod_fast_secp256r1(uECC_word_t *result, uECC_word_t *product);
MMOD_FAST_WRAPPER(vli_mmod_fast_secp256r1)
#endif

/* 1 / n mod 2^(uECC_WORD_BITS * num_n_words), for uECC_MODN_MULT == 2. */
#if uECC_MODN_MULT_TABLE
static const uECC_word_t modn_inv_secp256r1[] uECC_COMB_PROGMEM = {
    BYTES_TO_WORDS_8(B1, 43, FF, 11, 55, 37, 2E, 33),
    BYTES_TO_WORDS_8(1B, 2D, 8B, 82, F7, BB, 36, B7),
    BYTES_TO_WORDS_8(09, 39, 77, 3A, 13, 88, 01, AF),
    BYTES_TO_WORDS_8(E3, D7, 29, 56, CC, 99, 2F, 9F)
};
#endif

#if uECC_PACK_CURVE_PARAMS
static const uECC_word_t curve_blob_secp256r1[] = {
    /* p */
    BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, 00, 00, 00, 00),
        BYTES_TO_WORDS_8(00, 00, 00, 00, 00, 00, 00, 00),
        BYTES_TO_WORDS_8(01, 00, 00, 00, FF, FF, FF, FF),
    /* n */
    BYTES_TO_WORDS_8(51, 25, 63, FC, C2, CA, B9, F3),
        BYTES_TO_WORDS_8(84, 9E, 17, A7, AD, FA, E6, BC),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(00, 00, 00, 00, FF, FF, FF, FF),
    /* G */
    BYTES_TO_WORDS_8(96, C2, 98, D8, 45, 39, A1, F4),
        BYTES_TO_WORDS_8(A0, 33, EB, 2D, 81, 7D, 03, 77),
        BYTES_TO_WORDS_8(F2, 40, A4, 63, E5, E6, BC, F8),
        BYTES_TO_WORDS_8(47, 42, 2C, E1, F2, D1, 17, 6B),

        BYTES_TO_WORDS_8(F5, 51, BF, 37, 68, 40, B6, CB),
        BYTES_TO_WORDS_8(CE, 5E, 31, 6B, 57, 33, CE, 2B),
        BYTES_TO_WORDS_8(16, 9E, 0F, 7C, 4A, EB, E7, 8E),
        BYTES_TO_WORDS_8(9B, 7F, 1A, FE, E2, 42, E3, 4F),
    /* b */
    BYTES_TO_WORDS_8(4B, 60, D2, 27, 3E, 3C, CE, 3B),
        BYTES_TO_WORDS_8(F6, B0, 53, CC, B0, 06, 1D, 65),
        BYTES_TO_WORDS_8(BC, 86, 98, 76, 55, BD, EB, B3),
        BYTES_TO_WORDS_8(E7, 93, 3A, AA, D8, 35, C6, 5A)
};
#if (uECC_PLATFORM == uECC_pic18)
static const struct uECC_Curve_rom_t curve_secp256r1 = {
    num_words_secp256r1,
    num_bytes_secp256r1,
    256, /* num_n_bits */
#if uECC_FIXED_BASE_COMB
    uECC_COMB_D_secp256r1,
#endif
#if uECC_MULTI_CURVE
    uECC_CURVE_ID_SECP256R1
#endif
#if uECC_FIXED_BASE_COMB
    , comb_G_secp256r1
#endif
#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && !uECC_WEIER_VERIFY_COMB_REUSE
    , verify_G_secp256r1
#endif
#if uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
    , CURVE_FN(vli_mmod_fast_secp256r1)
#endif
#if uECC_MODN_MULT_TABLE
    , modn_inv_secp256r1
#endif
#if uECC_SUPPORTS_BRAINPOOL
    , 0
#endif
#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
#if uECC_USE_P256_MONT
    , p256_mont_one, p256_mont_r2, p256_mont_G, 0
#else
    , 0, 0, 0, 0
#endif
#endif
#if uECC_USE_BRAINPOOL_TWIST
    , 0
#endif
    , curve_blob_secp256r1
};

uECC_Curve uECC_secp256r1(void) { return (uECC_Curve)(const void *)&curve_secp256r1; }
#else
static const struct uECC_Curve_t curve_secp256r1 = {
    num_words_secp256r1,
    num_bytes_secp256r1,
    256, /* num_n_bits */
#if uECC_FIXED_BASE_COMB
    uECC_COMB_D_secp256r1,
#endif
#if uECC_MULTI_CURVE
    uECC_CURVE_ID_SECP256R1,
#endif
    curve_blob_secp256r1,
    curve_blob_secp256r1 + num_words_secp256r1,
    curve_blob_secp256r1 + num_words_secp256r1 + num_words_secp256r1,
    curve_blob_secp256r1 + 3 * num_words_secp256r1 + num_words_secp256r1
#if uECC_FIXED_BASE_COMB
    , comb_G_secp256r1
#endif
#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && !uECC_WEIER_VERIFY_COMB_REUSE
    , verify_G_secp256r1
#endif
#if uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
    , CURVE_FN(vli_mmod_fast_secp256r1)
#endif
#if uECC_MODN_MULT_TABLE
    , modn_inv_secp256r1
#endif
#if uECC_SUPPORTS_BRAINPOOL
    , 0
#endif
#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
#if uECC_USE_P256_MONT
    , p256_mont_one, p256_mont_r2, p256_mont_G, 0
#else
    , 0, 0, 0, 0
#endif
#endif
#if uECC_USE_BRAINPOOL_TWIST
    , 0
#endif
};

uECC_Curve uECC_secp256r1(void) { return &curve_secp256r1; }
#endif
#else
static const struct uECC_Curve_t curve_secp256r1 = {
    num_words_secp256r1,
    num_bytes_secp256r1,
    256, /* num_n_bits */
#if uECC_FIXED_BASE_COMB
    uECC_COMB_D_secp256r1,
#endif
#if uECC_MULTI_CURVE
    uECC_CURVE_ID_SECP256R1,
#endif
    { BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, 00, 00, 00, 00),
        BYTES_TO_WORDS_8(00, 00, 00, 00, 00, 00, 00, 00),
        BYTES_TO_WORDS_8(01, 00, 00, 00, FF, FF, FF, FF) },
    { BYTES_TO_WORDS_8(51, 25, 63, FC, C2, CA, B9, F3),
        BYTES_TO_WORDS_8(84, 9E, 17, A7, AD, FA, E6, BC),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(00, 00, 00, 00, FF, FF, FF, FF) },
    { BYTES_TO_WORDS_8(96, C2, 98, D8, 45, 39, A1, F4),
        BYTES_TO_WORDS_8(A0, 33, EB, 2D, 81, 7D, 03, 77),
        BYTES_TO_WORDS_8(F2, 40, A4, 63, E5, E6, BC, F8),
        BYTES_TO_WORDS_8(47, 42, 2C, E1, F2, D1, 17, 6B),

        BYTES_TO_WORDS_8(F5, 51, BF, 37, 68, 40, B6, CB),
        BYTES_TO_WORDS_8(CE, 5E, 31, 6B, 57, 33, CE, 2B),
        BYTES_TO_WORDS_8(16, 9E, 0F, 7C, 4A, EB, E7, 8E),
        BYTES_TO_WORDS_8(9B, 7F, 1A, FE, E2, 42, E3, 4F) },
    { BYTES_TO_WORDS_8(4B, 60, D2, 27, 3E, 3C, CE, 3B),
        BYTES_TO_WORDS_8(F6, B0, 53, CC, B0, 06, 1D, 65),
        BYTES_TO_WORDS_8(BC, 86, 98, 76, 55, BD, EB, B3),
        BYTES_TO_WORDS_8(E7, 93, 3A, AA, D8, 35, C6, 5A) }
#if uECC_FIXED_BASE_COMB
    , comb_G_secp256r1
#endif
#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && !uECC_WEIER_VERIFY_COMB_REUSE
    , verify_G_secp256r1
#endif
#if uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
    , CURVE_FN(vli_mmod_fast_secp256r1)
#endif
#if uECC_MODN_MULT_TABLE
    , modn_inv_secp256r1
#endif
#if uECC_SUPPORTS_BRAINPOOL
    , 0
#endif
#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
#if uECC_USE_P256_MONT
    , p256_mont_one, p256_mont_r2, p256_mont_G, 0
#else
    , 0, 0, 0, 0
#endif
#endif
#if uECC_USE_BRAINPOOL_TWIST
    , 0
#endif
};

uECC_Curve uECC_secp256r1(void) { return &curve_secp256r1; }
#endif


#if uECC_MMOD_COMPACT && !uECC_ASM_MMOD && !uECC_USE_UNIFIED_MONT && (uECC_WORD_SIZE == 4) && !uECC_USE_P256_MONT
/* Smaller, variable-time reduction (uECC_MMOD_COMPACT; level 1 on ARM). */
static void vli_mmod_fast_secp256r1(uint32_t *result, uint32_t *product) {
    uint32_t tmp[num_words_secp256r1];
    int carry;

    /* t */
    uECC_vli_set(result, product, num_words_secp256r1);

    /* s1 */
    tmp[0] = tmp[1] = tmp[2] = 0;
    tmp[3] = product[11];
    tmp[4] = product[12];
    tmp[5] = product[13];
    tmp[6] = product[14];
    tmp[7] = product[15];
    carry = (int)uECC_vli_add(tmp, tmp, tmp, num_words_secp256r1);
    carry += (int)uECC_vli_add(result, result, tmp, num_words_secp256r1);

    /* s2 */
    tmp[3] = product[12];
    tmp[4] = product[13];
    tmp[5] = product[14];
    tmp[6] = product[15];
    tmp[7] = 0;
    carry += (int)uECC_vli_add(tmp, tmp, tmp, num_words_secp256r1);
    carry += (int)uECC_vli_add(result, result, tmp, num_words_secp256r1);

    /* s3 */
    tmp[0] = product[8];
    tmp[1] = product[9];
    tmp[2] = product[10];
    tmp[3] = tmp[4] = tmp[5] = 0;
    tmp[6] = product[14];
    tmp[7] = product[15];
    carry += (int)uECC_vli_add(result, result, tmp, num_words_secp256r1);

    /* s4 */
    tmp[0] = product[9];
    tmp[1] = product[10];
    tmp[2] = product[11];
    tmp[3] = product[13];
    tmp[4] = product[14];
    tmp[5] = product[15];
    tmp[6] = product[13];
    tmp[7] = product[8];
    carry += (int)uECC_vli_add(result, result, tmp, num_words_secp256r1);

    /* d1 */
    tmp[0] = product[11];
    tmp[1] = product[12];
    tmp[2] = product[13];
    tmp[3] = tmp[4] = tmp[5] = 0;
    tmp[6] = product[8];
    tmp[7] = product[10];
    carry -= (int)uECC_vli_sub(result, result, tmp, num_words_secp256r1);

    /* d2 */
    tmp[0] = product[12];
    tmp[1] = product[13];
    tmp[2] = product[14];
    tmp[3] = product[15];
    tmp[4] = tmp[5] = 0;
    tmp[6] = product[9];
    tmp[7] = product[11];
    carry -= (int)uECC_vli_sub(result, result, tmp, num_words_secp256r1);

    /* d3 */
    tmp[0] = product[13];
    tmp[1] = product[14];
    tmp[2] = product[15];
    tmp[3] = product[8];
    tmp[4] = product[9];
    tmp[5] = product[10];
    tmp[6] = 0;
    tmp[7] = product[12];
    carry -= (int)uECC_vli_sub(result, result, tmp, num_words_secp256r1);

    /* d4 */
    tmp[0] = product[14];
    tmp[1] = product[15];
    tmp[2] = 0;
    tmp[3] = product[9];
    tmp[4] = product[10];
    tmp[5] = product[11];
    tmp[6] = 0;
    tmp[7] = product[13];
    carry -= (int)uECC_vli_sub(result, result, tmp, num_words_secp256r1);

    if (carry < 0) {
        do {
            carry += (int)uECC_vli_add(result, result, CURVE_P(secp256r1), num_words_secp256r1);
        } while (carry < 0);
    } else {
        while (carry || uECC_vli_cmp_unsafe(CURVE_P(secp256r1), result, num_words_secp256r1) != 1) {
            carry -= (int)uECC_vli_sub(result, result, CURVE_P(secp256r1), num_words_secp256r1);
        }
    }
}
#undef asm_mmod_fast_secp256r1
#define asm_mmod_fast_secp256r1 1 /* skip the constant-time C version below */
#endif

#if (uECC_OPTIMIZATION_LEVEL > 0 && !asm_mmod_fast_secp256r1 && !uECC_USE_UNIFIED_MONT)
#if uECC_USE_P256_MONT
/* Constant-time 96-bit block Montgomery reduction for secp256r1 (zero multiplies):
   Computes result = product * 2^-256 (mod p) for 0 <= product < p * 2^256.
   Since p = 2^256 - 2^224 + 2^192 + 2^96 - 1, -p^-1 == 1 (mod 2^96), so the
   256-bit quotient M = (-T * p^-1) mod 2^256 is computed in 3 short passes of
   plain additions/subtractions, and (T + M * p) / 2^256 has only +-1 word terms
   followed by a single constant-time conditional subtraction of p. */
#if (uECC_WORD_SIZE == 8) && SUPPORTS_INT128
static void vli_mmod_fast_secp256r1(uint64_t *result, uint64_t *product) {
    const uint64_t t0 = product[0], t1 = product[1], t2 = product[2], t3 = product[3];
    const uint64_t t4 = product[4], t5 = product[5], t6 = product[6], t7 = product[7];
    uECC_dword_t m02 = ((uECC_dword_t)(uint32_t)t1 << 64) | t0;
    uECC_dword_t t35 = ((uECC_dword_t)t2 << 32) | (t1 >> 32);
    uECC_dword_t s35 = t35 + m02;
    uint64_t c1 = (uint64_t)(s35 >> 96);
    uint64_t m34 = (uint64_t)s35;
    uint64_t m5 = (uint32_t)(s35 >> 64);
    uECC_sdword_t s67 = (uECC_sdword_t)t3 + (uECC_sdword_t)c1 + (uECC_sdword_t)t0 + (uECC_sdword_t)m34
                        - ((uECC_sdword_t)(uint32_t)t0 << 32);
    uint64_t m67 = (uint64_t)s67;
    uECC_sdword_t c2 = s67 >> 64;

    uint64_t w0 = t0;
    uint64_t w1 = ((uint64_t)(uint32_t)m34 << 32) | (uint32_t)t1;
    uint64_t w2 = (m5 << 32) | (m34 >> 32);
    uint64_t w3 = m67;

    uint64_t ms0 = (w0 >> 32) | (w1 << 32);
    uint64_t ms1 = (w1 >> 32) | (w2 << 32);
    uint64_t ms2 = (w2 >> 32) | (w3 << 32);
    uint64_t ms3 = w3 >> 32;

    uECC_sdword_t acc;
    uint64_t r0, r1, r2, r3, d0, d1, d2, d3, mask;
    int64_t top;

    acc = (uECC_sdword_t)t4 + c2 + (uECC_sdword_t)w0 + (uECC_sdword_t)w1 + (uECC_sdword_t)ms2 - (uECC_sdword_t)ms0;
    r0 = (uint64_t)acc; acc >>= 64;
    acc += (uECC_sdword_t)t5 + (uECC_sdword_t)w1 + (uECC_sdword_t)w2 + (uECC_sdword_t)ms3 - (uECC_sdword_t)ms1;
    r1 = (uint64_t)acc; acc >>= 64;
    acc += (uECC_sdword_t)t6 + (uECC_sdword_t)w2 + (uECC_sdword_t)w3 - (uECC_sdword_t)ms2;
    r2 = (uint64_t)acc; acc >>= 64;
    acc += (uECC_sdword_t)t7 + (uECC_sdword_t)w3 - (uECC_sdword_t)ms3;
    r3 = (uint64_t)acc;
    top = (int64_t)(acc >> 64);

    acc = (uECC_sdword_t)r0 - (uECC_sdword_t)0xFFFFFFFFFFFFFFFFull; d0 = (uint64_t)acc; acc >>= 64;
    acc += (uECC_sdword_t)r1 - (uECC_sdword_t)0x00000000FFFFFFFFull; d1 = (uint64_t)acc; acc >>= 64;
    acc += (uECC_sdword_t)r2;                                        d2 = (uint64_t)acc; acc >>= 64;
    acc += (uECC_sdword_t)r3 - (uECC_sdword_t)0xFFFFFFFF00000001ull; d3 = (uint64_t)acc; acc >>= 64;

    mask = ~(uint64_t)(top + (int64_t)acc);
    uECC_BARRIER_G(mask);
    result[0] = r0 ^ ((r0 ^ d0) & mask);
    result[1] = r1 ^ ((r1 ^ d1) & mask);
    result[2] = r2 ^ ((r2 ^ d2) & mask);
    result[3] = r3 ^ ((r3 ^ d3) & mask);
}
#else
static void vli_mmod_fast_secp256r1_mont32(uint32_t *result, const uint32_t *t) {
    const uint32_t m0 = t[0], m1 = t[1], m2 = t[2];
    uint64_t u;
    int64_t s;
    uint32_t m3, m4, m5, m6, m7;
    int64_t c2;
    uint32_t r0, r1, r2, r3, r4, r5, r6, r7;
    uint32_t d0, d1, d2, d3, d4, d5, d6, d7;
    uint32_t top, borrow, mask;

    u = (uint64_t)t[3] + m0; m3 = (uint32_t)u; u >>= 32;
    u += (uint64_t)t[4] + m1; m4 = (uint32_t)u; u >>= 32;
    u += (uint64_t)t[5] + m2; m5 = (uint32_t)u; u >>= 32;

    s = (int64_t)t[6] + (int64_t)u + (int64_t)m0 + (int64_t)m3;
    m6 = (uint32_t)s; s >>= 32;
    s += (int64_t)t[7] + (int64_t)m1 + (int64_t)m4 - (int64_t)m0;
    m7 = (uint32_t)s;
    c2 = s >> 32;

    s = (int64_t)t[8] + c2 + (int64_t)m0 + (int64_t)m2 + (int64_t)m5 - (int64_t)m1;
    r0 = (uint32_t)s; s >>= 32;
    s += (int64_t)t[9] + (int64_t)m1 + (int64_t)m3 + (int64_t)m6 - (int64_t)m2;
    r1 = (uint32_t)s; s >>= 32;
    s += (int64_t)t[10] + (int64_t)m2 + (int64_t)m4 + (int64_t)m7 - (int64_t)m3;
    r2 = (uint32_t)s; s >>= 32;
    s += (int64_t)t[11] + (int64_t)m3 + (int64_t)m5 - (int64_t)m4;
    r3 = (uint32_t)s; s >>= 32;
    s += (int64_t)t[12] + (int64_t)m4 + (int64_t)m6 - (int64_t)m5;
    r4 = (uint32_t)s; s >>= 32;
    s += (int64_t)t[13] + (int64_t)m5 + (int64_t)m7 - (int64_t)m6;
    r5 = (uint32_t)s; s >>= 32;
    s += (int64_t)t[14] + (int64_t)m6 - (int64_t)m7;
    r6 = (uint32_t)s; s >>= 32;
    s += (int64_t)t[15] + (int64_t)m7;
    r7 = (uint32_t)s;
    top = (uint32_t)(s >> 32);

    s = (int64_t)r0 - 0xFFFFFFFFll; d0 = (uint32_t)s; s >>= 32;
    s += (int64_t)r1 - 0xFFFFFFFFll; d1 = (uint32_t)s; s >>= 32;
    s += (int64_t)r2 - 0xFFFFFFFFll; d2 = (uint32_t)s; s >>= 32;
    s += (int64_t)r3;                d3 = (uint32_t)s; s >>= 32;
    s += (int64_t)r4;                d4 = (uint32_t)s; s >>= 32;
    s += (int64_t)r5;                d5 = (uint32_t)s; s >>= 32;
    s += (int64_t)r6 - 1ll;          d6 = (uint32_t)s; s >>= 32;
    s += (int64_t)r7 - 0xFFFFFFFFll; d7 = (uint32_t)s; s >>= 32;

    borrow = (uint32_t)(s & 1);
    { uint32_t c_ = top | (borrow ^ 1u); uECC_BARRIER_R(c_); mask = 0u - c_; }
    result[0] = r0 ^ ((r0 ^ d0) & mask);
    result[1] = r1 ^ ((r1 ^ d1) & mask);
    result[2] = r2 ^ ((r2 ^ d2) & mask);
    result[3] = r3 ^ ((r3 ^ d3) & mask);
    result[4] = r4 ^ ((r4 ^ d4) & mask);
    result[5] = r5 ^ ((r5 ^ d5) & mask);
    result[6] = r6 ^ ((r6 ^ d6) & mask);
    result[7] = r7 ^ ((r7 ^ d7) & mask);
}

#if (uECC_WORD_SIZE == 4)
static void vli_mmod_fast_secp256r1(uECC_word_t *result, uECC_word_t *product) {
    vli_mmod_fast_secp256r1_mont32(result, product);
}
#elif (uECC_WORD_SIZE == 8)
static void vli_mmod_fast_secp256r1(uECC_word_t *result, uECC_word_t *product) {
    uint32_t t[16], r[8];
    unsigned i;
    for (i = 0; i < 8; ++i) {
        t[2 * i] = (uint32_t)product[i];
        t[2 * i + 1] = (uint32_t)(product[i] >> 32);
    }
    vli_mmod_fast_secp256r1_mont32(r, t);
    for (i = 0; i < 4; ++i) {
        result[i] = (uint64_t)r[2 * i] | ((uint64_t)r[2 * i + 1] << 32);
    }
}
#elif (uECC_WORD_SIZE == 2)
static void vli_mmod_fast_secp256r1(uECC_word_t *result, uECC_word_t *product) {
    uint32_t t[16], r[8];
    unsigned i;
    for (i = 0; i < 16; ++i) {
        t[i] = (uint32_t)product[2 * i] | ((uint32_t)product[2 * i + 1] << 16);
    }
    vli_mmod_fast_secp256r1_mont32(r, t);
    for (i = 0; i < 8; ++i) {
        result[2 * i] = (uint16_t)r[i];
        result[2 * i + 1] = (uint16_t)(r[i] >> 16);
    }
}
#else /* uECC_WORD_SIZE == 1 */
static void vli_mmod_fast_secp256r1(uECC_word_t *result, uECC_word_t *product) {
    uint32_t t[16], r[8];
    unsigned i;
    for (i = 0; i < 16; ++i) {
        t[i] = (uint32_t)product[4 * i] | ((uint32_t)product[4 * i + 1] << 8) |
               ((uint32_t)product[4 * i + 2] << 16) | ((uint32_t)product[4 * i + 3] << 24);
    }
    vli_mmod_fast_secp256r1_mont32(r, t);
    for (i = 0; i < 8; ++i) {
        result[4 * i] = (uint8_t)r[i];
        result[4 * i + 1] = (uint8_t)(r[i] >> 8);
        result[4 * i + 2] = (uint8_t)(r[i] >> 16);
        result[4 * i + 3] = (uint8_t)(r[i] >> 24);
    }
}
#endif
#endif /* (uECC_WORD_SIZE == 8) && SUPPORTS_INT128 */
#else /* !uECC_USE_P256_MONT */
/* Computes result = product % curve_p
   from http://www.nsa.gov/ia/_files/nist-routines.pdf */
#if (uECC_WORD_SIZE == 1) || (uECC_WORD_SIZE == 2)
/* Sums the terms column by column, then folds the carry using digits
   (see vli_mmod_columns8 and vli_mmod_fold_select8). */
static void vli_mmod_fast_secp256r1(uECC_word_t *result, uECC_word_t *product) {
    static const uint8_t terms[] = {
        0, 1, 0x80 | 3, 0x80 | 4, 0x80 | 5, 0x80 | 6, 0xFF,
        1, 2, 0x80 | 4, 0x80 | 5, 0x80 | 6, 0x80 | 7, 0xFF,
        2, 3, 0x80 | 5, 0x80 | 6, 0x80 | 7, 0xFF,
        3, 3, 4, 4, 5, 0x80 | 7, 0x80 | 0, 0x80 | 1, 0xFF,
        4, 4, 5, 5, 6, 0x80 | 1, 0x80 | 2, 0xFF,
        5, 5, 6, 6, 7, 0x80 | 2, 0x80 | 3, 0xFF,
        6, 6, 6, 7, 7, 5, 0x80 | 0, 0x80 | 1, 0xFF,
        7, 7, 7, 0, 0x80 | 2, 0x80 | 3, 0x80 | 4, 0x80 | 5, 0xFF };
    /* 2^256 = 2^224 - 2^192 - 2^96 + 1 */
    static const int8_t digits[] = { 1, 0, 0, -1, 0, 0, -1, 1 };
    MMOD_NIST(result, product, terms, digits, CURVE_P(secp256r1), num_words_secp256r1);
}
#else /* (uECC_WORD_SIZE == 4) || (uECC_WORD_SIZE == 8) */
/* r += c * (2^224 - 2^192 - 2^96 + 1), where 2^256 = 2^224 - 2^192 - 2^96 + 1
   (mod p). Returns the carry. */
static int32_t mmod_fold_secp256r1(uint32_t *r, int64_t c) {
    int64_t acc;
    acc = (int64_t)r[0] + c; r[0] = (uint32_t)acc; acc >>= 32;
    acc += r[1];             r[1] = (uint32_t)acc; acc >>= 32;
    acc += r[2];             r[2] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)r[3] - c; r[3] = (uint32_t)acc; acc >>= 32;
    acc += r[4];             r[4] = (uint32_t)acc; acc >>= 32;
    acc += r[5];             r[5] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)r[6] - c; r[6] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)r[7] + c; r[7] = (uint32_t)acc; acc >>= 32;
    return (int32_t)acc;
}

/* t + 2 s1 + 2 s2 + s3 + s4 - d1 - d2 - d3 - d4, computed column by column
   (from http://www.nsa.gov/ia/_files/nist-routines.pdf) */
static void vli_mmod_fast_secp256r1_32(uint32_t *result, const uint32_t *product) {
    const uint32_t a0 = product[8], a1 = product[9], a2 = product[10],
                   a3 = product[11], a4 = product[12], a5 = product[13],
                   a6 = product[14], a7 = product[15];
    int64_t acc;
    int32_t c;

    acc = (int64_t)product[0] + a0 + a1 - a3 - a4 - a5 - a6;
    result[0] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)product[1] + a1 + a2 - a4 - a5 - a6 - a7;
    result[1] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)product[2] + a2 + a3 - a5 - a6 - a7;
    result[2] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)product[3] + a3 + a3 + a4 + a4 + a5 - a7 - a0 - a1;
    result[3] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)product[4] + a4 + a4 + a5 + a5 + a6 - a1 - a2;
    result[4] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)product[5] + a5 + a5 + a6 + a6 + a7 - a2 - a3;
    result[5] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)product[6] + a6 + a6 + a6 + a7 + a7 + a5 - a0 - a1;
    result[6] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)product[7] + a7 + a7 + a7 + a0 - a2 - a3 - a4 - a5;
    result[7] = (uint32_t)acc; acc >>= 32;
    c = (int32_t)acc;

    MMOD_FINISH(mmod_fold_secp256r1, result, c);
}

#if (uECC_WORD_SIZE == 4)
static void vli_mmod_fast_secp256r1(uint32_t *result, uint32_t *product) {
    vli_mmod_fast_secp256r1_32(result, product);
}
#else /* uECC_WORD_SIZE == 8 */
static void vli_mmod_fast_secp256r1(uint64_t *result, uint64_t *product) {
    uint32_t p32[16];
    uint32_t r32[8];
    unsigned i;
    for (i = 0; i < 8; ++i) {
        p32[2 * i] = (uint32_t)product[i];
        p32[2 * i + 1] = (uint32_t)(product[i] >> 32);
    }
    vli_mmod_fast_secp256r1_32(r32, p32);
    for (i = 0; i < 4; ++i) {
        result[i] = (uint64_t)r32[2 * i] | ((uint64_t)r32[2 * i + 1] << 32);
    }
}
#endif /* uECC_WORD_SIZE == 4 / 8 */
#endif /* uECC_WORD_SIZE */
#endif /* uECC_USE_P256_MONT */
#endif /* (uECC_OPTIMIZATION_LEVEL > 0 && !asm_mmod_fast_secp256r1) */

#endif /* uECC_SUPPORTS_secp256r1 */

#if uECC_SUPPORTS_secp256k1

#if (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
static void vli_mmod_fast_secp256k1(uECC_word_t *result, uECC_word_t *product);
MMOD_FAST_WRAPPER(vli_mmod_fast_secp256k1)
#endif

/* 1 / n mod 2^(uECC_WORD_BITS * num_n_words), for uECC_MODN_MULT == 2. */
#if uECC_MODN_MULT_TABLE
static const uECC_word_t modn_inv_secp256k1[] uECC_COMB_PROGMEM = {
    BYTES_TO_WORDS_8(C1, 4E, 77, AA, 99, 00, F2, B4),
    BYTES_TO_WORDS_8(DB, 13, 46, CB, 37, E5, 5A, AF),
    BYTES_TO_WORDS_8(A1, 54, 30, D8, 3E, CF, 80, 76),
    BYTES_TO_WORDS_8(6C, 10, 6B, 9B, F2, 76, 17, 26)
};
#endif

#if uECC_PACK_CURVE_PARAMS
static const uECC_word_t curve_blob_secp256k1[] = {
    /* p */
    BYTES_TO_WORDS_8(2F, FC, FF, FF, FE, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
    /* n */
    BYTES_TO_WORDS_8(41, 41, 36, D0, 8C, 5E, D2, BF),
        BYTES_TO_WORDS_8(3B, A0, 48, AF, E6, DC, AE, BA),
        BYTES_TO_WORDS_8(FE, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
    /* G */
    BYTES_TO_WORDS_8(98, 17, F8, 16, 5B, 81, F2, 59),
        BYTES_TO_WORDS_8(D9, 28, CE, 2D, DB, FC, 9B, 02),
        BYTES_TO_WORDS_8(07, 0B, 87, CE, 95, 62, A0, 55),
        BYTES_TO_WORDS_8(AC, BB, DC, F9, 7E, 66, BE, 79),

        BYTES_TO_WORDS_8(B8, D4, 10, FB, 8F, D0, 47, 9C),
        BYTES_TO_WORDS_8(19, 54, 85, A6, 48, B4, 17, FD),
        BYTES_TO_WORDS_8(A8, 08, 11, 0E, FC, FB, A4, 5D),
        BYTES_TO_WORDS_8(65, C4, A3, 26, 77, DA, 3A, 48),
    /* b */
    BYTES_TO_WORDS_8(07, 00, 00, 00, 00, 00, 00, 00),
        BYTES_TO_WORDS_8(00, 00, 00, 00, 00, 00, 00, 00),
        BYTES_TO_WORDS_8(00, 00, 00, 00, 00, 00, 00, 00),
        BYTES_TO_WORDS_8(00, 00, 00, 00, 00, 00, 00, 00)
};
#if (uECC_PLATFORM == uECC_pic18)
static const struct uECC_Curve_rom_t curve_secp256k1 = {
    num_words_secp256k1,
    num_bytes_secp256k1,
    256, /* num_n_bits */
#if uECC_FIXED_BASE_COMB
    uECC_COMB_D_secp256k1,
#endif
#if uECC_MULTI_CURVE
    uECC_CURVE_ID_SECP256K1
#endif
#if uECC_FIXED_BASE_COMB
    , comb_G_secp256k1
#endif
#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && !uECC_WEIER_VERIFY_COMB_REUSE
    , verify_G_secp256k1
#endif
#if uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
    , CURVE_FN(vli_mmod_fast_secp256k1)
#endif
#if uECC_MODN_MULT_TABLE
    , modn_inv_secp256k1
#endif
#if uECC_SUPPORTS_BRAINPOOL
    , 0
#endif
#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
    , 0, 0, 0, 0
#endif
#if uECC_USE_BRAINPOOL_TWIST
    , 0
#endif
    , curve_blob_secp256k1
};

uECC_Curve uECC_secp256k1(void) { return (uECC_Curve)(const void *)&curve_secp256k1; }
#else
static const struct uECC_Curve_t curve_secp256k1 = {
    num_words_secp256k1,
    num_bytes_secp256k1,
    256, /* num_n_bits */
#if uECC_FIXED_BASE_COMB
    uECC_COMB_D_secp256k1,
#endif
#if uECC_MULTI_CURVE
    uECC_CURVE_ID_SECP256K1,
#endif
    curve_blob_secp256k1,
    curve_blob_secp256k1 + num_words_secp256k1,
    curve_blob_secp256k1 + num_words_secp256k1 + num_words_secp256k1,
    curve_blob_secp256k1 + 3 * num_words_secp256k1 + num_words_secp256k1
#if uECC_FIXED_BASE_COMB
    , comb_G_secp256k1
#endif
#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && !uECC_WEIER_VERIFY_COMB_REUSE
    , verify_G_secp256k1
#endif
#if uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
    , CURVE_FN(vli_mmod_fast_secp256k1)
#endif
#if uECC_MODN_MULT_TABLE
    , modn_inv_secp256k1
#endif
#if uECC_SUPPORTS_BRAINPOOL
    , 0
#endif
#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
    , 0, 0, 0, 0
#endif
#if uECC_USE_BRAINPOOL_TWIST
    , 0
#endif
};

uECC_Curve uECC_secp256k1(void) { return &curve_secp256k1; }
#endif
#else
static const struct uECC_Curve_t curve_secp256k1 = {
    num_words_secp256k1,
    num_bytes_secp256k1,
    256, /* num_n_bits */
#if uECC_FIXED_BASE_COMB
    uECC_COMB_D_secp256k1,
#endif
#if uECC_MULTI_CURVE
    uECC_CURVE_ID_SECP256K1,
#endif
    { BYTES_TO_WORDS_8(2F, FC, FF, FF, FE, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF) },
    { BYTES_TO_WORDS_8(41, 41, 36, D0, 8C, 5E, D2, BF),
        BYTES_TO_WORDS_8(3B, A0, 48, AF, E6, DC, AE, BA),
        BYTES_TO_WORDS_8(FE, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF) },
    { BYTES_TO_WORDS_8(98, 17, F8, 16, 5B, 81, F2, 59),
        BYTES_TO_WORDS_8(D9, 28, CE, 2D, DB, FC, 9B, 02),
        BYTES_TO_WORDS_8(07, 0B, 87, CE, 95, 62, A0, 55),
        BYTES_TO_WORDS_8(AC, BB, DC, F9, 7E, 66, BE, 79),

        BYTES_TO_WORDS_8(B8, D4, 10, FB, 8F, D0, 47, 9C),
        BYTES_TO_WORDS_8(19, 54, 85, A6, 48, B4, 17, FD),
        BYTES_TO_WORDS_8(A8, 08, 11, 0E, FC, FB, A4, 5D),
        BYTES_TO_WORDS_8(65, C4, A3, 26, 77, DA, 3A, 48) },
    { BYTES_TO_WORDS_8(07, 00, 00, 00, 00, 00, 00, 00),
        BYTES_TO_WORDS_8(00, 00, 00, 00, 00, 00, 00, 00),
        BYTES_TO_WORDS_8(00, 00, 00, 00, 00, 00, 00, 00),
        BYTES_TO_WORDS_8(00, 00, 00, 00, 00, 00, 00, 00) }
#if uECC_FIXED_BASE_COMB
    , comb_G_secp256k1
#endif
#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && !uECC_WEIER_VERIFY_COMB_REUSE
    , verify_G_secp256k1
#endif
#if uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
    , CURVE_FN(vli_mmod_fast_secp256k1)
#endif
#if uECC_MODN_MULT_TABLE
    , modn_inv_secp256k1
#endif
#if uECC_SUPPORTS_BRAINPOOL
    , 0
#endif
#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
    , 0, 0, 0, 0
#endif
#if uECC_USE_BRAINPOOL_TWIST
    , 0
#endif
};

uECC_Curve uECC_secp256k1(void) { return &curve_secp256k1; }
#endif


#if uECC_NEED_JACOBIAN_DBL
/* Double in place */
#if uECC_POINT_VM
uECC_NOINLINE
#endif
static void double_jacobian_secp256k1(uECC_word_t * X1,
                                      uECC_word_t * Y1,
                                      uECC_word_t * Z1,
                                      uECC_Curve curve) {
#if asm_double_jacobian_secp256k1
    (void)curve;
    x64_double_jacobian_k256(X1, Y1, Z1);
#elif uECC_POINT_VM
    uECC_word_t t4[num_words_secp256k1];
    uECC_word_t t5[num_words_secp256k1];
    /* regs: 0=X1, 1=Y1, 2=Z1, 3=t4, 4=t5 */
    static const uint8_t prog[] uECC_COMB_PROGMEM = {
        uECC_VM_SQR(4, 1),    /* t5 = y1^2 */
        uECC_VM_MUL(3, 0, 4), /* t4 = x1*y1^2 = A */
        uECC_VM_SQR(0, 0),    /* X1 = x1^2 */
        uECC_VM_SQR(4, 4),    /* t5 = y1^4 */
        uECC_VM_MUL(2, 1, 2), /* Z1 = y1*z1 = z3 */
        uECC_VM_ADD(1, 0, 0), /* Y1 = 2*x1^2 */
        uECC_VM_ADD(1, 1, 0), /* Y1 = 3*x1^2 */
        uECC_VM_HALF(1, 0),   /* Y1 = 3/2*x1^2 = B (scratch = X1) */
        uECC_VM_SQR(0, 1),    /* X1 = B^2 */
        uECC_VM_SUB(0, 0, 3), /* X1 = B^2 - A */
        uECC_VM_SUB(0, 0, 3), /* X1 = B^2 - 2A = x3 */
        uECC_VM_SUB(3, 3, 0), /* t4 = A - x3 */
        uECC_VM_MUL(1, 1, 3), /* Y1 = B * (A - x3) */
        uECC_VM_SUB(1, 1, 4), /* Y1 = B * (A - x3) - y1^4 = y3 */
        uECC_VM_END
    };
    uECC_word_t *regs[5] = {X1, Y1, Z1, t4, t5};
    uECC_point_vm_exec(prog, regs, curve);
#else
    /* t1 = X, t2 = Y, t3 = Z */
    uECC_word_t t4[num_words_secp256k1];
    uECC_word_t t5[num_words_secp256k1];

    vli_field_square(t5, Y1, curve);   /* t5 = y1^2 */
    vli_field_mult(t4, X1, t5, curve); /* t4 = x1*y1^2 = A */
    vli_field_square(X1, X1, curve);   /* t1 = x1^2 */
    vli_field_square(t5, t5, curve);   /* t5 = y1^4 */
    vli_field_mult(Z1, Y1, Z1, curve); /* t3 = y1*z1 = z3 */

    uECC_vli_modAdd(Y1, X1, X1, curve->p, num_words_secp256k1); /* t2 = 2*x1^2 */
    uECC_vli_modAdd(Y1, Y1, X1, curve->p, num_words_secp256k1); /* t2 = 3*x1^2 */
    vli_modHalf(Y1, X1, curve->p, num_words_secp256k1);
    /* t2 = 3/2*(x1^2) = B */

    vli_field_square(X1, Y1, curve);                     /* t1 = B^2 */
    uECC_vli_modSub(X1, X1, t4, curve->p, num_words_secp256k1); /* t1 = B^2 - A */
    uECC_vli_modSub(X1, X1, t4, curve->p, num_words_secp256k1); /* t1 = B^2 - 2A = x3 */

    uECC_vli_modSub(t4, t4, X1, curve->p, num_words_secp256k1); /* t4 = A - x3 */
    vli_field_mult(Y1, Y1, t4, curve);                   /* t2 = B * (A - x3) */
    uECC_vli_modSub(Y1, Y1, t5, curve->p, num_words_secp256k1); /* t2 = B * (A - x3) - y1^4 = y3 */
#endif
}
#endif /* uECC_NEED_JACOBIAN_DBL */

#if uECC_MMOD_COMPACT && !uECC_ASM_MMOD && !uECC_USE_UNIFIED_MONT && (uECC_WORD_SIZE == 4)
/* Smaller, variable-time reduction (uECC_MMOD_COMPACT; level 1 on ARM). */
static void omega_mult_secp256k1(uECC_word_t *result, const uECC_word_t *right);
static void vli_mmod_fast_secp256k1(uECC_word_t *result, uECC_word_t *product) {
    uECC_word_t tmp[2 * num_words_secp256k1];
    uECC_word_t carry;

    uECC_vli_clear(tmp, num_words_secp256k1);
    uECC_vli_clear(tmp + num_words_secp256k1, num_words_secp256k1);

    omega_mult_secp256k1(tmp, product + num_words_secp256k1); /* (Rq, q) = q * c */

    carry = uECC_vli_add(result, product, tmp, num_words_secp256k1); /* (C, r) = r + q       */
    uECC_vli_clear(product, num_words_secp256k1);
    omega_mult_secp256k1(product, tmp + num_words_secp256k1); /* Rq*c */
    carry += uECC_vli_add(result, result, product, num_words_secp256k1); /* (C1, r) = r + Rq*c */

    while (carry || uECC_vli_cmp_unsafe(CURVE_P(secp256k1), result, num_words_secp256k1) != 1) {
        carry -= uECC_vli_sub(result, result, CURVE_P(secp256k1), num_words_secp256k1);
    }
}

static void omega_mult_secp256k1(uint32_t * result, const uint32_t * right) {
    /* Multiply by (2^9 + 2^8 + 2^7 + 2^6 + 2^4 + 1). */
    uint32_t carry = 0;
    wordcount_t k;

    for (k = 0; k < num_words_secp256k1; ++k) {
        uint64_t p = (uint64_t)0x3D1 * right[k] + carry;
        result[k] = (uint32_t) p;
        carry = (uint32_t)(p >> 32);
    }
    result[num_words_secp256k1] = carry;
    /* add the 2^32 multiple */
    result[1 + num_words_secp256k1] =
        uECC_vli_add(result + 1, result + 1, right, num_words_secp256k1);
}
#undef asm_mmod_fast_secp256k1
#define asm_mmod_fast_secp256k1 1 /* skip the constant-time C version below */
#endif

#if (uECC_OPTIMIZATION_LEVEL > 0 && !asm_mmod_fast_secp256k1 && !uECC_USE_UNIFIED_MONT)
#if (uECC_WORD_SIZE == 4) || (uECC_WORD_SIZE == 8)
#if (uECC_WORD_SIZE == 4)
/* Route 32x32->64 through uECC_MUL_WORD to avoid __aeabi_lmul on Thumb-1 and
   unpadded MIPS32 M4K multu when uECC_ASM_MMOD == 0. */
#define MMOD_K256_MUL977(x)     uECC_MUL_WORD((x), (uint32_t)977u)
#elif uECC_IS_RISCV_NOMUL_ASM
/* 977 = 1024 - 32 - 16 + 1: barrier-hardened shift-add avoids __muldi3 at -O0..-Oz. */
uECC_INLINE uint64_t mmod_k256_mul977_ct(uint64_t u) {
    uint64_t s10 = u << 10;
    uint64_t t;
    uECC_BARRIER_R(s10);
    t = s10 - (u << 5);
    uECC_BARRIER_R(t);
    t -= (u << 4);
    uECC_BARRIER_R(t);
    return t + u;
}
#define MMOD_K256_MUL977(x)     mmod_k256_mul977_ct((uint64_t)(x))
#else
#define MMOD_K256_MUL977(x)     ((uint64_t)(x) * 977u)
#endif

/* r += c * (2^32 + 977), where 2^256 = 2^32 + 977 (mod p). Returns the carry. */
static int32_t mmod_fold_secp256k1(uint32_t *r, int64_t c) {
    int64_t acc;
#if (uECC_WORD_SIZE == 4)
    /* Split c = (c_hi << 32) + c_lo (c in [-1, 2^32 + 977], so c_hi in {-1, 0, 1})
       so both products stay word-sized and route through uECC_MUL_WORD*. */
    uint32_t c_lo = (uint32_t)c;
    int32_t c_hi = (int32_t)(c >> 32);
    acc = (int64_t)r[0] + (int64_t)uECC_MUL_WORD(c_lo, (uint32_t)977u);
    r[0] = (uint32_t)acc;
    acc = (acc >> 32) + (int64_t)(int32_t)uECC_MUL_WORD_LO((uint32_t)c_hi, (uint32_t)977u);
#elif uECC_IS_RISCV_NOMUL_ASM
    acc = (int64_t)r[0] + (int64_t)mmod_k256_mul977_ct((uint64_t)c); r[0] = (uint32_t)acc; acc >>= 32;
#else
    acc = (int64_t)r[0] + c * 977;                                r[0] = (uint32_t)acc; acc >>= 32;
#endif
    acc += (int64_t)r[1] + c;                                     r[1] = (uint32_t)acc; acc >>= 32;
    acc += r[2];                                                  r[2] = (uint32_t)acc; acc >>= 32;
    acc += r[3];                                                  r[3] = (uint32_t)acc; acc >>= 32;
    acc += r[4];                                                  r[4] = (uint32_t)acc; acc >>= 32;
    acc += r[5];                                                  r[5] = (uint32_t)acc; acc >>= 32;
    acc += r[6];                                                  r[6] = (uint32_t)acc; acc >>= 32;
    acc += r[7];                                                  r[7] = (uint32_t)acc; acc >>= 32;
    return (int32_t)acc;
}

/* result = lo + hi * 977 + hi * 2^32, then MMOD_FINISH. */
static void vli_mmod_fast_secp256k1_32(uint32_t *result, const uint32_t *product) {
    const uint32_t a0 = product[8], a1 = product[9], a2 = product[10],
                   a3 = product[11], a4 = product[12], a5 = product[13],
                   a6 = product[14], a7 = product[15];
    uint64_t acc;
    uint64_t c;

    acc = (uint64_t)product[0] + MMOD_K256_MUL977(a0);
    result[0] = (uint32_t)acc; acc >>= 32;
    acc += (uint64_t)product[1] + MMOD_K256_MUL977(a1) + a0;
    result[1] = (uint32_t)acc; acc >>= 32;
    acc += (uint64_t)product[2] + MMOD_K256_MUL977(a2) + a1;
    result[2] = (uint32_t)acc; acc >>= 32;
    acc += (uint64_t)product[3] + MMOD_K256_MUL977(a3) + a2;
    result[3] = (uint32_t)acc; acc >>= 32;
    acc += (uint64_t)product[4] + MMOD_K256_MUL977(a4) + a3;
    result[4] = (uint32_t)acc; acc >>= 32;
    acc += (uint64_t)product[5] + MMOD_K256_MUL977(a5) + a4;
    result[5] = (uint32_t)acc; acc >>= 32;
    acc += (uint64_t)product[6] + MMOD_K256_MUL977(a6) + a5;
    result[6] = (uint32_t)acc; acc >>= 32;
    acc += (uint64_t)product[7] + MMOD_K256_MUL977(a7) + a6;
    result[7] = (uint32_t)acc; acc >>= 32;
    c = acc + a7;

    MMOD_FINISH(mmod_fold_secp256k1, result, c);
}

#if (uECC_WORD_SIZE == 4)
static void vli_mmod_fast_secp256k1(uint32_t *result, uint32_t *product) {
    vli_mmod_fast_secp256k1_32(result, product);
}
#else /* uECC_WORD_SIZE == 8 */
static void vli_mmod_fast_secp256k1(uint64_t *result, uint64_t *product) {
    uint32_t p32[16];
    uint32_t r32[8];
    unsigned i;
    for (i = 0; i < 8; ++i) {
        p32[2 * i] = (uint32_t)product[i];
        p32[2 * i + 1] = (uint32_t)(product[i] >> 32);
    }
    vli_mmod_fast_secp256k1_32(r32, p32);
    for (i = 0; i < 4; ++i) {
        result[i] = (uint64_t)r32[2 * i] | ((uint64_t)r32[2 * i + 1] << 32);
    }
}
#endif /* uECC_WORD_SIZE == 4 / 8 */
#elif (uECC_WORD_SIZE == 1)
/* Column i of x * (2^32 + 977) before carries (x has n bytes). 977 = 0x3D1, so
   column i gets x[i] * 0xD1 + x[i - 1] * 0x03 + x[i - 4]. */
#define OMEGA_SECP256K1(x, i, n) \
    ((uint16_t)(((i) < (n) ? (uint16_t)uECC_MUL_WORD((x)[i], (uint8_t)0xD1u) : 0u) + \
     ((i) >= 1 && (i) - 1 < (n) ? (uint16_t)(((uint16_t)(x)[(i) - 1] << 1) + (x)[(i) - 1]) : 0u) + \
     ((i) >= 4 && (i) - 4 < (n) ? (uint16_t)(x)[(i) - 4] : 0u)))

static void vli_mmod_fast_secp256k1(uint8_t *result, uint8_t *product) {
    const uint8_t *hi = product + 32;
    const uint8_t *p = CURVE_P(secp256k1);
    uint8_t c[5];
    uint16_t acc = 0;
    int16_t cmp = 0;
    uint8_t b;

    /* result = lo + hi * 977 + hi * 2^32 (2^256 = 2^32 + 977 (mod p)); carry -> c. */
    for (b = 0; b < 4; ++b) {
        acc = (uint16_t)(acc + product[b] + OMEGA_SECP256K1(hi, b, 32));
        result[b] = (uint8_t)acc;
        acc >>= 8;
    }
    for (b = 4; b < 32; ++b) {
        acc = (uint16_t)(acc + product[b] + (uint16_t)uECC_MUL_WORD(hi[b], (uint8_t)0xD1u) + (((uint16_t)hi[b - 1] << 1) + hi[b - 1]) + hi[b - 4]);
        result[b] = (uint8_t)acc;
        acc >>= 8;
    }
    for (b = 32; b < 37; ++b) {
        acc += OMEGA_SECP256K1(hi, b, 32);
        c[b - 32] = (uint8_t)acc;
        acc >>= 8;
    }

    /* Fold the carry the same way, tracking the borrow of r - p. */
    acc = 0;
    for (b = 0; b < 32; ++b) {
        acc += result[b];
        if (b < 9) {
            acc += OMEGA_SECP256K1(c, b, 5);
        }
        result[b] = (uint8_t)acc;
        acc >>= 8;
        cmp = (int16_t)(cmp + (int16_t)result[b] - (int16_t)p[b]);
        cmp >>= 8;
    }
    vli_mmod_select8(result, (int8_t)acc, (int8_t)cmp, p, 32);
}
#elif (uECC_WORD_SIZE == 2)
/* Column i of x * (2^32 + 977) before carries (x has n words). */
#define OMEGA16_SECP256K1(x, i, n) \
    (((i) < (n) ? uECC_MUL_WORD((x)[i], 977) : 0) + \
     ((i) >= 2 && (i) - 2 < (n) ? (x)[(i) - 2] : 0))

/* Same approach as the 8-bit version, one 16-bit column at a time. */
static void vli_mmod_fast_secp256k1(uint16_t *result, uint16_t *product) {
    const uint16_t *hi = product + 16;
    const uint16_t *p = CURVE_P(secp256k1);
    uint16_t c[3];
    uint32_t acc = 0;
    int32_t cmp = 0;
    uint8_t i;

    /* result = lo + hi * 977 + hi * 2^32 (2^256 = 2^32 + 977 (mod p)); carry -> c. */
    for (i = 0; i < 16; ++i) {
        acc += product[i] + OMEGA16_SECP256K1(hi, i, 16);
        result[i] = (uint16_t)acc;
        acc >>= 16;
    }
    for (i = 16; i < 19; ++i) {
        acc += OMEGA16_SECP256K1(hi, i, 16);
        c[i - 16] = (uint16_t)acc;
        acc >>= 16;
    }

    /* Fold the carry the same way, tracking the borrow of r - p. */
    acc = 0;
    for (i = 0; i < 16; ++i) {
        acc += result[i];
        if (i < 5) {
            acc += OMEGA16_SECP256K1(c, i, 3);
        }
        result[i] = (uint16_t)acc;
        acc >>= 16;
        cmp += (int32_t)result[i] - p[i];
        cmp >>= 16;
    }
    vli_mmod_select16(result, (int16_t)acc, (int16_t)cmp, p, 16);
}
#endif /* uECC_WORD_SIZE */
#endif /* (uECC_OPTIMIZATION_LEVEL > 0 && !asm_mmod_fast_secp256k1) */

#endif /* uECC_SUPPORTS_secp256k1 */

#if uECC_SUPPORTS_secp384r1

#if (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
static void vli_mmod_fast_secp384r1(uECC_word_t *result, uECC_word_t *product);
MMOD_FAST_WRAPPER(vli_mmod_fast_secp384r1)
#endif

/* 1 / n mod 2^(uECC_WORD_BITS * num_n_words), for uECC_MODN_MULT == 2. */
#if uECC_MODN_MULT_TABLE
static const uECC_word_t modn_inv_secp384r1[] uECC_COMB_PROGMEM = {
    BYTES_TO_WORDS_8(BB, 23, 70, 17, 76, 9F, 2B, 91),
    BYTES_TO_WORDS_8(D4, 44, DF, A2, 66, 7A, 57, AB),
    BYTES_TO_WORDS_8(31, DB, A9, 0B, C2, 71, 93, 11),
    BYTES_TO_WORDS_8(78, E8, 29, 99, A7, 45, 2B, 87),
    BYTES_TO_WORDS_8(53, 6B, 0E, 1B, 93, DF, AF, 5E),
    BYTES_TO_WORDS_8(E0, 44, 62, 1C, 82, 57, A3, CA)
};
#endif

#if uECC_PACK_CURVE_PARAMS
static const uECC_word_t curve_blob_secp384r1[] = {
    /* p */
    BYTES_TO_WORDS_8(FF, FF, FF, FF, 00, 00, 00, 00),
        BYTES_TO_WORDS_8(00, 00, 00, 00, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FE, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
    /* n */
    BYTES_TO_WORDS_8(73, 29, C5, CC, 6A, 19, EC, EC),
        BYTES_TO_WORDS_8(7A, A7, B0, 48, B2, 0D, 1A, 58),
        BYTES_TO_WORDS_8(DF, 2D, 37, F4, 81, 4D, 63, C7),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
    /* G */
    BYTES_TO_WORDS_8(B7, 0A, 76, 72, 38, 5E, 54, 3A),
        BYTES_TO_WORDS_8(6C, 29, 55, BF, 5D, F2, 02, 55),
        BYTES_TO_WORDS_8(38, 2A, 54, 82, E0, 41, F7, 59),
        BYTES_TO_WORDS_8(98, 9B, A7, 8B, 62, 3B, 1D, 6E),
        BYTES_TO_WORDS_8(74, AD, 20, F3, 1E, C7, B1, 8E),
        BYTES_TO_WORDS_8(37, 05, 8B, BE, 22, CA, 87, AA),

        BYTES_TO_WORDS_8(5F, 0E, EA, 90, 7C, 1D, 43, 7A),
        BYTES_TO_WORDS_8(9D, 81, 7E, 1D, CE, B1, 60, 0A),
        BYTES_TO_WORDS_8(C0, B8, F0, B5, 13, 31, DA, E9),
        BYTES_TO_WORDS_8(7C, 14, 9A, 28, BD, 1D, F4, F8),
        BYTES_TO_WORDS_8(29, DC, 92, 92, BF, 98, 9E, 5D),
        BYTES_TO_WORDS_8(6F, 2C, 26, 96, 4A, DE, 17, 36),
    /* b */
    BYTES_TO_WORDS_8(EF, 2A, EC, D3, ED, C8, 85, 2A),
        BYTES_TO_WORDS_8(9D, D1, 2E, 8A, 8D, 39, 56, C6),
        BYTES_TO_WORDS_8(5A, 87, 13, 50, 8F, 08, 14, 03),
        BYTES_TO_WORDS_8(12, 41, 81, FE, 6E, 9C, 1D, 18),
        BYTES_TO_WORDS_8(19, 2D, F8, E3, 6B, 05, 8E, 98),
        BYTES_TO_WORDS_8(E4, E7, 3E, E2, A7, 2F, 31, B3)
};
#if (uECC_PLATFORM == uECC_pic18)
static const struct uECC_Curve_rom_t curve_secp384r1 = {
    num_words_secp384r1,
    num_bytes_secp384r1,
    384, /* num_n_bits */
#if uECC_FIXED_BASE_COMB
    uECC_COMB_D_secp384r1,
#endif
#if uECC_MULTI_CURVE
    uECC_CURVE_ID_SECP384R1
#endif
#if uECC_FIXED_BASE_COMB
    , comb_G_secp384r1
#endif
#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && !uECC_WEIER_VERIFY_COMB_REUSE
    , verify_G_secp384r1
#endif
#if uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
    , CURVE_FN(vli_mmod_fast_secp384r1)
#endif
#if uECC_MODN_MULT_TABLE
    , modn_inv_secp384r1
#endif
#if uECC_SUPPORTS_BRAINPOOL
    , 0
#endif
#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
    , 0, 0, 0, 0
#endif
#if uECC_USE_BRAINPOOL_TWIST
    , 0
#endif
    , curve_blob_secp384r1
};

uECC_Curve uECC_secp384r1(void) { return (uECC_Curve)(const void *)&curve_secp384r1; }
#else
static const struct uECC_Curve_t curve_secp384r1 = {
    num_words_secp384r1,
    num_bytes_secp384r1,
    384, /* num_n_bits */
#if uECC_FIXED_BASE_COMB
    uECC_COMB_D_secp384r1,
#endif
#if uECC_MULTI_CURVE
    uECC_CURVE_ID_SECP384R1,
#endif
    curve_blob_secp384r1,
    curve_blob_secp384r1 + num_words_secp384r1,
    curve_blob_secp384r1 + num_words_secp384r1 + num_words_secp384r1,
    curve_blob_secp384r1 + 3 * num_words_secp384r1 + num_words_secp384r1
#if uECC_FIXED_BASE_COMB
    , comb_G_secp384r1
#endif
#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && !uECC_WEIER_VERIFY_COMB_REUSE
    , verify_G_secp384r1
#endif
#if uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
    , CURVE_FN(vli_mmod_fast_secp384r1)
#endif
#if uECC_MODN_MULT_TABLE
    , modn_inv_secp384r1
#endif
#if uECC_SUPPORTS_BRAINPOOL
    , 0
#endif
#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
    , 0, 0, 0, 0
#endif
#if uECC_USE_BRAINPOOL_TWIST
    , 0
#endif
};

uECC_Curve uECC_secp384r1(void) { return &curve_secp384r1; }
#endif
#else
static const struct uECC_Curve_t curve_secp384r1 = {
    num_words_secp384r1,
    num_bytes_secp384r1,
    384, /* num_n_bits */
#if uECC_FIXED_BASE_COMB
    uECC_COMB_D_secp384r1,
#endif
#if uECC_MULTI_CURVE
    uECC_CURVE_ID_SECP384R1,
#endif
    { BYTES_TO_WORDS_8(FF, FF, FF, FF, 00, 00, 00, 00),
        BYTES_TO_WORDS_8(00, 00, 00, 00, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FE, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF) },
    { BYTES_TO_WORDS_8(73, 29, C5, CC, 6A, 19, EC, EC),
        BYTES_TO_WORDS_8(7A, A7, B0, 48, B2, 0D, 1A, 58),
        BYTES_TO_WORDS_8(DF, 2D, 37, F4, 81, 4D, 63, C7),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF),
        BYTES_TO_WORDS_8(FF, FF, FF, FF, FF, FF, FF, FF) },
    { BYTES_TO_WORDS_8(B7, 0A, 76, 72, 38, 5E, 54, 3A),
        BYTES_TO_WORDS_8(6C, 29, 55, BF, 5D, F2, 02, 55),
        BYTES_TO_WORDS_8(38, 2A, 54, 82, E0, 41, F7, 59),
        BYTES_TO_WORDS_8(98, 9B, A7, 8B, 62, 3B, 1D, 6E),
        BYTES_TO_WORDS_8(74, AD, 20, F3, 1E, C7, B1, 8E),
        BYTES_TO_WORDS_8(37, 05, 8B, BE, 22, CA, 87, AA),

        BYTES_TO_WORDS_8(5F, 0E, EA, 90, 7C, 1D, 43, 7A),
        BYTES_TO_WORDS_8(9D, 81, 7E, 1D, CE, B1, 60, 0A),
        BYTES_TO_WORDS_8(C0, B8, F0, B5, 13, 31, DA, E9),
        BYTES_TO_WORDS_8(7C, 14, 9A, 28, BD, 1D, F4, F8),
        BYTES_TO_WORDS_8(29, DC, 92, 92, BF, 98, 9E, 5D),
        BYTES_TO_WORDS_8(6F, 2C, 26, 96, 4A, DE, 17, 36) },
    { BYTES_TO_WORDS_8(EF, 2A, EC, D3, ED, C8, 85, 2A),
        BYTES_TO_WORDS_8(9D, D1, 2E, 8A, 8D, 39, 56, C6),
        BYTES_TO_WORDS_8(5A, 87, 13, 50, 8F, 08, 14, 03),
        BYTES_TO_WORDS_8(12, 41, 81, FE, 6E, 9C, 1D, 18),
        BYTES_TO_WORDS_8(19, 2D, F8, E3, 6B, 05, 8E, 98),
        BYTES_TO_WORDS_8(E4, E7, 3E, E2, A7, 2F, 31, B3) }
#if uECC_FIXED_BASE_COMB
    , comb_G_secp384r1
#endif
#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && !uECC_WEIER_VERIFY_COMB_REUSE
    , verify_G_secp384r1
#endif
#if uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
    , CURVE_FN(vli_mmod_fast_secp384r1)
#endif
#if uECC_MODN_MULT_TABLE
    , modn_inv_secp384r1
#endif
#if uECC_SUPPORTS_BRAINPOOL
    , 0
#endif
#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
    , 0, 0, 0, 0
#endif
#if uECC_USE_BRAINPOOL_TWIST
    , 0
#endif
};

uECC_Curve uECC_secp384r1(void) { return &curve_secp384r1; }
#endif

#if (uECC_OPTIMIZATION_LEVEL > 0 && !asm_mmod_fast_secp384r1 && !uECC_USE_UNIFIED_MONT)
/* Computes result = product % curve_p (p = 2^384 - 2^128 - 2^96 + 2^32 - 1), constant time.
   See FIPS 186-4 / SEC 2 (2^384 = 2^128 + 2^96 - 2^32 + 1 mod p). */
#if (uECC_WORD_SIZE == 1) || (uECC_WORD_SIZE == 2)
/* Sums the terms column by column, then folds the carry using digits
   (see vli_mmod_columns8 and vli_mmod_fold_select8). */
static void vli_mmod_fast_secp384r1(uECC_word_t *result, uECC_word_t *product) {
    static const uint8_t terms[] = {
        0, 8, 9, 0x80 | 11, 0xFF,
        0x80 | 0, 1, 0x80 | 8, 10, 11, 0xFF,
        0x80 | 1, 2, 0x80 | 9, 11, 0xFF,
        0, 0x80 | 2, 3, 8, 9, 0x80 | 10, 0x80 | 11, 0xFF,
        0, 1, 0x80 | 3, 4, 8, 9, 9, 10, 0x80 | 11, 0x80 | 11, 0xFF,
        1, 2, 0x80 | 4, 5, 9, 10, 10, 11, 0xFF,
        2, 3, 0x80 | 5, 6, 10, 11, 11, 0xFF,
        3, 4, 0x80 | 6, 7, 11, 0xFF,
        4, 5, 0x80 | 7, 8, 0xFF,
        5, 6, 0x80 | 8, 9, 0xFF,
        6, 7, 0x80 | 9, 10, 0xFF,
        7, 8, 0x80 | 10, 11, 0xFF };
    static const int8_t digits[] = { 1, -1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0 };
    MMOD_NIST(result, product, terms, digits, CURVE_P(secp384r1), num_words_secp384r1);
}
#else /* (uECC_WORD_SIZE == 4) || (uECC_WORD_SIZE == 8) */
/* r += c * (2^128 + 2^96 - 2^32 + 1), where 2^384 = 2^128 + 2^96 - 2^32 + 1 (mod p).
   Returns the carry. */
static int32_t mmod_fold_secp384r1(uint32_t *r, int64_t c) {
    int64_t acc;
    acc = (int64_t)r[0] + c;  r[0] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)r[1] - c; r[1] = (uint32_t)acc; acc >>= 32;
    acc += r[2];              r[2] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)r[3] + c; r[3] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)r[4] + c; r[4] = (uint32_t)acc; acc >>= 32;
    acc += r[5];              r[5] = (uint32_t)acc; acc >>= 32;
    acc += r[6];              r[6] = (uint32_t)acc; acc >>= 32;
    acc += r[7];              r[7] = (uint32_t)acc; acc >>= 32;
    acc += r[8];              r[8] = (uint32_t)acc; acc >>= 32;
    acc += r[9];              r[9] = (uint32_t)acc; acc >>= 32;
    acc += r[10];             r[10] = (uint32_t)acc; acc >>= 32;
    acc += r[11];             r[11] = (uint32_t)acc; acc >>= 32;
    return (int32_t)acc;
}

static void vli_mmod_fast_secp384r1_32(uint32_t *result, const uint32_t *product) {
    const int64_t a0 = product[12], a1 = product[13], a2 = product[14], a3 = product[15],
                  a4 = product[16], a5 = product[17], a6 = product[18], a7 = product[19],
                  a8 = product[20], a9 = product[21], a10 = product[22], a11 = product[23];
    int64_t acc;
    int32_t c;

    acc = (int64_t)product[0] + a0 + a8 + a9 - a11;
    result[0] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)product[1] - a0 + a1 - a8 + a10 + a11;
    result[1] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)product[2] - a1 + a2 - a9 + a11;
    result[2] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)product[3] + a0 - a2 + a3 + a8 + a9 - a10 - a11;
    result[3] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)product[4] + a0 + a1 - a3 + a4 + a8 + 2 * a9 + a10 - 2 * a11;
    result[4] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)product[5] + a1 + a2 - a4 + a5 + a9 + 2 * a10 + a11;
    result[5] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)product[6] + a2 + a3 - a5 + a6 + a10 + 2 * a11;
    result[6] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)product[7] + a3 + a4 - a6 + a7 + a11;
    result[7] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)product[8] + a4 + a5 - a7 + a8;
    result[8] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)product[9] + a5 + a6 - a8 + a9;
    result[9] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)product[10] + a6 + a7 - a9 + a10;
    result[10] = (uint32_t)acc; acc >>= 32;
    acc += (int64_t)product[11] + a7 + a8 - a10 + a11;
    result[11] = (uint32_t)acc; acc >>= 32;
    c = (int32_t)acc;

    MMOD_FINISH(mmod_fold_secp384r1, result, c);
}

#if (uECC_WORD_SIZE == 4)
static void vli_mmod_fast_secp384r1(uint32_t *result, uint32_t *product) {
    vli_mmod_fast_secp384r1_32(result, product);
}
#else /* uECC_WORD_SIZE == 8 */
static void vli_mmod_fast_secp384r1(uint64_t *result, uint64_t *product) {
    uint32_t p32[24];
    uint32_t r32[12];
    unsigned i;
    for (i = 0; i < 12; ++i) {
        p32[2 * i] = (uint32_t)product[i];
        p32[2 * i + 1] = (uint32_t)(product[i] >> 32);
    }
    vli_mmod_fast_secp384r1_32(r32, p32);
    for (i = 0; i < 6; ++i) {
        result[i] = (uint64_t)r32[2 * i] | ((uint64_t)r32[2 * i + 1] << 32);
    }
}
#endif /* uECC_WORD_SIZE == 4 / 8 */
#endif /* uECC_WORD_SIZE */
#endif /* (uECC_OPTIMIZATION_LEVEL > 0 && !asm_mmod_fast_secp384r1) */

#endif /* uECC_SUPPORTS_secp384r1 */


#if uECC_SUPPORTS_brainpoolP256r1

#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
#if (uECC_WORD_SIZE == 8)
    #define BRAINPOOL_P256_M0INV 0xC6A75590CEFD89B9ull
#else
    #define BRAINPOOL_P256_M0INV 0xCEFD89B9u
#endif

static void vli_mmod_fast_brainpoolP256r1(uECC_word_t *result, uECC_word_t *product);
MMOD_FAST_WRAPPER(vli_mmod_fast_brainpoolP256r1)

static const uECC_word_t brainpool_p256_mont_one[num_words_brainpoolP256r1] uECC_COMB_PROGMEM = {
    BYTES_TO_WORDS_8(89, AC, 91, E0, E2, B7, EC, DF),
    BYTES_TO_WORDS_8(D7, DF, D9, 2A, DC, 09, C4, 91),
    BYTES_TO_WORDS_8(8D, 72, 7C, 62, 6F, F5, 99, C1),
    BYTES_TO_WORDS_8(43, 56, 11, 5E, 24, A8, 04, 56)
};
static const uECC_word_t brainpool_p256_mont_r2[num_words_brainpoolP256r1] uECC_COMB_PROGMEM = {
    BYTES_TO_WORDS_8(6C, 5B, 46, A6, 7B, DF, FE, 8C),
    BYTES_TO_WORDS_8(4D, 4F, 4D, 61, 26, 4C, CE, 5C),
    BYTES_TO_WORDS_8(07, C8, 1A, 6B, CD, DA, EC, A1),
    BYTES_TO_WORDS_8(A8, 7F, 95, E5, 21, AA, 17, 47)
};
/* RFC 5639 brainpoolP256t1 (a' = -3) twisted Montgomery G' = (Gx*Z^2*R, Gy*Z^3*R) mod p. */
static const uECC_word_t brainpool_p256_mont_G[num_words_brainpoolP256r1 * 2] uECC_COMB_PROGMEM = {
    BYTES_TO_WORDS_8(2C, B1, 18, D9, 90, 98, 76, 39),
    BYTES_TO_WORDS_8(6D, 66, D7, B0, C5, BD, 24, 5E),
    BYTES_TO_WORDS_8(A0, 1D, EE, 1B, 44, 5B, 29, D5),
    BYTES_TO_WORDS_8(AE, 3F, 63, 68, 40, DC, 71, 29),

    BYTES_TO_WORDS_8(CA, 41, 6C, B9, BB, 1E, 9D, 18),
    BYTES_TO_WORDS_8(EC, AB, 35, 7B, DD, 4B, EE, 0F),
    BYTES_TO_WORDS_8(C0, 0B, 7E, 6A, 67, 48, E4, 37),
    BYTES_TO_WORDS_8(30, 7E, F1, 79, 12, E3, B1, 8B)
};
#endif /* uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT */

#if uECC_USE_BRAINPOOL_TWIST
/* Fused Montgomery twist/untwist constants: [R^2*Z^2, R^2*Z^3, Z^-2, Z^-3] mod p. */
static const uECC_word_t brainpool_p256_mont_twist[num_words_brainpoolP256r1 * 4] uECC_COMB_PROGMEM = {
    BYTES_TO_WORDS_8(5A, 8F, 5B, 5C, 96, 0F, D9, F4),
    BYTES_TO_WORDS_8(FC, D5, 81, 33, 61, 0A, 01, 68),
    BYTES_TO_WORDS_8(38, A3, FC, 41, 52, A3, 10, AA),
    BYTES_TO_WORDS_8(58, EC, 69, 7A, 32, D6, DE, 80),

    BYTES_TO_WORDS_8(26, CF, 87, C0, 60, D1, 6F, 32),
    BYTES_TO_WORDS_8(A5, 50, 84, 31, 77, C8, 09, 7B),
    BYTES_TO_WORDS_8(E2, B3, 6E, 58, 96, 0E, 15, FA),
    BYTES_TO_WORDS_8(CB, DC, 60, B0, BF, C3, F2, 9F),

    BYTES_TO_WORDS_8(26, F8, 12, EF, 2B, E5, 1E, 55),
    BYTES_TO_WORDS_8(AF, AA, B6, 17, CB, 0F, E1, DF),
    BYTES_TO_WORDS_8(C3, 6D, 82, F8, 56, CF, E6, F2),
    BYTES_TO_WORDS_8(9A, DC, B8, D2, 22, 8C, 83, 79),

    BYTES_TO_WORDS_8(A2, 06, 20, 49, 79, 18, A4, 32),
    BYTES_TO_WORDS_8(74, 22, EC, DC, BF, C0, 8B, 83),
    BYTES_TO_WORDS_8(5A, 95, 40, 57, B6, EB, 59, 62),
    BYTES_TO_WORDS_8(1D, E5, 15, EB, 78, C3, 2C, 04)
};
#endif /* uECC_USE_BRAINPOOL_TWIST */

static const uECC_word_t a_brainpoolP256r1[num_words_brainpoolP256r1] uECC_COMB_PROGMEM = {
    BYTES_TO_WORDS_8(D9, B5, 30, F3, 44, 4B, 4A, E9),
    BYTES_TO_WORDS_8(6C, 5C, DC, 26, C1, 55, 80, FB),
    BYTES_TO_WORDS_8(E7, FF, 7A, 41, 30, 75, F6, EE),
    BYTES_TO_WORDS_8(57, 30, 2C, FC, 75, 09, 5A, 7D)
};

#if uECC_MODN_MULT_TABLE
static const uECC_word_t modn_inv_brainpoolP256r1[] uECC_COMB_PROGMEM = {
    BYTES_TO_WORDS_8(17, F1, 4B, 34, 42, 41, 00, 04),
    BYTES_TO_WORDS_8(AA, FD, B3, AC, D1, FE, C8, 6F),
    BYTES_TO_WORDS_8(E1, D4, 82, 96, 0F, E2, E5, 5F),
    BYTES_TO_WORDS_8(F4, C6, 3A, E0, 2B, 81, 61, C7)
};
#endif

#if uECC_PACK_CURVE_PARAMS
static const uECC_word_t curve_blob_brainpoolP256r1[] = {
    /* p */
    BYTES_TO_WORDS_8(77, 53, 6E, 1F, 1D, 48, 13, 20),
        BYTES_TO_WORDS_8(28, 20, 26, D5, 23, F6, 3B, 6E),
        BYTES_TO_WORDS_8(72, 8D, 83, 9D, 90, 0A, 66, 3E),
        BYTES_TO_WORDS_8(BC, A9, EE, A1, DB, 57, FB, A9),
    /* n */
    BYTES_TO_WORDS_8(A7, 56, 48, 97, 82, 0E, 1E, 90),
        BYTES_TO_WORDS_8(F7, A6, 61, B5, A3, 7A, 39, 8C),
        BYTES_TO_WORDS_8(71, 8D, 83, 9D, 90, 0A, 66, 3E),
        BYTES_TO_WORDS_8(BC, A9, EE, A1, DB, 57, FB, A9),
    /* G */
    BYTES_TO_WORDS_8(62, 32, CE, 9A, BD, 53, 44, 3A),
        BYTES_TO_WORDS_8(C2, 23, BD, E3, E1, 27, DE, B9),
        BYTES_TO_WORDS_8(AF, B7, 81, FC, 2F, 48, 4B, 2C),
        BYTES_TO_WORDS_8(CB, 57, 7E, CB, B9, AE, D2, 8B),

        BYTES_TO_WORDS_8(97, 69, 04, 2F, C7, 54, 1D, 5C),
        BYTES_TO_WORDS_8(54, 8E, ED, 2D, 13, 45, 77, C2),
        BYTES_TO_WORDS_8(C9, 1D, 61, 14, 1A, 46, F8, 97),
        BYTES_TO_WORDS_8(FD, C4, DA, C3, 35, F8, 7E, 54),
    /* b */
    BYTES_TO_WORDS_8(B6, 07, 8C, FF, 18, DC, CC, 6B),
        BYTES_TO_WORDS_8(CE, E1, F7, 5C, 29, 16, 84, 95),
        BYTES_TO_WORDS_8(BF, 7C, D7, BB, D9, B5, 30, F3),
        BYTES_TO_WORDS_8(44, 4B, 4A, E9, 6C, 5C, DC, 26)
};
#if (uECC_PLATFORM == uECC_pic18)
static const struct uECC_Curve_rom_t curve_brainpoolP256r1 = {
    num_words_brainpoolP256r1,
    num_bytes_brainpoolP256r1,
    256, /* num_n_bits */
#if uECC_FIXED_BASE_COMB
    uECC_COMB_D_brainpoolP256r1,
#endif
#if uECC_MULTI_CURVE
    uECC_CURVE_ID_BRAINPOOL_P256R1
#endif
#if uECC_FIXED_BASE_COMB
    , comb_G_brainpoolP256r1
#endif
#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && !uECC_WEIER_VERIFY_COMB_REUSE
    , verify_G_brainpoolP256r1
#endif
#if uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
    , CURVE_FN(vli_mmod_fast_brainpoolP256r1)
#endif
#if uECC_MODN_MULT_TABLE
    , modn_inv_brainpoolP256r1
#endif
#if uECC_SUPPORTS_BRAINPOOL
    , a_brainpoolP256r1
#endif
#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
    , brainpool_p256_mont_one, brainpool_p256_mont_r2, brainpool_p256_mont_G, BRAINPOOL_P256_M0INV
#endif
#if uECC_USE_BRAINPOOL_TWIST
    , brainpool_p256_mont_twist
#endif
    , curve_blob_brainpoolP256r1
};

uECC_Curve uECC_brainpoolP256r1(void) { return (uECC_Curve)(const void *)&curve_brainpoolP256r1; }
#else
static const struct uECC_Curve_t curve_brainpoolP256r1 = {
    num_words_brainpoolP256r1,
    num_bytes_brainpoolP256r1,
    256, /* num_n_bits */
#if uECC_FIXED_BASE_COMB
    uECC_COMB_D_brainpoolP256r1,
#endif
#if uECC_MULTI_CURVE
    uECC_CURVE_ID_BRAINPOOL_P256R1,
#endif
    curve_blob_brainpoolP256r1,
    curve_blob_brainpoolP256r1 + num_words_brainpoolP256r1,
    curve_blob_brainpoolP256r1 + num_words_brainpoolP256r1 + num_words_brainpoolP256r1,
    curve_blob_brainpoolP256r1 + 3 * num_words_brainpoolP256r1 + num_words_brainpoolP256r1
#if uECC_FIXED_BASE_COMB
    , comb_G_brainpoolP256r1
#endif
#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && !uECC_WEIER_VERIFY_COMB_REUSE
    , verify_G_brainpoolP256r1
#endif
#if uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
    , CURVE_FN(vli_mmod_fast_brainpoolP256r1)
#endif
#if uECC_MODN_MULT_TABLE
    , modn_inv_brainpoolP256r1
#endif
#if uECC_SUPPORTS_BRAINPOOL
    , a_brainpoolP256r1
#endif
#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
    , brainpool_p256_mont_one, brainpool_p256_mont_r2, brainpool_p256_mont_G, BRAINPOOL_P256_M0INV
#endif
#if uECC_USE_BRAINPOOL_TWIST
    , brainpool_p256_mont_twist
#endif
};

uECC_Curve uECC_brainpoolP256r1(void) { return &curve_brainpoolP256r1; }
#endif
#else
static const struct uECC_Curve_t curve_brainpoolP256r1 = {
    num_words_brainpoolP256r1,
    num_bytes_brainpoolP256r1,
    256, /* num_n_bits */
#if uECC_FIXED_BASE_COMB
    uECC_COMB_D_brainpoolP256r1,
#endif
#if uECC_MULTI_CURVE
    uECC_CURVE_ID_BRAINPOOL_P256R1,
#endif
    {
        BYTES_TO_WORDS_8(77, 53, 6E, 1F, 1D, 48, 13, 20),
        BYTES_TO_WORDS_8(28, 20, 26, D5, 23, F6, 3B, 6E),
        BYTES_TO_WORDS_8(72, 8D, 83, 9D, 90, 0A, 66, 3E),
        BYTES_TO_WORDS_8(BC, A9, EE, A1, DB, 57, FB, A9)
    },
    {
        BYTES_TO_WORDS_8(A7, 56, 48, 97, 82, 0E, 1E, 90),
        BYTES_TO_WORDS_8(F7, A6, 61, B5, A3, 7A, 39, 8C),
        BYTES_TO_WORDS_8(71, 8D, 83, 9D, 90, 0A, 66, 3E),
        BYTES_TO_WORDS_8(BC, A9, EE, A1, DB, 57, FB, A9)
    },
    {
        BYTES_TO_WORDS_8(62, 32, CE, 9A, BD, 53, 44, 3A),
        BYTES_TO_WORDS_8(C2, 23, BD, E3, E1, 27, DE, B9),
        BYTES_TO_WORDS_8(AF, B7, 81, FC, 2F, 48, 4B, 2C),
        BYTES_TO_WORDS_8(CB, 57, 7E, CB, B9, AE, D2, 8B),

        BYTES_TO_WORDS_8(97, 69, 04, 2F, C7, 54, 1D, 5C),
        BYTES_TO_WORDS_8(54, 8E, ED, 2D, 13, 45, 77, C2),
        BYTES_TO_WORDS_8(C9, 1D, 61, 14, 1A, 46, F8, 97),
        BYTES_TO_WORDS_8(FD, C4, DA, C3, 35, F8, 7E, 54)
    },
    {
        BYTES_TO_WORDS_8(B6, 07, 8C, FF, 18, DC, CC, 6B),
        BYTES_TO_WORDS_8(CE, E1, F7, 5C, 29, 16, 84, 95),
        BYTES_TO_WORDS_8(BF, 7C, D7, BB, D9, B5, 30, F3),
        BYTES_TO_WORDS_8(44, 4B, 4A, E9, 6C, 5C, DC, 26)
    }
#if uECC_FIXED_BASE_COMB
    , comb_G_brainpoolP256r1
#endif
#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && !uECC_WEIER_VERIFY_COMB_REUSE
    , verify_G_brainpoolP256r1
#endif
#if uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
    , CURVE_FN(vli_mmod_fast_brainpoolP256r1)
#endif
#if uECC_MODN_MULT_TABLE
    , modn_inv_brainpoolP256r1
#endif
#if uECC_SUPPORTS_BRAINPOOL
    , a_brainpoolP256r1
#endif
#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
    , brainpool_p256_mont_one, brainpool_p256_mont_r2, brainpool_p256_mont_G, BRAINPOOL_P256_M0INV
#endif
#if uECC_USE_BRAINPOOL_TWIST
    , brainpool_p256_mont_twist
#endif
};

uECC_Curve uECC_brainpoolP256r1(void) { return &curve_brainpoolP256r1; }
#endif

#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
static void vli_mmod_fast_brainpoolP256r1(uECC_word_t *result, uECC_word_t *product) {
    uECC_vli_mont_redc(result, product, CURVE_P(brainpoolP256r1), BRAINPOOL_P256_M0INV, num_words_brainpoolP256r1);
}
#endif

#endif /* uECC_SUPPORTS_brainpoolP256r1 */

#if uECC_SUPPORTS_brainpoolP384r1

#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
#if (uECC_WORD_SIZE == 8)
    #define BRAINPOOL_P384_M0INV 0x9A6EA96CEA9EC825ull
#else
    #define BRAINPOOL_P384_M0INV 0xEA9EC825u
#endif

static void vli_mmod_fast_brainpoolP384r1(uECC_word_t *result, uECC_word_t *product);
MMOD_FAST_WRAPPER(vli_mmod_fast_brainpoolP384r1)

static const uECC_word_t brainpool_p384_mont_one[num_words_brainpoolP384r1] uECC_COMB_PROGMEM = {
    BYTES_TO_WORDS_8(AD, 13, F8, CE, EC, FF, B8, 78),
    BYTES_TO_WORDS_8(8E, E5, E2, 6F, D6, 58, 2C, 53),
    BYTES_TO_WORDS_8(DC, EE, 48, 80, E6, 25, 4E, ED),
    BYTES_TO_WORDS_8(4B, A9, AB, 12, F6, 8E, D0, EA),
    BYTES_TO_WORDS_8(20, BE, 19, AF, 81, 90, A2, F0),
    BYTES_TO_WORDS_8(D7, 92, C7, 5C, 7D, E1, 46, 73)
};
static const uECC_word_t brainpool_p384_mont_r2[num_words_brainpoolP384r1] uECC_COMB_PROGMEM = {
    BYTES_TO_WORDS_8(DE, 4B, B6, 40, FF, EF, 7C, 08),
    BYTES_TO_WORDS_8(65, D9, 7F, 3D, 34, 83, 52, 53),
    BYTES_TO_WORDS_8(99, 08, 94, C9, 9C, F9, 28, 8E),
    BYTES_TO_WORDS_8(AF, D5, 18, 99, 91, 01, 14, 62),
    BYTES_TO_WORDS_8(2C, 05, 7E, A5, 3B, EF, C6, D5),
    BYTES_TO_WORDS_8(42, F8, 8D, 17, 83, 68, BF, 36)
};
/* RFC 5639 brainpoolP384t1 (a' = -3) twisted Montgomery G' = (Gx*Z^2*R, Gy*Z^3*R) mod p. */
static const uECC_word_t brainpool_p384_mont_G[num_words_brainpoolP384r1 * 2] uECC_COMB_PROGMEM = {
    BYTES_TO_WORDS_8(8B, B0, E0, 3D, BC, DF, 88, CE),
    BYTES_TO_WORDS_8(29, 6E, CE, 64, 28, 3B, C0, 2B),
    BYTES_TO_WORDS_8(B9, B1, 8D, 99, 93, 55, EF, 69),
    BYTES_TO_WORDS_8(C1, 31, CA, D6, 46, 0E, 4C, 8D),
    BYTES_TO_WORDS_8(7D, A9, 7A, D9, C5, C5, 68, 94),
    BYTES_TO_WORDS_8(17, 2A, 86, 93, D7, 06, 19, 26),

    BYTES_TO_WORDS_8(EE, 60, 02, 57, 20, 53, F6, C0),
    BYTES_TO_WORDS_8(1A, 22, FB, 6A, B7, 96, 2A, 39),
    BYTES_TO_WORDS_8(A9, B0, 71, 9C, 46, C7, DD, E7),
    BYTES_TO_WORDS_8(AD, 15, B7, 79, DA, 14, D6, C9),
    BYTES_TO_WORDS_8(13, EF, 0D, 15, 91, E2, D2, F1),
    BYTES_TO_WORDS_8(19, 42, 01, DB, 01, 20, CD, 10)
};
#endif /* uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT */

#if uECC_USE_BRAINPOOL_TWIST
/* Fused Montgomery twist/untwist constants: [R^2*Z^2, R^2*Z^3, Z^-2, Z^-3] mod p. */
static const uECC_word_t brainpool_p384_mont_twist[num_words_brainpoolP384r1 * 4] uECC_COMB_PROGMEM = {
    BYTES_TO_WORDS_8(01, 49, FB, E3, DA, 6F, 0D, 72),
    BYTES_TO_WORDS_8(91, 36, EE, 2A, 24, 4C, 6F, BA),
    BYTES_TO_WORDS_8(F3, 07, 2A, 87, D0, 13, 63, 9E),
    BYTES_TO_WORDS_8(FE, 34, 41, 21, 95, 56, 3C, 8D),
    BYTES_TO_WORDS_8(14, 92, 8E, 06, 8B, 11, 05, E8),
    BYTES_TO_WORDS_8(44, BD, AE, B1, BE, F9, 37, 8A),

    BYTES_TO_WORDS_8(2E, CC, 63, CF, 95, C1, 64, 1B),
    BYTES_TO_WORDS_8(18, 5B, 6D, AE, 05, A2, D6, 26),
    BYTES_TO_WORDS_8(A5, DC, F3, 6D, C9, 62, 98, 9E),
    BYTES_TO_WORDS_8(24, 34, 37, F4, B1, BC, A6, 28),
    BYTES_TO_WORDS_8(29, B3, 4B, E9, 74, 2E, 75, 0E),
    BYTES_TO_WORDS_8(79, 0E, 87, 0D, 0B, B9, 38, 25),

    BYTES_TO_WORDS_8(A8, 40, 3B, F9, C5, 89, B6, 3A),
    BYTES_TO_WORDS_8(E9, 6A, 35, 67, 6A, AB, 3C, 5E),
    BYTES_TO_WORDS_8(91, C0, 73, F6, AB, AD, DF, F3),
    BYTES_TO_WORDS_8(F7, 2C, 03, 42, 60, A6, 37, EA),
    BYTES_TO_WORDS_8(2C, BA, F3, CE, 1C, C5, 3C, 15),
    BYTES_TO_WORDS_8(3C, 08, FF, C8, FE, D9, 60, 1B),

    BYTES_TO_WORDS_8(26, 0D, D0, DF, 7C, 92, DC, 58),
    BYTES_TO_WORDS_8(47, 0E, F2, 6F, 2B, 53, 2F, 78),
    BYTES_TO_WORDS_8(BB, DF, 25, D2, 50, 27, 7B, 87),
    BYTES_TO_WORDS_8(2F, 8C, 43, CF, FA, 89, 98, 45),
    BYTES_TO_WORDS_8(DE, 99, C6, BA, 6E, 9D, 79, 8F),
    BYTES_TO_WORDS_8(A6, C4, 17, D9, 40, CF, 38, 7E)
};
#endif /* uECC_USE_BRAINPOOL_TWIST */

static const uECC_word_t a_brainpoolP384r1[num_words_brainpoolP384r1] uECC_COMB_PROGMEM = {
    BYTES_TO_WORDS_8(26, 28, CE, 22, DD, C7, A8, 04),
    BYTES_TO_WORDS_8(EB, D4, 3A, 50, 4A, 81, A5, 8A),
    BYTES_TO_WORDS_8(0F, F9, 91, BA, EF, 65, 91, 13),
    BYTES_TO_WORDS_8(87, 27, B2, 4F, 8E, A2, BE, C2),
    BYTES_TO_WORDS_8(A0, AF, 05, CE, 0A, 08, 72, 3C),
    BYTES_TO_WORDS_8(0C, 15, 8C, 3D, C6, 82, C3, 7B)
};

#if uECC_MODN_MULT_TABLE
static const uECC_word_t modn_inv_brainpoolP384r1[] uECC_COMB_PROGMEM = {
    BYTES_TO_WORDS_8(6D, 44, 4A, A3, D5, 22, 01, A3),
    BYTES_TO_WORDS_8(C6, 04, 86, 55, 72, CC, E0, 3F),
    BYTES_TO_WORDS_8(33, 4E, 66, B9, FC, 0D, 9A, B3),
    BYTES_TO_WORDS_8(22, D8, C9, D4, A5, 3A, C7, CF),
    BYTES_TO_WORDS_8(22, 30, C6, 2E, CC, 54, A6, 00),
    BYTES_TO_WORDS_8(DE, 0F, F3, 45, 08, EE, 4E, 9F)
};
#endif

#if uECC_PACK_CURVE_PARAMS
static const uECC_word_t curve_blob_brainpoolP384r1[] = {
    /* p */
    BYTES_TO_WORDS_8(53, EC, 07, 31, 13, 00, 47, 87),
        BYTES_TO_WORDS_8(71, 1A, 1D, 90, 29, A7, D3, AC),
        BYTES_TO_WORDS_8(23, 11, B7, 7F, 19, DA, B1, 12),
        BYTES_TO_WORDS_8(B4, 56, 54, ED, 09, 71, 2F, 15),
        BYTES_TO_WORDS_8(DF, 41, E6, 50, 7E, 6F, 5D, 0F),
        BYTES_TO_WORDS_8(28, 6D, 38, A3, 82, 1E, B9, 8C),
    /* n */
    BYTES_TO_WORDS_8(65, 65, 04, E9, 02, 32, 88, 3B),
        BYTES_TO_WORDS_8(10, C3, 7F, 6B, AF, B6, 3A, CF),
        BYTES_TO_WORDS_8(A7, 25, 04, AC, 6C, 6E, 16, 1F),
        BYTES_TO_WORDS_8(B3, 56, 54, ED, 09, 71, 2F, 15),
        BYTES_TO_WORDS_8(DF, 41, E6, 50, 7E, 6F, 5D, 0F),
        BYTES_TO_WORDS_8(28, 6D, 38, A3, 82, 1E, B9, 8C),
    /* G */
    BYTES_TO_WORDS_8(1E, AF, D4, 47, E2, B2, 87, EF),
        BYTES_TO_WORDS_8(AA, 46, D6, 36, 34, E0, 26, E8),
        BYTES_TO_WORDS_8(E8, 10, BD, 0C, FE, CA, 7F, DB),
        BYTES_TO_WORDS_8(E3, 4F, F1, 7E, E7, A3, 47, 88),
        BYTES_TO_WORDS_8(6B, 3F, C1, B7, 81, 3A, A6, A2),
        BYTES_TO_WORDS_8(FF, 45, CF, 68, F0, 64, 1C, 1D),

        BYTES_TO_WORDS_8(15, 53, 3C, 26, 41, 03, 82, 42),
        BYTES_TO_WORDS_8(11, 81, 91, 77, 21, 46, 46, 0E),
        BYTES_TO_WORDS_8(28, 29, 91, F9, 4F, 05, 9C, E1),
        BYTES_TO_WORDS_8(64, 58, EC, FE, 29, 0B, B7, 62),
        BYTES_TO_WORDS_8(52, D5, CF, 95, 8E, EB, B1, 5C),
        BYTES_TO_WORDS_8(A4, C2, F9, 20, 75, 1D, BE, 8A),
    /* b */
    BYTES_TO_WORDS_8(11, 4C, 50, FA, 96, 86, B7, 3A),
        BYTES_TO_WORDS_8(94, C9, DB, 95, 02, 39, B4, 7C),
        BYTES_TO_WORDS_8(D5, 62, EB, 3E, A5, 0E, 88, 2E),
        BYTES_TO_WORDS_8(A6, D2, DC, 07, E1, 7D, B7, 2F),
        BYTES_TO_WORDS_8(7C, 44, F0, 16, 54, B5, 39, 8B),
        BYTES_TO_WORDS_8(26, 28, CE, 22, DD, C7, A8, 04)
};
#if (uECC_PLATFORM == uECC_pic18)
static const struct uECC_Curve_rom_t curve_brainpoolP384r1 = {
    num_words_brainpoolP384r1,
    num_bytes_brainpoolP384r1,
    384, /* num_n_bits */
#if uECC_FIXED_BASE_COMB
    uECC_COMB_D_brainpoolP384r1,
#endif
#if uECC_MULTI_CURVE
    uECC_CURVE_ID_BRAINPOOL_P384R1
#endif
#if uECC_FIXED_BASE_COMB
    , comb_G_brainpoolP384r1
#endif
#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && !uECC_WEIER_VERIFY_COMB_REUSE
    , verify_G_brainpoolP384r1
#endif
#if uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
    , CURVE_FN(vli_mmod_fast_brainpoolP384r1)
#endif
#if uECC_MODN_MULT_TABLE
    , modn_inv_brainpoolP384r1
#endif
#if uECC_SUPPORTS_BRAINPOOL
    , a_brainpoolP384r1
#endif
#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
    , brainpool_p384_mont_one, brainpool_p384_mont_r2, brainpool_p384_mont_G, BRAINPOOL_P384_M0INV
#endif
#if uECC_USE_BRAINPOOL_TWIST
    , brainpool_p384_mont_twist
#endif
    , curve_blob_brainpoolP384r1
};

uECC_Curve uECC_brainpoolP384r1(void) { return (uECC_Curve)(const void *)&curve_brainpoolP384r1; }
#else
static const struct uECC_Curve_t curve_brainpoolP384r1 = {
    num_words_brainpoolP384r1,
    num_bytes_brainpoolP384r1,
    384, /* num_n_bits */
#if uECC_FIXED_BASE_COMB
    uECC_COMB_D_brainpoolP384r1,
#endif
#if uECC_MULTI_CURVE
    uECC_CURVE_ID_BRAINPOOL_P384R1,
#endif
    curve_blob_brainpoolP384r1,
    curve_blob_brainpoolP384r1 + num_words_brainpoolP384r1,
    curve_blob_brainpoolP384r1 + num_words_brainpoolP384r1 + num_words_brainpoolP384r1,
    curve_blob_brainpoolP384r1 + 3 * num_words_brainpoolP384r1 + num_words_brainpoolP384r1
#if uECC_FIXED_BASE_COMB
    , comb_G_brainpoolP384r1
#endif
#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && !uECC_WEIER_VERIFY_COMB_REUSE
    , verify_G_brainpoolP384r1
#endif
#if uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
    , CURVE_FN(vli_mmod_fast_brainpoolP384r1)
#endif
#if uECC_MODN_MULT_TABLE
    , modn_inv_brainpoolP384r1
#endif
#if uECC_SUPPORTS_BRAINPOOL
    , a_brainpoolP384r1
#endif
#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
    , brainpool_p384_mont_one, brainpool_p384_mont_r2, brainpool_p384_mont_G, BRAINPOOL_P384_M0INV
#endif
#if uECC_USE_BRAINPOOL_TWIST
    , brainpool_p384_mont_twist
#endif
};

uECC_Curve uECC_brainpoolP384r1(void) { return &curve_brainpoolP384r1; }
#endif
#else
static const struct uECC_Curve_t curve_brainpoolP384r1 = {
    num_words_brainpoolP384r1,
    num_bytes_brainpoolP384r1,
    384, /* num_n_bits */
#if uECC_FIXED_BASE_COMB
    uECC_COMB_D_brainpoolP384r1,
#endif
#if uECC_MULTI_CURVE
    uECC_CURVE_ID_BRAINPOOL_P384R1,
#endif
    {
        BYTES_TO_WORDS_8(53, EC, 07, 31, 13, 00, 47, 87),
        BYTES_TO_WORDS_8(71, 1A, 1D, 90, 29, A7, D3, AC),
        BYTES_TO_WORDS_8(23, 11, B7, 7F, 19, DA, B1, 12),
        BYTES_TO_WORDS_8(B4, 56, 54, ED, 09, 71, 2F, 15),
        BYTES_TO_WORDS_8(DF, 41, E6, 50, 7E, 6F, 5D, 0F),
        BYTES_TO_WORDS_8(28, 6D, 38, A3, 82, 1E, B9, 8C)
    },
    {
        BYTES_TO_WORDS_8(65, 65, 04, E9, 02, 32, 88, 3B),
        BYTES_TO_WORDS_8(10, C3, 7F, 6B, AF, B6, 3A, CF),
        BYTES_TO_WORDS_8(A7, 25, 04, AC, 6C, 6E, 16, 1F),
        BYTES_TO_WORDS_8(B3, 56, 54, ED, 09, 71, 2F, 15),
        BYTES_TO_WORDS_8(DF, 41, E6, 50, 7E, 6F, 5D, 0F),
        BYTES_TO_WORDS_8(28, 6D, 38, A3, 82, 1E, B9, 8C)
    },
    {
        BYTES_TO_WORDS_8(1E, AF, D4, 47, E2, B2, 87, EF),
        BYTES_TO_WORDS_8(AA, 46, D6, 36, 34, E0, 26, E8),
        BYTES_TO_WORDS_8(E8, 10, BD, 0C, FE, CA, 7F, DB),
        BYTES_TO_WORDS_8(E3, 4F, F1, 7E, E7, A3, 47, 88),
        BYTES_TO_WORDS_8(6B, 3F, C1, B7, 81, 3A, A6, A2),
        BYTES_TO_WORDS_8(FF, 45, CF, 68, F0, 64, 1C, 1D),

        BYTES_TO_WORDS_8(15, 53, 3C, 26, 41, 03, 82, 42),
        BYTES_TO_WORDS_8(11, 81, 91, 77, 21, 46, 46, 0E),
        BYTES_TO_WORDS_8(28, 29, 91, F9, 4F, 05, 9C, E1),
        BYTES_TO_WORDS_8(64, 58, EC, FE, 29, 0B, B7, 62),
        BYTES_TO_WORDS_8(52, D5, CF, 95, 8E, EB, B1, 5C),
        BYTES_TO_WORDS_8(A4, C2, F9, 20, 75, 1D, BE, 8A)
    },
    {
        BYTES_TO_WORDS_8(11, 4C, 50, FA, 96, 86, B7, 3A),
        BYTES_TO_WORDS_8(94, C9, DB, 95, 02, 39, B4, 7C),
        BYTES_TO_WORDS_8(D5, 62, EB, 3E, A5, 0E, 88, 2E),
        BYTES_TO_WORDS_8(A6, D2, DC, 07, E1, 7D, B7, 2F),
        BYTES_TO_WORDS_8(7C, 44, F0, 16, 54, B5, 39, 8B),
        BYTES_TO_WORDS_8(26, 28, CE, 22, DD, C7, A8, 04)
    }
#if uECC_FIXED_BASE_COMB
    , comb_G_brainpoolP384r1
#endif
#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && !uECC_WEIER_VERIFY_COMB_REUSE
    , verify_G_brainpoolP384r1
#endif
#if uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL > 0) && !uECC_USE_UNIFIED_MONT
    , CURVE_FN(vli_mmod_fast_brainpoolP384r1)
#endif
#if uECC_MODN_MULT_TABLE
    , modn_inv_brainpoolP384r1
#endif
#if uECC_SUPPORTS_BRAINPOOL
    , a_brainpoolP384r1
#endif
#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
    , brainpool_p384_mont_one, brainpool_p384_mont_r2, brainpool_p384_mont_G, BRAINPOOL_P384_M0INV
#endif
#if uECC_USE_BRAINPOOL_TWIST
    , brainpool_p384_mont_twist
#endif
};

uECC_Curve uECC_brainpoolP384r1(void) { return &curve_brainpoolP384r1; }
#endif

#if uECC_USE_BRAINPOOL_MONT && !uECC_USE_UNIFIED_MONT
static void vli_mmod_fast_brainpoolP384r1(uECC_word_t *result, uECC_word_t *product) {
    uECC_vli_mont_redc(result, product, CURVE_P(brainpoolP384r1), BRAINPOOL_P384_M0INV, num_words_brainpoolP384r1);
}
#endif

#endif /* uECC_SUPPORTS_brainpoolP384r1 */


/* Direct curve dispatch for doubling, curve RHS, and modular square root (avoids storing
   function pointers in struct uECC_Curve_t so --gc-sections can strip unused helpers). */
#if uECC_NEED_JACOBIAN_DBL
#if (uECC_NUM_DBL_VARIANTS == 1)
    #if uECC_SUPPORTS_A_MINUS_3
        #define curve_double_jacobian double_jacobian_default
    #elif uECC_SUPPORTS_secp256k1
        #define curve_double_jacobian double_jacobian_secp256k1
    #else
        #define curve_double_jacobian double_jacobian_generic_a
    #endif
#else
uECC_NOINLINE static void curve_double_jacobian(uECC_word_t *X1,
                                  uECC_word_t *Y1,
                                  uECC_word_t *Z1,
                                  uECC_Curve curve) {
#if uECC_SUPPORTS_secp256k1
    if (uECC_IS_SECP256K1(curve)) {
        double_jacobian_secp256k1(X1, Y1, Z1, curve);
        return;
    }
#endif
#if uECC_SUPPORTS_GENERIC_A && uECC_SUPPORTS_A_MINUS_3
    if (uECC_IS_BRAINPOOL(curve)) {
        double_jacobian_generic_a(X1, Y1, Z1, curve);
        return;
    }
    double_jacobian_default(X1, Y1, Z1, curve);
#elif uECC_SUPPORTS_GENERIC_A
    double_jacobian_generic_a(X1, Y1, Z1, curve);
#else
    double_jacobian_default(X1, Y1, Z1, curve);
#endif
}
#endif /* uECC_NUM_DBL_VARIANTS == 1 */
#endif /* uECC_NEED_JACOBIAN_DBL */


#if uECC_NEED_MOD_SQRT
#if uECC_SUPPORTS_secp224r1 && (uECC_SUPPORTS_secp160r1 || uECC_SUPPORTS_secp192r1 || \
    uECC_SUPPORTS_secp256r1 || uECC_SUPPORTS_secp256k1 || uECC_SUPPORTS_secp384r1 || \
    uECC_SUPPORTS_BRAINPOOL)
uECC_NOINLINE uECC_MAYBE_UNUSED static void curve_mod_sqrt(uECC_word_t *a, uECC_Curve curve) {
    if (uECC_IS_SECP224R1(curve)) {
        mod_sqrt_secp224r1(a, curve);
        return;
    }
    mod_sqrt_default(a, curve);
}
#elif uECC_SUPPORTS_secp224r1
    #define curve_mod_sqrt mod_sqrt_secp224r1
#else
    #define curve_mod_sqrt mod_sqrt_default
#endif
#endif /* uECC_NEED_MOD_SQRT */

#endif /* _UECC_CURVE_SPECIFIC_H_ */
