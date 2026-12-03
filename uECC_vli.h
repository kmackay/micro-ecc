/* Copyright 2015, Kenneth MacKay. Licensed under the BSD 2-clause license. */

#ifndef _UECC_VLI_H_
#define _UECC_VLI_H_

#include "uECC.h"
#include "types.h"

/* Functions for raw large-integer manipulation. These are only available
   if uECC.c is compiled with uECC_ENABLE_VLI_API defined to 1. Curve-specific
   functions (taking uECC_Curve) are only compiled when at least one Weierstrass
   curve is enabled. */
#ifndef uECC_ENABLE_VLI_API
    #define uECC_ENABLE_VLI_API 0
#endif

/* Maximum number of uECC_word_t elements required for any enabled curve (accounting
   for curve->n where larger than curve->p, e.g., secp160r1).
   Public VLI functions that allocate fixed-size internal scratch (uECC_vli_modAdd,
   uECC_vli_modSub, uECC_vli_mmod, uECC_vli_modMult, uECC_vli_modSquare,
   uECC_vli_modInv, and uECC_generate_random_int) require 1 <= num_words <= uECC_MAX_WORDS
   and safely no-op (or return 0) when num_words is out of range. Functions without
   fixed-size internal scratch (uECC_vli_clear, isZero, set, equal, cmp, rshift1, add,
   sub, mult, square) accept any num_words >= 1 and safely no-op (or return 0 / 1)
   when num_words <= 0. */
#ifndef uECC_MAX_WORDS
    #if (uECC_WORD_SIZE == 1)
        #if uECC_SUPPORTS_secp384r1 || uECC_SUPPORTS_brainpoolP384r1
            #define uECC_MAX_WORDS 48
        #elif uECC_SUPPORTS_secp256r1 || uECC_SUPPORTS_secp256k1 ||               uECC_SUPPORTS_brainpoolP256r1 || uECC_SUPPORTS_x25519 || uECC_SUPPORTS_ed25519
            #define uECC_MAX_WORDS 32
        #elif uECC_SUPPORTS_secp224r1
            #define uECC_MAX_WORDS 28
        #elif uECC_SUPPORTS_secp192r1
            #define uECC_MAX_WORDS 24
        #elif uECC_SUPPORTS_secp160r1
            #define uECC_MAX_WORDS 21 /* Due to the size of curve->n. */
        #endif
    #elif (uECC_WORD_SIZE == 2)
        #if uECC_SUPPORTS_secp384r1 || uECC_SUPPORTS_brainpoolP384r1
            #define uECC_MAX_WORDS 24
        #elif uECC_SUPPORTS_secp256r1 || uECC_SUPPORTS_secp256k1 ||               uECC_SUPPORTS_brainpoolP256r1 || uECC_SUPPORTS_x25519 || uECC_SUPPORTS_ed25519
            #define uECC_MAX_WORDS 16
        #elif uECC_SUPPORTS_secp224r1
            #define uECC_MAX_WORDS 14
        #elif uECC_SUPPORTS_secp192r1
            #define uECC_MAX_WORDS 12
        #elif uECC_SUPPORTS_secp160r1
            #define uECC_MAX_WORDS 12 /* Due to the size of curve->n. */
        #endif
    #elif (uECC_WORD_SIZE == 4)
        #if uECC_SUPPORTS_secp384r1 || uECC_SUPPORTS_brainpoolP384r1
            #define uECC_MAX_WORDS 12
        #elif uECC_SUPPORTS_secp256r1 || uECC_SUPPORTS_secp256k1 ||               uECC_SUPPORTS_brainpoolP256r1 || uECC_SUPPORTS_x25519 || uECC_SUPPORTS_ed25519
            #define uECC_MAX_WORDS 8
        #elif uECC_SUPPORTS_secp224r1
            #define uECC_MAX_WORDS 7
        #elif uECC_SUPPORTS_secp192r1
            #define uECC_MAX_WORDS 6
        #elif uECC_SUPPORTS_secp160r1
            #define uECC_MAX_WORDS 6 /* Due to the size of curve->n. */
        #endif
    #elif (uECC_WORD_SIZE == 8)
        #if uECC_SUPPORTS_secp384r1 || uECC_SUPPORTS_brainpoolP384r1
            #define uECC_MAX_WORDS 6
        #elif uECC_SUPPORTS_secp256r1 || uECC_SUPPORTS_secp256k1 ||               uECC_SUPPORTS_brainpoolP256r1 || uECC_SUPPORTS_x25519 || uECC_SUPPORTS_ed25519
            #define uECC_MAX_WORDS 4
        #elif uECC_SUPPORTS_secp224r1
            #define uECC_MAX_WORDS 4
        #elif uECC_SUPPORTS_secp192r1
            #define uECC_MAX_WORDS 3
        #elif uECC_SUPPORTS_secp160r1
            #define uECC_MAX_WORDS 3
        #endif
    #endif
#endif /* uECC_MAX_WORDS */

#ifdef __cplusplus
extern "C"
{
#endif

#if uECC_ENABLE_VLI_API

void uECC_vli_clear(uECC_word_t *vli, wordcount_t num_words);

/* Constant-time comparison to zero - secure way to compare long integers */
/* Returns 1 if vli == 0, 0 otherwise. */
uECC_word_t uECC_vli_isZero(const uECC_word_t *vli, wordcount_t num_words);

/* Returns nonzero if bit 'bit' of vli is set. */
uECC_word_t uECC_vli_testBit(const uECC_word_t *vli, bitcount_t bit);

/* Counts the number of bits required to represent vli. */
bitcount_t uECC_vli_numBits(const uECC_word_t *vli, const wordcount_t max_words);

/* Sets dest = src. */
void uECC_vli_set(uECC_word_t *dest, const uECC_word_t *src, wordcount_t num_words);

/* Constant-time comparison function - secure way to compare long integers */
/* Returns one if left == right, zero otherwise */
uECC_word_t uECC_vli_equal(const uECC_word_t *left,
                           const uECC_word_t *right,
                           wordcount_t num_words);

/* Constant-time comparison function - secure way to compare long integers */
/* Returns sign of left - right, in constant time. */
cmpresult_t uECC_vli_cmp(const uECC_word_t *left, const uECC_word_t *right, wordcount_t num_words);

/* Computes vli = vli >> 1. */
void uECC_vli_rshift1(uECC_word_t *vli, wordcount_t num_words);

/* Computes result = left + right, returning carry. Can modify in place. */
uECC_word_t uECC_vli_add(uECC_word_t *result,
                         const uECC_word_t *left,
                         const uECC_word_t *right,
                         wordcount_t num_words);

/* Computes result = left - right, returning borrow. Can modify in place. */
uECC_word_t uECC_vli_sub(uECC_word_t *result,
                         const uECC_word_t *left,
                         const uECC_word_t *right,
                         wordcount_t num_words);

/* Computes result = left * right. Result must be 2 * num_words long and must not
   overlap left or right. */
void uECC_vli_mult(uECC_word_t *result,
                   const uECC_word_t *left,
                   const uECC_word_t *right,
                   wordcount_t num_words);

/* Computes result = left^2. Result must be 2 * num_words long and must not overlap left. */
void uECC_vli_square(uECC_word_t *result, const uECC_word_t *left, wordcount_t num_words);

/* Computes result = (left + right) % mod.
   Assumes that left < mod and right < mod, and that result does not overlap mod. */
void uECC_vli_modAdd(uECC_word_t *result,
                     const uECC_word_t *left,
                     const uECC_word_t *right,
                     const uECC_word_t *mod,
                     wordcount_t num_words);

/* Computes result = (left - right) % mod.
   Assumes that left < mod and right < mod, and that result does not overlap mod. */
void uECC_vli_modSub(uECC_word_t *result,
                     const uECC_word_t *left,
                     const uECC_word_t *right,
                     const uECC_word_t *mod,
                     wordcount_t num_words);

/* Computes result = product % mod, where product is 2N words long.
   product may be overwritten as scratch; result must not overlap product or mod.
   Currently only designed to work for mod == curve->p or curve->n. */
void uECC_vli_mmod(uECC_word_t *result,
                   uECC_word_t *product,
                   const uECC_word_t *mod,
                   wordcount_t num_words);

/* Calculates result = product (mod curve->p), where product is 2 * curve->num_words
   words long (and may be overwritten as scratch). result must not overlap product. */
void uECC_vli_mmod_fast(uECC_word_t *result, uECC_word_t *product, uECC_Curve curve);

/* Computes result = (left * right) % mod.
   Currently only designed to work for mod == curve->p or curve->n. */
void uECC_vli_modMult(uECC_word_t *result,
                      const uECC_word_t *left,
                      const uECC_word_t *right,
                      const uECC_word_t *mod,
                      wordcount_t num_words);

/* Computes result = (left * right) % curve->p. */
void uECC_vli_modMult_fast(uECC_word_t *result,
                           const uECC_word_t *left,
                           const uECC_word_t *right,
                           uECC_Curve curve);

/* Computes result = left^2 % mod.
   Currently only designed to work for mod == curve->p or curve->n. */
void uECC_vli_modSquare(uECC_word_t *result,
                        const uECC_word_t *left,
                        const uECC_word_t *mod,
                        wordcount_t num_words);

/* Computes result = left^2 % curve->p. */
void uECC_vli_modSquare_fast(uECC_word_t *result, const uECC_word_t *left, uECC_Curve curve);

/* Computes result = (1 / input) % mod. mod must be odd (num_words <= uECC_MAX_WORDS)
   and input < mod. Produces 0 if input == 0.
   Note: only guaranteed constant-time when compiled with uECC_CONSTANT_TIME != 0 (or
   with uECC_SAFEGCD != 0 and uECC_SAFEGCD_VT == 0). */
void uECC_vli_modInv(uECC_word_t *result,
                     const uECC_word_t *input,
                     const uECC_word_t *mod,
                     wordcount_t num_words);

#if uECC_SUPPORT_COMPRESSED_POINT
/* Calculates a = sqrt(a) (mod curve->p) */
void uECC_vli_mod_sqrt(uECC_word_t *a, uECC_Curve curve);
#endif

/* Converts an integer in uECC native format to big-endian bytes.
   bytes must not overlap native. */
void uECC_vli_nativeToBytes(uint8_t *bytes, int num_bytes, const uECC_word_t *native);
/* Converts big-endian bytes to an integer in uECC native format.
   native must not overlap bytes. */
void uECC_vli_bytesToNative(uECC_word_t *native, const uint8_t *bytes, int num_bytes);

unsigned uECC_curve_num_words(uECC_Curve curve);
unsigned uECC_curve_num_bytes(uECC_Curve curve);
unsigned uECC_curve_num_bits(uECC_Curve curve);
unsigned uECC_curve_num_n_words(uECC_Curve curve);
unsigned uECC_curve_num_n_bytes(uECC_Curve curve);
unsigned uECC_curve_num_n_bits(uECC_Curve curve);

/* On PIC18, these return pointers into a RAM copy of the curve parameters, which stay valid until
   a uECC function is called with a different curve. Also on PIC18, all uECC_word_t pointers
   passed to the functions in this file must point to RAM. */
const uECC_word_t *uECC_curve_p(uECC_Curve curve);
const uECC_word_t *uECC_curve_n(uECC_Curve curve);
const uECC_word_t *uECC_curve_G(uECC_Curve curve);
const uECC_word_t *uECC_curve_b(uECC_Curve curve);

/* Checks whether point (X followed by Y, each curve->num_words long) is a valid
   affine point on curve (not infinity, coordinates < p, on curve). Returns 1 if valid, 0 otherwise. */
int uECC_valid_point(const uECC_word_t *point, uECC_Curve curve);

/* Adds two points P and Q: result = P + Q.
   Points are represented by the X coordinate followed by the Y coordinate in the same
   array, both coordinates are curve->num_words long. The point at infinity is represented
   as all zeros (0, 0). Handles P == Q, P == -Q, and P or Q at infinity; result may
   overlap P and/or Q. */
void uECC_point_add(uECC_word_t *result,
                    const uECC_word_t *P,
                    const uECC_word_t *Q,
                    uECC_Curve curve);

/* Multiplies a point by a scalar. Points are represented by the X coordinate followed by
   the Y coordinate in the same array, both coordinates are curve->num_words long. Note
   that scalar must be uECC_curve_num_n_words(curve) words long (NOT uECC_curve_num_words(curve)).
   The edge-case scalars 1, n - 2, and n - 1 (where n is the curve order) are not supported
   when uECC_MULT_WINDOW is 0 (the Co-Z Montgomery ladder path) and will produce an all-zero
   result. When uECC_CONSTANT_TIME is 0, an RNG must be set via uECC_set_rng() for random Z
   blinding (otherwise produces an all-zero result); when uECC_CONSTANT_TIME is nonzero, an RNG
   is optional and still used for Z blinding if set.
   result must not overlap point or scalar. */
void uECC_point_mult(uECC_word_t *result,
                     const uECC_word_t *point,
                     const uECC_word_t *scalar,
                     uECC_Curve curve);

/* Generates a random integer in the range 0 < random < top.
   Both random and top have num_words words.
   Returns 1 on success, 0 if no RNG is set or generation fails. */
int uECC_generate_random_int(uECC_word_t *random,
                             const uECC_word_t *top,
                             wordcount_t num_words);

#endif /* uECC_ENABLE_VLI_API */

#ifdef __cplusplus
} /* end of extern "C" */
#endif

#endif /* _UECC_VLI_H_ */
