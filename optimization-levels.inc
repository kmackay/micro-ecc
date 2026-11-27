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
#define uECC_IS_ARM \
    ((uECC_PLATFORM == uECC_arm) || (uECC_PLATFORM == uECC_arm_thumb) || \
     (uECC_PLATFORM == uECC_arm_thumb2))

/* Word sizes needed by the enabled curves on 32-bit targets (secp160r1 needs 5 words for p and
   6 words for its 161-bit order n). */
#define uECC_ARM_NEED_5 (uECC_SUPPORTS_secp160r1)
#define uECC_ARM_NEED_6 (uECC_SUPPORTS_secp160r1 || uECC_SUPPORTS_secp192r1)
#define uECC_ARM_NEED_7 (uECC_SUPPORTS_secp224r1)
#define uECC_ARM_NEED_8 (uECC_SUPPORTS_secp256r1 || uECC_SUPPORTS_secp256k1)
#define uECC_ARM_NUM_SIZES (uECC_ARM_NEED_5 + uECC_ARM_NEED_6 + uECC_ARM_NEED_7 + uECC_ARM_NEED_8)

/* ---- Assembly implementation tiers (levels >= 1; ignored on platforms without them) ---- */

/* uECC_ASM_MMOD - Selects the fast reduction modulo p:
   0 - C fast reductions (with uECC_MMOD_COMPACT, smaller variable-time versions on 32-bit).
   1 - constant-time assembly reductions.
   2 - same as 1, with larger and faster versions where available (PIC18 secp256k1). */
#ifndef uECC_ASM_MMOD
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_ASM_MMOD 0
    #elif uECC_IS_ARM
        #define uECC_ASM_MMOD (!uECC_ARM_COMPACT_L1)
    #elif (uECC_PLATFORM == uECC_pic18)
        #define uECC_ASM_MMOD ((uECC_OPTIMIZATION_LEVEL >= 3) ? 2 : (uECC_OPTIMIZATION_LEVEL >= 2))
    #elif (uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_msp430) || \
          (uECC_PLATFORM == uECC_pic24)
        #define uECC_ASM_MMOD (uECC_OPTIMIZATION_LEVEL >= 2)
    #elif (uECC_PLATFORM == uECC_mips) || (uECC_PLATFORM == uECC_dspic33a)
        #define uECC_ASM_MMOD 1
    #else
        #define uECC_ASM_MMOD 0
    #endif
#endif

/* uECC_MMOD_COMPACT - If nonzero (32-bit targets with uECC_ASM_MMOD == 0 and
   uECC_CONSTANT_TIME == 0), uses smaller, variable-time C fast reductions. */
#ifndef uECC_MMOD_COMPACT
    #define uECC_MMOD_COMPACT uECC_ARM_COMPACT_L1
#endif
#if uECC_MMOD_COMPACT && uECC_CONSTANT_TIME
    #error "uECC_MMOD_COMPACT (variable-time reductions) cannot be used with uECC_CONSTANT_TIME"
#endif

/* uECC_MODN_GENERIC - If nonzero, the arithmetic mod n in uECC_sign() and uECC_verify() uses the
   generic uECC_vli_modMult() (shift-and-subtract reduction) instead of Montgomery multiplication
   (smaller on some targets, but slower). Always 1 at level 0. */
#ifndef uECC_MODN_GENERIC
    #define uECC_MODN_GENERIC ((uECC_OPTIMIZATION_LEVEL == 0) || uECC_ARM_COMPACT_L1)
#endif
#if (uECC_OPTIMIZATION_LEVEL == 0) && !uECC_MODN_GENERIC
    #error "uECC_MODN_GENERIC=0 is not supported at optimization level 0"
#endif

/* uECC_ASM_MULT_UNROLL - If nonzero, multiplication and squaring use fully unrolled (or
   Karatsuba) assembly for each enabled curve size. Otherwise compact looped assembly is used
   (C on Cortex-M3/M4 and ARM). */
#ifndef uECC_ASM_MULT_UNROLL
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_ASM_MULT_UNROLL 0
    #elif uECC_IS_ARM32_OR_THUMB2 || (uECC_PLATFORM == uECC_mips) || \
          (uECC_PLATFORM == uECC_dspic33a)
        #define uECC_ASM_MULT_UNROLL (uECC_OPTIMIZATION_LEVEL >= 2)
    #else
        #define uECC_ASM_MULT_UNROLL (uECC_OPTIMIZATION_LEVEL >= 3)
    #endif
#endif

/* uECC_ASM_ADDSUB_UNROLL - If nonzero, addition and subtraction (and on ARM and MSP430 the
   1-bit right shift; on PIC24 also modular addition and subtraction) use unrolled assembly
   for each enabled curve size (ARM, AVR, MSP430, PIC24). */
#ifndef uECC_ASM_ADDSUB_UNROLL
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_ASM_ADDSUB_UNROLL 0
    #elif uECC_IS_ARM
        #define uECC_ASM_ADDSUB_UNROLL ((uECC_OPTIMIZATION_LEVEL >= 2) || (uECC_ARM_NUM_SIZES == 1))
    #elif (uECC_PLATFORM == uECC_avr)
        #define uECC_ASM_ADDSUB_UNROLL (uECC_OPTIMIZATION_LEVEL >= 4)
    #elif (uECC_PLATFORM == uECC_msp430)
        #define uECC_ASM_ADDSUB_UNROLL \
            (uECC_OPTIMIZATION_LEVEL >= ((uECC_MSP430_HWMULT != 0) ? 2 : 3))
    #elif (uECC_PLATFORM == uECC_pic24)
        #define uECC_ASM_ADDSUB_UNROLL (uECC_OPTIMIZATION_LEVEL >= 3)
    #else
        #define uECC_ASM_ADDSUB_UNROLL 0
    #endif
#endif

/* uECC_ASM_MODADDSUB - If nonzero, modular addition and subtraction use fused / unrolled
   assembly (ARM and Thumb-2, AVR and MSP430 with uECC_ASM_ADDSUB_UNROLL; MIPS; dsPIC33A with
   uECC_ASM_MULT_UNROLL and uECC_CONSTANT_TIME). */
#ifndef uECC_ASM_MODADDSUB
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_ASM_MODADDSUB 0
    #elif (uECC_PLATFORM == uECC_arm) || (uECC_PLATFORM == uECC_arm_thumb2) || \
          (uECC_PLATFORM == uECC_dspic33a)
        #define uECC_ASM_MODADDSUB (uECC_OPTIMIZATION_LEVEL >= 2)
    #elif (uECC_PLATFORM == uECC_avr)
        #define uECC_ASM_MODADDSUB (uECC_OPTIMIZATION_LEVEL >= 5)
    #elif (uECC_PLATFORM == uECC_msp430)
        #define uECC_ASM_MODADDSUB \
            (uECC_OPTIMIZATION_LEVEL >= ((uECC_MSP430_HWMULT != 0) ? 2 : 5))
    #elif (uECC_PLATFORM == uECC_mips)
        #define uECC_ASM_MODADDSUB (uECC_OPTIMIZATION_LEVEL >= 3)
    #else
        #define uECC_ASM_MODADDSUB 0
    #endif
#endif

/* uECC_AVR_UNROLL_MISC - If nonzero (AVR), uECC_vli_clear, uECC_vli_set and uECC_vli_rshift1
   use unrolled assembly. */
#ifndef uECC_AVR_UNROLL_MISC
    #define uECC_AVR_UNROLL_MISC (uECC_OPTIMIZATION_LEVEL >= 5)
#endif

/* uECC_S14_FAST - If nonzero, the 14-bit-limb safegcd inversion (uECC_SAFEGCD == 2) shrinks
   f and g as they get shorter (8/16-bit targets) and uses a faster AVR inner loop. */
#ifndef uECC_S14_FAST
    #define uECC_S14_FAST (uECC_OPTIMIZATION_LEVEL >= 3)
#endif

/* ---- Per-architecture optimization defaults (see uECC.h and README.md) ---- */

/* uECC_P256_MONTGOMERY - If enabled (defined as nonzero) and uECC_SUPPORTS_secp256r1 is enabled
   at optimization level >= 1, secp256r1 field arithmetic uses Montgomery representation with a
   zero-multiply 96-bit block Montgomery reduction (~35-65% faster reduction, smaller code on
   most platforms, and little or no extra stack). Public APIs (including uECC_vli.h) still use
   standard representation.
   If not defined, automatically set to 1 at level >= 1 on dsPIC33A and generic C platforms,
   and at level >= 2 on all other platforms (0 at level 0). */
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

/* uECC_SQUARE_FUNC - If enabled (defined as nonzero), this will cause a specific function to be
used for (scalar) squaring instead of the generic multiplication function. This can make things
faster, at the cost of increased code size.
If not defined, automatically set based on uECC_PLATFORM and uECC_OPTIMIZATION_LEVEL. */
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

/* uECC_SAFEGCD - Selects the modular inversion (uECC_vli_modInv()) implementation:
   0 - binary extended Euclidean algorithm (variable-time).
   1 - constant-time safegcd with signed 30-bit limbs (needs a fast 32x32->64-bit
       multiply; not supported on AVR or PIC18).
   2 - constant-time safegcd with signed 14-bit limbs (only needs 16x16->32-bit
       multiplies). Intended for 8-bit, 16-bit, and Thumb-1 targets when
       uECC_CONSTANT_TIME is enabled.
If uECC_SAFEGCD is not explicitly defined then it is automatically set based on your
platform, uECC_OPTIMIZATION_LEVEL, and uECC_CONSTANT_TIME. */
/* uECC_SAFEGCD_VT - If nonzero (and uECC_SAFEGCD is 1 or 2), uses a variable-time safegcd
   variant ("divsteps_var" with early exit and shrinking f/g length) for inversions of public
   data (signature verification, window table normalization) and, when uECC_CONSTANT_TIME is 0,
   for all inversions. On AVR, PIC18, PIC24, Cortex-M0+, and MSP430 MPY32, also enables
   uECC_SAFEGCD=2 at optimization level 5 when uECC_CONSTANT_TIME is 0. Disabled (0) by default. */
#ifndef uECC_SAFEGCD_VT
    #define uECC_SAFEGCD_VT 0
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
        #elif uECC_SAFEGCD_VT && ((uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18) || \
               (uECC_PLATFORM == uECC_pic24) || (uECC_PLATFORM == uECC_arm_thumb) || \
               ((uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT != 0))) && \
              (uECC_OPTIMIZATION_LEVEL >= 5)
            #define uECC_SAFEGCD 2
        #else
            #define uECC_SAFEGCD 0
        #endif
    #endif
#endif

/* uECC_MODINV_PUB_BINARY - If nonzero, public-data inversions use the binary extended Euclidean
   algorithm instead of safegcd (fastest variable-time option on MSP430 without HWMULT). */
#ifndef uECC_MODINV_PUB_BINARY
    #if uECC_SAFEGCD_VT && (uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT == 0) && \
        (uECC_SAFEGCD == 2) && (uECC_OPTIMIZATION_LEVEL >= 2)
        #define uECC_MODINV_PUB_BINARY 1
    #else
        #define uECC_MODINV_PUB_BINARY 0
    #endif
#endif

/* uECC_FIXED_BASE_COMB - Precomputed signed fixed-base comb for G (speeds up uECC_make_key,
   uECC_compute_public_key and uECC_sign by ~2.5-3.5x in constant time):
   0 - disabled (uses general EccPoint_mult, smallest code size).
   1 - 1-table 8-point signed comb (320-512 bytes ROM per enabled curve).
   2 - 2-table 16-point signed comb (640-1024 bytes ROM per enabled curve).
If not defined, automatically set based on uECC_PLATFORM and uECC_OPTIMIZATION_LEVEL
(0 at levels 0-2, 1 at levels 3-4 or level 4 depending on platform, and 2 at level 5). */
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

/* uECC_COMB_TEETH - Number of teeth in the fixed-base signed comb for G (4 or 5).
   4 teeth = 8 points per table (512 B per 256-bit table); 5 teeth = 16 points per table
   (1024 B per 256-bit table). uECC_FIXED_BASE_COMB = c selects 2^(c-1) tables (1, 2, or 4).
   Defaults to 4 (opt-in to 5 via -DuECC_COMB_TEETH=5). */
#ifndef uECC_COMB_TEETH
    #define uECC_COMB_TEETH 4
#endif
#if uECC_FIXED_BASE_COMB
    #define uECC_COMB_TABLES (1 << (uECC_FIXED_BASE_COMB - 1))
    #define uECC_COMB_PTS (1 << (uECC_COMB_TEETH - 1))
    #if (uECC_COMB_TEETH != 4) && (uECC_COMB_TEETH != 5)
        #error "uECC_COMB_TEETH must be 4 or 5"
    #endif
    #if (uECC_FIXED_BASE_COMB > 3)
        #error "uECC_FIXED_BASE_COMB must be 0..3"
    #endif
#endif

/* uECC_COMB_SELECT_FAST - Selects the constant-time comb table selection implementation:
   0 - baseline (small AVR/PIC18 asm for 4-teeth; portable loop for other platforms).
   1 - portable unrolled register-accumulated C scan.
   2 - platform-specific inline assembly scan (Thumb-2, Thumb-1, MSP430, PIC24/dsPIC33A, MIPS,
       AVR, PIC18), falling back to 1 on other platforms.
   Disabled (0) by default. */
#ifndef uECC_COMB_SELECT_FAST
    #define uECC_COMB_SELECT_FAST 0
#endif

/* uECC_ARM_SELC_MLA - If nonzero on Thumb-2 (Cortex-M3/M4) with uECC_COMB_SELECT_FAST==2,
   uses MUL/MLA instead of AND/ORR for comb table selection. */
#ifndef uECC_ARM_SELC_MLA
    #define uECC_ARM_SELC_MLA 0
#endif

/* uECC_DBL_3M5S - Selects the a = -3 Jacobian doubling formula:
   0 - Reordered copy-free 4M + 4S (best when squaring is close to multiplication).
   1 - dbl-2001-b 3M + 5S without halving (best when S/M <= ~0.7). */
#ifndef uECC_DBL_3M5S
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_DBL_3M5S 0
    #elif (uECC_PLATFORM == uECC_pic18) || \
          ((uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT == 0))
        #define uECC_DBL_3M5S 1
    #elif !uECC_CONSTANT_TIME && \
          ((uECC_PLATFORM == uECC_arm_thumb) || (uECC_PLATFORM == uECC_avr) || \
           (uECC_PLATFORM == uECC_pic24))
        #define uECC_DBL_3M5S 1
    #else
        #define uECC_DBL_3M5S 0
    #endif
#endif

/* uECC_MODHALF_SINGLE_PASS - If 1, compute a / 2 mod p in a single double-word pass
   (faster and smaller on MIPS). */
#ifndef uECC_MODHALF_SINGLE_PASS
    #if (uECC_PLATFORM == uECC_mips)
        #define uECC_MODHALF_SINGLE_PASS 1
    #else
        #define uECC_MODHALF_SINGLE_PASS 0
    #endif
#endif

/* uECC_MADD_HMV - Selects the affine-to-Jacobian mixed addition formula for window/comb loops:
   0 - madd-2007-bl (7M + 4S, 5 modAdd + 9 modSub, 5 temporaries; best when S << M).
   1 - madd-2004-hmv (8M + 3S, 1 modAdd + 6 modSub, 4 temporaries). */
#ifndef uECC_MADD_HMV
    #if (uECC_PLATFORM == uECC_arm_thumb) || (uECC_PLATFORM == uECC_pic18) || \
        ((uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT == 0))
        #define uECC_MADD_HMV 0
    #else
        #define uECC_MADD_HMV 1
    #endif
#endif

/* uECC_SELW_TREE - If 1, use a 3-mask binary tree for constant-time window table selection
   (fewer live masks and smaller code on all targets except PIC18). */
#ifndef uECC_SELW_TREE
    #if (uECC_PLATFORM == uECC_pic18)
        #define uECC_SELW_TREE 0
    #else
        #define uECC_SELW_TREE 1
    #endif
#endif

/* uECC_MULT_WINDOW - Selects the constant-time variable-base scalar multiplication algorithm
   used by uECC_shared_secret() (and uECC_make_key()/uECC_sign() when uECC_FIXED_BASE_COMB is 0):
   0 - Co-Z Montgomery ladder (smallest code size and stack/RAM).
   3 - 3-bit regular signed-digit windowed Jacobian (stores {3P, 5P, 7P} in RAM via one batch
       inversion; ~4-14% faster secp256r1 ECDH / ~10-20% faster secp256k1 ECDH,
       ~180-460 bytes more stack/RAM than 0).
   4 - 4-bit regular signed-digit windowed Jacobian (stores {3P..15P} in RAM via one batch
       inversion; ~8-20% faster secp256r1 ECDH / ~14-28% faster secp256k1 ECDH, similar code size
       to 3, ~560-850 bytes more stack/RAM than 0).
If not defined, automatically set based on uECC_PLATFORM and uECC_OPTIMIZATION_LEVEL. */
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

#if uECC_MULT_WINDOW && (uECC_MULT_WINDOW != 3) && (uECC_MULT_WINDOW != 4)
    #error "uECC_MULT_WINDOW must be 0, 3, or 4"
#endif

/* uECC_SECP256K1_GLV - If enabled (defined as nonzero) and uECC_SUPPORTS_secp256k1 is enabled,
   uECC_verify() uses the secp256k1 GLV endomorphism to halve point doublings from 255 to 128:
   - With uECC_VERIFY_METHOD 0 or 1: 2x JSF (~1.41-1.71x faster than method 0; ~900-1050 B more
     stack/RAM than method 0).
   - With uECC_VERIFY_METHOD 2: 4x 4-bit wNAF (~1.57-1.88x faster than method 0; ~800-850 B more
     stack/RAM than method 0, and slightly smaller code than GLV + method 1).
   Adds ~1.6-5.5 KB code (depending on architecture and whether other curves are enabled) plus
   192 B of constants in ROM/PROGMEM. Disabled (0) by default. */
#ifndef uECC_SECP256K1_GLV
    #define uECC_SECP256K1_GLV 0
#endif

/* uECC_SECP256K1_GLV_ECDH - If enabled (nonzero) and uECC_SUPPORTS_secp256k1 and
   uECC_MULT_WINDOW are enabled, uECC_shared_secret() on secp256k1 uses constant-time GLV
   endomorphism decomposition (k = k1 + k2 * lambda mod n) to halve point doublings (~27-32%
   faster secp256k1 ECDH, +0.7-2.1 KB code). Disabled (0) by default. */
#ifndef uECC_SECP256K1_GLV_ECDH
    #define uECC_SECP256K1_GLV_ECDH 0
#endif

/* uECC_VERIFY_METHOD - Selects the multi-scalar multiplication algorithm in uECC_verify():
   0 - binary Shamir's trick with {G, Q, G+Q} (smallest code size and stack/RAM).
   1 - Solinas Joint Sparse Form with {G, Q, G+Q, G-Q} (~12-18% faster verification,
       ~0.6-1.9 KB more code, ~130-280 bytes more stack/RAM than method 0).
   2 - interleaved 4-bit wNAF with {1,3,5,7}G and {1,3,5,7}Q (~17-24% faster verification,
       ~0.2-1.0 KB more code than method 1, 0 ROM tables, ~500-850 bytes more stack/RAM
       than method 0).
   3 - interleaved left-to-right wMOF (on-the-fly digits, no digit buffers): odd multiples
       of G from a precomputed ROM table (uECC_VERIFY_G_WINDOW) and odd multiples of Q in RAM
       (uECC_VERIFY_Q_WINDOW) built with one batch inversion.
If not defined, automatically set based on uECC_PLATFORM and uECC_OPTIMIZATION_LEVEL. */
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

/* uECC_VERIFY_G_WINDOW - wMOF window width for G with uECC_VERIFY_METHOD 3: the ROM table
   holds 2^(W-2) affine points {1, 3, ..., 2^(W-1) - 1} * G per enabled curve (4..8). */
#ifndef uECC_VERIFY_G_WINDOW
    #if (uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT == 0)
        #define uECC_VERIFY_G_WINDOW 5
    #else
        #define uECC_VERIFY_G_WINDOW 6
    #endif
#endif
/* uECC_VERIFY_Q_WINDOW - wMOF window width for Q with uECC_VERIFY_METHOD 3: 2^(W-2) - 1
   extra affine points {3, 5, ..., 2^(W-1) - 1} * Q are kept on the stack (3..5). */
#ifndef uECC_VERIFY_Q_WINDOW
    #define uECC_VERIFY_Q_WINDOW 4
#endif
#if (uECC_VERIFY_METHOD == 3)
    #if (uECC_VERIFY_G_WINDOW < 4) || (uECC_VERIFY_G_WINDOW > 8)
        #error "uECC_VERIFY_G_WINDOW must be 4..8"
    #endif
    #if (uECC_VERIFY_Q_WINDOW < 3) || (uECC_VERIFY_Q_WINDOW > 5)
        #error "uECC_VERIFY_Q_WINDOW must be 3..5"
    #endif
#endif

/* uECC_VERIFY_NO_FINAL_INV - If nonzero, uECC_verify() checks the Jacobian result directly
   (X == r * Z^2 or X == (r + n) * Z^2 mod p) instead of computing a final field inversion 1/Z.
   Disabled (0) by default. */
#ifndef uECC_VERIFY_NO_FINAL_INV
    #define uECC_VERIFY_NO_FINAL_INV 0
#endif

/* uECC_MODN_MULT - Selects the Montgomery multiplication mod n used by uECC_sign() and
   uECC_verify() at levels >= 1 (except ARM level 1 with uECC_CONSTANT_TIME=0, which uses the
   generic uECC_vli_modMult()):
   0 - word-serial Montgomery multiplication in C.
   1 - full-width Montgomery multiplication on uECC_vli_mult() (3 multiplications), with
       1 / n mod R computed at run time (a few more multiplications per signature).
   2 - same as 1, with 1 / n mod R precomputed per enabled curve (20-32 bytes ROM each).
   The default is 2, except on ARM / Thumb-2 (e.g. Cortex-M3/M4), where 0 is used: there the C
   version is already fast, a secp256r1-only build would link uECC_vli_mult() just for this
   (+340-860 bytes), and the extra caller stops GCC from inlining uECC_vli_mult() into
   vli_field_mult() (other curves: ECDH and key generation 0.4-1.6% slower). */
#ifndef uECC_MODN_MULT
    #if (uECC_PLATFORM == uECC_arm) || (uECC_PLATFORM == uECC_arm_thumb2)
        #define uECC_MODN_MULT 0
    #elif ((uECC_PLATFORM == uECC_pic24) || \
           ((uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT == 0))) && \
          (uECC_OPTIMIZATION_LEVEL < 3)
        #define uECC_MODN_MULT 0
    #elif (uECC_PLATFORM == uECC_dspic33a) && (uECC_OPTIMIZATION_LEVEL < 2)
        #define uECC_MODN_MULT 0
    #elif (uECC_PLATFORM == uECC_mips) && (uECC_OPTIMIZATION_LEVEL < 4)
        #define uECC_MODN_MULT 0
    #else
        #define uECC_MODN_MULT 2
    #endif
#endif
#define uECC_MODN_MULT_TABLE ((uECC_MODN_MULT == 2) && !uECC_MODN_GENERIC)

#define uECC_USE_P256_MONT \
    (uECC_SUPPORTS_secp256r1 && (uECC_OPTIMIZATION_LEVEL > 0) && uECC_P256_MONTGOMERY)

#define uECC_USE_SECP256K1_GLV (uECC_SECP256K1_GLV && uECC_SUPPORTS_secp256k1)
#define uECC_USE_SECP256K1_GLV_ECDH (uECC_SECP256K1_GLV_ECDH && uECC_SUPPORTS_secp256k1 && uECC_MULT_WINDOW)
#define uECC_NEED_NON_GLV_VERIFY (!(uECC_USE_SECP256K1_GLV && uECC_ONLY_SECP256K1))

/* uECC_ARM_P256_FUSED_MULTICURVE - If nonzero on ARM Thumb-2 with UMAAL (Cortex-M4), enables
   the fused secp256r1 Montgomery multiply/square in multi-curve builds (not only secp256r1-only).
   Disabled (0) by default. */
#ifndef uECC_ARM_P256_FUSED_MULTICURVE
    #define uECC_ARM_P256_FUSED_MULTICURVE 0
#endif

/* uECC_ARM_P256_FUSED - If nonzero on ARM / Thumb-2 (with uECC_ASM_MMOD and secp256r1
   Montgomery arithmetic), secp256r1 field multiplication and squaring use fused Montgomery
   multiply/square routines. Defaults to 1 at level >= 2 in secp256r1-only builds (or with
   uECC_ARM_P256_FUSED_MULTICURVE). */
#ifndef uECC_ARM_P256_FUSED
    #define uECC_ARM_P256_FUSED \
        ((uECC_OPTIMIZATION_LEVEL >= 2) && (uECC_ONLY_SECP256R1 || uECC_ARM_P256_FUSED_MULTICURVE))
#endif

/* uECC_PIC18_HELPERS - Enables small PIC18 assembly helpers (vli_set, vli_clear, vli_isZero,
   vli_cmp_unsafe). Individual sub-toggles may be overridden independently. Disabled (0) by default. */
#ifndef uECC_PIC18_HELPERS
    #define uECC_PIC18_HELPERS 0
#endif
#ifndef uECC_PIC18_ASM_SET
    #define uECC_PIC18_ASM_SET uECC_PIC18_HELPERS
#endif
#ifndef uECC_PIC18_ASM_CLEAR
    #define uECC_PIC18_ASM_CLEAR uECC_PIC18_HELPERS
#endif
#ifndef uECC_PIC18_ASM_ISZERO
    #define uECC_PIC18_ASM_ISZERO uECC_PIC18_HELPERS
#endif
#ifndef uECC_PIC18_ASM_CMP_UNSAFE
    #define uECC_PIC18_ASM_CMP_UNSAFE uECC_PIC18_HELPERS
#endif

/* uECC_MSP430_HELPERS - Enables small MSP430 assembly helpers (vli_set, vli_isZero).
   Individual sub-toggles may be overridden independently. Disabled (0) by default. */
#ifndef uECC_MSP430_HELPERS
    #define uECC_MSP430_HELPERS 0
#endif
#ifndef uECC_MSP430_ASM_SET
    #define uECC_MSP430_ASM_SET uECC_MSP430_HELPERS
#endif
#ifndef uECC_MSP430_ASM_ISZERO
    #define uECC_MSP430_ASM_ISZERO uECC_MSP430_HELPERS
#endif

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
    #if (uECC_SAFEGCD == 2) && !uECC_CONSTANT_TIME && !uECC_SAFEGCD_VT && \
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
        #if (uECC_MULT_WINDOW == 3) && uECC_ONLY_SECP160R1
            #warning "uECC_MULT_WINDOW=3 is larger and slower than uECC_MULT_WINDOW=0 on ARM UMAAL for secp160r1"
        #endif
        #if (uECC_MULT_WINDOW == 4) && uECC_ONLY_SECP160R1
            #warning "uECC_MULT_WINDOW=4 is larger and slower than uECC_MULT_WINDOW=0 on ARM UMAAL for secp160r1"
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

#if uECC_FIXED_BASE_COMB || uECC_USE_SECP256K1_GLV || uECC_USE_SECP256K1_GLV_ECDH || uECC_USE_P256_MONT || uECC_MODN_MULT_TABLE || (uECC_VERIFY_METHOD == 3)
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
