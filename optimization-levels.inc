#define uECC_NEED_MOD_SQRT (uECC_SUPPORT_COMPRESSED_POINT || uECC_SUPPORT_RECOVER_PUBKEY)
#define uECC_SUPPORTS_BRAINPOOL \
    ((uECC_SUPPORTS_brainpoolP256r1 != 0) || (uECC_SUPPORTS_brainpoolP384r1 != 0))
#define uECC_NUM_WEIERSTRASS_CURVES ( \
    (uECC_SUPPORTS_secp160r1 != 0) + (uECC_SUPPORTS_secp192r1 != 0) + \
    (uECC_SUPPORTS_secp224r1 != 0) + (uECC_SUPPORTS_secp256r1 != 0) + \
    (uECC_SUPPORTS_secp256k1 != 0) + (uECC_SUPPORTS_secp384r1 != 0) + \
    (uECC_SUPPORTS_brainpoolP256r1 != 0) + (uECC_SUPPORTS_brainpoolP384r1 != 0))
#define uECC_HAS_WEIERSTRASS (uECC_NUM_WEIERSTRASS_CURVES > 0)
#define uECC_HAS_ECDSA (uECC_HAS_WEIERSTRASS && (uECC_SUPPORTS_ECDSA != 0))
#define uECC_NEED_BUILTIN_SHA512 ((uECC_SUPPORTS_ed25519 && uECC_ED25519_BUILTIN_SHA512) || (uECC_SUPPORTS_SHA512 != 0))
#define uECC_NEED_BUILTIN_SHA (uECC_NEED_BUILTIN_SHA512 || (uECC_SUPPORTS_SHA256 != 0))
#define uECC_SUPPORTS_CURVE25519 ((uECC_SUPPORTS_x25519 != 0) || (uECC_SUPPORTS_ed25519 != 0))
#define uECC_NUM_CURVES (uECC_NUM_WEIERSTRASS_CURVES + (uECC_SUPPORTS_x25519 != 0) + (uECC_SUPPORTS_ed25519 != 0))
#define uECC_MULTI_CURVE (uECC_NUM_WEIERSTRASS_CURVES > 1)
#define uECC_SINGLE_CURVE (uECC_HAS_WEIERSTRASS && !uECC_MULTI_CURVE)
#define uECC_SUPPORTS_A_MINUS_3 \
    ((uECC_SUPPORTS_secp160r1 != 0) || (uECC_SUPPORTS_secp192r1 != 0) || \
     (uECC_SUPPORTS_secp224r1 != 0) || (uECC_SUPPORTS_secp256r1 != 0) || \
     (uECC_SUPPORTS_secp384r1 != 0))
#define uECC_NUM_DBL_VARIANTS \
    (uECC_SUPPORTS_A_MINUS_3 + (uECC_SUPPORTS_secp256k1 != 0) + uECC_SUPPORTS_BRAINPOOL)
#define uECC_ONLY_CURVE25519 (uECC_SUPPORTS_CURVE25519 && !uECC_HAS_WEIERSTRASS)
#define uECC_ONLY_X25519 ((uECC_SUPPORTS_x25519 != 0) && !uECC_HAS_WEIERSTRASS && !(uECC_SUPPORTS_ed25519 != 0))

#if (uECC_OPTIMIZATION_LEVEL < 0) || (uECC_OPTIMIZATION_LEVEL > 6)
    #error "uECC_OPTIMIZATION_LEVEL must be 0..6"
#endif
#if uECC_CONSTANT_TIME && (uECC_OPTIMIZATION_LEVEL == 0)
    #error "uECC_CONSTANT_TIME=1 requires uECC_OPTIMIZATION_LEVEL >= 1"
#endif
#if (uECC_NUM_CURVES == 0)
    #error "At least one curve must be enabled"
#endif
#if (uECC_RNG_MAX_TRIES <= 0)
    #error "uECC_RNG_MAX_TRIES must be > 0"
#endif
#if !uECC_SUPPORTS_ECDSA && uECC_SUPPORT_RECOVER_PUBKEY
    #error "uECC_SUPPORT_RECOVER_PUBKEY=1 requires uECC_SUPPORTS_ECDSA=1"
#endif
#if !uECC_SUPPORTS_ECDSA && uECC_SUPPORT_NORMALIZE_SIGNATURE
    #error "uECC_SUPPORT_NORMALIZE_SIGNATURE=1 requires uECC_SUPPORTS_ECDSA=1"
#endif

#define uECC_ONLY_SECP160R1 (uECC_SUPPORTS_secp160r1 && \
    !uECC_SUPPORTS_secp192r1 && !uECC_SUPPORTS_secp224r1 && \
    !uECC_SUPPORTS_secp256r1 && !uECC_SUPPORTS_secp256k1 && \
    !uECC_SUPPORTS_secp384r1 && !uECC_SUPPORTS_BRAINPOOL)
#define uECC_ONLY_SECP192R1 (uECC_SUPPORTS_secp192r1 && \
    !uECC_SUPPORTS_secp160r1 && !uECC_SUPPORTS_secp224r1 && \
    !uECC_SUPPORTS_secp256r1 && !uECC_SUPPORTS_secp256k1 && \
    !uECC_SUPPORTS_secp384r1 && !uECC_SUPPORTS_BRAINPOOL)
#define uECC_ONLY_SECP224R1 (uECC_SUPPORTS_secp224r1 && !uECC_MULTI_CURVE)
#define uECC_ONLY_SECP256R1 (uECC_SUPPORTS_secp256r1 && \
    !uECC_SUPPORTS_secp160r1 && !uECC_SUPPORTS_secp192r1 && \
    !uECC_SUPPORTS_secp224r1 && !uECC_SUPPORTS_secp256k1 && \
    !uECC_SUPPORTS_secp384r1 && !uECC_SUPPORTS_BRAINPOOL)
#define uECC_ONLY_SECP256K1 (uECC_SUPPORTS_secp256k1 && \
    !uECC_SUPPORTS_secp160r1 && !uECC_SUPPORTS_secp192r1 && \
    !uECC_SUPPORTS_secp224r1 && !uECC_SUPPORTS_secp256r1 && \
    !uECC_SUPPORTS_secp384r1 && !uECC_SUPPORTS_BRAINPOOL)
/* Bit-size predicates (true if any enabled curve has that field bit length). */
#define uECC_SUPPORTS_160 (uECC_SUPPORTS_secp160r1 != 0)
#define uECC_SUPPORTS_192 (uECC_SUPPORTS_secp192r1 != 0)
#define uECC_SUPPORTS_224 (uECC_SUPPORTS_secp224r1 != 0)
#define uECC_SUPPORTS_256 ((uECC_SUPPORTS_secp256r1 != 0) || \
    (uECC_SUPPORTS_secp256k1 != 0) || (uECC_SUPPORTS_brainpoolP256r1 != 0) || \
    uECC_SUPPORTS_CURVE25519)
#define uECC_SUPPORTS_384 ((uECC_SUPPORTS_secp384r1 != 0) || (uECC_SUPPORTS_brainpoolP384r1 != 0))
#define uECC_ONLY_384 (uECC_SUPPORTS_384 && \
    !uECC_SUPPORTS_160 && !uECC_SUPPORTS_192 && \
    !uECC_SUPPORTS_224 && !uECC_SUPPORTS_256)
#define uECC_IS_ARM32_OR_THUMB2 \
    (uECC_HAVE_GNU_ASM && ((uECC_PLATFORM == uECC_arm) || (uECC_PLATFORM == uECC_arm_thumb2)))
#define uECC_IS_ARM_THUMB \
    (uECC_HAVE_GNU_ASM && (uECC_PLATFORM == uECC_arm_thumb))
#define uECC_IS_ARM (uECC_IS_ARM32_OR_THUMB2 || uECC_IS_ARM_THUMB)
#if defined(__riscv_mul) && !defined(__riscv_32e)
    #define uECC_RISCV32_HAVE_M 1
#else
    #define uECC_RISCV32_HAVE_M 0
#endif
#define uECC_IS_RISCV32_ASM \
    ((uECC_PLATFORM == uECC_riscv32) && uECC_HAVE_GNU_ASM && (uECC_WORD_SIZE == 4) && \
     uECC_RISCV32_HAVE_M)
#if defined(__riscv_mul)
    #define uECC_RISCV64_HAVE_M 1
#else
    #define uECC_RISCV64_HAVE_M 0
#endif
#define uECC_IS_RISCV64_ASM \
    ((uECC_PLATFORM == uECC_riscv64) && uECC_HAVE_GNU_ASM && (uECC_WORD_SIZE == 8) && \
     uECC_RISCV64_HAVE_M)
#define uECC_IS_RISCV_ASM (uECC_IS_RISCV32_ASM || uECC_IS_RISCV64_ASM)
#define uECC_IS_GENERIC_C \
    ((uECC_PLATFORM == uECC_arch_other) || (uECC_PLATFORM == uECC_x86) || \
     (uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64) || \
     ((uECC_PLATFORM == uECC_riscv32) && !uECC_IS_RISCV32_ASM) || \
     ((uECC_PLATFORM == uECC_riscv64) && !uECC_IS_RISCV64_ASM) || \
     (!uECC_HAVE_GNU_ASM && \
      ((uECC_PLATFORM == uECC_arm) || (uECC_PLATFORM == uECC_arm_thumb) || \
       (uECC_PLATFORM == uECC_arm_thumb2))))

/* Level 1 on ARM with uECC_CONSTANT_TIME == 0 favors code size: it uses the smaller
   (variable-time) C fast reductions, the generic mod-n multiplication (uECC_vli_modMult),
   and the binary extended Euclidean inversion. Levels >= 2 (and level 1 with
   uECC_CONSTANT_TIME == 1) use the assembly reductions and Montgomery multiplication mod n. */
#if (uECC_OPTIMIZATION_LEVEL == 1) && !uECC_CONSTANT_TIME && uECC_IS_ARM
    #define uECC_ARM_COMPACT_L1 1
#else
    #define uECC_ARM_COMPACT_L1 0
#endif

/* Word sizes needed by the enabled curves on 32-bit targets (secp160r1 needs 5 words for p and
   6 words for its 161-bit order n). */
#define uECC_ARM_NEED_5 uECC_SUPPORTS_160
#define uECC_ARM_NEED_6 (uECC_SUPPORTS_160 || uECC_SUPPORTS_192)
#define uECC_ARM_NEED_7 uECC_SUPPORTS_224
#define uECC_ARM_NEED_8 uECC_SUPPORTS_256
#define uECC_ARM_NEED_12 uECC_SUPPORTS_384
#define uECC_ARM_NUM_SIZES (uECC_ARM_NEED_5 + uECC_ARM_NEED_6 + uECC_ARM_NEED_7 + uECC_ARM_NEED_8 + uECC_ARM_NEED_12)
/* 384-bit Karatsuba calls the 6-word (192-bit) multiply/square kernel on non-UMAAL ARM and
   Thumb-1 (ARM UMAAL uses direct 12-word UMAAL multiply and square kernels). */
#define uECC_ARM_NEED_MULT_6 (uECC_ARM_NEED_6 || (uECC_ARM_NEED_12 && !(uECC_IS_ARM32_OR_THUMB2 && uECC_ARM_USE_UMAAL)))
#define uECC_ARM_NEED_SQUARE_6 uECC_ARM_NEED_MULT_6

/* ---- Assembly implementation tiers (levels 1-6; ignored on platforms without them) ---- */

/* uECC_ASM_MMOD - Selects the fast reduction modulo p:
   0 - C fast reductions (with uECC_MMOD_COMPACT, smaller variable-time versions on 32-bit).
   1 - assembly fast reductions (constant-time when uECC_CONSTANT_TIME is nonzero).
   2 - same as 1, with larger and faster versions where available (PIC18 secp256k1). */
#ifndef uECC_ASM_MMOD
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_ASM_MMOD 0
    #elif uECC_IS_ARM
        #define uECC_ASM_MMOD (!uECC_ARM_COMPACT_L1)
    #elif (uECC_PLATFORM == uECC_pic18)
        #define uECC_ASM_MMOD \
            ((uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 5 : 4)) ? 2 : \
             (uECC_OPTIMIZATION_LEVEL >= 2))
    #elif (uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_msp430) || \
          (uECC_PLATFORM == uECC_pic24)
        #define uECC_ASM_MMOD (uECC_OPTIMIZATION_LEVEL >= 2)
    #elif (uECC_PLATFORM == uECC_mips) || (uECC_PLATFORM == uECC_dspic33a) || \
          uECC_IS_RISCV_ASM
        #define uECC_ASM_MMOD 1
    #else
        #define uECC_ASM_MMOD 0
    #endif
#endif
#if (uECC_ASM_MMOD < 0) || (uECC_ASM_MMOD > 2)
    #error "uECC_ASM_MMOD must be 0, 1, or 2"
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
#if uECC_MODN_GENERIC && uECC_CONSTANT_TIME && uECC_HAS_ECDSA
    #error "uECC_MODN_GENERIC=1 (variable-time mod-n) cannot be used with uECC_CONSTANT_TIME"
#endif

/* uECC_ASM_MULT_UNROLL - If nonzero, multiplication and squaring use fully unrolled (or
   Karatsuba) assembly for each enabled curve size. Otherwise compact looped assembly is used
   (C on Cortex-M3/M4 and ARM). On 8/16-bit MSP430, PIC18, and PIC24, multi-curve builds defer
   unrolled multiplication from level 4 to level 5 to smooth Flash growth. */
#ifndef uECC_ASM_MULT_UNROLL
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_ASM_MULT_UNROLL 0
    #elif uECC_IS_ARM32_OR_THUMB2 || (uECC_PLATFORM == uECC_mips) || \
          (uECC_PLATFORM == uECC_dspic33a) || uECC_IS_RISCV_ASM
        #define uECC_ASM_MULT_UNROLL (uECC_OPTIMIZATION_LEVEL >= 2)
    #elif uECC_IS_ARM_THUMB || (uECC_PLATFORM == uECC_avr)
        #define uECC_ASM_MULT_UNROLL (uECC_OPTIMIZATION_LEVEL >= 4)
    #elif (uECC_PLATFORM == uECC_msp430) || (uECC_PLATFORM == uECC_pic18) || \
          (uECC_PLATFORM == uECC_pic24)
        #define uECC_ASM_MULT_UNROLL (uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 5 : 4))
    #else
        #define uECC_ASM_MULT_UNROLL 0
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
        #if (uECC_MSP430_HWMULT != 0)
            #define uECC_ASM_ADDSUB_UNROLL (uECC_OPTIMIZATION_LEVEL >= 2)
        #else
            #define uECC_ASM_ADDSUB_UNROLL (uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 5 : 4))
        #endif
    #elif (uECC_PLATFORM == uECC_pic24)
        #define uECC_ASM_ADDSUB_UNROLL (uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 5 : 4))
    #else
        #define uECC_ASM_ADDSUB_UNROLL 0
    #endif
#endif

/* uECC_ASM_MODADDSUB - If nonzero, modular addition and subtraction use fused / unrolled
   assembly (ARM and Thumb-2, AVR and MSP430 with uECC_ASM_ADDSUB_UNROLL; MIPS; dsPIC33A with
   uECC_ASM_MULT_UNROLL and uECC_CONSTANT_TIME). */
#ifndef uECC_ASM_MODADDSUB
    #if (uECC_OPTIMIZATION_LEVEL == 0) || (uECC_ONLY_CURVE25519 && !uECC_ENABLE_VLI_API)
        #define uECC_ASM_MODADDSUB 0
    #elif uECC_IS_ARM32_OR_THUMB2 || (uECC_PLATFORM == uECC_dspic33a)
        #define uECC_ASM_MODADDSUB (uECC_OPTIMIZATION_LEVEL >= 2)
    #elif (uECC_PLATFORM == uECC_avr)
        #define uECC_ASM_MODADDSUB (uECC_OPTIMIZATION_LEVEL >= 6)
    #elif (uECC_PLATFORM == uECC_msp430)
        #if (uECC_MSP430_HWMULT != 0)
            #define uECC_ASM_MODADDSUB (uECC_OPTIMIZATION_LEVEL >= 2)
        #else
            #define uECC_ASM_MODADDSUB (uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 6 : 5))
        #endif
    #elif (uECC_PLATFORM == uECC_mips)
        #define uECC_ASM_MODADDSUB (uECC_OPTIMIZATION_LEVEL >= 4)
    #else
        #define uECC_ASM_MODADDSUB 0
    #endif
#endif

/* uECC_AVR_UNROLL_MISC - If nonzero (AVR), uECC_vli_clear, uECC_vli_set and uECC_vli_rshift1
   use unrolled assembly. */
#ifndef uECC_AVR_UNROLL_MISC
    #define uECC_AVR_UNROLL_MISC (uECC_OPTIMIZATION_LEVEL >= 6)
#endif

/* uECC_S14_FAST - If nonzero, the 14-bit-limb safegcd inversion (uECC_SAFEGCD == 2) shrinks
   f and g as they get shorter (8/16-bit targets) and uses a faster AVR inner loop. */
#ifndef uECC_S14_FAST
    #define uECC_S14_FAST (uECC_OPTIMIZATION_LEVEL >= 4)
#endif

/* ---- Per-architecture optimization defaults (see uECC.h, README.md, and OPTIMIZATION.md) ---- */

/* uECC_P256_MONTGOMERY - If enabled (defined as nonzero) and uECC_SUPPORTS_secp256r1 is enabled
   at optimization level >= 1, secp256r1 field arithmetic uses Montgomery representation (zero-
   multiply 96-bit block reduction on 8/16/32-bit/C; 64-bit word reduction in 64-bit asm;
   ~35-65% faster reduction, smaller code on most platforms, and little or no extra stack). Public APIs (including uECC_vli.h) still use
   standard representation. */
#ifndef uECC_P256_MONTGOMERY
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_P256_MONTGOMERY 0
    #elif (uECC_PLATFORM == uECC_dspic33a) || uECC_IS_RISCV64_ASM || uECC_IS_GENERIC_C
        #define uECC_P256_MONTGOMERY 1
    #elif (uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT == 0)
        #define uECC_P256_MONTGOMERY (uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 6 : 5))
    #elif (uECC_OPTIMIZATION_LEVEL >= 2)
        #define uECC_P256_MONTGOMERY 1
    #else
        #define uECC_P256_MONTGOMERY 0
    #endif
#endif

/* uECC_SQUARE_FUNC - If enabled (defined as nonzero), uses a dedicated squaring routine instead
   of generic multiplication. On AVR, MSP430 SW, PIC18, and PIC24, compact looped squaring is
   enabled at L2+ below the unrolled-multiplication tier, disabled when unrolled multiplication
   first activates, and re-enabled (unrolled) one level higher (two levels higher on AVR
   multi-curve, which disables squaring at L4 and L5 and re-enables it at L6). */
#ifndef uECC_SQUARE_FUNC
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_SQUARE_FUNC 0
    #elif uECC_IS_ARM32_OR_THUMB2
        #if (uECC_OPTIMIZATION_LEVEL >= 4) && !(uECC_ARM_USE_UMAAL && uECC_ONLY_SECP160R1 && !uECC_SUPPORTS_CURVE25519)
            #define uECC_SQUARE_FUNC 1
        #else
            #define uECC_SQUARE_FUNC 0
        #endif
    #elif uECC_IS_ARM_THUMB || uECC_IS_GENERIC_C
        #define uECC_SQUARE_FUNC (uECC_OPTIMIZATION_LEVEL >= 2)
    #elif (uECC_PLATFORM == uECC_avr)
        #define uECC_SQUARE_FUNC \
            ((uECC_OPTIMIZATION_LEVEL == 2) || (uECC_OPTIMIZATION_LEVEL == 3) || \
             (uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 6 : 5)))
    #elif (uECC_PLATFORM == uECC_msp430)
        #if (uECC_MSP430_HWMULT != 0)
            #define uECC_SQUARE_FUNC (uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 6 : 5))
        #else
            #define uECC_SQUARE_FUNC \
                ((uECC_OPTIMIZATION_LEVEL >= 2) && \
                 (uECC_OPTIMIZATION_LEVEL != (uECC_MULTI_CURVE ? 5 : 4)))
        #endif
    #elif (uECC_PLATFORM == uECC_pic18) || (uECC_PLATFORM == uECC_pic24)
        #define uECC_SQUARE_FUNC \
            ((uECC_OPTIMIZATION_LEVEL >= 2) && \
             (uECC_OPTIMIZATION_LEVEL != (uECC_MULTI_CURVE ? 5 : 4)))
    #elif (uECC_PLATFORM == uECC_dspic33a)
        #define uECC_SQUARE_FUNC (uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 6 : 5))
    #elif (uECC_PLATFORM == uECC_mips)
        #define uECC_SQUARE_FUNC (uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 6 : 4))
    #elif uECC_IS_RISCV_ASM
        #define uECC_SQUARE_FUNC (uECC_OPTIMIZATION_LEVEL >= 4)
    #else
        #define uECC_SQUARE_FUNC (uECC_OPTIMIZATION_LEVEL >= 2)
    #endif
#endif

/* uECC_SAFEGCD_VT - If nonzero (and uECC_SAFEGCD is 1 or 2), uses a variable-time safegcd
   variant ("divsteps_var" with early exit and shrinking f/g length) for inversions of public
   data (signature verification, window table normalization) and, when uECC_CONSTANT_TIME is 0,
   for RNG-blinded Weierstrass inversions. Unblinded secret-data inversions (X25519/Ed25519
   and all secret inversions when uECC_CONSTANT_TIME is 1) always remain strictly constant-time. */
#ifndef uECC_SAFEGCD_VT
    #if (uECC_OPTIMIZATION_LEVEL == 0) || uECC_ONLY_CURVE25519
        #define uECC_SAFEGCD_VT 0
    #elif uECC_IS_ARM32_OR_THUMB2 || (uECC_PLATFORM == uECC_dspic33a) || \
          (uECC_PLATFORM == uECC_mips) || uECC_IS_RISCV_ASM || \
          (uECC_IS_GENERIC_C && (uECC_WORD_SIZE >= 4))
        #define uECC_SAFEGCD_VT (uECC_OPTIMIZATION_LEVEL >= 4)
    #elif uECC_IS_ARM_THUMB
        #define uECC_SAFEGCD_VT (uECC_OPTIMIZATION_LEVEL >= 5)
    #elif (uECC_PLATFORM == uECC_avr)
        #define uECC_SAFEGCD_VT (uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 5 : 6))
    #elif (uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT != 0)
        #define uECC_SAFEGCD_VT (uECC_OPTIMIZATION_LEVEL >= 6)
    #elif (uECC_PLATFORM == uECC_pic24)
        #define uECC_SAFEGCD_VT (uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 6 : 5))
    #else
        #define uECC_SAFEGCD_VT 0
    #endif
#endif

/* uECC_SAFEGCD - Selects the modular inversion (uECC_vli_modInv()) implementation:
   0 - binary extended Euclidean algorithm (variable-time).
   1 - constant-time safegcd with signed 30-bit limbs (needs a fast 32x32->64-bit
       multiply; not supported on AVR or PIC18).
   2 - constant-time safegcd with signed 14-bit limbs (only needs 16x16->32-bit
       multiplies). Intended for 8-bit, 16-bit, and Thumb-1 targets (and high levels with
       uECC_SAFEGCD_VT=1). */
#ifndef uECC_SAFEGCD
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_SAFEGCD 0
    #elif uECC_ONLY_CURVE25519 && !uECC_ENABLE_VLI_API
        #if uECC_IS_ARM32_OR_THUMB2 || (uECC_PLATFORM == uECC_dspic33a) || \
            (uECC_PLATFORM == uECC_mips) || uECC_IS_RISCV_ASM || \
            (uECC_IS_GENERIC_C && (uECC_WORD_SIZE >= 4))
            #define uECC_SAFEGCD ((uECC_OPTIMIZATION_LEVEL >= 4) ? 1 : 0)
        #elif uECC_IS_ARM_THUMB || (uECC_PLATFORM == uECC_avr) || \
              (uECC_PLATFORM == uECC_msp430) || (uECC_PLATFORM == uECC_pic18) || \
              (uECC_PLATFORM == uECC_pic24)
            #define uECC_SAFEGCD ((uECC_OPTIMIZATION_LEVEL >= 6) ? 2 : 0)
        #else
            #define uECC_SAFEGCD 0
        #endif
    #elif uECC_CONSTANT_TIME && uECC_HAS_WEIERSTRASS
        #if (uECC_WORD_SIZE <= 2) || uECC_IS_ARM_THUMB
            #define uECC_SAFEGCD 2
        #else
            #define uECC_SAFEGCD 1
        #endif
    #else
        #if uECC_IS_ARM32_OR_THUMB2 || (uECC_PLATFORM == uECC_dspic33a) || uECC_IS_RISCV_ASM
            #define uECC_SAFEGCD ((uECC_OPTIMIZATION_LEVEL >= 4) ? 1 : 0)
        #elif (uECC_PLATFORM == uECC_mips)
            #define uECC_SAFEGCD ((uECC_OPTIMIZATION_LEVEL >= 3) ? 1 : 0)
        #elif uECC_IS_GENERIC_C && (uECC_WORD_SIZE >= 4)
            #define uECC_SAFEGCD ((uECC_OPTIMIZATION_LEVEL >= 2) ? 1 : 0)
        #elif uECC_SAFEGCD_VT && uECC_IS_ARM_THUMB && \
              (uECC_OPTIMIZATION_LEVEL >= 5)
            #define uECC_SAFEGCD 2
        #elif uECC_SAFEGCD_VT && (uECC_PLATFORM == uECC_avr) && \
              (uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 5 : 6))
            #define uECC_SAFEGCD 2
        #elif uECC_SAFEGCD_VT && (uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT != 0) && \
              (uECC_OPTIMIZATION_LEVEL >= 6)
            #define uECC_SAFEGCD 2
        #elif uECC_SAFEGCD_VT && (uECC_PLATFORM == uECC_pic24) && \
              (uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 6 : 5))
            #define uECC_SAFEGCD 2
        #elif uECC_SAFEGCD_VT && (uECC_PLATFORM == uECC_pic18) && \
              (uECC_OPTIMIZATION_LEVEL >= 6)
            #define uECC_SAFEGCD 2
        #else
            #define uECC_SAFEGCD 0
        #endif
    #endif
#endif
#if (uECC_SAFEGCD < 0) || (uECC_SAFEGCD > 2)
    #error "uECC_SAFEGCD must be 0, 1, or 2"
#endif

/* uECC_MODINV_PUB_BINARY - If nonzero, public-data inversions use the binary extended Euclidean
   algorithm instead of safegcd (fastest variable-time option on MSP430 without HWMULT). */
#ifndef uECC_MODINV_PUB_BINARY
    #if uECC_HAS_WEIERSTRASS && uECC_SAFEGCD_VT && (uECC_PLATFORM == uECC_msp430) && \
        (uECC_MSP430_HWMULT == 0) && (uECC_SAFEGCD == 2) && (uECC_OPTIMIZATION_LEVEL >= 2)
        #define uECC_MODINV_PUB_BINARY 1
    #else
        #define uECC_MODINV_PUB_BINARY 0
    #endif
#endif

/* uECC_FIXED_BASE_COMB - Precomputed signed fixed-base comb for G (speeds up uECC_make_key,
   uECC_compute_public_key and uECC_sign by ~2.5-4.5x in constant time):
   0 - disabled (uses general EccPoint_mult or EccPoint_mult_windowed, smallest code size).
   1 - 1 table (2^(uECC_COMB_TEETH - 1) points per curve; 8 points with 4 teeth).
   2 - 2 tables (16 points with 4 teeth, 32 points with 5 teeth).
   3 - 4 tables (32 points with 4 teeth, 64 points with 5 teeth).
   Multi-curve builds cap the default comb at 32 points (64-point t5T4 is single-curve L6 only;
   opt-in for multi-curve builds via -DuECC_FIXED_BASE_COMB=3 -DuECC_COMB_TEETH=5). */
#ifndef uECC_FIXED_BASE_COMB
    #if !uECC_HAS_WEIERSTRASS || (uECC_OPTIMIZATION_LEVEL <= 2)
        #define uECC_FIXED_BASE_COMB 0
    #elif (uECC_OPTIMIZATION_LEVEL == 3)
        #define uECC_FIXED_BASE_COMB 1
    #elif (uECC_OPTIMIZATION_LEVEL == 4)
        #if uECC_MULTI_CURVE && \
            (uECC_IS_ARM_THUMB || (uECC_PLATFORM == uECC_avr))
            #define uECC_FIXED_BASE_COMB 1
        #else
            #define uECC_FIXED_BASE_COMB 2
        #endif
    #elif (uECC_OPTIMIZATION_LEVEL == 5)
        #if !uECC_MULTI_CURVE && \
            ((uECC_IS_ARM32_OR_THUMB2 && uECC_ARM_USE_UMAAL) || \
             ((uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT != 0)) || \
             (uECC_PLATFORM == uECC_pic24) || (uECC_PLATFORM == uECC_dspic33a) || \
             (uECC_PLATFORM == uECC_mips) || uECC_IS_RISCV_ASM)
            #define uECC_FIXED_BASE_COMB 3
        #else
            #define uECC_FIXED_BASE_COMB 2
        #endif
    #else /* uECC_OPTIMIZATION_LEVEL >= 6 */
        #if !uECC_MULTI_CURVE || (uECC_IS_ARM32_OR_THUMB2 && uECC_ARM_USE_UMAAL)
            #define uECC_FIXED_BASE_COMB 3
        #else
            #define uECC_FIXED_BASE_COMB 2
        #endif
    #endif
#endif

/* uECC_COMB_TEETH - Number of teeth in the fixed-base signed comb for G (4 or 5).
   4 teeth = 8 points per table (512 B per 256-bit table); 5 teeth = 16 points per table
   (1024 B per 256-bit table). uECC_FIXED_BASE_COMB = c selects 2^(c-1) tables (1, 2, or 4). */
#ifndef uECC_COMB_TEETH
    #if (uECC_FIXED_BASE_COMB >= 2) && (uECC_OPTIMIZATION_LEVEL >= 6) && !uECC_MULTI_CURVE
        #define uECC_COMB_TEETH 5
    #elif (uECC_FIXED_BASE_COMB >= 2) && (uECC_OPTIMIZATION_LEVEL >= 6) && \
          !(uECC_IS_ARM32_OR_THUMB2 && uECC_ARM_USE_UMAAL)
        #define uECC_COMB_TEETH 5
    #elif (uECC_FIXED_BASE_COMB >= 2) && (uECC_OPTIMIZATION_LEVEL == 5) && !uECC_MULTI_CURVE && \
          ((uECC_IS_ARM32_OR_THUMB2 && !uECC_ARM_USE_UMAAL) || \
           uECC_IS_ARM_THUMB || (uECC_PLATFORM == uECC_avr) || \
           ((uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT == 0)) || \
           (uECC_PLATFORM == uECC_pic18) || uECC_IS_GENERIC_C)
        #define uECC_COMB_TEETH 5
    #elif (uECC_FIXED_BASE_COMB >= 2) && (uECC_OPTIMIZATION_LEVEL == 5) && uECC_MULTI_CURVE && \
          ((uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_dspic33a) || \
           (uECC_PLATFORM == uECC_mips) || uECC_IS_RISCV_ASM || uECC_IS_GENERIC_C)
        #define uECC_COMB_TEETH 5
    #else
        #define uECC_COMB_TEETH 4
    #endif
#endif
#if (uECC_FIXED_BASE_COMB < 0) || (uECC_FIXED_BASE_COMB > 3)
    #error "uECC_FIXED_BASE_COMB must be 0..3"
#endif
#if (uECC_COMB_TEETH != 4) && (uECC_COMB_TEETH != 5)
    #error "uECC_COMB_TEETH must be 4 or 5"
#endif
#if uECC_FIXED_BASE_COMB
    #define uECC_COMB_TABLES (1 << (uECC_FIXED_BASE_COMB - 1))
    #define uECC_COMB_PTS (1 << (uECC_COMB_TEETH - 1))
#endif

/* uECC_COMB_SELECT_FAST - Selects the constant-time comb table selection implementation
   (AVR with LPMX+MOVW and PIC18 always use their inline assembly scan for both 4 and 5 teeth):
   0 - portable C loop.
   1 - portable unrolled register-accumulated C scan.
   2 - platform-specific inline assembly scan (Thumb-2, Thumb-1, MSP430, PIC24/dsPIC33A, MIPS, RISC-V),
       falling back to 1 on other platforms. */
#ifndef uECC_COMB_SELECT_FAST
    #if (uECC_OPTIMIZATION_LEVEL <= 2)
        #define uECC_COMB_SELECT_FAST 0
    #elif uECC_IS_ARM32_OR_THUMB2 || (uECC_PLATFORM == uECC_msp430) || \
          (uECC_PLATFORM == uECC_dspic33a) || uECC_IS_RISCV_ASM
        #define uECC_COMB_SELECT_FAST 2
    #elif uECC_IS_ARM_THUMB || (uECC_PLATFORM == uECC_mips)
        #define uECC_COMB_SELECT_FAST ((uECC_OPTIMIZATION_LEVEL >= 5) ? 2 : 1)
    #elif (uECC_PLATFORM == uECC_pic24)
        #define uECC_COMB_SELECT_FAST ((uECC_OPTIMIZATION_LEVEL >= 6) ? 2 : 1)
    #elif uECC_IS_GENERIC_C
        #define uECC_COMB_SELECT_FAST 1
    #else
        #define uECC_COMB_SELECT_FAST 0
    #endif
#endif
#if (uECC_COMB_SELECT_FAST < 0) || (uECC_COMB_SELECT_FAST > 2)
    #error "uECC_COMB_SELECT_FAST must be 0, 1, or 2"
#endif

/* uECC_ARM_SELC_MLA - If nonzero on ARM32 / Thumb-2, uses MUL/MLA instead of AND/ORR for
   comb table selection (Thumb-2 Weierstrass comb when uECC_COMB_SELECT_FAST == 2, and
   ARM32 / Thumb-2 Curve25519 comb when uECC_X25519_ASM_HELPERS == 1). */
#ifndef uECC_ARM_SELC_MLA
    #define uECC_ARM_SELC_MLA (uECC_IS_ARM32_OR_THUMB2 && (uECC_OPTIMIZATION_LEVEL >= 3))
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
          (uECC_IS_ARM_THUMB || (uECC_PLATFORM == uECC_avr) || \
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
    #if uECC_IS_ARM_THUMB || (uECC_PLATFORM == uECC_pic18) || \
        ((uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT == 0))
        #define uECC_MADD_HMV 0
    #else
        #define uECC_MADD_HMV 1
    #endif
#endif

/* uECC_SELW_TREE - If 1, use a binary-tree mask selection (3 masks for W=4, 2 for W=3)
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
       inversion; ~130-440 B more peak RAM than 0).
   4 - 4-bit regular signed-digit windowed Jacobian (stores {3P..15P} in RAM via one batch
       inversion; ~440-840 B more peak RAM than 0). */
#ifndef uECC_MULT_WINDOW
    #if !uECC_HAS_WEIERSTRASS || (uECC_IS_ARM32_OR_THUMB2 && uECC_ONLY_SECP160R1)
        #define uECC_MULT_WINDOW 0
    #elif (uECC_PLATFORM == uECC_x86_64) && (uECC_OPTIMIZATION_LEVEL >= 6) && \
          (uECC_SUPPORTS_384 || uECC_ONLY_SECP256K1 || uECC_SUPPORTS_brainpoolP256r1)
        #define uECC_MULT_WINDOW 5
    #elif (uECC_IS_ARM32_OR_THUMB2 && !uECC_ARM_USE_UMAAL && uECC_MULTI_CURVE) || \
          uECC_IS_GENERIC_C
        #if (uECC_OPTIMIZATION_LEVEL >= 6)
            #define uECC_MULT_WINDOW 4
        #elif (uECC_OPTIMIZATION_LEVEL >= 5)
            #define uECC_MULT_WINDOW 3
        #else
            #define uECC_MULT_WINDOW 0
        #endif
    #elif (uECC_PLATFORM == uECC_pic18) && uECC_SUPPORTS_384
        /* Keep each per-coordinate window table (<= 144 B) inside a 256-byte PIC18 RAM bank. */
        #if (uECC_OPTIMIZATION_LEVEL >= 6)
            #define uECC_MULT_WINDOW 3
        #else
            #define uECC_MULT_WINDOW 0
        #endif
    #else
        #if (uECC_OPTIMIZATION_LEVEL >= 6)
            #define uECC_MULT_WINDOW 4
        #else
            #define uECC_MULT_WINDOW 0
        #endif
    #endif
#endif

#if uECC_MULT_WINDOW && (uECC_MULT_WINDOW != 3) && (uECC_MULT_WINDOW != 4) && (uECC_MULT_WINDOW != 5)
    #error "uECC_MULT_WINDOW must be 0, 3, 4, or 5"
#endif

/* uECC_CACHE_SAFE - Eliminates secret-dependent memory-access and pointer-swapping
   patterns that can leak via data caches on cached CPUs:
   - Disables pointer XOR swaps in Weierstrass Co-Z ladder / regularize_k() (uECC_PTR_SWAP=0)
     and X25519 Montgomery ladder (uECC_X25519_PTR_SWAP=0), using fixed-address word-level
     conditional swaps instead.
   - Replaces secret-dependent v[index] buffer swapping in uECC_vli_mmod() under
     uECC_CONSTANT_TIME=1 with fixed-address masked conditional copy.
   Defaults to 1 on desktop architectures (x86-64 and ARM64) and 0 on embedded/other targets.
   Define -DuECC_CACHE_SAFE=1 to opt in on cached embedded/SoC cores (e.g. Cortex-A/R,
   Cortex-M7/M55/M85, cached MIPS/RISC-V, 32-bit x86), or -DuECC_CACHE_SAFE=0 to opt out. */
#ifndef uECC_CACHE_SAFE
    #define uECC_CACHE_SAFE \
        ((uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64))
#endif

/* uECC_PTR_SWAP - Uses constant-time pointer XOR swaps in the Weierstrass Co-Z Montgomery
   ladder (uECC_MULT_WINDOW == 0) and regularize_k() instead of word-level conditional swaps,
   and gates the default for uECC_X25519_PTR_SWAP. Defaults to !uECC_CACHE_SAFE (0 on
   x86-64/ARM64, 1 on embedded targets). */
#ifndef uECC_PTR_SWAP
    #define uECC_PTR_SWAP (!uECC_CACHE_SAFE)
#endif

/* uECC_SECP256K1_GLV - If enabled (defined as nonzero) and uECC_SUPPORTS_secp256k1 is enabled,
   uECC_verify() uses the secp256k1 GLV endomorphism to halve point doublings from 255 to 128:
   - With uECC_VERIFY_METHOD 0 or 1: 2x JSF (~320-425 B more RAM over MW=4).
   - With uECC_VERIFY_METHOD 2: 4x 4-bit wNAF (~260-325 B more RAM over MW=4).
   - With uECC_VERIFY_METHOD 3: 4x wMOF (+0 B peak RAM over MW=4, ~37-41% faster than non-GLV
     method 3 / ~47-55% faster than method 1).
   Enabled automatically at level 6 when uECC_HAS_ECDSA is enabled and secp256k1 is the only
   enabled Weierstrass curve; opt-in (0) when multiple Weierstrass curves are enabled. */
#ifndef uECC_SECP256K1_GLV
    #define uECC_SECP256K1_GLV \
        (uECC_HAS_ECDSA && (uECC_ONLY_SECP256K1 || ((uECC_PLATFORM == uECC_x86_64) && uECC_SUPPORTS_secp256k1)) && \
         (uECC_OPTIMIZATION_LEVEL >= 6))
#endif

/* uECC_SECP256K1_GLV_ECDH - If enabled (nonzero) and uECC_SUPPORTS_secp256k1 and
   uECC_MULT_WINDOW are enabled, uECC_shared_secret() on secp256k1 uses constant-time GLV
   endomorphism decomposition (k = k1 + k2 * lambda mod n) to halve point doublings (~36-43%
   faster secp256k1 ECDH, +28-80 B RAM over MW=4). Enabled automatically at level 6 when
   secp256k1 is the only enabled Weierstrass curve; opt-in (0) when multiple Weierstrass curves
   are enabled. */
#ifndef uECC_SECP256K1_GLV_ECDH
    #define uECC_SECP256K1_GLV_ECDH \
        ((uECC_ONLY_SECP256K1 || ((uECC_PLATFORM == uECC_x86_64) && uECC_SUPPORTS_secp256k1)) && \
         (uECC_OPTIMIZATION_LEVEL >= 6) && uECC_MULT_WINDOW)
#endif

/* uECC_VERIFY_METHOD - Selects the multi-scalar multiplication algorithm in uECC_verify():
   0 - binary Shamir's trick with {G, Q, G+Q} (smallest code size and stack/RAM).
   1 - Solinas Joint Sparse Form with {G, Q, G+Q, G-Q} (~16-22% faster verification,
       0 ROM tables, ~50-290 B more RAM than method 0).
   2 - interleaved 4-bit wNAF with {1,3,5,7}G and {1,3,5,7}Q (0 ROM tables, ~550-720 B more
       peak RAM than method 0 — strictly opt-in at all levels to preserve monotonic RAM).
   3 - interleaved left-to-right wMOF (on-the-fly digits, no digit buffers): odd multiples
       of G from a precomputed ROM table (uECC_VERIFY_G_WINDOW) and odd multiples of Q in RAM
       (uECC_VERIFY_Q_WINDOW) built with one batch inversion (~430-545 B less verify stack
       than method 2). */
#ifndef uECC_VERIFY_METHOD
    #if !uECC_HAS_ECDSA
        #define uECC_VERIFY_METHOD 0
    #elif (uECC_OPTIMIZATION_LEVEL >= 6)
        #define uECC_VERIFY_METHOD 3
    #elif (uECC_OPTIMIZATION_LEVEL == 5)
        #if uECC_MULTI_CURVE && \
            ((uECC_PLATFORM == uECC_msp430) || (uECC_PLATFORM == uECC_pic18) || \
             (uECC_PLATFORM == uECC_pic24))
            #define uECC_VERIFY_METHOD 1
        #else
            #define uECC_VERIFY_METHOD 3
        #endif
    #elif (uECC_OPTIMIZATION_LEVEL == 4)
        #if (uECC_PLATFORM == uECC_msp430) || uECC_IS_GENERIC_C || \
            (uECC_MULTI_CURVE && ((uECC_PLATFORM == uECC_pic18) || (uECC_PLATFORM == uECC_pic24)))
            #define uECC_VERIFY_METHOD 1
        #else
            #define uECC_VERIFY_METHOD 0
        #endif
    #else
        #define uECC_VERIFY_METHOD 0
    #endif
#endif
#if (uECC_VERIFY_METHOD < 0) || (uECC_VERIFY_METHOD > 3)
    #error "uECC_VERIFY_METHOD must be 0..3"
#endif

/* uECC_VERIFY_G_WINDOW - wMOF window width for G with uECC_VERIFY_METHOD 3: the ROM table
   holds 2^(W-2) affine points {1, 3, ..., 2^(W-1) - 1} * G per enabled curve (4..8).
   Defaults to 4 at levels <= 5 (and at level 6 on multi-curve MSP430 SW to stay inside 48 KB
   small-model ROM with uECC_CONSTANT_TIME=1, and on secp256k1-only GLV builds), and 5 at
   level 6 elsewhere. Values 6..8 are opt-in. */
#ifndef uECC_VERIFY_G_WINDOW
    #if (uECC_PLATFORM == uECC_x86_64) && (uECC_OPTIMIZATION_LEVEL >= 6)
        #define uECC_VERIFY_G_WINDOW 8
    #elif (uECC_PLATFORM == uECC_x86_64) && (uECC_OPTIMIZATION_LEVEL == 5)
        #define uECC_VERIFY_G_WINDOW 6
    #elif (uECC_OPTIMIZATION_LEVEL >= 6) && \
        !((uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT == 0) && uECC_MULTI_CURVE) && \
        !(uECC_SECP256K1_GLV && uECC_ONLY_SECP256K1)
        #define uECC_VERIFY_G_WINDOW 5
    #else
        #define uECC_VERIFY_G_WINDOW 4
    #endif
#endif
/* uECC_VERIFY_Q_WINDOW - wMOF window width for Q with uECC_VERIFY_METHOD 3: 2^(W-2) - 1
   extra affine points {3, 5, ..., 2^(W-1) - 1} * Q are kept on the stack (3..5). */
#ifndef uECC_VERIFY_Q_WINDOW
    #if (uECC_PLATFORM == uECC_x86_64) && (uECC_OPTIMIZATION_LEVEL >= 6)
        #define uECC_VERIFY_Q_WINDOW 5
    #elif (uECC_PLATFORM == uECC_pic18) && uECC_SUPPORTS_384
        /* Keep tabQ (96 B) inside a 256-byte PIC18 RAM bank (W=4 needs 288 B for secp384r1). */
        #define uECC_VERIFY_Q_WINDOW 3
    #else
        #define uECC_VERIFY_Q_WINDOW 4
    #endif
#endif
#if (uECC_VERIFY_G_WINDOW < 4) || (uECC_VERIFY_G_WINDOW > 8)
    #error "uECC_VERIFY_G_WINDOW must be 4..8"
#endif
#if (uECC_VERIFY_Q_WINDOW < 3) || (uECC_VERIFY_Q_WINDOW > 5)
    #error "uECC_VERIFY_Q_WINDOW must be 3..5"
#endif

/* uECC_VERIFY_NO_FINAL_INV - If nonzero, uECC_verify() checks the Jacobian result directly
   (X == r * Z^2 or X == (r + n) * Z^2 mod p) instead of computing a final field inversion 1/Z. */
#ifndef uECC_VERIFY_NO_FINAL_INV
    #if (uECC_OPTIMIZATION_LEVEL <= 3)
        #define uECC_VERIFY_NO_FINAL_INV 0
    #elif (uECC_PLATFORM == uECC_msp430)
        #if (uECC_MSP430_HWMULT != 0)
            #define uECC_VERIFY_NO_FINAL_INV (uECC_OPTIMIZATION_LEVEL >= 4)
        #else
            #define uECC_VERIFY_NO_FINAL_INV (uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 4 : 6))
        #endif
    #elif (uECC_PLATFORM == uECC_x86_64)
        #define uECC_VERIFY_NO_FINAL_INV (uECC_OPTIMIZATION_LEVEL >= 4)
    #elif uECC_IS_ARM32_OR_THUMB2 || uECC_IS_ARM_THUMB || \
          (uECC_PLATFORM == uECC_avr) || uECC_IS_RISCV_ASM || uECC_IS_GENERIC_C
        #define uECC_VERIFY_NO_FINAL_INV (uECC_OPTIMIZATION_LEVEL >= 5)
    #elif (uECC_PLATFORM == uECC_pic18)
        #define uECC_VERIFY_NO_FINAL_INV (uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 6 : 5))
    #elif (uECC_PLATFORM == uECC_pic24) || (uECC_PLATFORM == uECC_dspic33a)
        #define uECC_VERIFY_NO_FINAL_INV (uECC_OPTIMIZATION_LEVEL >= 6)
    #elif (uECC_PLATFORM == uECC_mips)
        #define uECC_VERIFY_NO_FINAL_INV (uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL >= 6))
    #else
        #define uECC_VERIFY_NO_FINAL_INV 0
    #endif
#endif

/* uECC_MODN_MULT - Selects the Montgomery multiplication mod n used by uECC_sign() and
   uECC_verify() at levels >= 1 (except ARM level 1 with uECC_CONSTANT_TIME=0, which uses the
   generic uECC_vli_modMult()):
   0 - word-serial Montgomery multiplication in C.
   1 - full-width Montgomery multiplication on uECC_vli_mult() (3 multiplications), with
       1 / n mod R computed at run time.
   2 - same as 1, with 1 / n mod R precomputed per enabled curve (21-48 bytes ROM each).
   On ARM/Thumb-2 with UMAAL, multi-curve builds already link uECC_vli_mult() so mode 2 adds
   0 B (enabled at L3+); single-curve builds defer it to L6. Non-UMAAL ARM keeps 0. */
#ifndef uECC_MODN_MULT
    #if uECC_IS_ARM32_OR_THUMB2
        #if uECC_ARM_USE_UMAAL
            #define uECC_MODN_MULT \
                ((uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 3 : 6)) ? 2 : 0)
        #else
            #define uECC_MODN_MULT 0
        #endif
    #elif (uECC_PLATFORM == uECC_pic24) || \
          ((uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT == 0))
        #define uECC_MODN_MULT ((uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 5 : 4)) ? 2 : 0)
    #elif (uECC_PLATFORM == uECC_dspic33a)
        #define uECC_MODN_MULT ((uECC_OPTIMIZATION_LEVEL >= 2) ? 2 : 0)
    #elif (uECC_PLATFORM == uECC_mips) || uECC_IS_RISCV_ASM
        #define uECC_MODN_MULT ((uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 5 : 2)) ? 2 : 0)
    #else
        #define uECC_MODN_MULT 2
    #endif
#endif
#if (uECC_MODN_MULT < 0) || (uECC_MODN_MULT > 2)
    #error "uECC_MODN_MULT must be 0, 1, or 2"
#endif
#define uECC_MODN_MULT_TABLE (uECC_HAS_ECDSA && (uECC_MODN_MULT == 2) && !uECC_MODN_GENERIC)

#define uECC_USE_P256_MONT \
    (uECC_SUPPORTS_secp256r1 && (uECC_OPTIMIZATION_LEVEL > 0) && uECC_P256_MONTGOMERY)
#define uECC_USE_BRAINPOOL_MONT \
    (uECC_SUPPORTS_BRAINPOOL && (uECC_OPTIMIZATION_LEVEL > 0))
#define uECC_USE_MONT (uECC_USE_P256_MONT || uECC_USE_BRAINPOOL_MONT)
#define uECC_ALL_MONT_CURVES (uECC_USE_MONT && \
    !uECC_SUPPORTS_secp160r1 && !uECC_SUPPORTS_secp192r1 && !uECC_SUPPORTS_secp224r1 && \
    !uECC_SUPPORTS_secp256k1 && !uECC_SUPPORTS_secp384r1 && \
    (!uECC_SUPPORTS_secp256r1 || uECC_USE_P256_MONT))

/* uECC_USE_MONT_REDC - If nonzero, enables generic Montgomery reduction
   (uECC_vli_mont_redc) and optional fused Montgomery multiplication
   (uECC_vli_mont_mult). Enabled automatically for Brainpool curves at L >= 1. */
#ifndef uECC_USE_MONT_REDC
    #define uECC_USE_MONT_REDC uECC_USE_BRAINPOOL_MONT
#endif

#define uECC_USE_SECP256K1_GLV (uECC_HAS_ECDSA && uECC_SECP256K1_GLV && uECC_SUPPORTS_secp256k1)
#define uECC_USE_SECP256K1_GLV_ECDH (uECC_SECP256K1_GLV_ECDH && uECC_SUPPORTS_secp256k1 && uECC_MULT_WINDOW)
#define uECC_NEED_NON_GLV_VERIFY (!(uECC_USE_SECP256K1_GLV && uECC_ONLY_SECP256K1))

/* uECC_ARM_P256_FUSED_MULTICURVE - If nonzero on ARM / Thumb-2 with UMAAL (e.g. Cortex-M4),
   enables the fused secp256r1 Montgomery multiply/square in multi-curve builds. Defaults to 1
   at level >= 3 on UMAAL targets. */
#ifndef uECC_ARM_P256_FUSED_MULTICURVE
    #define uECC_ARM_P256_FUSED_MULTICURVE \
        (uECC_IS_ARM32_OR_THUMB2 && uECC_ARM_USE_UMAAL && (uECC_OPTIMIZATION_LEVEL >= 3))
#endif

/* uECC_ARM_P256_FUSED - If nonzero on ARM / Thumb-2 (with uECC_ASM_MMOD and secp256r1
   Montgomery arithmetic), secp256r1 field multiplication and squaring use fused Montgomery
   multiply/square routines. */
#ifndef uECC_ARM_P256_FUSED
    #define uECC_ARM_P256_FUSED \
        ((uECC_OPTIMIZATION_LEVEL >= 2) && (uECC_ONLY_SECP256R1 || uECC_ARM_P256_FUSED_MULTICURVE))
#endif

/* uECC_RV32_P256_FUSED_MULTICURVE - If nonzero on RV32IM(C), enables fused CIOS secp256r1
   Montgomery multiplication in multi-curve builds (default: L >= 3). */
#ifndef uECC_RV32_P256_FUSED_MULTICURVE
    #define uECC_RV32_P256_FUSED_MULTICURVE (uECC_IS_RISCV32_ASM && (uECC_OPTIMIZATION_LEVEL >= 3))
#endif

/* uECC_RV32_P256_FUSED - If nonzero on RV32IM(C) (with uECC_ASM_MMOD, uECC_ASM_MULT_UNROLL,
   and secp256r1 Montgomery active), uses zero-stack CIOS secp256r1 Montgomery multiply. */
#ifndef uECC_RV32_P256_FUSED
    #define uECC_RV32_P256_FUSED \
        (uECC_IS_RISCV32_ASM && (uECC_OPTIMIZATION_LEVEL >= 2) && \
         (uECC_ONLY_SECP256R1 || uECC_RV32_P256_FUSED_MULTICURVE))
#endif

/* uECC_RV64_P256_FUSED_MULTICURVE - If nonzero on RV64IM(C), enables fused secp256r1
   Montgomery multiply/square in multi-curve builds (default: L >= 3). */
#ifndef uECC_RV64_P256_FUSED_MULTICURVE
    #define uECC_RV64_P256_FUSED_MULTICURVE (uECC_IS_RISCV64_ASM && (uECC_OPTIMIZATION_LEVEL >= 3))
#endif

/* uECC_RV64_P256_FUSED - If nonzero on RV64IM(C) (with uECC_ASM_MMOD, uECC_ASM_MULT_UNROLL,
   and secp256r1 Montgomery active), uses zero-stack fused secp256r1 Montgomery mult/square. */
#ifndef uECC_RV64_P256_FUSED
    #define uECC_RV64_P256_FUSED \
        (uECC_IS_RISCV64_ASM && (uECC_OPTIMIZATION_LEVEL >= 2) && \
         (uECC_ONLY_SECP256R1 || uECC_RV64_P256_FUSED_MULTICURVE))
#endif

/* uECC_PIC18_HELPERS - Master override for the small PIC18 assembly helpers (vli_set,
   vli_clear, vli_isZero, vli_cmp_unsafe). If defined, sets all four sub-toggles unless
   overridden individually; otherwise each sub-toggle follows its per-level default. */
#ifndef uECC_PIC18_ASM_CMP_UNSAFE
    #ifdef uECC_PIC18_HELPERS
        #define uECC_PIC18_ASM_CMP_UNSAFE uECC_PIC18_HELPERS
    #else
        #define uECC_PIC18_ASM_CMP_UNSAFE (uECC_OPTIMIZATION_LEVEL >= 1)
    #endif
#endif
#ifndef uECC_PIC18_ASM_SET
    #ifdef uECC_PIC18_HELPERS
        #define uECC_PIC18_ASM_SET uECC_PIC18_HELPERS
    #else
        #define uECC_PIC18_ASM_SET (uECC_OPTIMIZATION_LEVEL >= 1)
    #endif
#endif
#ifndef uECC_PIC18_ASM_ISZERO
    #ifdef uECC_PIC18_HELPERS
        #define uECC_PIC18_ASM_ISZERO uECC_PIC18_HELPERS
    #else
        #define uECC_PIC18_ASM_ISZERO (uECC_OPTIMIZATION_LEVEL >= 2)
    #endif
#endif
#ifndef uECC_PIC18_ASM_CLEAR
    #ifdef uECC_PIC18_HELPERS
        #define uECC_PIC18_ASM_CLEAR uECC_PIC18_HELPERS
    #else
        #define uECC_PIC18_ASM_CLEAR (uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 6 : 5))
    #endif
#endif

/* uECC_MSP430_HELPERS - Master override for the small MSP430 assembly helpers (vli_set,
   vli_isZero). If defined, sets both sub-toggles unless overridden individually; otherwise each
   sub-toggle follows its per-level default (isZero at L2 with HWMULT / L5 SW; set at L6 HWMULT). */
#ifndef uECC_MSP430_ASM_ISZERO
    #ifdef uECC_MSP430_HELPERS
        #define uECC_MSP430_ASM_ISZERO uECC_MSP430_HELPERS
    #elif (uECC_PLATFORM == uECC_msp430)
        #define uECC_MSP430_ASM_ISZERO \
            ((uECC_MSP430_HWMULT != 0) ? (uECC_OPTIMIZATION_LEVEL >= 2) : \
             (uECC_OPTIMIZATION_LEVEL >= 5))
    #else
        #define uECC_MSP430_ASM_ISZERO 0
    #endif
#endif
#ifndef uECC_MSP430_ASM_SET
    #ifdef uECC_MSP430_HELPERS
        #define uECC_MSP430_ASM_SET uECC_MSP430_HELPERS
    #elif (uECC_PLATFORM == uECC_msp430)
        #define uECC_MSP430_ASM_SET ((uECC_MSP430_HWMULT != 0) && (uECC_OPTIMIZATION_LEVEL >= 6))
    #else
        #define uECC_MSP430_ASM_SET 0
    #endif
#endif

/* uECC_X25519_ASM_FE - Enables per-architecture constant-time F_{2^255-19} assembly
   kernels (default: enabled whenever uECC_ASM_MMOD >= 1, and at L1+ on PIC18 where
   assembly shrinks code size by ~586 B). */
#ifndef uECC_X25519_ASM_FE
    #if (uECC_PLATFORM == uECC_pic18)
        #define uECC_X25519_ASM_FE (uECC_OPTIMIZATION_LEVEL >= 1)
    #else
        #define uECC_X25519_ASM_FE (uECC_ASM_MMOD >= 1)
    #endif
#endif

/* uECC_X25519_X64_ASM - Enables baseline x86-64 inline assembly F_{2^255-19} kernels
   (pure mulq/addq/adcq/cmovcq, no ADX/BMI2 required). Default: enabled at L1+ on x86-64
   with 64-bit words and GNU inline assembly (smaller and faster than C). */
#ifndef uECC_X25519_X64_ASM
    #define uECC_X25519_X64_ASM \
        ((uECC_PLATFORM == uECC_x86_64) && (uECC_WORD_SIZE == 8) && \
         uECC_HAVE_GNU_ASM && (uECC_OPTIMIZATION_LEVEL >= 1))
#endif

/* uECC_X25519_ARM_FUSED - Enables fused ARM/Thumb-2 fe25519_mul / fe25519_sq sharing a
   single stack frame and tail reduction with FAST_MULT_ASM_8 / FAST_SQUARE_ASM_8.
   Default: enabled at L2+ for standalone Curve25519 (X25519/Ed25519 without Weierstrass
   curves) and L3+ when Weierstrass curves are also enabled. */
#ifndef uECC_X25519_ARM_FUSED
    #define uECC_X25519_ARM_FUSED \
        (uECC_X25519_ASM_FE && uECC_IS_ARM32_OR_THUMB2 && uECC_ASM_MULT_UNROLL && \
         (uECC_ONLY_CURVE25519 || (uECC_OPTIMIZATION_LEVEL >= 3)))
#endif

/* uECC_X25519_X64_ADX - Enables BMI2+ADX (mulx/adcx/adox) x86-64 X25519 field kernels
   when compiling with -mbmi2 -madx (or -march=native on Broadwell+). */
#ifndef uECC_X25519_X64_ADX
    #if defined(__BMI2__) && defined(__ADX__)
        #define uECC_X25519_X64_ADX uECC_X25519_X64_ASM
    #else
        #define uECC_X25519_X64_ADX 0
    #endif
#endif

/* uECC_X25519_ASM_HELPERS - Enables per-architecture assembly for small F_{2^255-19}
   helpers (add, sub, mul121665, mul9, cswap, comb_select, and MSP430 MPY32 reduce512).
   Pareto-placed per target: L1 on PIC18, L2 on PIC24/dsPIC33A/MIPS/RISC-V/MSP430-MPY32, L3 on
   ARM/AVR/MSP430-MPY16, L5 on MSP430-SW. */
#ifndef uECC_X25519_ASM_HELPERS
    #if !uECC_X25519_ASM_FE
        #define uECC_X25519_ASM_HELPERS 0
    #elif (uECC_PLATFORM == uECC_pic18)
        #define uECC_X25519_ASM_HELPERS (uECC_OPTIMIZATION_LEVEL >= 1)
    #elif (uECC_PLATFORM == uECC_pic24) || (uECC_PLATFORM == uECC_dspic33a) || \
          (uECC_PLATFORM == uECC_mips) || uECC_IS_RISCV_ASM || \
          ((uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT == 32))
        #define uECC_X25519_ASM_HELPERS (uECC_OPTIMIZATION_LEVEL >= 2)
    #elif uECC_IS_ARM32_OR_THUMB2 || uECC_IS_ARM_THUMB || (uECC_PLATFORM == uECC_avr) || \
          ((uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT == 16))
        #define uECC_X25519_ASM_HELPERS (uECC_OPTIMIZATION_LEVEL >= 3)
    #elif (uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT == 0)
        #define uECC_X25519_ASM_HELPERS (uECC_OPTIMIZATION_LEVEL >= 5)
    #else
        #define uECC_X25519_ASM_HELPERS 0
    #endif
#endif

/* uECC_X25519_ASM_ADDSUB - Enables fused fe25519_addsub(sum, diff, a, b) computing both
   a + b and a - b mod (2^256 - 38) from a single load pass.
   Default: L1 on x86-64 (smaller & faster), L5 on ARM32/Thumb-2, AVR, PIC18/24/33A,
   L6 on MSP430, MIPS32, and RISC-V. */
#ifndef uECC_X25519_ASM_ADDSUB
    #if uECC_X25519_X64_ASM
        #define uECC_X25519_ASM_ADDSUB (uECC_OPTIMIZATION_LEVEL >= 1)
    #elif !uECC_X25519_ASM_FE
        #define uECC_X25519_ASM_ADDSUB 0
    #elif uECC_IS_ARM32_OR_THUMB2 || (uECC_PLATFORM == uECC_avr) || \
          (uECC_PLATFORM == uECC_pic18) || (uECC_PLATFORM == uECC_pic24) || \
          (uECC_PLATFORM == uECC_dspic33a)
        #define uECC_X25519_ASM_ADDSUB (uECC_OPTIMIZATION_LEVEL >= 5)
    #elif (uECC_PLATFORM == uECC_msp430) || (uECC_PLATFORM == uECC_mips) || uECC_IS_RISCV_ASM
        #define uECC_X25519_ASM_ADDSUB (uECC_OPTIMIZATION_LEVEL >= 6)
    #else
        #define uECC_X25519_ASM_ADDSUB 0
    #endif
#endif

/* uECC_X25519_FUSED_MUL - Enables dedicated stackless / inline-reduced Curve25519
   fe25519_mul / fe25519_sq assembly kernels (ARM M4 UMAAL, ARM M3, ARM M0+ Thumb-1,
   RISC-V RV32IM/RV64IM, MSP430 MPY32, AVR unrolled reduce512).
   Default: L2 (1c) / L3 (mc) on ARM32/Thumb-2 and RISC-V, L4 on
   Thumb-1/AVR and standalone MSP430 MPY32, L5 on multi-curve MSP430 MPY32. */
#ifndef uECC_X25519_FUSED_MUL
    #if !uECC_X25519_ASM_FE
        #define uECC_X25519_FUSED_MUL 0
    #elif (uECC_IS_ARM32_OR_THUMB2 || uECC_IS_RISCV_ASM) && uECC_ASM_MULT_UNROLL
        #define uECC_X25519_FUSED_MUL (uECC_ONLY_CURVE25519 || (uECC_OPTIMIZATION_LEVEL >= 3))
    #elif uECC_IS_ARM_THUMB || (uECC_PLATFORM == uECC_avr)
        #define uECC_X25519_FUSED_MUL (uECC_OPTIMIZATION_LEVEL >= 4)
    #elif (uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT == 32)
        #define uECC_X25519_FUSED_MUL (uECC_OPTIMIZATION_LEVEL >= (uECC_ONLY_CURVE25519 ? 4 : 5))
    #else
        #define uECC_X25519_FUSED_MUL 0
    #endif
#endif

/* uECC_X25519_CLAMP_TAIL - Specializes the RFC 7748 clamped top bit (t=254, always 1)
   and bottom three zero bits (t=2,1,0, always 0) in the X25519 Montgomery ladder. */
#ifndef uECC_X25519_CLAMP_TAIL
    #define uECC_X25519_CLAMP_TAIL (uECC_OPTIMIZATION_LEVEL >= 5)
#endif

/* uECC_X25519_PTR_SWAP - Uses constant-time pointer XOR swaps in the X25519 Montgomery
   ladder instead of copying 32-byte field elements with fe25519_cswap(). Enabled by default
   only when uECC_PTR_SWAP is nonzero (defaults to 0 when uECC_CACHE_SAFE=1, i.e. x86-64
   and ARM64). */
#ifndef uECC_X25519_PTR_SWAP
    #if !uECC_PTR_SWAP
        #define uECC_X25519_PTR_SWAP 0
    #elif (uECC_PLATFORM == uECC_pic18)
        #define uECC_X25519_PTR_SWAP (uECC_OPTIMIZATION_LEVEL >= 3)
    #else
        #define uECC_X25519_PTR_SWAP (uECC_OPTIMIZATION_LEVEL >= 2)
    #endif
#endif

/* uECC_X25519_COMB - Fixed-base Ed25519 signed Niels comb table for uECC_x25519_public_key(),
   uECC_x25519_make_key(), uECC_ed25519_public_key(), uECC_ed25519_make_key(), and
   uECC_ed25519_sign*(): 0 = off (Montgomery ladder with mul9 for X25519; double-and-add for
   Ed25519), 1 = t4T1 (8 pts, 768 B), 2 = t4T2 (16 pts, 1.5 KB), 3 = t4T4 (32 pts, 3.0 KB,
   8-way scan), 4 = t5T2 (32 pts, 3.0 KB, 16-way), 5 = t4T8 (64 pts, 6.0 KB, 8-way scan),
   6 = t5T4 (64 pts, 6.0 KB, 16-way), plus 96 B for -B when nonzero. Default: 0 at L0-L2
   (zero-table default), 1 at L3, 2 at L4, 3 at L5, and 5/6 at L6 (Curve25519-only builds;
   builds with Weierstrass curves cap at 3 to match the Weierstrass 32-pt comb cap). */
#ifndef uECC_X25519_COMB
    #if (uECC_OPTIMIZATION_LEVEL <= 2)
        #define uECC_X25519_COMB 0
    #elif (uECC_OPTIMIZATION_LEVEL == 3)
        #define uECC_X25519_COMB 1
    #elif (uECC_OPTIMIZATION_LEVEL == 4)
        #define uECC_X25519_COMB 2
    #elif (uECC_OPTIMIZATION_LEVEL == 5) || !uECC_ONLY_CURVE25519
        #define uECC_X25519_COMB 3
    #elif uECC_IS_ARM_THUMB || (uECC_IS_ARM32_OR_THUMB2 && !uECC_ARM_USE_UMAAL) || \
          ((uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT != 32)) || \
          (uECC_PLATFORM == uECC_mips)
        #define uECC_X25519_COMB 6
    #else
        #define uECC_X25519_COMB 5
    #endif
#endif
#if (uECC_X25519_COMB < 0) || (uECC_X25519_COMB > 6)
    #error "uECC_X25519_COMB must be 0..6"
#endif

/* uECC_ED25519_VERIFY_WB - Width of the precomputed odd-multiple ROM table for B
   used by Ed25519 signature verification (on-the-fly wMOF):
   2 = single point B (96 B ROM, L0-L2), 4 = {1,3,5,7}B (384 B, L3-L4, +0 B RAM),
   5 = {1..15}B (768 B, L5), 6 = {1..31}B (1,536 B, L6). */
#ifndef uECC_ED25519_VERIFY_WB
    #if (uECC_OPTIMIZATION_LEVEL <= 2)
        #define uECC_ED25519_VERIFY_WB 2
    #elif (uECC_OPTIMIZATION_LEVEL <= 4)
        #define uECC_ED25519_VERIFY_WB 4
    #elif (uECC_OPTIMIZATION_LEVEL == 5)
        #define uECC_ED25519_VERIFY_WB 5
    #elif (uECC_PLATFORM == uECC_x86_64) && (uECC_WORD_SIZE == 8)
        #define uECC_ED25519_VERIFY_WB 8
    #else
        #define uECC_ED25519_VERIFY_WB 6
    #endif
#endif
#if (uECC_ED25519_VERIFY_WB != 2) && (uECC_ED25519_VERIFY_WB != 4) && \
    (uECC_ED25519_VERIFY_WB != 5) && (uECC_ED25519_VERIFY_WB != 6) && \
    !((uECC_WORD_SIZE == 8) && ((uECC_ED25519_VERIFY_WB == 7) || (uECC_ED25519_VERIFY_WB == 8)))
    #error "uECC_ED25519_VERIFY_WB must be 2, 4, 5, or 6 (7 or 8 on 64-bit)"
#endif

/* uECC_ED25519_VERIFY_WA - Width of the on-stack odd-multiple cached table for -A
   used by Ed25519 signature verification (on-the-fly wMOF):
   2 = {-A} (128 B RAM, L0-L3), 3 = {-A, -3A} (256 B RAM, L4-L5),
   4 = {-A, -3A, -5A, -7A} (512 B RAM, L6), 5 = {-A..-15A} (1 KB RAM, x86-64 L6). */
#ifndef uECC_ED25519_VERIFY_WA
    #if (uECC_OPTIMIZATION_LEVEL <= 3)
        #define uECC_ED25519_VERIFY_WA 2
    #elif (uECC_OPTIMIZATION_LEVEL <= 5)
        #define uECC_ED25519_VERIFY_WA 3
    #elif (uECC_PLATFORM == uECC_x86_64)
        #define uECC_ED25519_VERIFY_WA 5
    #else
        #define uECC_ED25519_VERIFY_WA 4
    #endif
#endif
#if (uECC_ED25519_VERIFY_WA < 2) || (uECC_ED25519_VERIFY_WA > 5) || \
    ((uECC_PLATFORM == uECC_pic18) && (uECC_ED25519_VERIFY_WA > 4))
    #error "uECC_ED25519_VERIFY_WA must be 2, 3, 4, or 5 (2..4 on PIC18)"
#endif

/* uECC_SHA_COMPACT - Compactness mode for built-in SHA-256 and SHA-512:
   0 = fast native (inline rotates and scalar a..h; default on 64-bit, 32-bit L3+,
       PIC24/MSP430(CT=0 or SHA-256-only) L4+, and PIC18 SHA-512 L4+)
   1 = 8-bit compact (byte-oriented cells for SHA-512, out-of-line byte-stepping rotates + v[8]
       for SHA-256; default on AVR all levels, PIC18 SHA-256-only all levels, and PIC18 L0-L3)
   2 = 16-bit compact (16-bit cells + branchless MSP430 asm for SHA-512, out-of-line rotates +
       v[8] for SHA-256; default on MSP430 L0-L3 or CT=1+SHA-512, and PIC24 L0-L3)
   3 = 32-bit compact (32-bit-split out-of-line 64-bit rotates + v[8] for SHA-512, v[8] for
       SHA-256; default on 32-bit targets at L0-L2). */
#ifndef uECC_SHA_COMPACT
    #if (uECC_PLATFORM == uECC_avr)
        #define uECC_SHA_COMPACT 1
    #elif (uECC_PLATFORM == uECC_pic18) && ((uECC_OPTIMIZATION_LEVEL <= 3) || !uECC_NEED_BUILTIN_SHA512)
        #define uECC_SHA_COMPACT 1
    #elif ((uECC_PLATFORM == uECC_msp430) && ((uECC_OPTIMIZATION_LEVEL <= 3) || (uECC_CONSTANT_TIME && uECC_NEED_BUILTIN_SHA512))) || \
          ((uECC_PLATFORM == uECC_pic24) && (uECC_OPTIMIZATION_LEVEL <= 3))
        #define uECC_SHA_COMPACT 2
    #elif (uECC_WORD_SIZE == 4) && (uECC_OPTIMIZATION_LEVEL <= 2)
        #define uECC_SHA_COMPACT 3
    #else
        #define uECC_SHA_COMPACT 0
    #endif
#endif
#if (uECC_SHA_COMPACT < 0) || (uECC_SHA_COMPACT > 3)
    #error "uECC_SHA_COMPACT must be 0, 1, 2, or 3"
#endif

/* uECC_X25519_USE_SAFEGCD - If nonzero, X25519 uses uECC_vli_modInv() (safegcd) instead of
   the constant-time Fermat addition chain (z^(2^255-21)) for the final field inversion.
   Works with both uECC_SAFEGCD == 1 (30-bit) and uECC_SAFEGCD == 2 (14-bit): enabled at
   L4+ for SAFEGCD=1, L6 for standalone SAFEGCD=2, and whenever shared with Weierstrass. */
#ifndef uECC_X25519_USE_SAFEGCD
    #define uECC_X25519_USE_SAFEGCD \
        (uECC_SUPPORTS_CURVE25519 && \
         (((uECC_SAFEGCD == 1) && (uECC_HAS_WEIERSTRASS || (uECC_OPTIMIZATION_LEVEL >= 4))) || \
          ((uECC_SAFEGCD == 2) && (uECC_HAS_WEIERSTRASS || (uECC_OPTIMIZATION_LEVEL >= 6)))))
#endif

/* uECC_ARM_SECP256K1_FUSED - Enables stackless ARM Cortex-M4 UMAAL fused secp256k1
   field multiplication and squaring (inline Crandall 2^32 + 977 reduction).
   Default: L2+ when secp256k1-only (mirrors uECC_ARM_P256_FUSED), L5+ in multi-curve. */
#ifndef uECC_ARM_SECP256K1_FUSED
    #if uECC_SUPPORTS_secp256k1 && uECC_IS_ARM32_OR_THUMB2 && uECC_ARM_USE_UMAAL && uECC_ASM_MULT_UNROLL
        #define uECC_ARM_SECP256K1_FUSED (uECC_ONLY_SECP256K1 || (uECC_OPTIMIZATION_LEVEL >= 5))
    #else
        #define uECC_ARM_SECP256K1_FUSED 0
    #endif
#endif

/* uECC_X64_ASM - Enables x86-64 inline assembly (baseline mulq/addq/adcq, or BMI2+ADX
   mulx/adcx/adox when compiled with -mbmi2 -madx) for shared VLI, Montgomery, and
   curve-specific field kernels. Default: L1+ on x86-64 with 64-bit words and GNU asm. */
#ifndef uECC_X64_ASM
    #define uECC_X64_ASM \
        ((uECC_PLATFORM == uECC_x86_64) && (uECC_WORD_SIZE == 8) && \
         uECC_HAVE_GNU_ASM && (uECC_OPTIMIZATION_LEVEL >= 1))
#endif

/* uECC_X64_RUNTIME_DISPATCH - Enables one-time CPUID/XGETBV dispatch on x86-64 (GCC >= 6
   or Clang) so portable binaries automatically select BMI2+ADX, AVX2, AVX-512 IFMA, and
   SHA-NI kernels at runtime. Default: L2+ when x86-64 GNU assembly is enabled. */
#ifndef uECC_X64_RUNTIME_DISPATCH
    #if (uECC_PLATFORM == uECC_x86_64) && (uECC_WORD_SIZE == 8) && uECC_HAVE_GNU_ASM && \
        (uECC_OPTIMIZATION_LEVEL >= 2) && (uECC_X64_ASM || uECC_X25519_X64_ASM) && \
        (defined(__clang__) || (defined(__GNUC__) && (__GNUC__ >= 6)))
        #define uECC_X64_RUNTIME_DISPATCH 1
    #else
        #define uECC_X64_RUNTIME_DISPATCH 0
    #endif
#endif

/* uECC_X64_SAFEGCD62 - Uses 62-bit signed-limb SafeGCD (asm_x64_safegcd.inc) in place of
   30-bit s30 when uECC_SAFEGCD == 1 on x86-64 with GNU asm and __int128. */
#ifndef uECC_X64_SAFEGCD62
    #define uECC_X64_SAFEGCD62 \
        ((uECC_PLATFORM == uECC_x86_64) && (uECC_WORD_SIZE == 8) && uECC_HAVE_GNU_ASM && \
         SUPPORTS_INT128 && (uECC_X64_ASM || uECC_X25519_X64_ASM))
#endif

/* uECC_X64_DESKTOP_TABLES - Enables desktop-tier 0-doubling precomputed fixed-base tables
   (w=7 Weierstrass, w=6 Ed25519/X25519 with 8-way zmm IFMA) on x86-64 at L6. Opt-out with 0. */
#ifndef uECC_X64_DESKTOP_TABLES
    #define uECC_X64_DESKTOP_TABLES \
        ((uECC_PLATFORM == uECC_x86_64) && (uECC_WORD_SIZE == 8) && uECC_HAVE_GNU_ASM && \
         (uECC_X64_ASM || uECC_X25519_X64_ASM) && (uECC_OPTIMIZATION_LEVEL >= 6))
#endif

/* ---- Compile-time diagnostics for broken or strictly-lossy option combinations ---- */

#if (uECC_SAFEGCD == 1) && ((uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18))
    #error "uECC_SAFEGCD=1 (30-bit limbs) is not supported on 8-bit AVR/PIC18; use 0 or 2"
#endif
#if (uECC_SAFEGCD == 0) && uECC_CONSTANT_TIME && uECC_HAS_WEIERSTRASS
    #error "uECC_SAFEGCD=0 (variable-time inversion) cannot be used with uECC_CONSTANT_TIME"
#endif
#if ((uECC_SHA_COMPACT == 0) || (uECC_SHA_COMPACT == 3)) && uECC_CONSTANT_TIME && \
    uECC_NEED_BUILTIN_SHA512 && \
    (uECC_PLATFORM == uECC_msp430)
    #error "uECC_SHA_COMPACT=0/3 (uint64_t SHA-512) is variable-time on MSP430; use 2 (or 1) with uECC_CONSTANT_TIME"
#endif
#if uECC_SUPPORTS_ed25519 && !uECC_ED25519_BUILTIN_SHA512 && (uECC_SHA512_CTX_SIZE <= 0)
    #error "uECC_SHA512_CTX_SIZE must be > 0"
#endif
#if uECC_X25519_USE_SAFEGCD && !uECC_SAFEGCD
    #error "uECC_X25519_USE_SAFEGCD=1 requires uECC_SAFEGCD=1 or 2"
#endif
#if uECC_SAFEGCD_VT && uECC_SAFEGCD && uECC_ONLY_CURVE25519 && !uECC_SUPPORTS_ed25519
    #error "uECC_SAFEGCD_VT=1 cannot be used with standalone X25519 (all inversions operate on unblinded secret Z)"
#endif
#if uECC_SECP256K1_GLV_ECDH && uECC_SUPPORTS_secp256k1 && !uECC_MULT_WINDOW
    #error "uECC_SECP256K1_GLV_ECDH=1 requires uECC_MULT_WINDOW != 0"
#endif
#if uECC_X25519_ARM_FUSED && \
    (!uECC_IS_ARM32_OR_THUMB2 || !uECC_ASM_MULT_UNROLL || (uECC_OPTIMIZATION_LEVEL == 0))
    #error "uECC_X25519_ARM_FUSED=1 requires ARM/Thumb-2 with GNU asm and uECC_ASM_MULT_UNROLL=1 at optimization level >= 1"
#endif
#if uECC_X64_ASM && \
    ((uECC_PLATFORM != uECC_x86_64) || (uECC_WORD_SIZE != 8) || \
     !uECC_HAVE_GNU_ASM || (uECC_OPTIMIZATION_LEVEL == 0))
    #error "uECC_X64_ASM=1 requires x86-64 with uECC_WORD_SIZE=8, GNU inline asm, and optimization level >= 1"
#endif
#if uECC_X25519_X64_ASM && \
    ((uECC_PLATFORM != uECC_x86_64) || (uECC_WORD_SIZE != 8) || \
     !uECC_HAVE_GNU_ASM || (uECC_OPTIMIZATION_LEVEL == 0))
    #error "uECC_X25519_X64_ASM=1 requires x86-64 with uECC_WORD_SIZE=8, GNU inline asm, and optimization level >= 1"
#endif
#if defined(uECC_X64_USE_ADX) && uECC_X64_USE_ADX && \
    (!uECC_X64_ASM || !defined(__BMI2__) || !defined(__ADX__))
    #error "uECC_X64_USE_ADX=1 requires uECC_X64_ASM=1 and BMI2/ADX support (-mbmi2 -madx)"
#endif
#if uECC_X25519_X64_ADX && \
    (!uECC_X25519_X64_ASM || !defined(__BMI2__) || !defined(__ADX__))
    #error "uECC_X25519_X64_ADX=1 requires uECC_X25519_X64_ASM=1 and BMI2/ADX support (-mbmi2 -madx)"
#endif
#if uECC_ARM_USE_UMAAL && \
    (uECC_IS_ARM_THUMB || \
     (uECC_IS_ARM32_OR_THUMB2 && \
      ((defined(__ARM_ARCH) && (__ARM_ARCH < 6)) || defined(__ARM_ARCH_7M__) || \
       (defined(__ARM_ARCH_PROFILE) && (__ARM_ARCH_PROFILE == 'M') && !defined(__ARM_FEATURE_DSP)))))
    #error "uECC_ARM_USE_UMAAL=1 requires an ARM architecture with the UMAAL instruction"
#endif
#if (uECC_PLATFORM == uECC_pic18) && uECC_HAS_WEIERSTRASS
    #if (uECC_MULT_WINDOW == 4) && uECC_SUPPORTS_384
        #error "uECC_MULT_WINDOW=4 with 384-bit curves exceeds the PIC18 256-byte RAM bank limit; use 0 or 3"
    #endif
    #if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 2) && uECC_SUPPORTS_384
        #error "uECC_VERIFY_METHOD=2 with 384-bit curves exceeds the PIC18 256-byte RAM bank limit; use 0, 1, or 3"
    #endif
    #if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && \
        ((uECC_VERIFY_Q_WINDOW == 5) || ((uECC_VERIFY_Q_WINDOW >= 4) && uECC_SUPPORTS_384))
        #error "uECC_VERIFY_Q_WINDOW exceeds the PIC18 256-byte RAM bank limit; use 3 (or 4 for <= 256-bit curves)"
    #endif
#endif

#if !defined(_MSC_VER)
    #if (uECC_SAFEGCD == 2) && (uECC_WORD_SIZE >= 4) && (uECC_PLATFORM != uECC_arm_thumb)
        #warning "uECC_SAFEGCD=2 (14-bit limbs) is slower and uses more RAM than uECC_SAFEGCD=1 on 32/64-bit targets"
    #endif
    #if (uECC_SAFEGCD == 1) && \
        (uECC_IS_ARM_THUMB || (uECC_PLATFORM == uECC_msp430) || (uECC_PLATFORM == uECC_pic24))
        #warning "uECC_SAFEGCD=1 (30-bit limbs) is larger and slower than uECC_SAFEGCD=2 (or 0) on this target"
    #endif
    #if (uECC_SAFEGCD == 2) && !uECC_CONSTANT_TIME && !uECC_SAFEGCD_VT && !uECC_ONLY_CURVE25519 && \
        (uECC_IS_ARM_THUMB || (uECC_PLATFORM == uECC_msp430) || (uECC_PLATFORM == uECC_pic18))
        #warning "uECC_SAFEGCD=2 is larger and slower than uECC_SAFEGCD=0 on this target when uECC_CONSTANT_TIME=0"
    #endif
    #if uECC_USE_P256_MONT && !uECC_ASM_MMOD && \
        ((uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_msp430) || \
         (uECC_PLATFORM == uECC_pic18))
        #warning "uECC_P256_MONTGOMERY=1 without assembly fast reduction (uECC_ASM_MMOD=0) is much larger and slower on this target; use optimization level >= 2"
    #endif
    #if uECC_USE_P256_MONT && !uECC_ASM_MMOD && (uECC_PLATFORM == uECC_pic24)
        #warning "uECC_P256_MONTGOMERY=1 without assembly fast reduction (uECC_ASM_MMOD=0) is larger, uses more RAM, and is slower than optimization level >= 2"
    #endif
    #if uECC_ONLY_SECP256R1 && !uECC_SUPPORTS_CURVE25519 && !uECC_ENABLE_VLI_API && \
        !uECC_P256_MONTGOMERY && (uECC_OPTIMIZATION_LEVEL >= 1) && \
        ((uECC_IS_ARM32_OR_THUMB2 && !uECC_ARM_USE_UMAAL && uECC_ASM_MMOD && \
          uECC_ASM_MULT_UNROLL && uECC_ARM_P256_FUSED) || \
         ((uECC_PLATFORM == uECC_dspic33a) && uECC_ASM_MMOD) || \
         uECC_X64_ASM)
        #warning "uECC_P256_MONTGOMERY=0 is larger, uses equal or more RAM, and is slower than uECC_P256_MONTGOMERY=1 for secp256r1 on this target"
    #endif
    #if uECC_ONLY_SECP256R1 && !uECC_SUPPORTS_CURVE25519 && !uECC_ENABLE_VLI_API && \
        uECC_IS_ARM32_OR_THUMB2 && !uECC_ARM_USE_UMAAL && uECC_USE_P256_MONT && \
        uECC_ASM_MMOD && uECC_ASM_MULT_UNROLL && !uECC_ARM_P256_FUSED
        #warning "uECC_ARM_P256_FUSED=0 is larger, uses more RAM, and is slower than uECC_ARM_P256_FUSED=1 for secp256r1 on non-UMAAL ARM/Thumb-2"
    #endif
    #if uECC_ONLY_SECP256R1 && !uECC_SUPPORTS_CURVE25519 && !uECC_ENABLE_VLI_API && \
        !uECC_X64_ASM && (uECC_PLATFORM == uECC_x86_64) && (uECC_WORD_SIZE == 8) && \
        uECC_HAVE_GNU_ASM && (uECC_OPTIMIZATION_LEVEL >= 1)
        #warning "uECC_X64_ASM=0 uses more RAM and is much slower than uECC_X64_ASM=1 for secp256r1 on x86-64"
    #endif
    #if uECC_IS_ARM32_OR_THUMB2 && uECC_ARM_USE_UMAAL && uECC_ASM_MULT_UNROLL && \
        uECC_SQUARE_FUNC && uECC_ONLY_SECP160R1 && !uECC_SUPPORTS_CURVE25519
        #warning "uECC_SQUARE_FUNC=1 adds code with no speedup on ARM UMAAL for secp160r1"
    #endif
    #if uECC_HAS_WEIERSTRASS && (uECC_FIXED_BASE_COMB == 1) && (uECC_COMB_TEETH == 5) && \
        (uECC_PLATFORM != uECC_avr)
        #warning "uECC_FIXED_BASE_COMB=1 with uECC_COMB_TEETH=5 (t5T1) is larger and slower than uECC_FIXED_BASE_COMB=2 with uECC_COMB_TEETH=4 (t4T2)"
    #endif
    #if uECC_HAS_ECDSA && !uECC_MODN_GENERIC && (uECC_MODN_MULT == 1) && \
        !uECC_MULTI_CURVE && (uECC_PLATFORM != uECC_pic18)
        #warning "uECC_MODN_MULT=1 is larger, uses more RAM, and is slower than uECC_MODN_MULT=2 in single-curve builds"
    #endif
    #if uECC_SUPPORTS_CURVE25519 && (uECC_X25519_COMB == 4) && \
        (uECC_IS_ARM32_OR_THUMB2 || (uECC_PLATFORM == uECC_avr) || \
         ((uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT != 0)) || \
         (uECC_PLATFORM == uECC_pic18) || (uECC_PLATFORM == uECC_pic24) || \
         (uECC_PLATFORM == uECC_mips))
        #warning "uECC_X25519_COMB=4 (t5T2) is larger and slower than uECC_X25519_COMB=3 (t4T4) on this target"
    #endif
    #if uECC_SUPPORTS_CURVE25519 && (uECC_X25519_COMB == 6) && \
        ((uECC_IS_ARM32_OR_THUMB2 && uECC_ARM_USE_UMAAL) || \
         (uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18) || \
         (uECC_PLATFORM == uECC_pic24))
        #warning "uECC_X25519_COMB=6 (t5T4) is larger and slower than uECC_X25519_COMB=5 (t4T8) on this target"
    #endif
    #if uECC_ONLY_CURVE25519 && !uECC_ENABLE_VLI_API && uECC_IS_ARM32_OR_THUMB2 && \
        uECC_X25519_ASM_FE && uECC_ASM_MULT_UNROLL && !uECC_X25519_FUSED_MUL
        #warning "uECC_X25519_FUSED_MUL=0 is larger, uses equal or more RAM, and is slower than uECC_X25519_FUSED_MUL=1 for standalone Curve25519 on ARM/Thumb-2"
    #endif
    #if uECC_ONLY_X25519 && !uECC_ENABLE_VLI_API && (uECC_PLATFORM == uECC_pic18) && \
        (uECC_OPTIMIZATION_LEVEL >= 1) && !uECC_X25519_ASM_FE
        #warning "uECC_X25519_ASM_FE=0 is larger, uses more RAM, and is slower than uECC_X25519_ASM_FE=1 on PIC18"
    #endif
    #if uECC_NEED_BUILTIN_SHA
        #if ((uECC_SHA_COMPACT == 0) || (uECC_SHA_COMPACT == 3)) && \
            ((uECC_PLATFORM == uECC_avr) || \
             ((uECC_PLATFORM == uECC_pic18) && !uECC_NEED_BUILTIN_SHA512))
            #warning "uECC_SHA_COMPACT=0/3 is larger and slower than uECC_SHA_COMPACT=1 on this target"
        #endif
        #if (uECC_SHA_COMPACT == 1) && (uECC_WORD_SIZE >= 4)
            #warning "uECC_SHA_COMPACT=1 is larger and slower than uECC_SHA_COMPACT=3/0 on 32/64-bit targets"
        #endif
        #if (uECC_SHA_COMPACT == 2) && \
            ((uECC_WORD_SIZE == 8) || ((uECC_WORD_SIZE == 4) && !uECC_NEED_BUILTIN_SHA512))
            #warning "uECC_SHA_COMPACT=2 is larger and slower than uECC_SHA_COMPACT=3/0 on this target"
        #endif
    #endif
    #if uECC_NEED_BUILTIN_SHA512
        #if (uECC_SHA_COMPACT == 2) && ((uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18))
            #warning "uECC_SHA_COMPACT=2 is larger and slower than uECC_SHA_COMPACT=1 on 8-bit AVR/PIC18"
        #endif
        #if (uECC_SHA_COMPACT == 1) && (uECC_WORD_SIZE == 2)
            #warning "uECC_SHA_COMPACT=1 (8-bit) is larger and slower than uECC_SHA_COMPACT=2 (16-bit) on 16-bit targets"
        #endif
        #if (uECC_SHA_COMPACT == 3) && (uECC_WORD_SIZE == 8)
            #warning "uECC_SHA_COMPACT=3 (32-bit) is larger and slower than uECC_SHA_COMPACT=0 (native 64-bit) on 64-bit targets"
        #endif
        #if (uECC_SHA_COMPACT == 3) && (uECC_PLATFORM == uECC_msp430) && !uECC_SUPPORTS_SHA256 && !uECC_CONSTANT_TIME
            #warning "uECC_SHA_COMPACT=3 is larger and slower than uECC_SHA_COMPACT=2 for SHA-512 on MSP430"
        #endif
    #endif
    #if uECC_SUPPORTS_ed25519 && (uECC_ED25519_VERIFY_WB == 2) && (uECC_ED25519_VERIFY_WA >= 3) && \
        ((uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18) || \
         (uECC_PLATFORM == uECC_dspic33a) || (uECC_PLATFORM == uECC_mips) || \
         (uECC_PLATFORM == uECC_x86_64))
        #warning "uECC_ED25519_VERIFY_WB=2 with uECC_ED25519_VERIFY_WA>=3 is larger, uses more RAM, and is slower than uECC_ED25519_VERIFY_WB=4 with uECC_ED25519_VERIFY_WA=2 on this target"
    #endif
#endif

#if uECC_FIXED_BASE_COMB || uECC_USE_SECP256K1_GLV || uECC_USE_SECP256K1_GLV_ECDH || uECC_USE_MONT || uECC_SUPPORTS_BRAINPOOL || uECC_MODN_MULT_TABLE || (uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3)) || (uECC_SUPPORTS_CURVE25519 && uECC_X25519_COMB) || uECC_SUPPORTS_ed25519 || uECC_SUPPORTS_SHA256 || uECC_SUPPORTS_SHA512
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

#ifndef uECC_MAX_WORDS
#if (uECC_WORD_SIZE == 1)
    #if uECC_SUPPORTS_160
        #define uECC_MAX_WORDS 21 /* Due to the size of curve->n. */
    #endif
    #if uECC_SUPPORTS_192
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 24
    #endif
    #if uECC_SUPPORTS_224
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 28
    #endif
    #if uECC_SUPPORTS_256
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 32
    #endif
    #if uECC_SUPPORTS_384
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 48
    #endif
#elif (uECC_WORD_SIZE == 2)
    #if uECC_SUPPORTS_160
        #define uECC_MAX_WORDS 12 /* Due to the size of curve->n. */
    #endif
    #if uECC_SUPPORTS_192
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 12
    #endif
    #if uECC_SUPPORTS_224
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 14
    #endif
    #if uECC_SUPPORTS_256
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 16
    #endif
    #if uECC_SUPPORTS_384
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 24
    #endif
#elif (uECC_WORD_SIZE == 4)
    #if uECC_SUPPORTS_160
        #define uECC_MAX_WORDS 6 /* Due to the size of curve->n. */
    #endif
    #if uECC_SUPPORTS_192
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 6
    #endif
    #if uECC_SUPPORTS_224
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 7
    #endif
    #if uECC_SUPPORTS_256
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 8
    #endif
    #if uECC_SUPPORTS_384
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 12
    #endif
#elif (uECC_WORD_SIZE == 8)
    #if uECC_SUPPORTS_160
        #define uECC_MAX_WORDS 3
    #endif
    #if uECC_SUPPORTS_192
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 3
    #endif
    #if uECC_SUPPORTS_224
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 4
    #endif
    #if uECC_SUPPORTS_256
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 4
    #endif
    #if uECC_SUPPORTS_384
        #undef uECC_MAX_WORDS
        #define uECC_MAX_WORDS 6
    #endif
#endif /* uECC_WORD_SIZE */
#endif /* uECC_MAX_WORDS */
