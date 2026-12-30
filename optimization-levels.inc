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
#define uECC_SUPPORTS_NIST_A_MINUS_3 \
    ((uECC_SUPPORTS_secp160r1 != 0) || (uECC_SUPPORTS_secp192r1 != 0) || \
     (uECC_SUPPORTS_secp224r1 != 0) || (uECC_SUPPORTS_secp256r1 != 0) || \
     (uECC_SUPPORTS_secp384r1 != 0))
#define uECC_ONLY_CURVE25519 (uECC_SUPPORTS_CURVE25519 && !uECC_HAS_WEIERSTRASS)
#define uECC_ONLY_X25519 ((uECC_SUPPORTS_x25519 != 0) && !uECC_HAS_WEIERSTRASS && !(uECC_SUPPORTS_ed25519 != 0))

#if (uECC_OPTIMIZATION_LEVEL < 0) || (uECC_OPTIMIZATION_LEVEL > 6)
    #error "uECC_OPTIMIZATION_LEVEL must be 0..6"
#endif
#if (uECC_CONSTANT_TIME < 0) || (uECC_CONSTANT_TIME > 1)
    #error "uECC_CONSTANT_TIME must be 0 or 1"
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

/* Brainpool curves always use Montgomery domain + isomorphic RFC 5639 a = -3 twist at L >= 1
   (fused into Montgomery entry/exit with zero extra multiplications). L0 remains untwisted C. */
#define uECC_USE_BRAINPOOL_MONT \
    (uECC_SUPPORTS_BRAINPOOL && (uECC_OPTIMIZATION_LEVEL > 0))
#define uECC_USE_BRAINPOOL_TWIST uECC_USE_BRAINPOOL_MONT
#define uECC_SUPPORTS_GENERIC_A \
    (uECC_SUPPORTS_BRAINPOOL && !uECC_USE_BRAINPOOL_TWIST)
#define uECC_SUPPORTS_A_MINUS_3 \
    (uECC_SUPPORTS_NIST_A_MINUS_3 || uECC_USE_BRAINPOOL_TWIST)
#define uECC_NUM_DBL_VARIANTS \
    (uECC_SUPPORTS_A_MINUS_3 + (uECC_SUPPORTS_secp256k1 != 0) + uECC_SUPPORTS_GENERIC_A)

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
#define uECC_ONLY_BRAINPOOLP256R1 (uECC_SUPPORTS_brainpoolP256r1 && !uECC_MULTI_CURVE)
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
#if defined(__riscv) && !defined(__riscv_mul) && uECC_HAVE_GNU_ASM && \
    (uECC_OPTIMIZATION_LEVEL >= 1) && \
    (((uECC_PLATFORM == uECC_riscv32) && (__riscv_xlen == 32)) || \
     ((uECC_PLATFORM == uECC_riscv64) && (__riscv_xlen == 64)))
    #define uECC_IS_RISCV_NOMUL_ASM 1
#else
    #define uECC_IS_RISCV_NOMUL_ASM 0
#endif
#define uECC_IS_GENERIC_C \
    ((uECC_PLATFORM == uECC_arch_other) || (uECC_PLATFORM == uECC_x86) || \
     (uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64) || \
     ((uECC_PLATFORM == uECC_riscv32) && !uECC_IS_RISCV32_ASM) || \
     ((uECC_PLATFORM == uECC_riscv64) && !uECC_IS_RISCV64_ASM) || \
     (!uECC_HAVE_GNU_ASM && \
      ((uECC_PLATFORM == uECC_arm) || (uECC_PLATFORM == uECC_arm_thumb) || \
       (uECC_PLATFORM == uECC_arm_thumb2))))

/* uECC_UNIFIED_MONT_L1 - Routes all enabled Weierstrass curves through a single shared generic
   Montgomery field arithmetic engine (uECC_vli_mont_redc / uECC_vli_mont_mult) with on-the-fly
   m0inv, R mod p, and R^2 mod p, compiling out all per-curve fast reductions (C and assembly),
   static Montgomery ROM tables (mont_one, mont_r2, mont_G), and the separate ECDSA mod-n
   Montgomery engine / n_inv ROM tables. Clean no-op when !uECC_HAS_WEIERSTRASS or
   uECC_OPTIMIZATION_LEVEL == 0.
   Default: L1 on ARM/RISC-V (except UMAAL ARM single-curve brainpoolP256r1) and L1 multi-curve
   on x86-64, AArch64, MSP430, MIPS32, and AVR; opt-in (0) on PIC18/PIC24/dsPIC33A. */
#ifndef uECC_UNIFIED_MONT_L1
    #if (uECC_OPTIMIZATION_LEVEL != 1) || !uECC_HAS_WEIERSTRASS
        #define uECC_UNIFIED_MONT_L1 0
    #elif uECC_IS_ARM || uECC_IS_RISCV_ASM
        #define uECC_UNIFIED_MONT_L1 \
            (!(uECC_IS_ARM32_OR_THUMB2 && uECC_ARM_USE_UMAAL && uECC_ONLY_BRAINPOOLP256R1))
    #elif (uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64) || \
          (uECC_PLATFORM == uECC_msp430) || (uECC_PLATFORM == uECC_mips) || \
          (uECC_PLATFORM == uECC_avr)
        #define uECC_UNIFIED_MONT_L1 uECC_MULTI_CURVE
    #else
        #define uECC_UNIFIED_MONT_L1 0
    #endif
#endif
#if (uECC_UNIFIED_MONT_L1 < 0) || (uECC_UNIFIED_MONT_L1 > 1)
    #error "uECC_UNIFIED_MONT_L1 must be 0 or 1"
#endif
#define uECC_USE_UNIFIED_MONT \
    (uECC_UNIFIED_MONT_L1 && uECC_HAS_WEIERSTRASS && (uECC_OPTIMIZATION_LEVEL > 0))

/* uECC_ARM64_ASM - Enables AArch64 (ARM64) inline assembly for shared VLI, Montgomery,
   Weierstrass curve-specific field kernels, and F_{2^255-19} Curve25519/Ed25519 kernels.
   Default: L1+ on AArch64 with 64-bit words and GNU inline asm. */
#ifndef uECC_ARM64_ASM
    #define uECC_ARM64_ASM \
        ((uECC_PLATFORM == uECC_arm64) && (uECC_WORD_SIZE == 8) && \
         uECC_HAVE_GNU_ASM && (uECC_OPTIMIZATION_LEVEL >= 1))
#endif

/* uECC_ARM64_SAFEGCD62 - Uses 62-bit signed-limb SafeGCD (asm_arm64_safegcd.inc) in place
   of 30-bit s30 when uECC_SAFEGCD == 1 on AArch64 with GNU asm and __int128.
   Default: L1+ on AArch64 when uECC_ARM64_ASM and __int128 are available. */
#ifndef uECC_ARM64_SAFEGCD62
    #define uECC_ARM64_SAFEGCD62 \
        ((uECC_PLATFORM == uECC_arm64) && (uECC_WORD_SIZE == 8) && uECC_HAVE_GNU_ASM && \
         SUPPORTS_INT128 && uECC_ARM64_ASM && (uECC_OPTIMIZATION_LEVEL >= 1))
#endif

/* uECC_ARM64_DESKTOP_TABLES - Enables desktop-tier 0-doubling precomputed fixed-base tables
   (w=7 Weierstrass, w=6 Ed25519/X25519, reusing x64_desktop_tables.inc) and 128-bit NEON
   constant-time table scanners (with GPR fallback for +nosimd) on AArch64.
   Default: L6 on little-endian AArch64 with uECC_ARM64_ASM. */
#ifndef uECC_ARM64_DESKTOP_TABLES
    #if (uECC_PLATFORM == uECC_arm64) && (uECC_WORD_SIZE == 8) && uECC_HAVE_GNU_ASM && \
        uECC_ARM64_ASM && (uECC_OPTIMIZATION_LEVEL >= 6) && \
        !((defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) && \
           (__BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__)) || defined(__AARCH64EB__))
        #define uECC_ARM64_DESKTOP_TABLES 1
    #else
        #define uECC_ARM64_DESKTOP_TABLES 0
    #endif
#endif

/* uECC_ARM64_SHA_ASM - Enables ARMv8.0 Crypto SHA-256 and ARMv8.2 Crypto SHA-512 compression
   (asm_arm64_sha.inc) with compile-time fast path and runtime HWCAP/sysctl dispatch on AArch64.
   Default: L3+ on AArch64 with GNU inline asm. */
#ifndef uECC_ARM64_SHA_ASM
    #define uECC_ARM64_SHA_ASM \
        ((uECC_PLATFORM == uECC_arm64) && uECC_HAVE_GNU_ASM && (uECC_OPTIMIZATION_LEVEL >= 3))
#endif

/* uECC_EMBEDDED_SHA_ASM - Enables embedded SHA-256 and SHA-512 assembly compression kernels
   (asm_msp430_sha.inc, asm_pic18_sha.inc, asm_arm_sha.inc, asm_avr_sha.inc) on MSP430/MSP430X,
   PIC18, ARM32/Thumb-2/Thumb-1, and AVR at optimization level >= 1. Clean no-op on targets
   without an embedded SHA assembly backend or when built-in SHA is disabled.
   Default: L1+ on ARM32/Thumb-2 & PIC18; L3+ on MSP430; L4+ on Thumb-1 & AVR; 0 elsewhere. */
#ifndef uECC_EMBEDDED_SHA_ASM
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_EMBEDDED_SHA_ASM 0
    #elif uECC_IS_ARM32_OR_THUMB2 || (uECC_PLATFORM == uECC_pic18)
        #define uECC_EMBEDDED_SHA_ASM 1
    #elif (uECC_PLATFORM == uECC_msp430)
        #define uECC_EMBEDDED_SHA_ASM (uECC_OPTIMIZATION_LEVEL >= 3)
    #elif uECC_IS_ARM_THUMB || (uECC_PLATFORM == uECC_avr)
        #define uECC_EMBEDDED_SHA_ASM (uECC_OPTIMIZATION_LEVEL >= 4)
    #else
        #define uECC_EMBEDDED_SHA_ASM 0
    #endif
#endif

/* uECC_MCU_SAFEGCD_ASM - Enables native integer-only SafeGCD assembly on dsPIC33A (s30)
   and PIC24 (s14) at optimization level >= 1 (zero DSP, zero PIC24 DO instructions).
   Clean no-op at L0, when uECC_SAFEGCD == 0, or on other targets.
   Default: L1+ on PIC24 and dsPIC33A. */
#ifndef uECC_MCU_SAFEGCD_ASM
    #define uECC_MCU_SAFEGCD_ASM \
        (((uECC_PLATFORM == uECC_pic24) || (uECC_PLATFORM == uECC_dspic33a)) && \
         (uECC_OPTIMIZATION_LEVEL >= 1))
#endif

/* uECC_MCU_X25519_COMB_ASM - Enables constant-time assembly fe25519_comb_select on
   all 6 embedded MCUs (dsPIC33A, PIC24, MIPS32/microMIPS, MSP430/MSP430X, PIC18, AVR)
   at optimization level >= 1. Clean no-op at L0, when !uECC_X25519_COMB, or on non-MCU
   targets.
   Default: L1+ on PIC18/PIC24/dsPIC33A/AVR; L3+ on MSP430/MIPS32 (where comb activates). */
#ifndef uECC_MCU_X25519_COMB_ASM
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_MCU_X25519_COMB_ASM 0
    #elif (uECC_PLATFORM == uECC_pic18) || (uECC_PLATFORM == uECC_pic24) || \
          (uECC_PLATFORM == uECC_dspic33a) || (uECC_PLATFORM == uECC_avr)
        #define uECC_MCU_X25519_COMB_ASM 1
    #elif (uECC_PLATFORM == uECC_msp430) || (uECC_PLATFORM == uECC_mips)
        #define uECC_MCU_X25519_COMB_ASM (uECC_OPTIMIZATION_LEVEL >= 3)
    #else
        #define uECC_MCU_X25519_COMB_ASM 0
    #endif
#endif

/* uECC_MCU_WEIER_FUSED - Enables zero-stack fused 8x32-bit secp256r1 CIOS/FIPS Montgomery
   and secp256k1 Crandall field multiplication and squaring (eliminating the 64-byte
   intermediate product buffer) on three 32-bit-multiplier MCUs at optimization level >= 1:
   - dsPIC33A (pure integer MULUU.d/ADD/ADDC/SUB/SUBB, zero DSP instructions)
   - MSP430 MPY32 (uECC_MSP430_HWMULT == 32, small & -mlarge, zero MPY32 hazards)
   - MIPS32 / microMIPS (PIC32MX & PIC32MM, MDU-hazard-safe multu/maddu)
   Clean byte-for-byte no-op when 0, at L0, when uECC_USE_UNIFIED_MONT != 0, on non-target
   platforms, or when neither secp256r1 (with uECC_USE_P256_MONT) nor secp256k1 is enabled.
   Default: MIPS32 (1c L1+, mc L6); dsPIC33A (L1, k256-only L1+, 1c L5+); MSP430 MPY32 (1c L1, mc L5+); 0 elsewhere. */
#ifndef uECC_MCU_WEIER_FUSED
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_MCU_WEIER_FUSED 0
    #elif (uECC_PLATFORM == uECC_mips)
        #define uECC_MCU_WEIER_FUSED (!uECC_MULTI_CURVE || (uECC_OPTIMIZATION_LEVEL >= 6))
    #elif (uECC_PLATFORM == uECC_dspic33a)
        #define uECC_MCU_WEIER_FUSED \
            ((uECC_OPTIMIZATION_LEVEL == 1) || uECC_ONLY_SECP256K1 || \
             ((uECC_OPTIMIZATION_LEVEL >= 5) && !uECC_MULTI_CURVE))
    #elif (uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT == 32)
        #define uECC_MCU_WEIER_FUSED \
            ((!uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL == 1)) || \
             (uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL >= 5)))
    #else
        #define uECC_MCU_WEIER_FUSED 0
    #endif
#endif
#if (uECC_MCU_WEIER_FUSED < 0) || (uECC_MCU_WEIER_FUSED > 1)
    #error "uECC_MCU_WEIER_FUSED must be 0 or 1"
#endif

/* uECC_EMBEDDED_INV_OPT - Enables embedded modular inversion and Thumb-1 / MSP430-SW
   polish at optimization level >= 1 across disjoint embedded targets:
   - Cortex-M0/M0+ Thumb-1 (D2): CT S14_SHRINK_FG, native Thumb-1 SafeGCD s14 assembly
     (divsteps + update_de/update_fg + fast word packing), fused Thumb-1 X25519
     fe25519_mul/sq/addsub with high-register stashing, and Thumb-1 secp384r1 Solinas
     reduction (asm_mmod_fast_secp384r1).
   - Cortex-M4/M33 Thumb-2 & ARM32 (C5): strictly branchless (zero secret-dependent IT)
     native s30_divsteps assembly + word-level s30 packing & CT f/g shrinking.
   - Embedded MCU SafeGCD scheduling (MCU-11): MSP430 MPY wait-state scheduling &
     divsteps asm (zero --mpy-check hazards), MIPS32/microMIPS zero-NOP pipelined MDU
     scheduling & divsteps asm, PIC18 posy/divsteps asm (within 256 B RAM bank), and
     AVR posy/shr14/divsteps asm.
   - MSP430 software multiplier (MCU-13, uECC_MSP430_HWMULT == 0): eliminate redundant
     bit #1 in unrolled SW mult/square loops and add specialized CT right-shift 14-bit
     SafeGCD multiply/update assembly.
   Clean byte-for-byte no-op at L0 and on non-target platforms (x86-64/AArch64/RISC-V).
   Default: L2+ Thumb-1; L4+ ARM32/Thumb-2; L3+ MIPS32 (L4+ c25519); L6 MSP430 HW / PIC18 / AVR (L4+/L5+ MSP430 SW); earlier when CT=1 with Weierstrass. */
#ifndef uECC_EMBEDDED_INV_OPT
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_EMBEDDED_INV_OPT 0
    #elif uECC_IS_ARM_THUMB
        #define uECC_EMBEDDED_INV_OPT (uECC_OPTIMIZATION_LEVEL >= 2)
    #elif uECC_IS_ARM32_OR_THUMB2
        #define uECC_EMBEDDED_INV_OPT \
            ((uECC_OPTIMIZATION_LEVEL >= 4) || \
             (uECC_CONSTANT_TIME && uECC_HAS_WEIERSTRASS && (uECC_OPTIMIZATION_LEVEL >= 2)))
    #elif (uECC_PLATFORM == uECC_mips)
        #define uECC_EMBEDDED_INV_OPT \
            ((uECC_OPTIMIZATION_LEVEL >= (uECC_ONLY_CURVE25519 ? 4 : 3)) || \
             (uECC_CONSTANT_TIME && uECC_HAS_WEIERSTRASS && (uECC_OPTIMIZATION_LEVEL >= 2)))
    #elif (uECC_PLATFORM == uECC_msp430)
        #if (uECC_MSP430_HWMULT != 0)
            #define uECC_EMBEDDED_INV_OPT \
                ((uECC_OPTIMIZATION_LEVEL >= 6) || \
                 (uECC_CONSTANT_TIME && uECC_HAS_WEIERSTRASS && (uECC_OPTIMIZATION_LEVEL >= 2)))
        #else
            #define uECC_EMBEDDED_INV_OPT \
                ((uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 5 : 4)) || \
                 (uECC_CONSTANT_TIME && uECC_HAS_WEIERSTRASS && (uECC_OPTIMIZATION_LEVEL >= 2)))
        #endif
    #elif (uECC_PLATFORM == uECC_pic18)
        #define uECC_EMBEDDED_INV_OPT \
            ((uECC_OPTIMIZATION_LEVEL >= 6) || \
             (uECC_CONSTANT_TIME && uECC_HAS_WEIERSTRASS && (uECC_OPTIMIZATION_LEVEL >= 4)))
    #elif (uECC_PLATFORM == uECC_avr)
        #define uECC_EMBEDDED_INV_OPT \
            ((uECC_OPTIMIZATION_LEVEL >= 6) || \
             (uECC_CONSTANT_TIME && uECC_HAS_WEIERSTRASS && (uECC_OPTIMIZATION_LEVEL >= 5)))
    #else
        #define uECC_EMBEDDED_INV_OPT 0
    #endif
#endif
#if (uECC_EMBEDDED_INV_OPT < 0) || (uECC_EMBEDDED_INV_OPT > 1)
    #error "uECC_EMBEDDED_INV_OPT must be 0 or 1"
#endif
#define uECC_EMBEDDED_INV_TARGET \
    (uECC_IS_ARM || (uECC_PLATFORM == uECC_msp430) || \
     (uECC_PLATFORM == uECC_pic18) || (uECC_PLATFORM == uECC_mips) || \
     (uECC_PLATFORM == uECC_avr))
#define uECC_USE_EMBEDDED_INV_OPT \
    (uECC_EMBEDDED_INV_OPT && (uECC_OPTIMIZATION_LEVEL >= 1) && uECC_EMBEDDED_INV_TARGET)

/* uECC_RV_BITMANIP - Enables standard RVA22/RVA23 RISC-V Zba (__riscv_zba) and Zbb
   (__riscv_zbb) bitmanip optimizations (rori/roriw, rev8, andn, clz/ctz, sh1add/sh2add/sh3add)
   in SHA-256/SHA-512, wMOF, SafeGCD, and RISC-V assembly kernels. Clean no-op on base
   RV32/RV64 builds without __riscv_zba / __riscv_zbb.
   Default: L1+ on RISC-V with GNU inline asm when __riscv_zba or __riscv_zbb is defined; 0 otherwise. */
#ifndef uECC_RV_BITMANIP
    #if ((uECC_PLATFORM == uECC_riscv32) || (uECC_PLATFORM == uECC_riscv64)) && \
        uECC_HAVE_GNU_ASM && (uECC_OPTIMIZATION_LEVEL >= 1) && \
        (defined(__riscv_zba) || defined(__riscv_zbb))
        #define uECC_RV_BITMANIP 1
    #else
        #define uECC_RV_BITMANIP 0
    #endif
#endif
#if uECC_RV_BITMANIP && defined(__riscv_zba)
    #define uECC_RV_HAS_ZBA 1
#else
    #define uECC_RV_HAS_ZBA 0
#endif
#if uECC_RV_BITMANIP && defined(__riscv_zbb)
    #define uECC_RV_HAS_ZBB 1
#else
    #define uECC_RV_HAS_ZBB 0
#endif

/* uECC_RV_CT_MODADDSUB - Enables 1-pass register-resident constant-time modular
   addition and subtraction (uECC_vli_modAdd / uECC_vli_modSub) on RV64IM(C) and
   RV32IM(C), eliminating multi-pass memory traffic and carry-chain overhead.
   Optionally uses Zbb andn when combined with uECC_RV_BITMANIP=1.
   Clean no-op at L0 or on non-RISC-V targets.
   Default: L2+ on RV64IM asm; L6 on RV32IM asm; 0 elsewhere. */
#ifndef uECC_RV_CT_MODADDSUB
    #if uECC_IS_RISCV64_ASM
        #define uECC_RV_CT_MODADDSUB (uECC_OPTIMIZATION_LEVEL >= 2)
    #elif uECC_IS_RISCV32_ASM
        #define uECC_RV_CT_MODADDSUB (uECC_OPTIMIZATION_LEVEL >= 6)
    #else
        #define uECC_RV_CT_MODADDSUB 0
    #endif
#endif
#if (uECC_RV_CT_MODADDSUB < 0) || (uECC_RV_CT_MODADDSUB > 1)
    #error "uECC_RV_CT_MODADDSUB must be 0 or 1"
#endif

/* uECC_SC25519_FOLD - Replaces 3-full-256x256 Barrett scalar reduction modulo
   L = 2^252 + c in Ed25519 (sc25519_reduce64 and sc25519_muladd) with two constant-time
   half-width folds by the 125-bit constant c = L - 2^252 and omits the 64 B
   ed25519_L_mu / ed25519_L_R1 ROM tables. Clean no-op when !uECC_SUPPORTS_ed25519.
   Default: L1+ on x86-64, AArch64, and ARM; L4+ on RISC-V asm and MSP430 MPY32; 0 elsewhere. */
#ifndef uECC_SC25519_FOLD
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_SC25519_FOLD 0
    #elif (uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64) || uECC_IS_ARM
        #define uECC_SC25519_FOLD 1
    #elif uECC_IS_RISCV_ASM || ((uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT == 32))
        #define uECC_SC25519_FOLD (uECC_OPTIMIZATION_LEVEL >= 4)
    #else
        #define uECC_SC25519_FOLD 0
    #endif
#endif
#if (uECC_SC25519_FOLD < 0) || (uECC_SC25519_FOLD > 1)
    #error "uECC_SC25519_FOLD must be 0 or 1"
#endif

/* uECC_C25519_COMB_ODD - Eliminates the trailing conditional -B adjustment and initial
   identity addition in Curve25519/Ed25519 fixed-base comb scalar multiplication by
   converting even scalars to odd scalars (k + L) in constant time and initializing the
   extended projective accumulator directly from the first selected Niels point (preserving
   random-Z DPA blinding). Omits the 96 B x25519_comb_neg_B ROM when unused by verify.
   Clean no-op when !uECC_SUPPORTS_CURVE25519 or !uECC_X25519_COMB.
   Default: L5+ on PIC18; L3+ on all other targets. */
#ifndef uECC_C25519_COMB_ODD
    #if (uECC_PLATFORM == uECC_pic18)
        #define uECC_C25519_COMB_ODD (uECC_OPTIMIZATION_LEVEL >= 5)
    #else
        #define uECC_C25519_COMB_ODD (uECC_OPTIMIZATION_LEVEL >= 3)
    #endif
#endif
#if (uECC_C25519_COMB_ODD < 0) || (uECC_C25519_COMB_ODD > 1)
    #error "uECC_C25519_COMB_ODD must be 0 or 1"
#endif

/* uECC_MODSQRT_ADDCHAIN - Replaces binary square-and-multiply mod_sqrt_default() with
   curve-specific optimal addition chains for a^((p+1)/4) mod p across all p == 3 (mod 4)
   Weierstrass curves (secp160r1, secp192r1, secp256r1, secp256k1, secp384r1,
   brainpoolP256r1, brainpoolP384r1; secp224r1 Tonelli-Shanks unchanged).
   Clean no-op when !uECC_NEED_MOD_SQRT or only secp224r1 / Curve25519 is enabled.
   Default: L1+ PIC18; L2+ PIC24/dsPIC33A/AVR; L4+ x86-64/AArch64; 1c L5+ MSP430/MIPS32; 0 elsewhere. */
#ifndef uECC_MODSQRT_ADDCHAIN
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_MODSQRT_ADDCHAIN 0
    #elif (uECC_PLATFORM == uECC_pic18)
        #define uECC_MODSQRT_ADDCHAIN 1
    #elif (uECC_PLATFORM == uECC_pic24) || (uECC_PLATFORM == uECC_dspic33a) || \
          (uECC_PLATFORM == uECC_avr)
        #define uECC_MODSQRT_ADDCHAIN (uECC_OPTIMIZATION_LEVEL >= 2)
    #elif (uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64)
        #define uECC_MODSQRT_ADDCHAIN (uECC_OPTIMIZATION_LEVEL >= 4)
    #elif (uECC_PLATFORM == uECC_msp430) || (uECC_PLATFORM == uECC_mips)
        #define uECC_MODSQRT_ADDCHAIN ((uECC_OPTIMIZATION_LEVEL >= 5) && !uECC_MULTI_CURVE)
    #else
        #define uECC_MODSQRT_ADDCHAIN 0
    #endif
#endif
#if (uECC_MODSQRT_ADDCHAIN < 0) || (uECC_MODSQRT_ADDCHAIN > 1)
    #error "uECC_MODSQRT_ADDCHAIN must be 0 or 1"
#endif

/* uECC_SHA_OPT - Enables circular state indexing (eliminating per-round 8-word state
   shifts) and 3-op Ch / 4-op Maj rewrites in C SHA-256 and SHA-512 compression, plus
   RFC 6979 HMAC inner/outer midstate caching (with constant K=0 midstates and mandatory
   secure wipe on all exit paths) for built-in SHA-256/SHA-512 in uECC_sign_deterministic().
   Clean no-op when built-in SHA and ECDSA are disabled.
   Default: L1+ ARM & RV64; L3+ MIPS32 & dsPIC33A; L4+ x86-64, AArch64, RV32, PIC18, PIC24; 0 elsewhere. */
#ifndef uECC_SHA_OPT
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_SHA_OPT 0
    #elif uECC_IS_ARM || uECC_IS_RISCV64_ASM
        #define uECC_SHA_OPT 1
    #elif (uECC_PLATFORM == uECC_mips) || (uECC_PLATFORM == uECC_dspic33a)
        #define uECC_SHA_OPT (uECC_OPTIMIZATION_LEVEL >= 3)
    #elif (uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64) || \
          uECC_IS_RISCV32_ASM || (uECC_PLATFORM == uECC_pic18) || (uECC_PLATFORM == uECC_pic24)
        #define uECC_SHA_OPT (uECC_OPTIMIZATION_LEVEL >= 4)
    #else
        #define uECC_SHA_OPT 0
    #endif
#endif
#if (uECC_SHA_OPT < 0) || (uECC_SHA_OPT > 1)
    #error "uECC_SHA_OPT must be 0 or 1"
#endif

/* uECC_VERIFY_NO_GPQ - Eliminates the G+Q precomputation and 2*uECC_MAX_WORDS stack
   buffer in 1-bit Straus verification (uECC_VERIFY_METHOD == 0), conditionally adding
   G and Q directly per bit iteration (-64..96 B peak verify RAM and smaller .text).
   Clean no-op when !uECC_HAS_ECDSA or uECC_VERIFY_METHOD != 0.
   Default: L1..L3 on PIC18 (Weierstrass); L1 on all other targets; 0 at L0 and higher levels. */
#ifndef uECC_VERIFY_NO_GPQ
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_VERIFY_NO_GPQ 0
    #elif (uECC_PLATFORM == uECC_pic18)
        #define uECC_VERIFY_NO_GPQ (uECC_HAS_WEIERSTRASS && (uECC_OPTIMIZATION_LEVEL <= 3))
    #else
        #define uECC_VERIFY_NO_GPQ (uECC_OPTIMIZATION_LEVEL == 1)
    #endif
#endif
#if (uECC_VERIFY_NO_GPQ < 0) || (uECC_VERIFY_NO_GPQ > 1)
    #error "uECC_VERIFY_NO_GPQ must be 0 or 1"
#endif

/* uECC_COMPACT_TABLES - Reduces constant table ROM footprint across multi-curve and
   64-bit builds without changing the public uECC_Curve API or constant-time guarantees:
   - Packs variable-length per-curve (p, n, G, b) constant blobs when multiple curves of
     different word widths are enabled (eliminating trailing uECC_MAX_WORDS zero padding).
   - On 64-bit targets (uECC_WORD_SIZE == 8), packs secp160r1 (5x32 = 20 B vs 24 B) and
     secp224r1 (7x32 = 28 B vs 32 B) comb, verify, and desktop tables as tight 32-bit
     words, unpacking on read with constant-time linear scans.
   Default: L5 on x86-64 & AArch64; L1+ on all other targets; 0 at L0. */
#ifndef uECC_COMPACT_TABLES
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_COMPACT_TABLES 0
    #elif (uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64)
        #define uECC_COMPACT_TABLES (uECC_OPTIMIZATION_LEVEL == 5)
    #else
        #define uECC_COMPACT_TABLES 1
    #endif
#endif
#if (uECC_COMPACT_TABLES < 0) || (uECC_COMPACT_TABLES > 1)
    #error "uECC_COMPACT_TABLES must be 0 or 1"
#endif

/* uECC_ASM_384_OPT - Enables 384-bit and fused assembly kernel closure across ARM32/Thumb-2
   (secp384r1 Solinas reduction, nw=12 CT modAdd/modSub, out-of-line UMAAL 12-word mult/square,
   fused 12-word CIOS Montgomery mult), RISC-V RV64/RV32 (native secp384r1 Solinas reduction,
   CIOS mont_mult/mont_redc, RV32 fused P-256 square, K-256 mult/square, fe25519_sq, and
   RV32/RV64 fe25519_comb_select), and 1-level additive 384-bit Karatsuba multiplication on
   MSP430 MPY32, dsPIC33A, MIPS32, and non-UMAAL ARM. Clean no-op at L0, on targets without
   a 384-bit/fused gap, or when corresponding curves are disabled.
   Default: L2+ ARM, RV64, dsPIC33A (and RV32 with 384-bit); L4+ RV32 c25519, MSP430 MPY16/SW, MIPS32; L6 RV32; 0 elsewhere. */
#ifndef uECC_ASM_384_OPT
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_ASM_384_OPT 0
    #elif uECC_IS_ARM || uECC_IS_RISCV64_ASM || (uECC_PLATFORM == uECC_dspic33a)
        #define uECC_ASM_384_OPT (uECC_OPTIMIZATION_LEVEL >= 2)
    #elif uECC_IS_RISCV32_ASM
        #define uECC_ASM_384_OPT \
            ((uECC_OPTIMIZATION_LEVEL >= 6) || \
             (uECC_SUPPORTS_384 && (uECC_OPTIMIZATION_LEVEL >= 2)) || \
             (uECC_SUPPORTS_CURVE25519 && (uECC_OPTIMIZATION_LEVEL >= 4)))
    #elif ((uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT != 32)) || \
          (uECC_PLATFORM == uECC_mips)
        #define uECC_ASM_384_OPT (uECC_OPTIMIZATION_LEVEL >= 4)
    #else
        #define uECC_ASM_384_OPT 0
    #endif
#endif
#if (uECC_ASM_384_OPT < 0) || (uECC_ASM_384_OPT > 1)
    #error "uECC_ASM_384_OPT must be 0 or 1"
#endif

/* uECC_RVV - OPT-IN (default 0): enables RISC-V Vector Extension (RVV 1.0) kernels
   (asm_riscv_rvv.inc) on RV64GCV and RV32IMV when compiled with __riscv_vector
   at uECC_OPTIMIZATION_LEVEL >= 1. VLEN-agnostic for any VLEN >= 128 via vsetvli.
   Provides strictly linear constant-time table scanners (vle32.v + vmseq.vx +
   vmerge.vvm; zero secret-indexed vluxei/vloxei/vrgather), 4-way parallel SEW=32->64
   vwmulu.vv / vwmaccu.vv Curve25519/Ed25519 field & point engine, and radix-2^29
   RVV wide multiply-accumulate where verified faster. Wipes touched secret vector
   registers (vxor.vv across full VLEN) before returning. Clean byte-for-byte no-op
   at L0 or when __riscv_vector is absent or on non-RISC-V targets. */
#ifndef uECC_RVV
    #if uECC_IS_RISCV_ASM && (uECC_OPTIMIZATION_LEVEL >= 2) && defined(__riscv_vector)
        #define uECC_RVV 1
    #else
        #define uECC_RVV 0
    #endif
#endif
#if (uECC_RVV < 0) || (uECC_RVV > 1)
    #error "uECC_RVV must be 0 or 1"
#endif
#if uECC_RVV && uECC_IS_RISCV_ASM && (uECC_OPTIMIZATION_LEVEL >= 1) && \
    defined(__riscv_vector)
    #define uECC_USE_RVV 1
#else
    #define uECC_USE_RVV 0
#endif

/* uECC_ARM_NEON - OPT-IN (default 0): enables ARMv7-A NEON vector kernels
   (asm_arm_neon.inc, compatible with both -marm and -mthumb) when compiled with
   __ARM_NEON (e.g. -mcpu=cortex-a7 -mfpu=neon) at uECC_OPTIMIZATION_LEVEL >= 1.
   Provides 2-way parallel radix-2^25.5 Curve25519/Ed25519 field & point engine
   (vmull.u32 / vmlal.u32), strictly linear constant-time table scanners (vld1.32 +
   vceq.i32 + vbsl/vbit; zero secret-indexed vtbl/vtbx), and 64-bit NEON SHA-512
   compression. Wipes touched secret Q/D vector registers (veor) before returning.
   Clean byte-for-byte no-op at L0 or when __ARM_NEON is absent or on non-ARM32/Thumb-2
   targets. */
#ifndef uECC_ARM_NEON
    #if uECC_IS_ARM32_OR_THUMB2 && defined(__ARM_NEON) && \
        ((uECC_HAS_WEIERSTRASS && (uECC_OPTIMIZATION_LEVEL >= 3)) || \
         (uECC_SUPPORTS_CURVE25519 && (uECC_OPTIMIZATION_LEVEL >= 6)))
        #define uECC_ARM_NEON 1
    #else
        #define uECC_ARM_NEON 0
    #endif
#endif
#if (uECC_ARM_NEON < 0) || (uECC_ARM_NEON > 1)
    #error "uECC_ARM_NEON must be 0 or 1"
#endif
#if uECC_ARM_NEON && uECC_IS_ARM32_OR_THUMB2 && (uECC_OPTIMIZATION_LEVEL >= 1) && \
    defined(__ARM_NEON)
    #define uECC_USE_ARM_NEON 1
#else
    #define uECC_USE_ARM_NEON 0
#endif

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
    #elif uECC_IS_ARM_THUMB
        #define uECC_ASM_MMOD (uECC_OPTIMIZATION_LEVEL >= 3)
    #elif uECC_IS_ARM
        #define uECC_ASM_MMOD (!uECC_ARM_COMPACT_L1)
    #elif (uECC_PLATFORM == uECC_pic18)
        #define uECC_ASM_MMOD \
            ((uECC_OPTIMIZATION_LEVEL >= (uECC_ONLY_CURVE25519 ? 4 : 5)) ? 2 : \
             (uECC_OPTIMIZATION_LEVEL >= 2))
    #elif (uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_msp430) || \
          (uECC_PLATFORM == uECC_pic24)
        #define uECC_ASM_MMOD (uECC_OPTIMIZATION_LEVEL >= 2)
    #elif (uECC_PLATFORM == uECC_mips)
        #define uECC_ASM_MMOD (!uECC_MULTI_CURVE || (uECC_OPTIMIZATION_LEVEL >= 2))
    #elif (uECC_PLATFORM == uECC_dspic33a) || uECC_IS_RISCV_ASM
        #define uECC_ASM_MMOD 1
    #else
        #define uECC_ASM_MMOD 0
    #endif
#endif
#if (uECC_ASM_MMOD < 0) || (uECC_ASM_MMOD > 2)
    #error "uECC_ASM_MMOD must be 0, 1, or 2"
#endif
#define uECC_WEIER_ASM_MMOD (uECC_ASM_MMOD && !uECC_USE_UNIFIED_MONT)

/* uECC_MMOD_COMPACT - If nonzero (32-bit targets with uECC_ASM_MMOD == 0 and
   uECC_CONSTANT_TIME == 0), uses smaller, variable-time C fast reductions. */
#ifndef uECC_MMOD_COMPACT
    #define uECC_MMOD_COMPACT \
        (((uECC_ARM_COMPACT_L1 || \
           (uECC_IS_ARM_THUMB && (uECC_OPTIMIZATION_LEVEL == 2) && !uECC_CONSTANT_TIME)) && \
          !uECC_USE_UNIFIED_MONT))
#endif
#if uECC_MMOD_COMPACT && uECC_CONSTANT_TIME
    #error "uECC_MMOD_COMPACT (variable-time reductions) cannot be used with uECC_CONSTANT_TIME"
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
    #elif uECC_IS_ARM_THUMB
        #define uECC_ASM_MULT_UNROLL (uECC_OPTIMIZATION_LEVEL >= 3)
    #elif (uECC_PLATFORM == uECC_avr)
        #define uECC_ASM_MULT_UNROLL (uECC_OPTIMIZATION_LEVEL >= 4)
    #elif (uECC_PLATFORM == uECC_pic18)
        #define uECC_ASM_MULT_UNROLL (uECC_OPTIMIZATION_LEVEL >= (uECC_ONLY_CURVE25519 ? 4 : 5))
    #elif (uECC_PLATFORM == uECC_msp430) || (uECC_PLATFORM == uECC_pic24)
        #define uECC_ASM_MULT_UNROLL (uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 5 : 4))
    #else
        #define uECC_ASM_MULT_UNROLL 0
    #endif
#endif

/* uECC_MCU_X25519_FUSED - Enables zero-stack fused fe25519_mul / fe25519_sq folding *38
   inline on embedded MCUs (dsPIC33A, PIC24, AVR) at optimization level >= 1.
   Clean no-op at L0, on non-target platforms, or when !uECC_SUPPORTS_CURVE25519.
   Default: !uECC_ASM_MULT_UNROLL on PIC24/dsPIC33A/AVR; 0 elsewhere. */
#ifndef uECC_MCU_X25519_FUSED
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_MCU_X25519_FUSED 0
    #elif (uECC_PLATFORM == uECC_pic24) || (uECC_PLATFORM == uECC_dspic33a) || \
          (uECC_PLATFORM == uECC_avr)
        #define uECC_MCU_X25519_FUSED (!uECC_ASM_MULT_UNROLL)
    #else
        #define uECC_MCU_X25519_FUSED 0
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
        #if uECC_ONLY_CURVE25519 && !uECC_ENABLE_VLI_API
            #define uECC_ASM_ADDSUB_UNROLL 0
        #elif (uECC_MSP430_HWMULT != 0)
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
    #elif uECC_IS_ARM32_OR_THUMB2
        #define uECC_ASM_MODADDSUB (uECC_CONSTANT_TIME ? (uECC_OPTIMIZATION_LEVEL >= 2) : (uECC_OPTIMIZATION_LEVEL >= 5))
    #elif (uECC_PLATFORM == uECC_dspic33a)
        #define uECC_ASM_MODADDSUB (uECC_OPTIMIZATION_LEVEL >= 2)
    #elif (uECC_PLATFORM == uECC_avr)
        #define uECC_ASM_MODADDSUB (uECC_OPTIMIZATION_LEVEL >= 6)
    #elif (uECC_PLATFORM == uECC_msp430)
        #if (uECC_MSP430_HWMULT != 0)
            #define uECC_ASM_MODADDSUB (uECC_OPTIMIZATION_LEVEL >= 2)
        #else
            #define uECC_ASM_MODADDSUB (uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 5 : 4))
        #endif
    #elif (uECC_PLATFORM == uECC_mips)
        #define uECC_ASM_MODADDSUB (uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 5 : 4))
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
    #elif uECC_IS_ARM_THUMB
        #define uECC_P256_MONTGOMERY (uECC_OPTIMIZATION_LEVEL >= 3)
    #elif (uECC_PLATFORM == uECC_mips)
        #define uECC_P256_MONTGOMERY (!uECC_MULTI_CURVE || (uECC_OPTIMIZATION_LEVEL >= 2))
    #elif (uECC_PLATFORM == uECC_dspic33a) || uECC_IS_RISCV64_ASM || uECC_IS_GENERIC_C
        #define uECC_P256_MONTGOMERY 1
    #elif (uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT == 0)
        #define uECC_P256_MONTGOMERY (uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 5 : 4))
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
    #elif (uECC_PLATFORM == uECC_pic18)
        #define uECC_SQUARE_FUNC \
            ((uECC_OPTIMIZATION_LEVEL >= 2) && \
             (uECC_OPTIMIZATION_LEVEL != (uECC_ONLY_CURVE25519 ? 4 : 5)))
    #elif (uECC_PLATFORM == uECC_pic24)
        #define uECC_SQUARE_FUNC \
            ((uECC_OPTIMIZATION_LEVEL >= 2) && \
             (uECC_OPTIMIZATION_LEVEL != (uECC_MULTI_CURVE ? 5 : 4)))
    #elif (uECC_PLATFORM == uECC_dspic33a)
        #define uECC_SQUARE_FUNC (uECC_OPTIMIZATION_LEVEL >= 5)
    #elif (uECC_PLATFORM == uECC_mips)
        #define uECC_SQUARE_FUNC \
            (uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 6 : (uECC_ONLY_CURVE25519 ? 4 : 5)))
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
    #elif (uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64) || \
          (uECC_PLATFORM == uECC_mips) || uECC_IS_ARM_THUMB
        #define uECC_SAFEGCD_VT (uECC_OPTIMIZATION_LEVEL >= 3)
    #elif uECC_IS_ARM32_OR_THUMB2 || (uECC_PLATFORM == uECC_dspic33a) || uECC_IS_RISCV_ASM
        #define uECC_SAFEGCD_VT (uECC_OPTIMIZATION_LEVEL >= 4)
    #elif uECC_IS_GENERIC_C && (uECC_WORD_SIZE >= 4)
        #define uECC_SAFEGCD_VT (uECC_OPTIMIZATION_LEVEL >= 2)
    #elif (uECC_PLATFORM == uECC_avr)
        #define uECC_SAFEGCD_VT (uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 5 : 6))
    #elif (uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT != 0)
        #define uECC_SAFEGCD_VT (uECC_OPTIMIZATION_LEVEL >= 6)
    #elif (uECC_PLATFORM == uECC_pic24)
        #define uECC_SAFEGCD_VT (uECC_OPTIMIZATION_LEVEL >= 5)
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
        #elif uECC_IS_ARM_THUMB
            #define uECC_SAFEGCD ((uECC_OPTIMIZATION_LEVEL >= 4) ? 2 : 0)
        #elif (uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_msp430) || \
              (uECC_PLATFORM == uECC_pic18) || (uECC_PLATFORM == uECC_pic24)
            #define uECC_SAFEGCD ((uECC_OPTIMIZATION_LEVEL >= 6) ? 2 : 0)
        #else
            #define uECC_SAFEGCD 0
        #endif
    #elif uECC_CONSTANT_TIME && (uECC_HAS_WEIERSTRASS || uECC_ENABLE_VLI_API)
        #if (uECC_WORD_SIZE <= 2) || uECC_IS_ARM_THUMB
            #define uECC_SAFEGCD 2
        #else
            #define uECC_SAFEGCD 1
        #endif
    #else
        #if (uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64) || \
            (uECC_PLATFORM == uECC_mips)
            #define uECC_SAFEGCD ((uECC_OPTIMIZATION_LEVEL >= 3) ? 1 : 0)
        #elif uECC_IS_ARM32_OR_THUMB2 || (uECC_PLATFORM == uECC_dspic33a) || uECC_IS_RISCV_ASM
            #define uECC_SAFEGCD ((uECC_OPTIMIZATION_LEVEL >= 4) ? 1 : 0)
        #elif uECC_IS_GENERIC_C && (uECC_WORD_SIZE >= 4)
            #define uECC_SAFEGCD ((uECC_OPTIMIZATION_LEVEL >= 2) ? 1 : 0)
        #elif uECC_SAFEGCD_VT && uECC_IS_ARM_THUMB && (uECC_OPTIMIZATION_LEVEL >= 3)
            #define uECC_SAFEGCD 2
        #elif uECC_SAFEGCD_VT && (uECC_PLATFORM == uECC_avr) && \
              (uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 5 : 6))
            #define uECC_SAFEGCD 2
        #elif uECC_SAFEGCD_VT && (uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT != 0) && \
              (uECC_OPTIMIZATION_LEVEL >= 6)
            #define uECC_SAFEGCD 2
        #elif uECC_SAFEGCD_VT && (uECC_PLATFORM == uECC_pic24) && (uECC_OPTIMIZATION_LEVEL >= 5)
            #define uECC_SAFEGCD 2
        #else
            #define uECC_SAFEGCD 0
        #endif
    #endif
#endif
#if (uECC_SAFEGCD < 0) || (uECC_SAFEGCD > 2)
    #error "uECC_SAFEGCD must be 0, 1, or 2"
#endif

/* uECC_SAFEGCD_OPT - If nonzero (and uECC_SAFEGCD != 0), upgrades SafeGCD with:
   - Portable C 62-bit signed-limb s62 SafeGCD on 64-bit platforms with __int128
     (uECC_WORD_SIZE == 8 && SUPPORTS_INT128) when uECC_SAFEGCD == 1 and no arch-specific
     s62 asm (uECC_X64_SAFEGCD62, uECC_ARM64_SAFEGCD62, or RV64 uECC_RV_SAFEGCD_ASM) overrides it.
   - Exact public-modulus bit-length batch counts (Wuille half-delta divstep bound) and
     deterministic public-B-only constant-time f/g limb shrinking across s62, s30, and s14
     (0 B extra RAM, strictly constant-time). Default: 1 on AArch64 standalone Curve25519 at L6; 0 elsewhere. */
#ifndef uECC_SAFEGCD_OPT
    #define uECC_SAFEGCD_OPT \
        ((uECC_PLATFORM == uECC_arm64) && uECC_ONLY_CURVE25519 && (uECC_OPTIMIZATION_LEVEL >= 6))
#endif
#if (uECC_SAFEGCD_OPT < 0) || (uECC_SAFEGCD_OPT > 1)
    #error "uECC_SAFEGCD_OPT must be 0 or 1"
#endif

/* uECC_SAFEGCD_MONT_DIRECT - If nonzero (and uECC_SAFEGCD != 0), initializes SafeGCD's e
   accumulator directly to R^2 mod p (or R mod p / R mod n) instead of 1, eliminating
   surrounding Montgomery-domain conversions (2M per field inversion) and mod-n Montgomery
   pre-reductions. Gracefully falls back when uECC_SAFEGCD == 0. Default: L1+ on x86-64 and AArch64 when uECC_SAFEGCD != 0; 0 elsewhere. */
#ifndef uECC_SAFEGCD_MONT_DIRECT
    #define uECC_SAFEGCD_MONT_DIRECT \
        (((uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64)) && \
         (uECC_OPTIMIZATION_LEVEL >= 1) && (uECC_SAFEGCD != 0))
#endif
#if (uECC_SAFEGCD_MONT_DIRECT < 0) || (uECC_SAFEGCD_MONT_DIRECT > 1)
    #error "uECC_SAFEGCD_MONT_DIRECT must be 0 or 1"
#endif

/* uECC_RV_SAFEGCD_ASM - Enables native RISC-V M-extension inline assembly SafeGCD:
   62-bit signed-limb SafeGCD (asm_riscv64_safegcd.inc) on RV64IM and 30-bit signed-limb
   SafeGCD (asm_riscv32_safegcd.inc) on RV32IM when uECC_SAFEGCD == 1.
   Default: L4+ on RV32IM/RV64IM asm (or L2+ when uECC_CONSTANT_TIME=1 with Weierstrass); 0 elsewhere. */
#ifndef uECC_RV_SAFEGCD_ASM
    #define uECC_RV_SAFEGCD_ASM \
        (uECC_IS_RISCV_ASM && \
         ((uECC_OPTIMIZATION_LEVEL >= 4) || \
          (uECC_CONSTANT_TIME && uECC_HAS_WEIERSTRASS && (uECC_OPTIMIZATION_LEVEL >= 2))))
#endif

/* uECC_FIXED_BASE_COMB - Precomputed signed fixed-base comb for G (speeds up uECC_make_key,
   uECC_compute_public_key and uECC_sign by ~2.5-4.5x in constant time):
   0 - disabled (uses general EccPoint_mult or EccPoint_mult_windowed, smallest code size).
   1 - 1 table (2^(uECC_COMB_TEETH - 1) points per curve; 8 points with 4 teeth).
   2 - 2 tables (16 points with 4 teeth, 32 points with 5 teeth).
   3 - 4 tables (64 points with 5 teeth; t4T4 was removed).
   Multi-curve builds cap the default comb at 32 points (t5T2; 64-point t5T4 is single-curve L6
   and desktop only, or opt-in for multi-curve builds via -DuECC_FIXED_BASE_COMB=3). */
#ifndef uECC_FIXED_BASE_COMB
    #if !uECC_HAS_WEIERSTRASS || (uECC_OPTIMIZATION_LEVEL <= 2)
        #define uECC_FIXED_BASE_COMB 0
    #elif (uECC_OPTIMIZATION_LEVEL == 3)
        #if (uECC_PLATFORM == uECC_x86_64)
            #define uECC_FIXED_BASE_COMB 2
        #else
            #define uECC_FIXED_BASE_COMB 1
        #endif
    #elif (uECC_OPTIMIZATION_LEVEL == 4)
        #if (uECC_PLATFORM == uECC_dspic33a) || (uECC_PLATFORM == uECC_avr) || \
            ((uECC_PLATFORM == uECC_pic24) && !uECC_MULTI_CURVE)
            #define uECC_FIXED_BASE_COMB 1
        #else
            #define uECC_FIXED_BASE_COMB 2
        #endif
    #elif (uECC_OPTIMIZATION_LEVEL == 5)
        #if (uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64)
            #define uECC_FIXED_BASE_COMB 3
        #else
            #define uECC_FIXED_BASE_COMB 2
        #endif
    #else /* uECC_OPTIMIZATION_LEVEL >= 6 */
        #if !uECC_MULTI_CURVE || (uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64)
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
    #if (uECC_FIXED_BASE_COMB >= 3)
        #define uECC_COMB_TEETH 5
    #elif (uECC_FIXED_BASE_COMB >= 2) && (uECC_OPTIMIZATION_LEVEL >= 6)
        #define uECC_COMB_TEETH 5
    #elif (uECC_FIXED_BASE_COMB >= 2) && (uECC_OPTIMIZATION_LEVEL == 5)
        #if (uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64) || \
            uECC_IS_ARM_THUMB || (uECC_PLATFORM == uECC_mips) || uECC_IS_RISCV_ASM || \
            ((uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT == 32))
            #define uECC_COMB_TEETH 5
        #elif (uECC_PLATFORM == uECC_avr) && uECC_MULTI_CURVE
            #define uECC_COMB_TEETH 5
        #elif !uECC_MULTI_CURVE && \
              (uECC_IS_ARM32_OR_THUMB2 || (uECC_PLATFORM == uECC_msp430))
            #define uECC_COMB_TEETH 5
        #else
            #define uECC_COMB_TEETH 4
        #endif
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

/* uECC_RCB_COMB_ENDGAME - If nonzero (with uECC_CONSTANT_TIME == 1 and uECC_FIXED_BASE_COMB > 0),
   converts the fixed-base comb Jacobian accumulator to homogeneous projective coordinates before
   the final outer iteration (i == 0) and executes all T endgame affine additions using
   Renes-Costello-Batina complete projective mixed addition (madd-2015-rcb, ePrint 2015/1060
   Algorithms 2/5/8), then finalizes directly from projective to affine with a single modular
   inversion (X*Z^-1, Y*Z^-1). Eliminates the T extra doublings + CT selects in
   ct_select_doubled_affine() at i == 0. Clean no-op when 0, at L0, when !uECC_CONSTANT_TIME,
   when !uECC_FIXED_BASE_COMB, or when !uECC_HAS_WEIERSTRASS. Default: 1 at L6 or when uECC_FIXED_BASE_COMB >= 3. */
#ifndef uECC_RCB_COMB_ENDGAME
    #define uECC_RCB_COMB_ENDGAME \
        ((uECC_OPTIMIZATION_LEVEL >= 6) || (uECC_FIXED_BASE_COMB >= 3))
#endif
#if (uECC_RCB_COMB_ENDGAME < 0) || (uECC_RCB_COMB_ENDGAME > 1)
    #error "uECC_RCB_COMB_ENDGAME must be 0 or 1"
#endif

/* uECC_COMB_SELECT_FAST - Selects the constant-time comb table selection implementation
   (AVR with LPMX+MOVW, PIC18, and x86-64 SIMD always use their assembly scan):
   0 - portable C loop.
   2 - platform-specific inline assembly scan (ARM32, Thumb-2, Thumb-1, MSP430, PIC24/dsPIC33A,
       MIPS, RISC-V, ARM64), falling back to 0 on targets without an assembly scanner. */
#ifndef uECC_COMB_SELECT_FAST
    #if (uECC_OPTIMIZATION_LEVEL <= 2)
        #define uECC_COMB_SELECT_FAST 0
    #elif uECC_IS_ARM || (uECC_PLATFORM == uECC_msp430) || \
          (uECC_PLATFORM == uECC_dspic33a) || (uECC_PLATFORM == uECC_mips) || \
          uECC_IS_RISCV_ASM || uECC_ARM64_ASM || (uECC_PLATFORM == uECC_x86_64)
        #define uECC_COMB_SELECT_FAST 2
    #elif (uECC_PLATFORM == uECC_pic24)
        #define uECC_COMB_SELECT_FAST ((uECC_OPTIMIZATION_LEVEL >= 6) ? 2 : 0)
    #else
        #define uECC_COMB_SELECT_FAST 0
    #endif
#endif
#if (uECC_COMB_SELECT_FAST != 0) && (uECC_COMB_SELECT_FAST != 2)
    #error "uECC_COMB_SELECT_FAST must be 0 or 2 (mode 1 was removed)"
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
           (uECC_PLATFORM == uECC_pic24) || \
           ((uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT == 16) && uECC_SQUARE_FUNC))
        #define uECC_DBL_3M5S 1
    #else
        #define uECC_DBL_3M5S 0
    #endif
#endif

/* uECC_SELW_TREE - If 1, use a binary-tree mask selection (3 masks for W=4)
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
   4 - 4-bit regular signed-digit windowed Jacobian (stores {3P..15P} in RAM via one batch
       inversion; ~440-840 B more peak RAM than 0).
   5 - 5-bit regular signed-digit windowed Jacobian (stores {3P..31P} in RAM via one batch
       inversion). */
#ifndef uECC_MULT_WINDOW
    #if !uECC_HAS_WEIERSTRASS || (uECC_IS_ARM32_OR_THUMB2 && uECC_ONLY_SECP160R1)
        #define uECC_MULT_WINDOW 0
    #elif (uECC_PLATFORM == uECC_x86_64)
        #if (uECC_OPTIMIZATION_LEVEL >= 6)
            #define uECC_MULT_WINDOW 5
        #elif (uECC_OPTIMIZATION_LEVEL >= 4)
            #define uECC_MULT_WINDOW 4
        #else
            #define uECC_MULT_WINDOW 0
        #endif
    #elif (uECC_PLATFORM == uECC_arm64)
        #if (uECC_OPTIMIZATION_LEVEL >= 6) && \
            (uECC_ONLY_SECP256K1 || (uECC_SUPPORTS_384 && !uECC_MULTI_CURVE))
            #define uECC_MULT_WINDOW 5
        #else
            #define uECC_MULT_WINDOW 0
        #endif
    #elif uECC_ONLY_SECP256K1 && (uECC_OPTIMIZATION_LEVEL >= 6)
        #define uECC_MULT_WINDOW 4
    #elif (uECC_IS_ARM_THUMB || ((uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT == 0))) && \
          (uECC_OPTIMIZATION_LEVEL >= 6)
        #define uECC_MULT_WINDOW 4
    #elif uECC_IS_GENERIC_C && (uECC_OPTIMIZATION_LEVEL >= 6)
        #define uECC_MULT_WINDOW 4
    #else
        /* Hamburg Co-Z ladder (MW=0) dominates MW=4 in code, RAM, and speed on 13 of 15 arches. */
        #define uECC_MULT_WINDOW 0
    #endif
#endif

#if uECC_MULT_WINDOW && (uECC_MULT_WINDOW != 4) && (uECC_MULT_WINDOW != 5)
    #error "uECC_MULT_WINDOW must be 0, 4, or 5"
#endif

/* uECC_POINT_VM - Replaces straight-line C point-arithmetic formulas (Weierstrass Co-Z,
   Hamburg Co-Z, Jacobian doubling/madd, X25519 Montgomery ladder, and Ed25519 Edwards ops)
   with a compact 2-byte-per-instruction register-file bytecode interpreter reading ROM
   programs directly over caller pointer register files (zero extra big-int stack buffers).
   Platform assembly point overrides remain intact. Default: L1+ on low/mid embedded tiers (L1..L5 Thumb-1 Weierstrass; L1..L2/L3 MSP430/MIPS/dsPIC33A/AVR; L1 elsewhere; 0 at L0 and X25519-only on MIPS/desktop). */
#ifndef uECC_POINT_VM
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_POINT_VM 0
    #elif uECC_IS_ARM_THUMB
        #define uECC_POINT_VM \
            (uECC_HAS_WEIERSTRASS ? (uECC_OPTIMIZATION_LEVEL <= 5) : (uECC_OPTIMIZATION_LEVEL == 1))
    #elif (uECC_PLATFORM == uECC_msp430)
        #if (uECC_MSP430_HWMULT != 0)
            #define uECC_POINT_VM \
                (uECC_ONLY_CURVE25519 ? (uECC_OPTIMIZATION_LEVEL == 1) : \
                 (uECC_OPTIMIZATION_LEVEL <= (uECC_MULTI_CURVE ? 3 : 2)))
        #else
            #define uECC_POINT_VM \
                (uECC_ONLY_CURVE25519 ? (uECC_OPTIMIZATION_LEVEL <= 2) : \
                 (uECC_OPTIMIZATION_LEVEL <= 3))
        #endif
    #elif (uECC_PLATFORM == uECC_mips)
        #define uECC_POINT_VM \
            (uECC_ONLY_X25519 ? 0 : \
             uECC_ONLY_CURVE25519 ? (uECC_OPTIMIZATION_LEVEL == 1) : \
             (uECC_OPTIMIZATION_LEVEL <= 2))
    #elif (uECC_PLATFORM == uECC_dspic33a)
        #define uECC_POINT_VM (uECC_OPTIMIZATION_LEVEL <= 3)
    #elif (uECC_PLATFORM == uECC_avr)
        #define uECC_POINT_VM (uECC_OPTIMIZATION_LEVEL <= 2)
    #elif (uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64)
        #define uECC_POINT_VM (!uECC_ONLY_X25519 && (uECC_OPTIMIZATION_LEVEL == 1))
    #else
        #define uECC_POINT_VM (uECC_OPTIMIZATION_LEVEL == 1)
    #endif
#endif

#if (uECC_POINT_VM < 0) || (uECC_POINT_VM > 1)
    #error "uECC_POINT_VM must be 0 or 1"
#endif

/* uECC_LOW_RAM_CT - Enables low-RAM constant-time optimizations across Ed25519, X25519,
   and VLI primitives:
   - Outlines Ed25519 SHA-512 hash stages (expand_seed, hash_nonce, hash_k) so the SHA-512
     context and 64-byte digest stack frames are reclaimed before scalar multiplication,
     reuses dead stack buffers in Ed25519 sign/verify/conversion, and uses a zero-stack
     byte loop for sc25519_is_canonical().
   - Eliminates temporary word-array stack buffers in uECC_vli_cmp() (1-pass), C CT
     uECC_vli_modAdd()/uECC_vli_modSub()/uECC_vli_mont_redc()/uECC_vli_mont_mult()/
     uECC_vli_mmod() (via shared in-place vli_cadd_masked()), fe25519_canonical() (in-place),
     and fe25519_pow250m1()/fe25519_inv().
   Default: L1..L5 x86-64; L1+ AArch64/ARM32/Thumb-2/RISC-V; L1+ Thumb-1 (c25519) and other embedded targets (c25519 or CT=1); 0 at L0. */
#ifndef uECC_LOW_RAM_CT
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_LOW_RAM_CT 0
    #elif (uECC_PLATFORM == uECC_x86_64)
        #define uECC_LOW_RAM_CT (uECC_OPTIMIZATION_LEVEL <= 5)
    #elif (uECC_PLATFORM == uECC_arm64) || uECC_IS_ARM32_OR_THUMB2 || uECC_IS_RISCV_ASM
        #define uECC_LOW_RAM_CT 1
    #elif uECC_IS_ARM_THUMB
        #define uECC_LOW_RAM_CT uECC_SUPPORTS_CURVE25519
    #else
        #define uECC_LOW_RAM_CT (uECC_SUPPORTS_CURVE25519 || uECC_CONSTANT_TIME)
    #endif
#endif

#if (uECC_LOW_RAM_CT < 0) || (uECC_LOW_RAM_CT > 1)
    #error "uECC_LOW_RAM_CT must be 0 or 1"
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

/* uECC_VERIFY_METHOD - Selects the multi-scalar multiplication algorithm in uECC_verify():
   0 - binary Shamir's trick with {G, Q, G+Q} (smallest code size and stack/RAM).
   3 - interleaved left-to-right wMOF (on-the-fly digits, no digit buffers): odd multiples
       of G from a precomputed ROM table (uECC_VERIFY_G_WINDOW, or reused from comb_G when
       uECC_VERIFY_COMB_REUSE is enabled) and odd multiples of Q in RAM (uECC_VERIFY_Q_WINDOW)
       built with one batch inversion. */
#ifndef uECC_VERIFY_METHOD
    #if !uECC_HAS_ECDSA
        #define uECC_VERIFY_METHOD 0
    #elif (uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64) || \
          (uECC_PLATFORM == uECC_msp430)
        #define uECC_VERIFY_METHOD ((uECC_OPTIMIZATION_LEVEL >= 3) ? 3 : 0)
    #elif uECC_IS_ARM || uECC_IS_RISCV_ASM || (uECC_PLATFORM == uECC_mips) || \
          (uECC_PLATFORM == uECC_pic18)
        #define uECC_VERIFY_METHOD ((uECC_OPTIMIZATION_LEVEL >= 4) ? 3 : 0)
    #elif (uECC_PLATFORM == uECC_pic24)
        #define uECC_VERIFY_METHOD \
            ((uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 4 : 5)) ? 3 : 0)
    #elif (uECC_PLATFORM == uECC_dspic33a) || (uECC_PLATFORM == uECC_avr)
        #define uECC_VERIFY_METHOD ((uECC_OPTIMIZATION_LEVEL >= 5) ? 3 : 0)
    #else /* Generic C */
        #define uECC_VERIFY_METHOD ((uECC_OPTIMIZATION_LEVEL >= 4) ? 3 : 0)
    #endif
#endif
#if (uECC_VERIFY_METHOD != 0) && (uECC_VERIFY_METHOD != 3)
    #error "uECC_VERIFY_METHOD must be 0 or 3"
#endif

/* uECC_SECP256K1_GLV - If enabled (defined as nonzero) and uECC_SUPPORTS_secp256k1 is enabled,
   uECC_verify() uses the secp256k1 GLV endomorphism (4x wMOF; requires uECC_VERIFY_METHOD=3)
   to halve point doublings from 255 to 128 (~37-41% faster than non-GLV method 3).
   Enabled automatically at level 6 when uECC_HAS_ECDSA and uECC_VERIFY_METHOD==3 are enabled
   and secp256k1 is the only enabled Weierstrass curve (or on x86-64/ARM64); opt-in (0)
   otherwise. */
#ifndef uECC_SECP256K1_GLV
    #define uECC_SECP256K1_GLV \
        (uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && \
         (uECC_ONLY_SECP256K1 || \
          (((uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64)) && uECC_SUPPORTS_secp256k1)) && \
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

/* uECC_VERIFY_G_WINDOW - wMOF window width for G with uECC_VERIFY_METHOD 3: the ROM table
   holds 2^(W-2) affine points {1, 3, ..., 2^(W-1) - 1} * G per enabled curve (4..8).
   Defaults to 4 at levels <= 5 (and at level 6 on multi-curve MSP430 MPY16/SW to stay inside
   48 KB small-model ROM with uECC_CONSTANT_TIME=1), and 5 at level 6 elsewhere (5 at L4 and
   8 at L5+ on x86-64/ARM64). Values 6..8 are opt-in on embedded targets. */
#ifndef uECC_VERIFY_G_WINDOW
    #if ((uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64)) && \
        (uECC_OPTIMIZATION_LEVEL >= 5)
        #define uECC_VERIFY_G_WINDOW 8
    #elif ((uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64)) && \
          (uECC_OPTIMIZATION_LEVEL == 4)
        #define uECC_VERIFY_G_WINDOW 5
    #elif (uECC_OPTIMIZATION_LEVEL >= 6) && \
        !((uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT != 32) && uECC_MULTI_CURVE)
        #define uECC_VERIFY_G_WINDOW 5
    #else
        #define uECC_VERIFY_G_WINDOW 4
    #endif
#endif
/* uECC_VERIFY_Q_WINDOW - wMOF window width for Q with uECC_VERIFY_METHOD 3: 2^(W-2) - 1
   extra affine points {3, 5, ..., 2^(W-1) - 1} * Q are kept on the stack (3..5). */
#ifndef uECC_VERIFY_Q_WINDOW
    #if ((uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64)) && \
        (uECC_OPTIMIZATION_LEVEL >= 5)
        #define uECC_VERIFY_Q_WINDOW 5
    #elif (uECC_IS_ARM || uECC_IS_RISCV_ASM)
        #if (uECC_OPTIMIZATION_LEVEL >= 6)
            #define uECC_VERIFY_Q_WINDOW 5
        #elif (uECC_OPTIMIZATION_LEVEL == 4)
            #define uECC_VERIFY_Q_WINDOW 3
        #else
            #define uECC_VERIFY_Q_WINDOW 4
        #endif
    #elif (uECC_PLATFORM == uECC_msp430) && (uECC_OPTIMIZATION_LEVEL == 3)
        #define uECC_VERIFY_Q_WINDOW 3
    #elif (uECC_PLATFORM == uECC_mips) && !uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL == 4)
        #define uECC_VERIFY_Q_WINDOW 3
    #elif (uECC_PLATFORM == uECC_pic24) && uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL == 4)
        #define uECC_VERIFY_Q_WINDOW 3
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

/* uECC_VERIFY_COMB_REUSE - If nonzero and a fixed-base precomputed table is already compiled
   in (uECC_FIXED_BASE_COMB >= 1 for Weierstrass, uECC_X25519_COMB >= 1 for Ed25519),
   reuses the existing fixed-base table during signature verification (interleaved into the
   existing Q/A doubling loop with 0 extra doublings and 0 extra RAM) instead of emitting
   separate verify_G / ed25519_B_odd ROM tables. Has no effect when no fixed-base table is
   enabled (e.g. L0-L2). Default: auto-selected per target on mid/high tiers where comb reuse beats separate verify_G tables (and whenever secp256r1 uses VM=3 without P-256 Montgomery). */
#ifndef uECC_VERIFY_COMB_REUSE
    #if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && uECC_FIXED_BASE_COMB && \
        uECC_SUPPORTS_secp256r1 && \
        !((uECC_OPTIMIZATION_LEVEL > 0) && uECC_P256_MONTGOMERY && !uECC_USE_UNIFIED_MONT)
        #define uECC_VERIFY_COMB_REUSE 1
    #elif (uECC_OPTIMIZATION_LEVEL <= 2)
        #define uECC_VERIFY_COMB_REUSE 0
    #elif (uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64)
        #define uECC_VERIFY_COMB_REUSE \
            ((uECC_OPTIMIZATION_LEVEL == 3) || (uECC_OPTIMIZATION_LEVEL >= 6))
    #elif uECC_IS_ARM32_OR_THUMB2
        #define uECC_VERIFY_COMB_REUSE \
            ((uECC_OPTIMIZATION_LEVEL == 4) || \
             ((uECC_OPTIMIZATION_LEVEL == 5) && !uECC_MULTI_CURVE))
    #elif uECC_IS_ARM_THUMB || uECC_IS_RISCV_ASM
        #define uECC_VERIFY_COMB_REUSE \
            ((uECC_OPTIMIZATION_LEVEL == 4) || (uECC_OPTIMIZATION_LEVEL == 5))
    #elif (uECC_PLATFORM == uECC_msp430)
        #if uECC_ONLY_CURVE25519
            #define uECC_VERIFY_COMB_REUSE \
                ((uECC_OPTIMIZATION_LEVEL == 3) || (uECC_OPTIMIZATION_LEVEL == 4))
        #elif (uECC_MSP430_HWMULT == 32)
            #define uECC_VERIFY_COMB_REUSE \
                ((uECC_OPTIMIZATION_LEVEL == 3) || (uECC_OPTIMIZATION_LEVEL == 5) || \
                 (!uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL == 4)))
        #elif (uECC_MSP430_HWMULT == 16)
            #define uECC_VERIFY_COMB_REUSE \
                ((uECC_OPTIMIZATION_LEVEL == 3) || (uECC_OPTIMIZATION_LEVEL == 5) || \
                 (!uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL == 4)) || \
                 (uECC_MULTI_CURVE && (uECC_OPTIMIZATION_LEVEL >= 6)))
        #else /* MSP430 SW */
            #define uECC_VERIFY_COMB_REUSE \
                (uECC_MULTI_CURVE ? (uECC_OPTIMIZATION_LEVEL >= 3) : \
                 ((uECC_OPTIMIZATION_LEVEL >= 3) && (uECC_OPTIMIZATION_LEVEL <= 5)))
        #endif
    #elif (uECC_PLATFORM == uECC_mips)
        #define uECC_VERIFY_COMB_REUSE \
            (uECC_ONLY_CURVE25519 ? 0 : \
             uECC_MULTI_CURVE ? ((uECC_OPTIMIZATION_LEVEL == 4) || (uECC_OPTIMIZATION_LEVEL == 5)) : \
             (uECC_OPTIMIZATION_LEVEL == 5))
    #elif (uECC_PLATFORM == uECC_pic18)
        #define uECC_VERIFY_COMB_REUSE \
            (!uECC_ONLY_CURVE25519 && \
             ((uECC_OPTIMIZATION_LEVEL == 4) || (uECC_OPTIMIZATION_LEVEL == 5)))
    #elif (uECC_PLATFORM == uECC_pic24)
        #define uECC_VERIFY_COMB_REUSE \
            (!uECC_ONLY_CURVE25519 && \
             (uECC_MULTI_CURVE ? ((uECC_OPTIMIZATION_LEVEL == 4) || (uECC_OPTIMIZATION_LEVEL == 5)) : \
              (uECC_OPTIMIZATION_LEVEL == 5)))
    #elif (uECC_PLATFORM == uECC_dspic33a) || (uECC_PLATFORM == uECC_avr)
        #define uECC_VERIFY_COMB_REUSE \
            (!uECC_ONLY_CURVE25519 && (uECC_OPTIMIZATION_LEVEL == 5))
    #else /* Generic C */
        #define uECC_VERIFY_COMB_REUSE (uECC_OPTIMIZATION_LEVEL == 4)
    #endif
#endif
#if (uECC_VERIFY_COMB_REUSE < 0) || (uECC_VERIFY_COMB_REUSE > 1)
    #error "uECC_VERIFY_COMB_REUSE must be 0 or 1"
#endif

/* uECC_ED25519_HALFSIZE_VERIFY - Enables Pornin 2020/454 half-size scalar Ed25519
   signature verification via 2D Lagrange lattice reduction mod 8*L. Cuts the
   variable-time multi-scalar multiplication from ~252 doublings + 1 field inversion
   to ~128 doublings + 0 inversions while preserving 100% cofactorless equivalence
   (odd v0 with gcd(v0, 8*L) == 1). Clean no-op when !uECC_SUPPORTS_ed25519.
   Default: L4+ on x86-64; L5+ on AArch64; L6 on ARM, RISC-V, MSP430, and MIPS32; 0 elsewhere. */
#ifndef uECC_ED25519_HALFSIZE_VERIFY
    #if (uECC_PLATFORM == uECC_x86_64)
        #define uECC_ED25519_HALFSIZE_VERIFY (uECC_OPTIMIZATION_LEVEL >= 4)
    #elif (uECC_PLATFORM == uECC_arm64)
        #define uECC_ED25519_HALFSIZE_VERIFY (uECC_OPTIMIZATION_LEVEL >= 5)
    #elif uECC_IS_ARM || uECC_IS_RISCV_ASM || (uECC_PLATFORM == uECC_msp430) || \
          (uECC_PLATFORM == uECC_mips)
        #define uECC_ED25519_HALFSIZE_VERIFY (uECC_OPTIMIZATION_LEVEL >= 6)
    #else
        #define uECC_ED25519_HALFSIZE_VERIFY 0
    #endif
#endif
#if (uECC_ED25519_HALFSIZE_VERIFY < 0) || (uECC_ED25519_HALFSIZE_VERIFY > 1)
    #error "uECC_ED25519_HALFSIZE_VERIFY must be 0 or 1"
#endif

/* uECC_ED25519_FAST_SUBGROUP - Enables Divide-and-Pair / point-halving Ed25519
   prime-order subgroup check (Pornin 2022/1164 & Dai et al. 2026/749) in
   uECC_ed25519_public_key_to_x25519(). Replaces full Ed25519 decompression,
   252-bit [L]A scalar multiplication, and final inversion with a projective
   2-isogeny halving + 4-Tate pairing check requiring only 2 fe25519_pow22523
   exponentiations, 3 public Jacobi symbols, and 0 inversions, while preserving
   100% identical acceptance/rejection and X25519 output on all 32-byte inputs.
   Clean no-op when 0, at L0, or when !uECC_SUPPORTS_ed25519 || !uECC_SUPPORTS_x25519.
   Default: L2+ PIC18/PIC24/dsPIC33A/AVR; L3+ x86-64/AArch64/MSP430/MIPS32/generic C; L5+ ARM/RISC-V; 0 at L0. */
#ifndef uECC_ED25519_FAST_SUBGROUP
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_ED25519_FAST_SUBGROUP 0
    #elif (uECC_PLATFORM == uECC_pic18) || (uECC_PLATFORM == uECC_pic24) || \
          (uECC_PLATFORM == uECC_dspic33a) || (uECC_PLATFORM == uECC_avr)
        #define uECC_ED25519_FAST_SUBGROUP (uECC_OPTIMIZATION_LEVEL >= 2)
    #elif (uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64) || \
          (uECC_PLATFORM == uECC_msp430) || (uECC_PLATFORM == uECC_mips)
        #define uECC_ED25519_FAST_SUBGROUP (uECC_OPTIMIZATION_LEVEL >= 3)
    #elif uECC_IS_ARM || uECC_IS_RISCV_ASM
        #define uECC_ED25519_FAST_SUBGROUP (uECC_OPTIMIZATION_LEVEL >= 5)
    #else
        #define uECC_ED25519_FAST_SUBGROUP (uECC_OPTIMIZATION_LEVEL >= 3)
    #endif
#endif
#if (uECC_ED25519_FAST_SUBGROUP < 0) || (uECC_ED25519_FAST_SUBGROUP > 1)
    #error "uECC_ED25519_FAST_SUBGROUP must be 0 or 1"
#endif

/* uECC_VERIFY_RECOVERABLE_HALFSIZE - Enables Antipa 2005 / Pornin ePrint 2020/454
   half-size scalar recoverable ECDSA verification in uECC_verify_recoverable() via 2D
   Lagrange lattice reduction mod n. Replaces full-size N-doubling [u1]G + [u2]Q == R
   with ~N/2-doubling [w]G + [v1]Q - [v0]R == O, interleaving existing fixed-base comb
   tables (or 0-doubling desktop tables) for [w]G with 0 extra ROM tables while
   preserving exact equivalence with uECC_recover_public_key() + public-key compare.
   Clean no-op when 0, at L0, or when !uECC_SUPPORT_RECOVER_PUBKEY || !uECC_HAS_ECDSA
   || !uECC_FIXED_BASE_COMB. Default: L4+ AArch64; L5+ x86-64; L6 ARM, RISC-V, MIPS32, and 1c MSP430; 0 elsewhere. */
#ifndef uECC_VERIFY_RECOVERABLE_HALFSIZE
    #if (uECC_OPTIMIZATION_LEVEL == 0)
        #define uECC_VERIFY_RECOVERABLE_HALFSIZE 0
    #elif (uECC_PLATFORM == uECC_arm64)
        #define uECC_VERIFY_RECOVERABLE_HALFSIZE (uECC_OPTIMIZATION_LEVEL >= 4)
    #elif (uECC_PLATFORM == uECC_x86_64)
        #define uECC_VERIFY_RECOVERABLE_HALFSIZE (uECC_OPTIMIZATION_LEVEL >= 5)
    #elif uECC_IS_ARM || uECC_IS_RISCV_ASM || (uECC_PLATFORM == uECC_mips)
        #define uECC_VERIFY_RECOVERABLE_HALFSIZE (uECC_OPTIMIZATION_LEVEL >= 6)
    #elif (uECC_PLATFORM == uECC_msp430)
        #define uECC_VERIFY_RECOVERABLE_HALFSIZE ((uECC_OPTIMIZATION_LEVEL >= 6) && !uECC_MULTI_CURVE)
    #else
        #define uECC_VERIFY_RECOVERABLE_HALFSIZE 0
    #endif
#endif
#if (uECC_VERIFY_RECOVERABLE_HALFSIZE < 0) || (uECC_VERIFY_RECOVERABLE_HALFSIZE > 1)
    #error "uECC_VERIFY_RECOVERABLE_HALFSIZE must be 0 or 1"
#endif

/* uECC_VERIFY_NO_FINAL_INV - If nonzero, uECC_verify() checks the Jacobian result directly
   (X == r * Z^2 or X == (r + n) * Z^2 mod p) instead of computing a final field inversion 1/Z. */
#ifndef uECC_VERIFY_NO_FINAL_INV
    #if (uECC_OPTIMIZATION_LEVEL <= 1)
        #define uECC_VERIFY_NO_FINAL_INV 0
    #elif (uECC_PLATFORM == uECC_arm64)
        #define uECC_VERIFY_NO_FINAL_INV (uECC_OPTIMIZATION_LEVEL >= 2)
    #elif (uECC_PLATFORM == uECC_x86_64) || uECC_IS_RISCV_ASM || (uECC_PLATFORM == uECC_msp430)
        #define uECC_VERIFY_NO_FINAL_INV (uECC_OPTIMIZATION_LEVEL >= 3)
    #elif uECC_IS_ARM
        #define uECC_VERIFY_NO_FINAL_INV (uECC_OPTIMIZATION_LEVEL >= 4)
    #elif (uECC_PLATFORM == uECC_mips)
        #define uECC_VERIFY_NO_FINAL_INV (uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 6 : 4))
    #elif (uECC_PLATFORM == uECC_pic18) || (uECC_PLATFORM == uECC_avr)
        #define uECC_VERIFY_NO_FINAL_INV (uECC_OPTIMIZATION_LEVEL >= 5)
    #elif (uECC_PLATFORM == uECC_pic24) || (uECC_PLATFORM == uECC_dspic33a)
        #define uECC_VERIFY_NO_FINAL_INV (uECC_OPTIMIZATION_LEVEL >= 6)
    #elif uECC_IS_GENERIC_C
        #define uECC_VERIFY_NO_FINAL_INV (uECC_OPTIMIZATION_LEVEL >= 5)
    #else
        #define uECC_VERIFY_NO_FINAL_INV 0
    #endif
#endif

/* uECC_MODN_MULT - Selects the Montgomery multiplication mod n used by uECC_sign() and
   uECC_verify() at levels >= 1 (except ARM level 1 with uECC_CONSTANT_TIME=0, which uses the
   generic uECC_vli_modMult()):
   0 - word-serial Montgomery multiplication in C.
   2 - full-width Montgomery multiplication on uECC_vli_mult() (3 multiplications), with
       1 / n mod R precomputed per enabled curve (21-48 bytes ROM each). */
#ifndef uECC_MODN_MULT
    #if (uECC_PLATFORM == uECC_x86_64)
        #define uECC_MODN_MULT ((uECC_OPTIMIZATION_LEVEL >= 2) ? 2 : 0)
    #elif uECC_IS_ARM32_OR_THUMB2
        #if uECC_ARM_USE_UMAAL
            #define uECC_MODN_MULT ((uECC_OPTIMIZATION_LEVEL >= 6) ? 2 : 0)
        #else
            #define uECC_MODN_MULT 0
        #endif
    #elif (uECC_PLATFORM == uECC_msp430)
        #if (uECC_MSP430_HWMULT != 0)
            #define uECC_MODN_MULT \
                ((!uECC_MULTI_CURVE || (uECC_OPTIMIZATION_LEVEL >= 2)) ? 2 : 0)
        #else
            #define uECC_MODN_MULT ((uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 5 : 4)) ? 2 : 0)
        #endif
    #elif (uECC_PLATFORM == uECC_pic24)
        #define uECC_MODN_MULT ((uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 5 : 4)) ? 2 : 0)
    #elif (uECC_PLATFORM == uECC_dspic33a)
        #define uECC_MODN_MULT ((uECC_OPTIMIZATION_LEVEL >= 2) ? 2 : 0)
    #elif (uECC_PLATFORM == uECC_mips)
        #define uECC_MODN_MULT ((uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 4 : 2)) ? 2 : 0)
    #elif uECC_IS_RISCV_ASM
        #define uECC_MODN_MULT ((uECC_OPTIMIZATION_LEVEL >= (uECC_MULTI_CURVE ? 5 : 2)) ? 2 : 0)
    #else
        #define uECC_MODN_MULT 2
    #endif
#endif
#if (uECC_MODN_MULT != 0) && (uECC_MODN_MULT != 2)
    #error "uECC_MODN_MULT must be 0 or 2"
#endif
#define uECC_MODN_MULT_TABLE (uECC_HAS_ECDSA && (uECC_MODN_MULT == 2) && (uECC_OPTIMIZATION_LEVEL >= 1) && !uECC_USE_UNIFIED_MONT)

#define uECC_USE_P256_MONT \
    (uECC_SUPPORTS_secp256r1 && (uECC_OPTIMIZATION_LEVEL > 0) && uECC_P256_MONTGOMERY && !uECC_USE_UNIFIED_MONT)
#define uECC_USE_MONT (uECC_USE_P256_MONT || uECC_USE_BRAINPOOL_MONT || uECC_USE_UNIFIED_MONT)
#define uECC_ALL_MONT_CURVES (uECC_USE_UNIFIED_MONT || (uECC_USE_MONT && \
    !uECC_SUPPORTS_secp160r1 && !uECC_SUPPORTS_secp192r1 && !uECC_SUPPORTS_secp224r1 && \
    !uECC_SUPPORTS_secp256k1 && !uECC_SUPPORTS_secp384r1 && \
    (!uECC_SUPPORTS_secp256r1 || uECC_USE_P256_MONT)))

/* uECC_USE_MONT_REDC - If nonzero, enables generic Montgomery reduction
   (uECC_vli_mont_redc) and optional fused Montgomery multiplication
   (uECC_vli_mont_mult). Enabled automatically for Brainpool curves at L >= 1
   and whenever uECC_USE_UNIFIED_MONT is active. */
#ifndef uECC_USE_MONT_REDC
    #define uECC_USE_MONT_REDC (uECC_USE_BRAINPOOL_MONT || uECC_USE_UNIFIED_MONT)
#endif

#define uECC_USE_SECP256K1_GLV (uECC_HAS_ECDSA && uECC_SECP256K1_GLV && uECC_SUPPORTS_secp256k1 && (uECC_VERIFY_METHOD == 3))
#define uECC_USE_SECP256K1_GLV_ECDH (uECC_SECP256K1_GLV_ECDH && uECC_SUPPORTS_secp256k1 && uECC_MULT_WINDOW)
#define uECC_NEED_NON_GLV_VERIFY (!(uECC_USE_SECP256K1_GLV && uECC_ONLY_SECP256K1))

/* uECC_ARM_P256_FUSED_MULTICURVE - If nonzero on ARM / Thumb-2 with UMAAL (e.g. Cortex-M4),
   enables the fused secp256r1 Montgomery multiply/square in multi-curve builds. Defaults to 1
   at level >= 3 on UMAAL targets. */
#ifndef uECC_ARM_P256_FUSED_MULTICURVE
    #define uECC_ARM_P256_FUSED_MULTICURVE \
        (uECC_IS_ARM32_OR_THUMB2 && (uECC_OPTIMIZATION_LEVEL >= 2))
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

/* uECC_PIC18_ASM_ISZERO - Enables PIC18 assembly vli_isZero (default: L2+; vli_set and
   vli_cmp_unsafe assembly helpers are always active at L1+). */
#ifndef uECC_PIC18_ASM_ISZERO
    #define uECC_PIC18_ASM_ISZERO (uECC_OPTIMIZATION_LEVEL >= 2)
#endif

/* uECC_X25519_ASM_FE - Enables per-architecture constant-time F_{2^255-19} assembly
   kernels (default: enabled whenever uECC_ASM_MMOD >= 1, and at L1+ on PIC18 where
   assembly shrinks code size by ~586 B). */
#ifndef uECC_X25519_ASM_FE
    #if (uECC_PLATFORM == uECC_pic18)
        #define uECC_X25519_ASM_FE (uECC_OPTIMIZATION_LEVEL >= 1)
    #elif (uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT != 0) && uECC_ONLY_X25519
        #define uECC_X25519_ASM_FE (uECC_OPTIMIZATION_LEVEL >= 1)
    #elif uECC_IS_ARM_THUMB && uECC_USE_EMBEDDED_INV_OPT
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
          (uECC_PLATFORM == uECC_mips) || uECC_IS_RISCV_ASM || (uECC_PLATFORM == uECC_msp430)
        #define uECC_X25519_ASM_HELPERS (uECC_OPTIMIZATION_LEVEL >= 2)
    #elif uECC_IS_ARM32_OR_THUMB2 || uECC_IS_ARM_THUMB || (uECC_PLATFORM == uECC_avr)
        #define uECC_X25519_ASM_HELPERS (uECC_OPTIMIZATION_LEVEL >= 3)
    #else
        #define uECC_X25519_ASM_HELPERS 0
    #endif
#endif

/* uECC_X25519_ASM_ADDSUB - Enables fused fe25519_addsub(sum, diff, a, b) computing both
   a + b and a - b mod (2^256 - 38) from a single load pass.
   Default: L1 on x86-64 (smaller & faster), L5 on ARM32/Thumb-2, AVR, PIC18/24/33A,
   L6 on MSP430, MIPS32, and RISC-V. */
#ifndef uECC_X25519_ASM_ADDSUB
    #if uECC_X25519_X64_ASM || uECC_ARM64_ASM
        #define uECC_X25519_ASM_ADDSUB (uECC_OPTIMIZATION_LEVEL >= 1)
    #elif !uECC_X25519_ASM_FE
        #define uECC_X25519_ASM_ADDSUB 0
    #elif uECC_IS_ARM32_OR_THUMB2 && uECC_ARM_USE_UMAAL && (uECC_OPTIMIZATION_LEVEL >= 2)
        #define uECC_X25519_ASM_ADDSUB (uECC_OPTIMIZATION_LEVEL >= 2)
    #elif uECC_IS_ARM_THUMB && uECC_USE_EMBEDDED_INV_OPT
        #define uECC_X25519_ASM_ADDSUB (uECC_OPTIMIZATION_LEVEL >= 1)
    #elif uECC_IS_ARM32_OR_THUMB2 || (uECC_PLATFORM == uECC_avr) || \
          (uECC_PLATFORM == uECC_pic18) || (uECC_PLATFORM == uECC_pic24) || \
          (uECC_PLATFORM == uECC_dspic33a) || (uECC_PLATFORM == uECC_mips)
        #define uECC_X25519_ASM_ADDSUB (uECC_OPTIMIZATION_LEVEL >= 5)
    #elif (uECC_PLATFORM == uECC_msp430) || uECC_IS_RISCV_ASM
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
    #elif uECC_IS_ARM_THUMB && uECC_USE_EMBEDDED_INV_OPT
        #define uECC_X25519_FUSED_MUL (uECC_OPTIMIZATION_LEVEL >= 1)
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
    #elif (uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT != 0) && uECC_ONLY_X25519
        #define uECC_X25519_PTR_SWAP (uECC_OPTIMIZATION_LEVEL >= 1)
    #else
        #define uECC_X25519_PTR_SWAP (uECC_OPTIMIZATION_LEVEL >= 2)
    #endif
#endif

/* uECC_X25519_COMB - Fixed-base Ed25519 signed Niels comb table for uECC_x25519_public_key(),
   uECC_x25519_make_key(), uECC_ed25519_public_key(), uECC_ed25519_make_key(), and
   uECC_ed25519_sign*(): 0 = off (Montgomery ladder with mul9 for X25519; double-and-add for
   Ed25519), 1 = t4T1 (8 pts, 768 B), 2 = t4T2 (16 pts, 1.5 KB), 3 = t4T4 (32 pts, 3.0 KB,
   8-way scan), 6 = t5T4 (64 pts, 6.0 KB, 16-way), plus 96 B for -B when nonzero. Default: 0 at
   L0-L2 (zero-table default), 1 at L3, 2 at L4, 3 at L5 (6 on x86-64/AArch64), and 6 at L6
   (Curve25519-only builds; builds with Weierstrass curves cap at 3 on embedded targets). */
#ifndef uECC_X25519_COMB
    #if (uECC_OPTIMIZATION_LEVEL <= 2)
        #define uECC_X25519_COMB 0
    #elif (uECC_OPTIMIZATION_LEVEL == 3)
        #if (uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT == 16)
            #define uECC_X25519_COMB 2
        #else
            #define uECC_X25519_COMB 1
        #endif
    #elif (uECC_OPTIMIZATION_LEVEL == 4)
        #if (uECC_PLATFORM == uECC_x86_64)
            #define uECC_X25519_COMB 3
        #else
            #define uECC_X25519_COMB 2
        #endif
    #elif (uECC_OPTIMIZATION_LEVEL == 5)
        #if (uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64)
            #define uECC_X25519_COMB 6
        #elif (uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT == 16)
            #define uECC_X25519_COMB 2
        #else
            #define uECC_X25519_COMB 3
        #endif
    #elif !uECC_ONLY_CURVE25519 && (uECC_PLATFORM != uECC_x86_64) && (uECC_PLATFORM != uECC_arm64)
        #define uECC_X25519_COMB 3
    #else
        #define uECC_X25519_COMB 6
    #endif
#endif
#if (uECC_X25519_COMB < 0) || (uECC_X25519_COMB > 6) || \
    (uECC_X25519_COMB == 4) || (uECC_X25519_COMB == 5)
    #error "uECC_X25519_COMB must be 0, 1, 2, 3, or 6 (modes 4 and 5 were removed)"
#endif

/* uECC_ED25519_VERIFY_WB - Width of the precomputed odd-multiple ROM table for B
   used by Ed25519 signature verification (on-the-fly wMOF):
   2 = single point B (96 B ROM, L0-L2), 4 = {1,3,5,7}B (384 B, L3-L4, +0 B RAM),
   5 = {1..15}B (768 B, L5), 6 = {1..31}B (1,536 B, L6). */
#ifndef uECC_ED25519_VERIFY_WB
    #if (uECC_OPTIMIZATION_LEVEL <= 2)
        #define uECC_ED25519_VERIFY_WB 2
    #elif (uECC_PLATFORM == uECC_mips)
        #if (uECC_OPTIMIZATION_LEVEL == 3)
            #define uECC_ED25519_VERIFY_WB 4
        #elif (uECC_OPTIMIZATION_LEVEL == 4)
            #define uECC_ED25519_VERIFY_WB 5
        #else
            #define uECC_ED25519_VERIFY_WB 6
        #endif
    #elif (uECC_OPTIMIZATION_LEVEL <= 4)
        #define uECC_ED25519_VERIFY_WB 4
    #elif (uECC_OPTIMIZATION_LEVEL == 5)
        #define uECC_ED25519_VERIFY_WB 5
    #elif ((uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64)) && (uECC_WORD_SIZE == 8)
        #define uECC_ED25519_VERIFY_WB 8
    #else
        #define uECC_ED25519_VERIFY_WB 6
    #endif
#endif
#if (uECC_ED25519_VERIFY_WB != 2) && (uECC_ED25519_VERIFY_WB != 4) && \
    (uECC_ED25519_VERIFY_WB != 5) && (uECC_ED25519_VERIFY_WB != 6) && \
    !((uECC_WORD_SIZE == 8) && (uECC_ED25519_VERIFY_WB == 8))
    #error "uECC_ED25519_VERIFY_WB must be 2, 4, 5, or 6 (or 8 on 64-bit; 7 was removed)"
#endif

/* uECC_ED25519_VERIFY_WA - Width of the on-stack odd-multiple cached table for -A
   used by Ed25519 signature verification (on-the-fly wMOF):
   2 = {-A} (128 B RAM, L0-L3), 3 = {-A, -3A} (256 B RAM, L4-L5),
   4 = {-A, -3A, -5A, -7A} (512 B RAM, L6), 5 = {-A..-15A} (1 KB RAM, x86-64 L6). */
#ifndef uECC_ED25519_VERIFY_WA
    #if (uECC_OPTIMIZATION_LEVEL <= 3)
        #define uECC_ED25519_VERIFY_WA 2
    #elif (uECC_PLATFORM == uECC_mips)
        #if (uECC_OPTIMIZATION_LEVEL == 5)
            #define uECC_ED25519_VERIFY_WA 4
        #else
            #define uECC_ED25519_VERIFY_WA 3
        #endif
    #elif (uECC_OPTIMIZATION_LEVEL <= 5)
        #define uECC_ED25519_VERIFY_WA 3
    #elif (uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64)
        #define uECC_ED25519_VERIFY_WA 5
    #elif uECC_ED25519_HALFSIZE_VERIFY && \
          (uECC_IS_ARM || uECC_IS_RISCV_ASM || (uECC_PLATFORM == uECC_msp430))
        #define uECC_ED25519_VERIFY_WA 3
    #else
        #define uECC_ED25519_VERIFY_WA 4
    #endif
#endif
#if (uECC_ED25519_VERIFY_WA < 2) || (uECC_ED25519_VERIFY_WA > 5) || \
    ((uECC_PLATFORM == uECC_pic18) && (uECC_ED25519_VERIFY_WA > 4))
    #error "uECC_ED25519_VERIFY_WA must be 2, 3, 4, or 5 (2..4 on PIC18)"
#endif

/* uECC_SHA_COMPACT - Compactness mode for built-in SHA-256 and SHA-512:
   0 = fast native (inline rotates and scalar a..h; default on 64-bit, 32-bit L3+, and PIC24 L4+)
   1 = 8-bit compact (byte-oriented cells for SHA-512, out-of-line byte-stepping rotates + v[8]
       for SHA-256; default on AVR and PIC18 at all levels)
   2 = 16-bit compact (16-bit cells + branchless MSP430 asm for SHA-512, out-of-line rotates +
       v[8] for SHA-256; default on MSP430 at all levels and PIC24 L0-L3)
   3 = 32-bit compact (32-bit-split out-of-line 64-bit rotates + v[8] for SHA-512, v[8] for
       SHA-256; default on 32-bit targets at L0-L2). */
#ifndef uECC_SHA_COMPACT
    #if (uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18)
        #define uECC_SHA_COMPACT 1
    #elif (uECC_PLATFORM == uECC_msp430) || \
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
          ((uECC_SAFEGCD == 2) && \
           (uECC_HAS_WEIERSTRASS || (uECC_OPTIMIZATION_LEVEL >= (uECC_IS_ARM_THUMB ? 4 : 6))))))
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

/* uECC_X64_P256_POINT_ASM - Enables all-ASM register-resident x86-64 secp256r1 point
   operations and single-dispatch fused scalar-multiplication/verify loops (BMI2+ADX
   and baseline x86-64). Default: L4+ on x86-64 with uECC_WORD_SIZE == 8 and GNU inline asm. */
#ifndef uECC_X64_P256_POINT_ASM
    #define uECC_X64_P256_POINT_ASM \
        ((uECC_PLATFORM == uECC_x86_64) && (uECC_WORD_SIZE == 8) && \
         uECC_HAVE_GNU_ASM && (uECC_OPTIMIZATION_LEVEL >= 4))
#endif
#define uECC_USE_X64_P256_POINT_ASM \
    (uECC_X64_P256_POINT_ASM && uECC_USE_P256_MONT)

/* uECC_X64_IFMA_WEIERSTRASS - Enables AVX-512 IFMA (vpmadd52luq/vpmadd52huq) parallel
   Montgomery Weierstrass engines (8x52 for secp384r1 & brainpoolP384r1, 5x52 for
   secp256r1 & brainpoolP256r1). Default: L6 on x86-64 with uECC_WORD_SIZE == 8 and GNU inline asm. Clean no-op
   when !uECC_HAS_WEIERSTRASS or when IFMA is unavailable at compile/runtime. */
#ifndef uECC_X64_IFMA_WEIERSTRASS
    #define uECC_X64_IFMA_WEIERSTRASS \
        ((uECC_PLATFORM == uECC_x86_64) && (uECC_WORD_SIZE == 8) && \
         uECC_HAVE_GNU_ASM && (uECC_OPTIMIZATION_LEVEL >= 6))
#endif
#define uECC_USE_X64_IFMA_WEIER \
    (uECC_X64_IFMA_WEIERSTRASS && uECC_HAS_WEIERSTRASS && \
     (uECC_SUPPORTS_secp384r1 || uECC_SUPPORTS_brainpoolP384r1 || \
      uECC_SUPPORTS_secp256r1 || uECC_SUPPORTS_brainpoolP256r1))

/* uECC_X64_FRONTIER_OPT - Enables x86-64 frontier optimizations: vectorized desktop
   4x64->5x51/10x25.5 Niels conversion & ZMM CT scanners (X64-8), ADX+BMI2 Pornin CT
   SafeGCD62 modular inversion (X64-6), and X25519 CLAMP_TAIL specialized ladder
   iterations (X64-9). Default: L5+ on x86-64 with uECC_WORD_SIZE == 8 and GNU inline asm. Clean no-op at L0 and
   on non-x86-64 targets. */
#ifndef uECC_X64_FRONTIER_OPT
    #define uECC_X64_FRONTIER_OPT \
        ((uECC_PLATFORM == uECC_x86_64) && (uECC_WORD_SIZE == 8) && \
         uECC_HAVE_GNU_ASM && (uECC_OPTIMIZATION_LEVEL >= 5))
#endif
#if (uECC_X64_FRONTIER_OPT < 0) || (uECC_X64_FRONTIER_OPT > 1)
    #error "uECC_X64_FRONTIER_OPT must be 0 or 1"
#endif
#define uECC_USE_X64_FRONTIER_OPT \
    (uECC_X64_FRONTIER_OPT && (uECC_PLATFORM == uECC_x86_64) && (uECC_WORD_SIZE == 8) && \
     uECC_HAVE_GNU_ASM && (uECC_OPTIMIZATION_LEVEL >= 1))

/* uECC_X64_SHA512_OPT - Enables interleaved AVX2+BMI2 SHA-512 compression on x86-64
   (rolling 4xYMM message schedule overlapped with BMI2 rorx scalar rounds, eliminating
   the 640-byte W[80]/WK[80] stack array). Default: L4+ on x86-64 with uECC_WORD_SIZE == 8 and GNU inline asm.
   Clean no-op at L0, on non-x86-64 targets, or when built-in SHA-512 is disabled. */
#ifndef uECC_X64_SHA512_OPT
    #define uECC_X64_SHA512_OPT \
        ((uECC_PLATFORM == uECC_x86_64) && (uECC_WORD_SIZE == 8) && \
         uECC_HAVE_GNU_ASM && (uECC_OPTIMIZATION_LEVEL >= 4))
#endif
#if (uECC_X64_SHA512_OPT < 0) || (uECC_X64_SHA512_OPT > 1)
    #error "uECC_X64_SHA512_OPT must be 0 or 1"
#endif
#define uECC_USE_X64_SHA512_OPT \
    (uECC_X64_SHA512_OPT && (uECC_PLATFORM == uECC_x86_64) && (uECC_WORD_SIZE == 8) && \
     uECC_HAVE_GNU_ASM && (uECC_OPTIMIZATION_LEVEL >= 1) && uECC_NEED_BUILTIN_SHA512)

/* uECC_X64_RUNTIME_DISPATCH - Enables one-time CPUID/XGETBV dispatch on x86-64 (GCC >= 6
   or Clang) so portable binaries automatically select BMI2+ADX, AVX2, AVX-512 IFMA, and
   SHA-NI kernels at runtime. Default: L2+ when x86-64 GNU assembly is enabled. */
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

#ifndef uECC_X64_RUNTIME_DISPATCH
    #if (uECC_PLATFORM == uECC_x86_64) && (uECC_WORD_SIZE == 8) && uECC_HAVE_GNU_ASM && \
        (uECC_OPTIMIZATION_LEVEL >= 4) && \
        (uECC_X64_ASM || uECC_X25519_X64_ASM || uECC_X64_DESKTOP_TABLES || \
         uECC_USE_X64_P256_POINT_ASM || uECC_USE_X64_IFMA_WEIER || \
         uECC_USE_X64_FRONTIER_OPT || uECC_USE_X64_SHA512_OPT) && \
        (defined(__clang__) || (defined(__GNUC__) && (__GNUC__ >= 6)))
        #define uECC_X64_RUNTIME_DISPATCH 1
    #else
        #define uECC_X64_RUNTIME_DISPATCH 0
    #endif
#endif

#define uECC_DESKTOP_TABLES (uECC_X64_DESKTOP_TABLES || uECC_ARM64_DESKTOP_TABLES)
#define uECC_WEIER_DESKTOP_ACTIVE \
    (uECC_HAS_WEIERSTRASS && uECC_FIXED_BASE_COMB && !uECC_USE_UNIFIED_MONT && \
     uECC_DESKTOP_TABLES)
#define uECC_NEED_MODINV (uECC_HAS_WEIERSTRASS || uECC_ENABLE_VLI_API || uECC_X25519_USE_SAFEGCD)

/* Effective ALGO-9 predicate: active only when fixed-base comb is actually used in CT mode
   (clean no-op when desktop w=7 tables already cover all enabled curves). */
#define uECC_USE_RCB_COMB_ENDGAME \
    (uECC_RCB_COMB_ENDGAME && uECC_CONSTANT_TIME && uECC_FIXED_BASE_COMB && \
     uECC_HAS_WEIERSTRASS && \
     !(uECC_WEIER_DESKTOP_ACTIVE && (!uECC_SUPPORTS_secp256r1 || uECC_USE_P256_MONT)))

/* Effective verify comb-reuse predicates (0 whenever uECC_VERIFY_COMB_REUSE == 0 or
   when no fixed-base table is compiled in). */
#define uECC_WEIER_VERIFY_COMB_REUSE \
    (uECC_VERIFY_COMB_REUSE && uECC_HAS_ECDSA && uECC_FIXED_BASE_COMB && \
     (uECC_VERIFY_METHOD == 3))
#define uECC_ED25519_VERIFY_COMB_REUSE \
    (uECC_VERIFY_COMB_REUSE && uECC_SUPPORTS_ed25519 && uECC_X25519_COMB)
#define uECC_ED25519_NEED_B_ODD \
    (uECC_SUPPORTS_ed25519 && !uECC_ED25519_VERIFY_COMB_REUSE && \
     !(uECC_ED25519_HALFSIZE_VERIFY && uECC_X25519_COMB))
#define uECC_NEED_X25519_COMB_NEG_B \
    (!uECC_C25519_COMB_ODD || uECC_ED25519_VERIFY_COMB_REUSE || \
     (uECC_ED25519_HALFSIZE_VERIFY && uECC_X25519_COMB))

/* Effective ALGO-10 predicate: active only when uECC_ED25519_FAST_SUBGROUP=1 at L1..L6
   with both Ed25519 and X25519 enabled (clean no-op at L0 or single-curve builds). */
#define uECC_USE_ED25519_FAST_SUBGROUP \
    (uECC_ED25519_FAST_SUBGROUP && (uECC_OPTIMIZATION_LEVEL >= 1) && \
     uECC_SUPPORTS_ed25519 && uECC_SUPPORTS_x25519)

/* Effective ALGO-14 predicate: active only when uECC_VERIFY_RECOVERABLE_HALFSIZE=1
   at L1..L6 with ECDSA, recoverable public-key support, a fixed-base comb table
   (L3..L6 by default; L0-L2 have no fixed-base table for [w]G), and at least one
   non-GLV curve (when secp256k1 GLV is active at L6, GLV already achieves 128 doublings
   without 2D Lagrange reduction or R precomputation). */
#define uECC_USE_VERIFY_RECOVERABLE_HALFSIZE \
    (uECC_VERIFY_RECOVERABLE_HALFSIZE && (uECC_OPTIMIZATION_LEVEL >= 1) && \
     uECC_HAS_ECDSA && uECC_SUPPORT_RECOVER_PUBKEY && uECC_FIXED_BASE_COMB && \
     uECC_NEED_NON_GLV_VERIFY)

/* Effective MCU-06 predicate: active only when uECC_MCU_WEIER_FUSED=1 at L1..L6 on a
   target 32-bit-multiplier MCU (dsPIC33A, MSP430 MPY32, MIPS32/microMIPS), outside
   uECC_USE_UNIFIED_MONT, with secp256r1 (Montgomery) or secp256k1 enabled. */
#define uECC_MCU_WEIER_FUSED_TARGET \
    ((uECC_PLATFORM == uECC_dspic33a) || \
     ((uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT == 32)) || \
     (uECC_PLATFORM == uECC_mips))
#define uECC_USE_MCU_WEIER_FUSED \
    (uECC_MCU_WEIER_FUSED && (uECC_OPTIMIZATION_LEVEL >= 1) && \
     !uECC_USE_UNIFIED_MONT && uECC_MCU_WEIER_FUSED_TARGET && \
     (uECC_USE_P256_MONT || (uECC_SUPPORTS_secp256k1 != 0)))

/* ---- Compile-time diagnostics for invalid, insecure, or strictly-lossy option combinations ---- */

/* Range checks for boolean optimization/backend toggles */
#if (uECC_MMOD_COMPACT < 0) || (uECC_MMOD_COMPACT > 1)
    #error "uECC_MMOD_COMPACT must be 0 or 1"
#endif
#if (uECC_ASM_MULT_UNROLL < 0) || (uECC_ASM_MULT_UNROLL > 1)
    #error "uECC_ASM_MULT_UNROLL must be 0 or 1"
#endif
#if (uECC_ASM_ADDSUB_UNROLL < 0) || (uECC_ASM_ADDSUB_UNROLL > 1)
    #error "uECC_ASM_ADDSUB_UNROLL must be 0 or 1"
#endif
#if (uECC_ASM_MODADDSUB < 0) || (uECC_ASM_MODADDSUB > 1)
    #error "uECC_ASM_MODADDSUB must be 0 or 1"
#endif
#if (uECC_AVR_UNROLL_MISC < 0) || (uECC_AVR_UNROLL_MISC > 1)
    #error "uECC_AVR_UNROLL_MISC must be 0 or 1"
#endif
#if (uECC_S14_FAST < 0) || (uECC_S14_FAST > 1)
    #error "uECC_S14_FAST must be 0 or 1"
#endif
#if (uECC_P256_MONTGOMERY < 0) || (uECC_P256_MONTGOMERY > 1)
    #error "uECC_P256_MONTGOMERY must be 0 or 1"
#endif
#if (uECC_SQUARE_FUNC < 0) || (uECC_SQUARE_FUNC > 1)
    #error "uECC_SQUARE_FUNC must be 0 or 1"
#endif
#if (uECC_SAFEGCD_VT < 0) || (uECC_SAFEGCD_VT > 1)
    #error "uECC_SAFEGCD_VT must be 0 or 1"
#endif
#if (uECC_DBL_3M5S < 0) || (uECC_DBL_3M5S > 1)
    #error "uECC_DBL_3M5S must be 0 or 1"
#endif
#if (uECC_SELW_TREE < 0) || (uECC_SELW_TREE > 1)
    #error "uECC_SELW_TREE must be 0 or 1"
#endif
#if (uECC_CACHE_SAFE < 0) || (uECC_CACHE_SAFE > 1)
    #error "uECC_CACHE_SAFE must be 0 or 1"
#endif
#if (uECC_PTR_SWAP < 0) || (uECC_PTR_SWAP > 1)
    #error "uECC_PTR_SWAP must be 0 or 1"
#endif
#if (uECC_SECP256K1_GLV < 0) || (uECC_SECP256K1_GLV > 1)
    #error "uECC_SECP256K1_GLV must be 0 or 1"
#endif
#if (uECC_SECP256K1_GLV_ECDH < 0) || (uECC_SECP256K1_GLV_ECDH > 1)
    #error "uECC_SECP256K1_GLV_ECDH must be 0 or 1"
#endif
#if (uECC_VERIFY_NO_FINAL_INV < 0) || (uECC_VERIFY_NO_FINAL_INV > 1)
    #error "uECC_VERIFY_NO_FINAL_INV must be 0 or 1"
#endif
#if (uECC_USE_MONT_REDC < 0) || (uECC_USE_MONT_REDC > 1)
    #error "uECC_USE_MONT_REDC must be 0 or 1"
#endif
#if (uECC_ARM_P256_FUSED_MULTICURVE < 0) || (uECC_ARM_P256_FUSED_MULTICURVE > 1)
    #error "uECC_ARM_P256_FUSED_MULTICURVE must be 0 or 1"
#endif
#if (uECC_ARM_P256_FUSED < 0) || (uECC_ARM_P256_FUSED > 1)
    #error "uECC_ARM_P256_FUSED must be 0 or 1"
#endif
#if (uECC_ARM_SECP256K1_FUSED < 0) || (uECC_ARM_SECP256K1_FUSED > 1)
    #error "uECC_ARM_SECP256K1_FUSED must be 0 or 1"
#endif
#if (uECC_RV32_P256_FUSED_MULTICURVE < 0) || (uECC_RV32_P256_FUSED_MULTICURVE > 1)
    #error "uECC_RV32_P256_FUSED_MULTICURVE must be 0 or 1"
#endif
#if (uECC_RV32_P256_FUSED < 0) || (uECC_RV32_P256_FUSED > 1)
    #error "uECC_RV32_P256_FUSED must be 0 or 1"
#endif
#if (uECC_RV64_P256_FUSED_MULTICURVE < 0) || (uECC_RV64_P256_FUSED_MULTICURVE > 1)
    #error "uECC_RV64_P256_FUSED_MULTICURVE must be 0 or 1"
#endif
#if (uECC_RV64_P256_FUSED < 0) || (uECC_RV64_P256_FUSED > 1)
    #error "uECC_RV64_P256_FUSED must be 0 or 1"
#endif
#if (uECC_PIC18_ASM_ISZERO < 0) || (uECC_PIC18_ASM_ISZERO > 1)
    #error "uECC_PIC18_ASM_ISZERO must be 0 or 1"
#endif
#if (uECC_X25519_ASM_FE < 0) || (uECC_X25519_ASM_FE > 1)
    #error "uECC_X25519_ASM_FE must be 0 or 1"
#endif
#if (uECC_X25519_X64_ASM < 0) || (uECC_X25519_X64_ASM > 1)
    #error "uECC_X25519_X64_ASM must be 0 or 1"
#endif
#if (uECC_X25519_X64_ADX < 0) || (uECC_X25519_X64_ADX > 1)
    #error "uECC_X25519_X64_ADX must be 0 or 1"
#endif
#if (uECC_X25519_ASM_HELPERS < 0) || (uECC_X25519_ASM_HELPERS > 1)
    #error "uECC_X25519_ASM_HELPERS must be 0 or 1"
#endif
#if (uECC_X25519_ASM_ADDSUB < 0) || (uECC_X25519_ASM_ADDSUB > 1)
    #error "uECC_X25519_ASM_ADDSUB must be 0 or 1"
#endif
#if (uECC_X25519_FUSED_MUL < 0) || (uECC_X25519_FUSED_MUL > 1)
    #error "uECC_X25519_FUSED_MUL must be 0 or 1"
#endif
#if (uECC_X25519_CLAMP_TAIL < 0) || (uECC_X25519_CLAMP_TAIL > 1)
    #error "uECC_X25519_CLAMP_TAIL must be 0 or 1"
#endif
#if (uECC_X25519_PTR_SWAP < 0) || (uECC_X25519_PTR_SWAP > 1)
    #error "uECC_X25519_PTR_SWAP must be 0 or 1"
#endif
#if (uECC_X25519_USE_SAFEGCD < 0) || (uECC_X25519_USE_SAFEGCD > 1)
    #error "uECC_X25519_USE_SAFEGCD must be 0 or 1"
#endif
#if (uECC_X64_ASM < 0) || (uECC_X64_ASM > 1)
    #error "uECC_X64_ASM must be 0 or 1"
#endif
#if (uECC_X64_RUNTIME_DISPATCH < 0) || (uECC_X64_RUNTIME_DISPATCH > 1)
    #error "uECC_X64_RUNTIME_DISPATCH must be 0 or 1"
#endif
#if (uECC_X64_SAFEGCD62 < 0) || (uECC_X64_SAFEGCD62 > 1)
    #error "uECC_X64_SAFEGCD62 must be 0 or 1"
#endif
#if (uECC_X64_DESKTOP_TABLES < 0) || (uECC_X64_DESKTOP_TABLES > 1)
    #error "uECC_X64_DESKTOP_TABLES must be 0 or 1"
#endif

#if uECC_HAS_WEIERSTRASS && uECC_FIXED_BASE_COMB
    #if (uECC_COMB_TEETH == 4) && (uECC_FIXED_BASE_COMB == 3)
        #error "uECC_COMB_TEETH=4 with uECC_FIXED_BASE_COMB=3 (t4T4) was removed; use uECC_COMB_TEETH=5"
    #endif
    #if (uECC_COMB_TEETH == 5) && (uECC_FIXED_BASE_COMB == 1)
        #error "uECC_COMB_TEETH=5 with uECC_FIXED_BASE_COMB=1 (t5T1) was removed; use uECC_COMB_TEETH=4 or uECC_FIXED_BASE_COMB=2"
    #endif
    #if uECC_SUPPORTS_secp256r1 && (uECC_COMB_TEETH == 5) && !uECC_USE_P256_MONT
        #error "uECC_COMB_TEETH=5 for secp256r1 requires uECC_P256_MONTGOMERY=1 (and !uECC_USE_UNIFIED_MONT)"
    #endif
#endif
#if uECC_HAS_ECDSA && uECC_SUPPORTS_secp256r1 && (uECC_VERIFY_METHOD == 3) && \
    !uECC_WEIER_VERIFY_COMB_REUSE && !uECC_USE_P256_MONT
    #error "uECC_VERIFY_METHOD=3 without comb reuse for secp256r1 requires uECC_P256_MONTGOMERY=1 (and !uECC_USE_UNIFIED_MONT)"
#endif
#if !uECC_USE_MONT_REDC && (uECC_USE_BRAINPOOL_MONT || uECC_USE_UNIFIED_MONT)
    #error "uECC_USE_MONT_REDC=0 cannot be used with Brainpool Montgomery or uECC_UNIFIED_MONT_L1=1"
#endif
#if uECC_CACHE_SAFE && uECC_PTR_SWAP
    #error "uECC_PTR_SWAP=1 cannot be used with uECC_CACHE_SAFE=1"
#endif
#if uECC_CACHE_SAFE && uECC_X25519_PTR_SWAP
    #error "uECC_X25519_PTR_SWAP=1 cannot be used with uECC_CACHE_SAFE=1"
#endif
#if (uECC_SAFEGCD == 1) && ((uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18))
    #error "uECC_SAFEGCD=1 (30-bit limbs) is not supported on 8-bit AVR/PIC18; use 0 or 2"
#endif
#if (uECC_SAFEGCD == 1) && uECC_CONSTANT_TIME && uECC_NEED_MODINV && \
    (uECC_IS_ARM_THUMB || (uECC_PLATFORM == uECC_msp430) || (uECC_PLATFORM == uECC_pic24))
    #error "uECC_SAFEGCD=1 (int64_t 30-bit limbs) is variable-time on Thumb-1/MSP430/PIC24; use uECC_SAFEGCD=2 with uECC_CONSTANT_TIME"
#endif
#if (uECC_SAFEGCD == 0) && uECC_CONSTANT_TIME && (uECC_HAS_WEIERSTRASS || uECC_ENABLE_VLI_API)
    #error "uECC_SAFEGCD=0 (variable-time inversion) cannot be used with uECC_CONSTANT_TIME"
#endif
#if uECC_CONSTANT_TIME && \
    ((uECC_PLATFORM == uECC_riscv32) || (uECC_PLATFORM == uECC_riscv64)) && \
    !defined(__riscv_mul) && !uECC_IS_RISCV_NOMUL_ASM
    #error "uECC_CONSTANT_TIME=1 on M-less RISC-V (RV32I/RV32E/RV64I) requires GNU/Clang inline assembly for constant-time software multiplication"
#endif
#if (uECC_PLATFORM == uECC_msp430) && uECC_CONSTANT_TIME && uECC_USE_P256_MONT && \
    !uECC_ASM_MMOD && !uECC_USE_MCU_WEIER_FUSED
    #error "uECC_P256_MONTGOMERY=1 without assembly reduction (uint64_t C fallback) is variable-time on MSP430; use uECC_ASM_MMOD=1, uECC_UNIFIED_MONT_L1=1, or uECC_P256_MONTGOMERY=0"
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
#if uECC_SECP256K1_GLV && uECC_HAS_ECDSA && uECC_SUPPORTS_secp256k1 && (uECC_VERIFY_METHOD != 3)
    #error "uECC_SECP256K1_GLV=1 requires uECC_VERIFY_METHOD=3"
#endif
#if uECC_SECP256K1_GLV_ECDH && uECC_SUPPORTS_secp256k1 && !uECC_MULT_WINDOW
    #error "uECC_SECP256K1_GLV_ECDH=1 requires uECC_MULT_WINDOW != 0"
#endif
#if uECC_X64_ASM && \
    ((uECC_PLATFORM != uECC_x86_64) || (uECC_WORD_SIZE != 8) || \
     !uECC_HAVE_GNU_ASM || (uECC_OPTIMIZATION_LEVEL == 0))
    #error "uECC_X64_ASM=1 requires x86-64 with uECC_WORD_SIZE=8, GNU inline asm, and optimization level >= 1"
#endif
#if uECC_X64_SAFEGCD62 && \
    ((uECC_PLATFORM != uECC_x86_64) || (uECC_WORD_SIZE != 8) || \
     !uECC_HAVE_GNU_ASM || !SUPPORTS_INT128 || (uECC_OPTIMIZATION_LEVEL == 0))
    #error "uECC_X64_SAFEGCD62=1 requires x86-64 with uECC_WORD_SIZE=8, GNU inline asm, __int128, and optimization level >= 1"
#endif
#if uECC_X64_DESKTOP_TABLES && \
    ((uECC_PLATFORM != uECC_x86_64) || (uECC_WORD_SIZE != 8) || \
     !uECC_HAVE_GNU_ASM || (uECC_OPTIMIZATION_LEVEL == 0))
    #error "uECC_X64_DESKTOP_TABLES=1 requires x86-64 with uECC_WORD_SIZE=8, GNU inline asm, and optimization level >= 1"
#endif
#if uECC_X64_RUNTIME_DISPATCH && \
    ((uECC_PLATFORM != uECC_x86_64) || (uECC_WORD_SIZE != 8) || \
     !uECC_HAVE_GNU_ASM || (uECC_OPTIMIZATION_LEVEL == 0) || \
     !(defined(__clang__) || (defined(__GNUC__) && (__GNUC__ >= 6))))
    #error "uECC_X64_RUNTIME_DISPATCH=1 requires x86-64 with uECC_WORD_SIZE=8, GCC >= 6 or Clang, and optimization level >= 1"
#endif
#if uECC_X64_FRONTIER_OPT && \
    ((uECC_PLATFORM != uECC_x86_64) || (uECC_WORD_SIZE != 8) || \
     !uECC_HAVE_GNU_ASM || (uECC_OPTIMIZATION_LEVEL == 0))
    #error "uECC_X64_FRONTIER_OPT=1 requires x86-64 with uECC_WORD_SIZE=8, GNU inline asm, and optimization level >= 1"
#endif
#if uECC_X64_SHA512_OPT && \
    ((uECC_PLATFORM != uECC_x86_64) || (uECC_WORD_SIZE != 8) || \
     !uECC_HAVE_GNU_ASM || (uECC_OPTIMIZATION_LEVEL == 0))
    #error "uECC_X64_SHA512_OPT=1 requires x86-64 with uECC_WORD_SIZE=8, GNU inline asm, and optimization level >= 1"
#endif
#if (uECC_X64_P256_POINT_ASM < 0) || (uECC_X64_P256_POINT_ASM > 1)
    #error "uECC_X64_P256_POINT_ASM must be 0 or 1"
#endif
#if uECC_X64_P256_POINT_ASM && \
    ((uECC_PLATFORM != uECC_x86_64) || (uECC_WORD_SIZE != 8) || \
     !uECC_HAVE_GNU_ASM || (uECC_OPTIMIZATION_LEVEL == 0))
    #error "uECC_X64_P256_POINT_ASM=1 requires x86-64 with uECC_WORD_SIZE=8, GNU inline asm, and optimization level >= 1"
#endif
#if (uECC_X64_IFMA_WEIERSTRASS < 0) || (uECC_X64_IFMA_WEIERSTRASS > 1)
    #error "uECC_X64_IFMA_WEIERSTRASS must be 0 or 1"
#endif
#if uECC_X64_IFMA_WEIERSTRASS && \
    ((uECC_PLATFORM != uECC_x86_64) || (uECC_WORD_SIZE != 8) || \
     !uECC_HAVE_GNU_ASM || (uECC_OPTIMIZATION_LEVEL == 0))
    #error "uECC_X64_IFMA_WEIERSTRASS=1 requires x86-64 with uECC_WORD_SIZE=8, GNU inline asm, and optimization level >= 1"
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
#if (uECC_ARM64_ASM < 0) || (uECC_ARM64_ASM > 1)
    #error "uECC_ARM64_ASM must be 0 or 1"
#endif
#if uECC_ARM64_ASM && \
    ((uECC_PLATFORM != uECC_arm64) || (uECC_WORD_SIZE != 8) || \
     !uECC_HAVE_GNU_ASM || (uECC_OPTIMIZATION_LEVEL == 0))
    #error "uECC_ARM64_ASM=1 requires ARM64 (AArch64) with uECC_WORD_SIZE=8, GNU inline asm, and optimization level >= 1"
#endif
#if (uECC_ARM64_SAFEGCD62 < 0) || (uECC_ARM64_SAFEGCD62 > 1)
    #error "uECC_ARM64_SAFEGCD62 must be 0 or 1"
#endif
#if uECC_ARM64_SAFEGCD62 && \
    ((uECC_PLATFORM != uECC_arm64) || (uECC_WORD_SIZE != 8) || \
     !uECC_HAVE_GNU_ASM || !SUPPORTS_INT128 || (uECC_OPTIMIZATION_LEVEL == 0))
    #error "uECC_ARM64_SAFEGCD62=1 requires ARM64 (AArch64) with uECC_WORD_SIZE=8, GNU inline asm, __int128, and optimization level >= 1"
#endif
#if (uECC_ARM64_DESKTOP_TABLES < 0) || (uECC_ARM64_DESKTOP_TABLES > 1)
    #error "uECC_ARM64_DESKTOP_TABLES must be 0 or 1"
#endif
#if uECC_ARM64_DESKTOP_TABLES && \
    ((uECC_PLATFORM != uECC_arm64) || (uECC_WORD_SIZE != 8) || \
     !uECC_HAVE_GNU_ASM || (uECC_OPTIMIZATION_LEVEL == 0))
    #error "uECC_ARM64_DESKTOP_TABLES=1 requires ARM64 (AArch64) with uECC_WORD_SIZE=8, GNU inline asm, and optimization level >= 1"
#endif
#if uECC_ARM64_DESKTOP_TABLES && \
    ((defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) && \
      (__BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__)) || defined(__AARCH64EB__))
    #error "uECC_ARM64_DESKTOP_TABLES=1 requires little-endian ARM64 (AArch64)"
#endif
#if (uECC_ARM64_SHA_ASM < 0) || (uECC_ARM64_SHA_ASM > 1)
    #error "uECC_ARM64_SHA_ASM must be 0 or 1"
#endif
#if uECC_ARM64_SHA_ASM && \
    ((uECC_PLATFORM != uECC_arm64) || !uECC_HAVE_GNU_ASM || (uECC_OPTIMIZATION_LEVEL == 0))
    #error "uECC_ARM64_SHA_ASM=1 requires ARM64 (AArch64) with GNU inline asm and optimization level >= 1"
#endif
#if uECC_ARM_NEON && \
    (!uECC_IS_ARM32_OR_THUMB2 || !uECC_HAVE_GNU_ASM || !defined(__ARM_NEON) || \
     (uECC_OPTIMIZATION_LEVEL == 0) || defined(__ARMEB__))
    #error "uECC_ARM_NEON=1 requires little-endian ARM32/Thumb-2 with __ARM_NEON, GNU inline asm, and optimization level >= 1"
#endif
#if uECC_RVV && \
    (!uECC_IS_RISCV_ASM || !defined(__riscv_vector) || (uECC_OPTIMIZATION_LEVEL == 0))
    #error "uECC_RVV=1 requires RISC-V with M and V extensions (__riscv_vector), GNU inline asm, and optimization level >= 1"
#endif
#if uECC_RV_CT_MODADDSUB && (!uECC_IS_RISCV_ASM || (uECC_OPTIMIZATION_LEVEL == 0))
    #error "uECC_RV_CT_MODADDSUB=1 requires RISC-V with M extension (RV32IM/RV64IM), GNU inline asm, and optimization level >= 1"
#endif
#if (uECC_RV_SAFEGCD_ASM < 0) || (uECC_RV_SAFEGCD_ASM > 1)
    #error "uECC_RV_SAFEGCD_ASM must be 0 or 1"
#endif
#if uECC_RV_SAFEGCD_ASM && (!uECC_IS_RISCV_ASM || (uECC_OPTIMIZATION_LEVEL == 0))
    #error "uECC_RV_SAFEGCD_ASM=1 requires RISC-V with M extension (RV32IM/RV64IM), GNU inline asm, and optimization level >= 1"
#endif
#if (uECC_EMBEDDED_SHA_ASM < 0) || (uECC_EMBEDDED_SHA_ASM > 1)
    #error "uECC_EMBEDDED_SHA_ASM must be 0 or 1"
#endif
#if (uECC_MCU_X25519_FUSED < 0) || (uECC_MCU_X25519_FUSED > 1)
    #error "uECC_MCU_X25519_FUSED must be 0 or 1"
#endif
#if (uECC_MCU_SAFEGCD_ASM < 0) || (uECC_MCU_SAFEGCD_ASM > 1)
    #error "uECC_MCU_SAFEGCD_ASM must be 0 or 1"
#endif
#if (uECC_MCU_X25519_COMB_ASM < 0) || (uECC_MCU_X25519_COMB_ASM > 1)
    #error "uECC_MCU_X25519_COMB_ASM must be 0 or 1"
#endif
#if (uECC_RV_BITMANIP < 0) || (uECC_RV_BITMANIP > 1)
    #error "uECC_RV_BITMANIP must be 0 or 1"
#endif
#if uECC_RV_BITMANIP && \
    (((uECC_PLATFORM != uECC_riscv32) && (uECC_PLATFORM != uECC_riscv64)) || \
     !uECC_HAVE_GNU_ASM || (uECC_OPTIMIZATION_LEVEL == 0))
    #error "uECC_RV_BITMANIP=1 requires RISC-V (RV32/RV64) with GNU inline asm and optimization level >= 1"
#endif
#if uECC_ARM_USE_UMAAL && \
    (((uECC_PLATFORM != uECC_arm) && (uECC_PLATFORM != uECC_arm_thumb2)) || \
     ((defined(__ARM_ARCH) && (__ARM_ARCH < 6)) || defined(__ARM_ARCH_7M__) || \
      (defined(__ARM_ARCH_PROFILE) && (__ARM_ARCH_PROFILE == 'M') && !defined(__ARM_FEATURE_DSP))))
    #error "uECC_ARM_USE_UMAAL=1 requires an ARM architecture with the UMAAL instruction"
#endif
#if (uECC_PLATFORM == uECC_pic18) && uECC_HAS_WEIERSTRASS
    #if (uECC_MULT_WINDOW == 5) || ((uECC_MULT_WINDOW == 4) && uECC_SUPPORTS_384)
        #error "uECC_MULT_WINDOW exceeds the PIC18 256-byte RAM bank limit; use 0 (or 4 for <= 256-bit curves)"
    #endif
    #if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) && \
        ((uECC_VERIFY_Q_WINDOW == 5) || ((uECC_VERIFY_Q_WINDOW >= 4) && uECC_SUPPORTS_384))
        #error "uECC_VERIFY_Q_WINDOW exceeds the PIC18 256-byte RAM bank limit; use 3 (or 4 for <= 256-bit curves)"
    #endif
#endif

#if !defined(_MSC_VER)
    #if (uECC_SAFEGCD == 2) && (uECC_WORD_SIZE >= 4) && (uECC_PLATFORM != uECC_arm_thumb) && \
        !uECC_X64_SAFEGCD62
        #warning "uECC_SAFEGCD=2 (14-bit limbs) is slower and uses more RAM than uECC_SAFEGCD=1 on 32/64-bit targets"
    #endif
    #if (uECC_SAFEGCD == 2) && uECC_X64_SAFEGCD62
        #warning "uECC_SAFEGCD=2 (14-bit limbs) is much slower than uECC_SAFEGCD=1 (62-bit asm) on x86-64"
    #endif
    #if (uECC_SAFEGCD == 1) && \
        (uECC_IS_ARM_THUMB || (uECC_PLATFORM == uECC_msp430) || (uECC_PLATFORM == uECC_pic24))
        #warning "uECC_SAFEGCD=1 (30-bit limbs) is larger and slower than uECC_SAFEGCD=2 (or 0) on this target"
    #endif
    #if (uECC_SAFEGCD == 2) && !uECC_CONSTANT_TIME && !uECC_SAFEGCD_VT && !uECC_ONLY_CURVE25519 && \
        ((uECC_IS_ARM_THUMB && !uECC_USE_EMBEDDED_INV_OPT) || \
         (uECC_PLATFORM == uECC_msp430) || (uECC_PLATFORM == uECC_pic18))
        #warning "uECC_SAFEGCD=2 is larger and slower than uECC_SAFEGCD=0 on this target when uECC_CONSTANT_TIME=0"
    #endif
    #if uECC_USE_P256_MONT && !uECC_ASM_MMOD && !uECC_USE_MCU_WEIER_FUSED && \
        ((uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_msp430) || \
         (uECC_PLATFORM == uECC_pic18))
        #warning "uECC_P256_MONTGOMERY=1 without assembly fast reduction (uECC_ASM_MMOD=0) is much larger and slower on this target; use uECC_ASM_MMOD=1 (default at optimization level >= 2)"
    #endif
    #if uECC_USE_P256_MONT && !uECC_ASM_MMOD && (uECC_PLATFORM == uECC_pic24)
        #warning "uECC_P256_MONTGOMERY=1 without assembly fast reduction (uECC_ASM_MMOD=0) is larger, uses more RAM, and is slower; use uECC_ASM_MMOD=1 (default at optimization level >= 2)"
    #endif
    #if uECC_ONLY_SECP256R1 && !uECC_SUPPORTS_CURVE25519 && !uECC_ENABLE_VLI_API && \
        !uECC_USE_UNIFIED_MONT && !uECC_P256_MONTGOMERY && (uECC_OPTIMIZATION_LEVEL >= 1) && \
        ((uECC_IS_ARM32_OR_THUMB2 && uECC_ASM_MMOD && uECC_ASM_MULT_UNROLL && uECC_ARM_P256_FUSED) || \
         ((uECC_PLATFORM == uECC_dspic33a) && uECC_ASM_MMOD))
        #warning "uECC_P256_MONTGOMERY=0 is larger and slower than uECC_P256_MONTGOMERY=1 for secp256r1 on this target"
    #endif
    #if uECC_ONLY_SECP256R1 && !uECC_SUPPORTS_CURVE25519 && !uECC_ENABLE_VLI_API && \
        !uECC_USE_UNIFIED_MONT && !uECC_P256_MONTGOMERY && (uECC_OPTIMIZATION_LEVEL >= 1) && uECC_X64_ASM
        #warning "uECC_P256_MONTGOMERY=0 uses more RAM and is much slower than uECC_P256_MONTGOMERY=1 for secp256r1 on x86-64"
    #endif
    #if uECC_ONLY_SECP256R1 && !uECC_SUPPORTS_CURVE25519 && !uECC_ENABLE_VLI_API && \
        !uECC_X64_ASM && (uECC_PLATFORM == uECC_x86_64) && (uECC_WORD_SIZE == 8) && \
        uECC_HAVE_GNU_ASM && (uECC_OPTIMIZATION_LEVEL >= 1)
        #warning "uECC_X64_ASM=0 uses more RAM and is much slower than uECC_X64_ASM=1 for secp256r1 on x86-64"
    #endif
    #if uECC_ONLY_SECP256R1 && !uECC_SUPPORTS_CURVE25519 && !uECC_ENABLE_VLI_API && \
        !uECC_ARM64_ASM && (uECC_PLATFORM == uECC_arm64) && (uECC_WORD_SIZE == 8) && \
        uECC_HAVE_GNU_ASM && (uECC_OPTIMIZATION_LEVEL >= 1)
        #warning "uECC_ARM64_ASM=0 is larger and much slower than uECC_ARM64_ASM=1 for secp256r1 on ARM64"
    #endif
    #if (uECC_SAFEGCD == 1) && uECC_NEED_MODINV && !uECC_ARM64_SAFEGCD62 && \
        (uECC_PLATFORM == uECC_arm64) && (uECC_WORD_SIZE == 8) && uECC_HAVE_GNU_ASM && \
        SUPPORTS_INT128 && (uECC_OPTIMIZATION_LEVEL >= 1)
        #warning "uECC_ARM64_SAFEGCD62=0 is larger and slower than uECC_ARM64_SAFEGCD62=1 on ARM64"
    #endif
    #if uECC_IS_ARM32_OR_THUMB2 && uECC_ARM_USE_UMAAL && uECC_ASM_MULT_UNROLL && \
        uECC_SQUARE_FUNC && uECC_ONLY_SECP160R1 && !uECC_SUPPORTS_CURVE25519
        #warning "uECC_SQUARE_FUNC=1 adds code with no speedup on ARM UMAAL for secp160r1"
    #endif
    #if uECC_ONLY_CURVE25519 && !uECC_ENABLE_VLI_API && uECC_IS_ARM32_OR_THUMB2 && \
        uECC_X25519_ASM_FE && uECC_ASM_MULT_UNROLL && !uECC_X25519_FUSED_MUL
        #warning "uECC_X25519_FUSED_MUL=0 is larger, uses equal or more RAM, and is slower than uECC_X25519_FUSED_MUL=1 for standalone Curve25519 on ARM/Thumb-2"
    #endif
    #if uECC_ONLY_X25519 && !uECC_ENABLE_VLI_API && (uECC_PLATFORM == uECC_pic18) && \
        (uECC_OPTIMIZATION_LEVEL >= 1) && !uECC_X25519_ASM_FE
        #warning "uECC_X25519_ASM_FE=0 is larger, uses more RAM, and is slower than uECC_X25519_ASM_FE=1 on PIC18"
    #endif
    #if uECC_SUPPORTS_ed25519 && !uECC_X25519_X64_ASM && (uECC_PLATFORM == uECC_x86_64) && \
        (uECC_WORD_SIZE == 8) && uECC_HAVE_GNU_ASM && (uECC_OPTIMIZATION_LEVEL >= 1)
        #warning "uECC_X25519_X64_ASM=0 is larger, uses more RAM, and is slower than uECC_X25519_X64_ASM=1 for Ed25519 on x86-64"
    #endif
    #if uECC_SUPPORTS_CURVE25519 && uECC_X25519_COMB && !uECC_MCU_X25519_COMB_ASM && \
        (uECC_OPTIMIZATION_LEVEL >= 1) && \
        ((uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18) || \
         (uECC_PLATFORM == uECC_dspic33a) || (uECC_PLATFORM == uECC_msp430) || \
         (uECC_PLATFORM == uECC_mips))
        #warning "uECC_MCU_X25519_COMB_ASM=0 is larger and slower than uECC_MCU_X25519_COMB_ASM=1 on this target"
    #endif
    #if !uECC_MCU_SAFEGCD_ASM && uECC_NEED_MODINV && (uECC_OPTIMIZATION_LEVEL >= 1) && \
        (((uECC_PLATFORM == uECC_pic24) && (uECC_SAFEGCD == 2)) || \
         ((uECC_PLATFORM == uECC_dspic33a) && (uECC_SAFEGCD == 1)))
        #warning "uECC_MCU_SAFEGCD_ASM=0 is larger and slower than uECC_MCU_SAFEGCD_ASM=1 on this target"
    #endif
    #if uECC_MULTI_CURVE && uECC_FIXED_BASE_COMB && !uECC_COMPACT_TABLES && (uECC_OPTIMIZATION_LEVEL >= 1) && (uECC_WORD_SIZE < 8)
        #warning "uECC_COMPACT_TABLES=0 is larger and uses equal or more RAM with no speedup on multi-curve builds"
    #endif
    #if uECC_SUPPORTS_ed25519 && !uECC_SC25519_FOLD && (uECC_OPTIMIZATION_LEVEL >= 1) && \
        ((uECC_PLATFORM == uECC_x86_64) || (uECC_PLATFORM == uECC_arm64)) && (uECC_WORD_SIZE == 8)
        #warning "uECC_SC25519_FOLD=0 is larger and slower than uECC_SC25519_FOLD=1 for Ed25519 on 64-bit targets"
    #endif
    #if uECC_SUPPORTS_CURVE25519 && uECC_X25519_COMB && !uECC_C25519_COMB_ODD && !uECC_DESKTOP_TABLES && \
        (uECC_PLATFORM == uECC_x86_64) && (uECC_WORD_SIZE == 8) && (uECC_OPTIMIZATION_LEVEL >= 1)
        #warning "uECC_C25519_COMB_ODD=0 is larger and slower than uECC_C25519_COMB_ODD=1 on x86-64"
    #endif
    #if uECC_NEED_BUILTIN_SHA512 && !uECC_EMBEDDED_SHA_ASM && uECC_IS_ARM32_OR_THUMB2 && \
        uECC_HAVE_GNU_ASM && (uECC_OPTIMIZATION_LEVEL >= 1) && !uECC_USE_ARM_NEON && \
        ((uECC_SHA_COMPACT == 0) || (uECC_SHA_COMPACT == 3))
        #warning "uECC_EMBEDDED_SHA_ASM=0 is larger, uses more RAM, and is slower than uECC_EMBEDDED_SHA_ASM=1 for SHA-512 on ARM32/Thumb-2"
    #endif
    #if uECC_NEED_BUILTIN_SHA
        #if ((uECC_SHA_COMPACT == 0) || (uECC_SHA_COMPACT == 3)) && \
            ((uECC_PLATFORM == uECC_avr) || \
             ((uECC_PLATFORM == uECC_pic18) && \
              (!uECC_NEED_BUILTIN_SHA512 || (uECC_EMBEDDED_SHA_ASM && (uECC_OPTIMIZATION_LEVEL >= 1)))))
            #warning "uECC_SHA_COMPACT=0/3 is larger and equal or slower than uECC_SHA_COMPACT=1 on this target"
        #endif
        #if (uECC_SHA_COMPACT == 1) && (uECC_WORD_SIZE >= 4)
            #warning "uECC_SHA_COMPACT=1 is larger and slower than uECC_SHA_COMPACT=3/0 on 32/64-bit targets"
        #endif
        #if (uECC_SHA_COMPACT == 2) && \
            ((uECC_WORD_SIZE == 8) || \
             ((uECC_WORD_SIZE == 4) && (!uECC_NEED_BUILTIN_SHA512 || (uECC_PLATFORM != uECC_dspic33a))))
            #warning "uECC_SHA_COMPACT=2 is larger and slower than uECC_SHA_COMPACT=3/0 on this target"
        #endif
    #endif
    #if uECC_NEED_BUILTIN_SHA512
        #if (uECC_SHA_COMPACT == 2) && ((uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18))
            #warning "uECC_SHA_COMPACT=2 is larger and equal or slower than uECC_SHA_COMPACT=1 on 8-bit AVR/PIC18"
        #endif
        #if (uECC_SHA_COMPACT == 1) && (uECC_WORD_SIZE == 2)
            #warning "uECC_SHA_COMPACT=1 (8-bit) is larger and slower than uECC_SHA_COMPACT=2 (16-bit) on 16-bit targets"
        #endif
        #if (uECC_SHA_COMPACT == 3) && (uECC_WORD_SIZE == 8) && \
            !((uECC_PLATFORM == uECC_x86_64) && uECC_HAVE_GNU_ASM && (uECC_OPTIMIZATION_LEVEL >= 1))
            #warning "uECC_SHA_COMPACT=3 (32-bit) is larger and slower than uECC_SHA_COMPACT=0 (native 64-bit) on 64-bit targets"
        #endif
        #if (uECC_SHA_COMPACT == 3) && (uECC_PLATFORM == uECC_msp430) && !uECC_SUPPORTS_SHA256 && !uECC_CONSTANT_TIME
            #warning "uECC_SHA_COMPACT=3 is larger and slower than uECC_SHA_COMPACT=2 for SHA-512 on MSP430"
        #endif
    #endif
    #if uECC_SUPPORTS_ed25519 && uECC_ED25519_NEED_B_ODD && \
        (uECC_ED25519_VERIFY_WB == 2) && (uECC_ED25519_VERIFY_WA >= 3) && \
        ((uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18) || \
         (uECC_PLATFORM == uECC_dspic33a) || (uECC_PLATFORM == uECC_mips) || \
         (uECC_PLATFORM == uECC_x86_64))
        #warning "uECC_ED25519_VERIFY_WB=2 with uECC_ED25519_VERIFY_WA>=3 is larger, uses more RAM, and is slower than uECC_ED25519_VERIFY_WB=4 with uECC_ED25519_VERIFY_WA=2 on this target"
    #endif
#endif

#if uECC_FIXED_BASE_COMB || uECC_USE_SECP256K1_GLV || uECC_USE_SECP256K1_GLV_ECDH || uECC_USE_MONT || uECC_SUPPORTS_BRAINPOOL || uECC_MODN_MULT_TABLE || (uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3)) || (uECC_SUPPORTS_CURVE25519 && uECC_X25519_COMB) || uECC_SUPPORTS_ed25519 || uECC_SUPPORTS_SHA256 || uECC_SUPPORTS_SHA512 || uECC_POINT_VM
    #if (uECC_PLATFORM == uECC_avr)
        #include <avr/pgmspace.h>
        #define uECC_COMB_PROGMEM PROGMEM
        #define uECC_COMB_READ_BYTE(p) pgm_read_byte(p)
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
        #ifndef uECC_COMB_PROGMEM
            #define uECC_COMB_PROGMEM
        #endif
        #define uECC_COMB_READ_BYTE(p) (*(p))
        #define uECC_COMB_READ_WORD(p) (*(p))
    #endif
#endif

#if (uECC_WORD_SIZE == 1)
    #if uECC_SUPPORTS_384
        #define uECC_REQUIRED_MAX_WORDS 48
    #elif uECC_SUPPORTS_256
        #define uECC_REQUIRED_MAX_WORDS 32
    #elif uECC_SUPPORTS_224
        #define uECC_REQUIRED_MAX_WORDS 28
    #elif uECC_SUPPORTS_192
        #define uECC_REQUIRED_MAX_WORDS 24
    #else
        #define uECC_REQUIRED_MAX_WORDS 21 /* Due to the size of curve->n. */
    #endif
#elif (uECC_WORD_SIZE == 2)
    #if uECC_SUPPORTS_384
        #define uECC_REQUIRED_MAX_WORDS 24
    #elif uECC_SUPPORTS_256
        #define uECC_REQUIRED_MAX_WORDS 16
    #elif uECC_SUPPORTS_224
        #define uECC_REQUIRED_MAX_WORDS 14
    #else
        #define uECC_REQUIRED_MAX_WORDS 12 /* Due to the size of curve->n. */
    #endif
#elif (uECC_WORD_SIZE == 4)
    #if uECC_SUPPORTS_384
        #define uECC_REQUIRED_MAX_WORDS 12
    #elif uECC_SUPPORTS_256
        #define uECC_REQUIRED_MAX_WORDS 8
    #elif uECC_SUPPORTS_224
        #define uECC_REQUIRED_MAX_WORDS 7
    #else
        #define uECC_REQUIRED_MAX_WORDS 6 /* Due to the size of curve->n. */
    #endif
#elif (uECC_WORD_SIZE == 8)
    #if uECC_SUPPORTS_384
        #define uECC_REQUIRED_MAX_WORDS 6
    #elif uECC_SUPPORTS_256 || uECC_SUPPORTS_224
        #define uECC_REQUIRED_MAX_WORDS 4
    #else
        #define uECC_REQUIRED_MAX_WORDS 3
    #endif
#endif /* uECC_WORD_SIZE */
#ifndef uECC_MAX_WORDS
    #define uECC_MAX_WORDS uECC_REQUIRED_MAX_WORDS
#elif (uECC_MAX_WORDS < uECC_REQUIRED_MAX_WORDS)
    #error "uECC_MAX_WORDS is too small for the enabled curves"
#endif /* uECC_MAX_WORDS */

/* True on 64-bit targets when uECC_COMPACT_TABLES=1 and at least one odd-32-bit curve
   (secp160r1 = 5x32 B or secp224r1 = 7x32 B) is enabled, enabling 32-bit packed ROM tables. */
#define uECC_PACK32_64 \
    (uECC_COMPACT_TABLES && (uECC_WORD_SIZE == 8) && \
     (uECC_SUPPORTS_secp160r1 || uECC_SUPPORTS_secp224r1))
