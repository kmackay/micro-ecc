/* Copyright 2015, Kenneth MacKay. Licensed under the BSD 2-clause license. */

#ifndef _UECC_TYPES_H_
#define _UECC_TYPES_H_

#ifndef uECC_PLATFORM
    #if defined(__AVR__) && __AVR__
        #define uECC_PLATFORM uECC_avr
    #elif defined(__thumb2__) || defined(_M_ARMT) /* I think MSVC only supports Thumb-2 targets */
        #define uECC_PLATFORM uECC_arm_thumb2
    #elif defined(__thumb__)
        #define uECC_PLATFORM uECC_arm_thumb
    #elif defined(__arm__) || defined(_M_ARM)
        #define uECC_PLATFORM uECC_arm
    #elif defined(__MSP430__) /* classic MSP430 and MSP430X (small and large models) */
        #define uECC_PLATFORM uECC_msp430
    #elif defined(__XC8) && defined(_PIC18) /* PIC18 with Microchip XC8 */
        #define uECC_PLATFORM uECC_pic18
    #elif defined(__XC16__) && !defined(__dsPIC33A__) /* 16-bit PICs (PIC24, dsPIC30, dsPIC33) with
                                                         XC16 or XC-DSC (dsPIC33A is a 32-bit core) */
        #define uECC_PLATFORM uECC_pic24
    #elif defined(__XC16__) && defined(__dsPIC33A__) /* dsPIC33A (32-bit DSC core) with XC-DSC */
        #define uECC_PLATFORM uECC_dspic33a
    #elif defined(__mips__) && !defined(__mips64) && !defined(__mips16) && \
        defined(__mips_isa_rev) && (__mips_isa_rev >= 1) && (__mips_isa_rev < 6)
        /* 32-bit MIPS with HI/LO and MADDU/MUL (MIPS32r1-r5, e.g. PIC32MX/MZ/MK/MM), not MIPS16;
           older MIPS I-IV and MIPS32r6 (__mips_isa_rev >= 6) use the generic C code */
        #define uECC_PLATFORM uECC_mips
    #elif defined(__aarch64__)
        #define uECC_PLATFORM uECC_arm64
    #elif defined(__i386__) || defined(_M_IX86) || defined(_X86_) || defined(__I86__)
        #define uECC_PLATFORM uECC_x86
    #elif defined(__amd64__) || defined(_M_X64)
        #define uECC_PLATFORM uECC_x86_64
    #elif defined(__riscv) && (__riscv_xlen == 64) /* 64-bit RISC-V (RV64IM asm when __riscv_mul) */
        #define uECC_PLATFORM uECC_riscv64
    #elif defined(__riscv) && (__riscv_xlen == 32) /* 32-bit RISC-V (RV32IM asm when __riscv_mul && !__riscv_32e) */
        #define uECC_PLATFORM uECC_riscv32
    #else
        #define uECC_PLATFORM uECC_arch_other
    #endif
#endif

#if (uECC_PLATFORM < uECC_arch_other) || (uECC_PLATFORM > uECC_riscv64)
    #error "Unsupported value for uECC_PLATFORM"
#endif

#ifndef uECC_ARM_USE_UMAAL
    #if (uECC_PLATFORM == uECC_arm) && defined(__ARM_ARCH) && (__ARM_ARCH >= 6)
        #define uECC_ARM_USE_UMAAL 1
    #elif (uECC_PLATFORM == uECC_arm_thumb2) && defined(__ARM_ARCH) && (__ARM_ARCH >= 6) && \
        (!defined(__ARM_ARCH_7M__) || !__ARM_ARCH_7M__) && \
        (!defined(__ARM_ARCH_PROFILE) || (__ARM_ARCH_PROFILE != 'M') || defined(__ARM_FEATURE_DSP))
        /* On M-profile cores, UMAAL is part of the DSP extension (Cortex-M4/M7, and Cortex-M33/M55
           with DSP; not Cortex-M3 or Cortex-M33 without DSP). */
        #define uECC_ARM_USE_UMAAL 1
    #else
        #define uECC_ARM_USE_UMAAL 0
    #endif
#endif

#ifndef uECC_WORD_SIZE
    #if uECC_PLATFORM == uECC_avr || uECC_PLATFORM == uECC_pic18
        #define uECC_WORD_SIZE 1
    #elif (uECC_PLATFORM == uECC_msp430) || defined(__MSP430__) || (uECC_PLATFORM == uECC_pic24)
        #define uECC_WORD_SIZE 2
    #elif (uECC_PLATFORM == uECC_x86_64 || uECC_PLATFORM == uECC_arm64 || \
           uECC_PLATFORM == uECC_riscv64)
        #define uECC_WORD_SIZE 8
    #else
        #define uECC_WORD_SIZE 4
    #endif
#endif

#if (uECC_WORD_SIZE != 1) && (uECC_WORD_SIZE != 2) && (uECC_WORD_SIZE != 4) && \
    (uECC_WORD_SIZE != 8)
    #error "Unsupported value for uECC_WORD_SIZE"
#endif

#if ((uECC_PLATFORM == uECC_avr) && (uECC_WORD_SIZE != 1))
    #pragma message ("uECC_WORD_SIZE must be 1 for AVR")
    #undef uECC_WORD_SIZE
    #define uECC_WORD_SIZE 1
#endif

#if ((uECC_PLATFORM == uECC_msp430) && (uECC_WORD_SIZE != 2))
    #pragma message ("uECC_WORD_SIZE must be 2 for MSP430")
    #undef uECC_WORD_SIZE
    #define uECC_WORD_SIZE 2
#endif

#if ((uECC_PLATFORM == uECC_pic18) && (uECC_WORD_SIZE != 1))
    #pragma message ("uECC_WORD_SIZE must be 1 for PIC18")
    #undef uECC_WORD_SIZE
    #define uECC_WORD_SIZE 1
#endif

#if ((uECC_PLATFORM == uECC_pic24) && (uECC_WORD_SIZE != 2))
    #pragma message ("uECC_WORD_SIZE must be 2 for PIC24 and dsPIC")
    #undef uECC_WORD_SIZE
    #define uECC_WORD_SIZE 2
#endif

#if ((uECC_PLATFORM == uECC_dspic33a) && (uECC_WORD_SIZE != 4))
    #pragma message ("uECC_WORD_SIZE must be 4 for dsPIC33A")
    #undef uECC_WORD_SIZE
    #define uECC_WORD_SIZE 4
#endif

#if ((uECC_PLATFORM == uECC_mips) && (uECC_WORD_SIZE != 4))
    #pragma message ("uECC_WORD_SIZE must be 4 for MIPS")
    #undef uECC_WORD_SIZE
    #define uECC_WORD_SIZE 4
#endif

#if ((uECC_PLATFORM == uECC_arm || uECC_PLATFORM == uECC_arm_thumb || \
        uECC_PLATFORM ==  uECC_arm_thumb2) && \
     (uECC_WORD_SIZE != 4))
    #pragma message ("uECC_WORD_SIZE must be 4 for ARM")
    #undef uECC_WORD_SIZE
    #define uECC_WORD_SIZE 4
#endif

#ifndef SUPPORTS_INT128
    #if defined(__SIZEOF_INT128__) || \
        (defined(__clang__) && ((__clang_major__ * 100 + __clang_minor__) >= 302))
        #define SUPPORTS_INT128 1
    #else
        #define SUPPORTS_INT128 0
    #endif
#endif

typedef int8_t wordcount_t;
typedef int16_t bitcount_t;
typedef int8_t cmpresult_t;

#if (uECC_WORD_SIZE == 1)

typedef uint8_t uECC_word_t;
typedef uint16_t uECC_dword_t;

#define HIGH_BIT_SET 0x80
#define uECC_WORD_BITS 8
#define uECC_WORD_BITS_SHIFT 3
#define uECC_WORD_BITS_MASK 0x07

#elif (uECC_WORD_SIZE == 2)

typedef uint16_t uECC_word_t;
typedef uint32_t uECC_dword_t;

#define HIGH_BIT_SET 0x8000
#define uECC_WORD_BITS 16
#define uECC_WORD_BITS_SHIFT 4
#define uECC_WORD_BITS_MASK 0x0F

#elif (uECC_WORD_SIZE == 4)

typedef uint32_t uECC_word_t;
typedef uint64_t uECC_dword_t;

#define HIGH_BIT_SET 0x80000000
#define uECC_WORD_BITS 32
#define uECC_WORD_BITS_SHIFT 5
#define uECC_WORD_BITS_MASK 0x01F

#elif (uECC_WORD_SIZE == 8)

typedef uint64_t uECC_word_t;
#if SUPPORTS_INT128
#if defined(__GNUC__) || defined(__clang__)
__extension__ typedef unsigned __int128 uECC_dword_t;
__extension__ typedef __int128 uECC_sdword_t;
#else
typedef unsigned __int128 uECC_dword_t;
typedef __int128 uECC_sdword_t;
#endif
#endif

#define HIGH_BIT_SET 0x8000000000000000ull
#define uECC_WORD_BITS 64
#define uECC_WORD_BITS_SHIFT 6
#define uECC_WORD_BITS_MASK 0x03F

#endif /* uECC_WORD_SIZE */

#endif /* _UECC_TYPES_H_ */
