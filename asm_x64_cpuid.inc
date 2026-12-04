/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

/* Runtime CPUID + XGETBV feature detection for x86-64 (GCC/Clang).
   Populated once via __attribute__((constructor)) before main() so there is zero
   first-call timing jitter under constant-time verification and zero synchronization
   overhead during cryptographic operations. Static compile-time ISA flags
   (-mbmi2 -madx, -mavx2, -mavx512ifma -mavx512vl, -msha, -march=native) fold
   dispatch checks to compile-time constants. */

#ifndef _UECC_ASM_X64_CPUID_H_
#define _UECC_ASM_X64_CPUID_H_

#define UECC_X64_FEAT_ADX   (1u << 0) /* BMI2 + ADX */
#define UECC_X64_FEAT_AVX2  (1u << 1) /* AVX2 + OS YMM state */
#define UECC_X64_FEAT_IFMA  (1u << 2) /* AVX2 + AVX512F + AVX512VL + AVX512IFMA + OS ZMM state */
#define UECC_X64_FEAT_SHA   (1u << 3) /* SHA-NI + SSSE3 + SSE4.1 */
#define UECC_X64_FEAT_INIT  (1u << 7)

#if uECC_X64_RUNTIME_DISPATCH

static uint32_t uECC_x64_features_ = 0u;

static void uECC_x64_cpuid(uint32_t leaf,
                           uint32_t subleaf,
                           uint32_t *eax,
                           uint32_t *ebx,
                           uint32_t *ecx,
                           uint32_t *edx) {
    uint32_t a, b, c, d;
    __asm__ volatile (
        "cpuid"
        : "=a"(a), "=b"(b), "=c"(c), "=d"(d)
        : "a"(leaf), "c"(subleaf)
    );
    *eax = a;
    *ebx = b;
    *ecx = c;
    *edx = d;
}

static uint64_t uECC_x64_xgetbv0(void) {
    uint32_t eax, edx;
    __asm__ volatile (
        "xgetbv"
        : "=a"(eax), "=d"(edx)
        : "c"(0u)
    );
    return ((uint64_t)edx << 32) | (uint64_t)eax;
}

static uint32_t uECC_x64_detect_features(void) {
    uint32_t a = 0, b = 0, c = 0, d = 0;
    uint32_t max_leaf;
    uint32_t feats = UECC_X64_FEAT_INIT;
    int has_ssse3_sse41 = 0;
    int os_avx = 0;
    int os_avx512 = 0;

    uECC_x64_cpuid(0u, 0u, &a, &b, &c, &d);
    max_leaf = a;
    if (max_leaf >= 1u) {
        uECC_x64_cpuid(1u, 0u, &a, &b, &c, &d);
        /* SSSE3 (bit 9) and SSE4.1 (bit 19) */
        has_ssse3_sse41 = ((c & ((1u << 9) | (1u << 19))) == ((1u << 9) | (1u << 19)));
        /* OSXSAVE (bit 27) + AVX (bit 28) */
        if ((c & ((1u << 27) | (1u << 28))) == ((1u << 27) | (1u << 28))) {
            uint64_t xcr0 = uECC_x64_xgetbv0();
            os_avx = ((xcr0 & 0x06ull) == 0x06ull);
            os_avx512 = ((xcr0 & 0xE6ull) == 0xE6ull);
        }
    }
    if (max_leaf >= 7u) {
        uECC_x64_cpuid(7u, 0u, &a, &b, &c, &d);
        /* BMI2 (bit 8) + ADX (bit 19) */
        if ((b & ((1u << 8) | (1u << 19))) == ((1u << 8) | (1u << 19))) {
            feats |= UECC_X64_FEAT_ADX;
        }
        /* AVX2 (bit 5) */
        if (os_avx && (b & (1u << 5))) {
            feats |= UECC_X64_FEAT_AVX2;
        }
        /* AVX2 (bit 5) + AVX512F (bit 16) + AVX512IFMA (bit 21) + AVX512VL (bit 31) */
        if (os_avx && os_avx512 &&
            ((b & ((1u << 5) | (1u << 16) | (1u << 21) | (1u << 31))) ==
             ((1u << 5) | (1u << 16) | (1u << 21) | (1u << 31)))) {
            feats |= UECC_X64_FEAT_IFMA;
        }
        /* SHA-NI (bit 29) + SSSE3 + SSE4.1 */
        if (has_ssse3_sse41 && (b & (1u << 29))) {
            feats |= UECC_X64_FEAT_SHA;
        }
    }
    __atomic_store_n(&uECC_x64_features_, feats, __ATOMIC_RELAXED);
    return feats;
}

__attribute__((constructor))
static void uECC_x64_init_features(void) {
    (void)uECC_x64_detect_features();
}

uECC_MAYBE_UNUSED static uint32_t uECC_x64_get_features(void) {
    uint32_t f = __atomic_load_n(&uECC_x64_features_, __ATOMIC_RELAXED);
    if (__builtin_expect(!(f & UECC_X64_FEAT_INIT), 0)) {
        f = uECC_x64_detect_features();
    }
    return f;
}

#endif /* uECC_X64_RUNTIME_DISPATCH */

/* Compile-time / runtime capability predicates */
#if defined(__BMI2__) && defined(__ADX__)
    #define uECC_X64_STATIC_ADX 1
    #define uECC_X64_CAN_ADX    1
    #define uECC_X64_HAS_ADX()  1
    #define uECC_X64_TARGET_ADX
#elif uECC_X64_RUNTIME_DISPATCH
    #define uECC_X64_STATIC_ADX 0
    #define uECC_X64_CAN_ADX    1
    #define uECC_X64_HAS_ADX()  ((uECC_x64_get_features() & UECC_X64_FEAT_ADX) != 0u)
    #define uECC_X64_TARGET_ADX __attribute__((target("bmi2,adx")))
#else
    #define uECC_X64_STATIC_ADX 0
    #define uECC_X64_CAN_ADX    0
    #define uECC_X64_HAS_ADX()  0
    #define uECC_X64_TARGET_ADX
#endif

#if defined(__AVX2__)
    #define uECC_X64_STATIC_AVX2 1
    #define uECC_X64_CAN_AVX2    1
    #define uECC_X64_HAS_AVX2()  1
    #define uECC_X64_TARGET_AVX2
#elif uECC_X64_RUNTIME_DISPATCH
    #define uECC_X64_STATIC_AVX2 0
    #define uECC_X64_CAN_AVX2    1
    #define uECC_X64_HAS_AVX2()  ((uECC_x64_get_features() & UECC_X64_FEAT_AVX2) != 0u)
    #define uECC_X64_TARGET_AVX2 __attribute__((target("avx2")))
#else
    #define uECC_X64_STATIC_AVX2 0
    #define uECC_X64_CAN_AVX2    0
    #define uECC_X64_HAS_AVX2()  0
    #define uECC_X64_TARGET_AVX2
#endif

#if defined(__AVX2__) && defined(__AVX512F__) && defined(__AVX512VL__) && defined(__AVX512IFMA__)
    #define uECC_X64_STATIC_IFMA 1
    #define uECC_X64_CAN_IFMA    1
    #define uECC_X64_HAS_IFMA()  1
    #define uECC_X64_TARGET_IFMA
#elif uECC_X64_RUNTIME_DISPATCH
    #define uECC_X64_STATIC_IFMA 0
    #define uECC_X64_CAN_IFMA    1
    #define uECC_X64_HAS_IFMA()  ((uECC_x64_get_features() & UECC_X64_FEAT_IFMA) != 0u)
    #define uECC_X64_TARGET_IFMA __attribute__((target("avx2,avx512f,avx512vl,avx512ifma")))
#else
    #define uECC_X64_STATIC_IFMA 0
    #define uECC_X64_CAN_IFMA    0
    #define uECC_X64_HAS_IFMA()  0
    #define uECC_X64_TARGET_IFMA
#endif

#if defined(__SHA__) && defined(__SSE4_1__) && defined(__SSSE3__)
    #define uECC_X64_STATIC_SHA 1
    #define uECC_X64_CAN_SHA    1
    #define uECC_X64_HAS_SHA()  1
    #define uECC_X64_TARGET_SHA
#elif uECC_X64_RUNTIME_DISPATCH
    #define uECC_X64_STATIC_SHA 0
    #define uECC_X64_CAN_SHA    1
    #define uECC_X64_HAS_SHA()  ((uECC_x64_get_features() & UECC_X64_FEAT_SHA) != 0u)
    #define uECC_X64_TARGET_SHA __attribute__((target("sha,sse4.1,ssse3")))
#else
    #define uECC_X64_STATIC_SHA 0
    #define uECC_X64_CAN_SHA    0
    #define uECC_X64_HAS_SHA()  0
    #define uECC_X64_TARGET_SHA
#endif

/* Constant-time, compiler-barrier stack buffer zeroization for x86-64 secret paths.
   Uses rep stosb (DF=0 guaranteed by SysV & Win64 ABIs) so no memset@PLT is emitted
   and arbitrary stack alignments are safe under UBSan. */
#if uECC_CONSTANT_TIME
uECC_MAYBE_UNUSED
static void x64_wipe_bytes(void *buf, size_t len) {
    void *p = buf;
    size_t n = len;
    __asm__ volatile (
        "rep stosb"
        : "+&D"(p), "+&c"(n)
        : "a"(0)
        : "memory"
    );
}
#define X64_WIPE(obj) x64_wipe_bytes(&(obj), sizeof(obj))
#else
#define X64_WIPE(obj) ((void)0)
#endif

#endif /* _UECC_ASM_X64_CPUID_H_ */
