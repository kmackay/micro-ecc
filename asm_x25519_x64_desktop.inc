/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

/* Desktop-tier x86-64 0-doubling w=6 fixed-base Ed25519 / X25519 scalar multiplication:
   - Uses 43-window signed radix-2^6 Niels table x64_ed25519_dtbl (127.5 KB, 64-byte aligned).
   - AVX-512 IFMA path (uECC_X64_HAS_IFMA()): 8-way 512-bit zmm dual-accumulator engine
     computing Acc_A (windows 0..20) and Acc_B (windows 21..41) simultaneously in 21 steps,
     plus window 42 and final merge (42 mul8 + 5 mul4 total, ZERO point doublings), with
     64-byte-aligned 512-bit zmm constant-time Niels scanning (3 loads per 2 entries).
   - Non-IFMA path (AVX2/SSE2 + ADX/base): identical w=6 recoding and constant-time linear
     Niels scan with 0 doublings.
   - 100% constant-time, cache-safe (unconditional linear loads, register-only blends),
     freestanding C99 & C++ clean (no <immintrin.h>). */

#ifndef _UECC_ASM_X25519_X64_DESKTOP_H_
#define _UECC_ASM_X25519_X64_DESKTOP_H_

#if uECC_X64_DESKTOP_TABLES && uECC_X25519_COMB && uECC_SUPPORTS_CURVE25519 && \
    (uECC_PLATFORM == uECC_x86_64) && (uECC_WORD_SIZE == 8) && uECC_HAVE_GNU_ASM

/* Branchless signed radix-2^6 recoding of arbitrary 256-bit scalar s[32] into 43 digits:
   d[0..41] in [-32, +31], d[42] in [0, 16], satisfying sum_{j=0}^{42} d[j] * 2^(6*j) == s. */
static void x64_ed25519_recode_w6(int8_t d[43], const uint8_t s[32]) {
    unsigned j;
    int carry = 0;
    for (j = 0u; j < 42u; ++j) {
        unsigned bit = j * 6u;
        unsigned byte = bit >> 3;
        unsigned sh = bit & 7u;
        unsigned v = (unsigned)s[byte] >> sh;
        int val;
        if (sh > 2u && (byte + 1u) < 32u) {
            v |= (unsigned)s[byte + 1u] << (8u - sh);
        }
        val = (int)(v & 63u) + carry;
        carry = (val + 32) >> 6;
        d[j] = (int8_t)(val - (carry << 6));
    }
    d[42] = (int8_t)((int)(s[31] >> 4) + carry);
}

/* Branchless magnitude & sign extraction from signed digit d in [-32, +31]:
   returns |d| in 0..32 and sets *neg_out = (d < 0 ? 1 : 0). */
uECC_INLINE uint32_t x64_ed25519_digit_abs(int8_t d, uint32_t *neg_out) {
    uint32_t du = (uint32_t)(int32_t)d;
    uint32_t sign = du >> 31;
    uint32_t smask;
    uECC_BARRIER_R(sign);
    smask = 0u - sign;
    *neg_out = sign;
    return (du ^ smask) - smask;
}

/* ============================================================================
   AVX-512 IFMA 8-way (512-bit zmm) dual-accumulator fixed-base engine
   ============================================================================ */

#if asm_x25519_x64_ifma

typedef uint64_t x64_u64x8 __attribute__((vector_size(64), aligned(64)));

#define X64_IFMA8_M51 0x0007FFFFFFFFFFFFull
#define X64_IFMA8_2P0 0x000FFFFFFFFFFFDAull /* 2^52 - 38 */
#define X64_IFMA8_2P1 0x000FFFFFFFFFFFFEull /* 2^52 - 2 */

/* 64-byte-aligned AVX-512 zmm CT scan of `count` (even: 32 or 16) 96-byte Niels entries.
   abs_d == 0 leaves identity (yp=1, ym=1, d2xy=0); abs_d in 1..count selects tbl[abs_d-1]. */
uECC_MAYBE_UNUSED uECC_X64_TARGET_IFMA
static void x64_ed25519_sel_niels_zmm(uint64_t out[12],
                                      const uint64_t *tbl,
                                      uint32_t count,
                                      uint32_t abs_d) {
    uint64_t buf[12] __attribute__((aligned(32)));
    uint64_t target = (uint64_t)abs_d;
    uint64_t one = 1ull;
    const uint64_t *p = tbl;
    uint32_t pairs = count >> 1;
    /* Pre-init identity (yp=1, ym=1, d2xy=0) without aggregate memset@PLT at -O0 */
    buf[0] = 1ull; buf[1] = 0ull; buf[2] = 0ull; buf[3] = 0ull;
    buf[4] = 1ull; buf[5] = 0ull; buf[6] = 0ull; buf[7] = 0ull;
    buf[8] = 0ull; buf[9] = 0ull; buf[10] = 0ull; buf[11] = 0ull;

    __asm__ volatile (
        "vmovdqa       0(%[buf]), %%ymm0\n\t"
        "vmovdqa       32(%[buf]), %%ymm1\n\t"
        "vmovdqa       64(%[buf]), %%ymm2\n\t"
        "vpbroadcastq  %[tgt], %%ymm3\n\t"
        "vpbroadcastq  %[one], %%ymm5\n\t"
        "vmovdqa       %%ymm5, %%ymm4\n\t"   /* cur = 1 */
        "1:\n\t"
        "vmovdqa64     0(%[p]), %%zmm6\n\t"
        "vmovdqa64     64(%[p]), %%zmm7\n\t"
        "vmovdqa64     128(%[p]), %%zmm8\n\t"
        /* Entry 0 (cur): ymm6, hi(zmm6), ymm7 */
        "vextracti64x4 $1, %%zmm6, %%ymm9\n\t"
        "vpcmpeqq      %%ymm3, %%ymm4, %%k1\n\t"
        "vpaddq        %%ymm5, %%ymm4, %%ymm4\n\t"
        "vmovdqa64     %%ymm6, %%ymm0%{%%k1%}\n\t"
        "vmovdqa64     %%ymm9, %%ymm1%{%%k1%}\n\t"
        "vmovdqa64     %%ymm7, %%ymm2%{%%k1%}\n\t"
        /* Entry 1 (cur+1): hi(zmm7), ymm8, hi(zmm8) */
        "vextracti64x4 $1, %%zmm7, %%ymm9\n\t"
        "vextracti64x4 $1, %%zmm8, %%ymm10\n\t"
        "vpcmpeqq      %%ymm3, %%ymm4, %%k1\n\t"
        "vpaddq        %%ymm5, %%ymm4, %%ymm4\n\t"
        "vmovdqa64     %%ymm9, %%ymm0%{%%k1%}\n\t"
        "vmovdqa64     %%ymm8, %%ymm1%{%%k1%}\n\t"
        "vmovdqa64     %%ymm10, %%ymm2%{%%k1%}\n\t"
        "addq          $192, %[p]\n\t"
        "decl          %[pairs]\n\t"
        "jnz           1b\n\t"
        "vmovdqa       %%ymm0, 0(%[buf])\n\t"
        "vmovdqa       %%ymm1, 32(%[buf])\n\t"
        "vmovdqa       %%ymm2, 64(%[buf])\n\t"
        : [p] "+&r"(p), [pairs] "+&r"(pairs)
        : [tgt] "r"(target), [one] "r"(one), [buf] "r"(buf)
        : "zmm0", "zmm1", "zmm2", "zmm3", "zmm4", "zmm5",
          "zmm6", "zmm7", "zmm8", "zmm9", "zmm10", "k1", "cc", "memory"
    );
    out[0] = buf[0]; out[1] = buf[1]; out[2] = buf[2]; out[3] = buf[3];
    out[4] = buf[4]; out[5] = buf[5]; out[6] = buf[6]; out[7] = buf[7];
    out[8] = buf[8]; out[9] = buf[9]; out[10] = buf[10]; out[11] = buf[11];
}

uECC_X64_TARGET_IFMA
uECC_INLINE x64_u64x8 x64_ifma8_madd52lo(x64_u64x8 acc, x64_u64x8 a, x64_u64x8 b) {
    __asm__ ("vpmadd52luq %[b], %[a], %[acc]"
             : [acc] "+v"(acc) : [a] "v"(a), [b] "v"(b));
    return acc;
}

uECC_X64_TARGET_IFMA
uECC_INLINE x64_u64x8 x64_ifma8_madd52hi(x64_u64x8 acc, x64_u64x8 a, x64_u64x8 b) {
    __asm__ ("vpmadd52huq %[b], %[a], %[acc]"
             : [acc] "+v"(acc) : [a] "v"(a), [b] "v"(b));
    return acc;
}

uECC_X64_TARGET_IFMA
uECC_INLINE x64_u64x8 x64_ifma8_mul19(x64_u64x8 x) {
    return (x << 4) + (x << 1) + x;
}

uECC_X64_TARGET_IFMA
uECC_INLINE x64_u64x8 x64_ifma8_blend(uint32_t kmask, x64_u64x8 a, x64_u64x8 b) {
    x64_u64x8 out;
    __asm__ ("kmovw %[m], %%k1\n\t"
             "vpblendmq %[vb], %[va], %[vo]%{%%k1%}"
             : [vo] "=v"(out) : [va] "v"(a), [vb] "v"(b), [m] "r"(kmask) : "k1");
    return out;
}

#define X64_IFMA8_PERM(imm_, src_, dst_) do { \
    x64_u64x8 _p8_in = (src_); \
    __asm__ ("vpermq $" #imm_ ", %[ps], %[pd]" : [pd] "=v"(dst_) : [ps] "v"(_p8_in)); \
} while (0)

#define X64_IFMA8_STEP5(FN) do { FN(0); FN(1); FN(2); FN(3); FN(4); } while (0)

uECC_X64_TARGET_IFMA
uECC_INLINE void x64_ifma8_carry_par(x64_u64x8 h[5]) {
    const x64_u64x8 m51 = {
        X64_IFMA8_M51, X64_IFMA8_M51, X64_IFMA8_M51, X64_IFMA8_M51,
        X64_IFMA8_M51, X64_IFMA8_M51, X64_IFMA8_M51, X64_IFMA8_M51
    };
    x64_u64x8 c0 = h[0] >> 51;
    x64_u64x8 c1 = h[1] >> 51;
    x64_u64x8 c2 = h[2] >> 51;
    x64_u64x8 c3 = h[3] >> 51;
    x64_u64x8 c4 = h[4] >> 51;
    h[0] = (h[0] & m51) + x64_ifma8_mul19(c4);
    h[1] = (h[1] & m51) + c0;
    h[2] = (h[2] & m51) + c1;
    h[3] = (h[3] & m51) + c2;
    h[4] = (h[4] & m51) + c3;
}

/* 8-way parallel F_{2^255-19} multiplication in 512-bit zmm (zero spills in 32 zmm regs). */
uECC_X64_TARGET_IFMA
uECC_INLINE void x64_ifma_mul8(x64_u64x8 out[5], const x64_u64x8 a[5], const x64_u64x8 b[5]) {
    const x64_u64x8 z = { 0, 0, 0, 0, 0, 0, 0, 0 };
    x64_u64x8 lo, hi, ulo, uhi, phi, puhi;

    lo  = x64_ifma8_madd52lo(z, a[0], b[0]); hi  = x64_ifma8_madd52hi(z, a[0], b[0]);
    ulo = x64_ifma8_madd52lo(z, a[1], b[4]); uhi = x64_ifma8_madd52hi(z, a[1], b[4]);
    ulo = x64_ifma8_madd52lo(ulo, a[2], b[3]); uhi = x64_ifma8_madd52hi(uhi, a[2], b[3]);
    ulo = x64_ifma8_madd52lo(ulo, a[3], b[2]); uhi = x64_ifma8_madd52hi(uhi, a[3], b[2]);
    ulo = x64_ifma8_madd52lo(ulo, a[4], b[1]); uhi = x64_ifma8_madd52hi(uhi, a[4], b[1]);
    out[0] = lo + x64_ifma8_mul19(ulo);
    phi = hi; puhi = uhi;

    lo  = x64_ifma8_madd52lo(z, a[0], b[1]); hi  = x64_ifma8_madd52hi(z, a[0], b[1]);
    lo  = x64_ifma8_madd52lo(lo, a[1], b[0]); hi = x64_ifma8_madd52hi(hi, a[1], b[0]);
    ulo = x64_ifma8_madd52lo(z, a[2], b[4]); uhi = x64_ifma8_madd52hi(z, a[2], b[4]);
    ulo = x64_ifma8_madd52lo(ulo, a[3], b[3]); uhi = x64_ifma8_madd52hi(uhi, a[3], b[3]);
    ulo = x64_ifma8_madd52lo(ulo, a[4], b[2]); uhi = x64_ifma8_madd52hi(uhi, a[4], b[2]);
    out[1] = lo + (phi << 1) + x64_ifma8_mul19(ulo + (puhi << 1));
    phi = hi; puhi = uhi;

    lo  = x64_ifma8_madd52lo(z, a[0], b[2]); hi  = x64_ifma8_madd52hi(z, a[0], b[2]);
    lo  = x64_ifma8_madd52lo(lo, a[1], b[1]); hi = x64_ifma8_madd52hi(hi, a[1], b[1]);
    lo  = x64_ifma8_madd52lo(lo, a[2], b[0]); hi = x64_ifma8_madd52hi(hi, a[2], b[0]);
    ulo = x64_ifma8_madd52lo(z, a[3], b[4]); uhi = x64_ifma8_madd52hi(z, a[3], b[4]);
    ulo = x64_ifma8_madd52lo(ulo, a[4], b[3]); uhi = x64_ifma8_madd52hi(uhi, a[4], b[3]);
    out[2] = lo + (phi << 1) + x64_ifma8_mul19(ulo + (puhi << 1));
    phi = hi; puhi = uhi;

    lo  = x64_ifma8_madd52lo(z, a[0], b[3]); hi  = x64_ifma8_madd52hi(z, a[0], b[3]);
    lo  = x64_ifma8_madd52lo(lo, a[1], b[2]); hi = x64_ifma8_madd52hi(hi, a[1], b[2]);
    lo  = x64_ifma8_madd52lo(lo, a[2], b[1]); hi = x64_ifma8_madd52hi(hi, a[2], b[1]);
    lo  = x64_ifma8_madd52lo(lo, a[3], b[0]); hi = x64_ifma8_madd52hi(hi, a[3], b[0]);
    ulo = x64_ifma8_madd52lo(z, a[4], b[4]); uhi = x64_ifma8_madd52hi(z, a[4], b[4]);
    out[3] = lo + (phi << 1) + x64_ifma8_mul19(ulo + (puhi << 1));
    phi = hi; puhi = uhi;

    lo  = x64_ifma8_madd52lo(z, a[0], b[4]); hi  = x64_ifma8_madd52hi(z, a[0], b[4]);
    lo  = x64_ifma8_madd52lo(lo, a[1], b[3]); hi = x64_ifma8_madd52hi(hi, a[1], b[3]);
    lo  = x64_ifma8_madd52lo(lo, a[2], b[2]); hi = x64_ifma8_madd52hi(hi, a[2], b[2]);
    lo  = x64_ifma8_madd52lo(lo, a[3], b[1]); hi = x64_ifma8_madd52hi(hi, a[3], b[1]);
    lo  = x64_ifma8_madd52lo(lo, a[4], b[0]); hi = x64_ifma8_madd52hi(hi, a[4], b[0]);
    out[4] = lo + (phi << 1) + x64_ifma8_mul19(puhi << 1);
    out[0] += x64_ifma8_mul19(hi << 1);

    x64_ifma8_carry_par(out);
    x64_ifma8_carry_par(out);
}

/* Simultaneous complete extended+Niels addition on TWO independent Ed25519 accumulators
   packed in 512-bit zmm (lanes 0..3 = P_A, lanes 4..7 = P_B): 2 mul8 total. */
uECC_X64_TARGET_IFMA
uECC_INLINE void x64_ifma_ed_add8(x64_u64x8 P[5], const x64_u64x8 C[5]) {
    const x64_u64x8 p2_0 = {
        X64_IFMA8_2P0, X64_IFMA8_2P0, X64_IFMA8_2P0, X64_IFMA8_2P0,
        X64_IFMA8_2P0, X64_IFMA8_2P0, X64_IFMA8_2P0, X64_IFMA8_2P0
    };
    const x64_u64x8 p2_1 = {
        X64_IFMA8_2P1, X64_IFMA8_2P1, X64_IFMA8_2P1, X64_IFMA8_2P1,
        X64_IFMA8_2P1, X64_IFMA8_2P1, X64_IFMA8_2P1, X64_IFMA8_2P1
    };
    x64_u64x8 u[5], m1[5], op1[5], op2[5];

#define _A8_U(k_) do { \
        x64_u64x8 p2 = ((k_) == 0) ? p2_0 : p2_1; \
        x64_u64x8 psw, pb0, df0, sm, df; \
        X64_IFMA8_PERM(0xB1, P[k_], psw); \
        sm = P[k_] + psw; \
        df = psw + p2 - P[k_]; \
        X64_IFMA8_PERM(0xB0, P[k_], pb0); \
        X64_IFMA8_PERM(0x00, df, df0); \
        u[k_] = x64_ifma8_blend(0x22u, x64_ifma8_blend(0x11u, pb0, sm), df0); \
    } while (0)
    X64_IFMA8_STEP5(_A8_U);
#undef _A8_U
    x64_ifma8_carry_par(u);
    x64_ifma_mul8(m1, u, C);

#define _A8_OP(k_) do { \
        x64_u64x8 p2 = ((k_) == 0) ? p2_0 : p2_1; \
        x64_u64x8 sw, sm, df, d30, saa, s20, dff; \
        X64_IFMA8_PERM(0xB1, m1[k_], sw); \
        sm = m1[k_] + sw; \
        df = m1[k_] + p2 - sw; \
        X64_IFMA8_PERM(0x30, df, d30); \
        X64_IFMA8_PERM(0xAA, sm, saa); \
        X64_IFMA8_PERM(0x20, sm, s20); \
        X64_IFMA8_PERM(0xFF, df, dff); \
        op1[k_] = x64_ifma8_blend(0x22u, d30, saa); \
        op2[k_] = x64_ifma8_blend(0x11u, s20, dff); \
    } while (0)
    X64_IFMA8_STEP5(_A8_OP);
#undef _A8_OP
    x64_ifma8_carry_par(op1);
    x64_ifma8_carry_par(op2);
    x64_ifma_mul8(P, op1, op2);
}

/* Pack two 96-byte Niels points into 8-way zmm (lanes 0..3 = na, lanes 4..7 = nb) and
   apply independent constant-time negations neg_a / neg_b in zmm registers. */
uECC_X64_TARGET_IFMA
uECC_INLINE void x64_ifma_load_niels8_cneg(x64_u64x8 C[5],
                                           const uint64_t na[12],
                                           uint32_t neg_a,
                                           const uint64_t nb[12],
                                           uint32_t neg_b) {
    const x64_u64x8 p2_0 = {
        X64_IFMA8_2P0, X64_IFMA8_2P0, X64_IFMA8_2P0, X64_IFMA8_2P0,
        X64_IFMA8_2P0, X64_IFMA8_2P0, X64_IFMA8_2P0, X64_IFMA8_2P0
    };
    const x64_u64x8 p2_1 = {
        X64_IFMA8_2P1, X64_IFMA8_2P1, X64_IFMA8_2P1, X64_IFMA8_2P1,
        X64_IFMA8_2P1, X64_IFMA8_2P1, X64_IFMA8_2P1, X64_IFMA8_2P1
    };
    uint64_t ypa[5], yma[5], d2a[5], ypb[5], ymb[5], d2b[5];
    uint32_t ba = neg_a, bb = neg_b, km;

    x64_ifma_fe_to_51(ypa, na);
    x64_ifma_fe_to_51(yma, na + 4);
    x64_ifma_fe_to_51(d2a, na + 8);
    x64_ifma_fe_to_51(ypb, nb);
    x64_ifma_fe_to_51(ymb, nb + 4);
    x64_ifma_fe_to_51(d2b, nb + 8);

    uECC_BARRIER_R(ba);
    uECC_BARRIER_R(bb);
    km = ((0u - ba) & 0x0Fu) | ((0u - bb) & 0xF0u);

#define _LN8(i_) do { \
        uint64_t two = ((i_) == 0) ? 2ull : 0ull; \
        x64_u64x8 v = { ypa[i_], yma[i_], d2a[i_], two, ypb[i_], ymb[i_], d2b[i_], two }; \
        x64_u64x8 sw, negv, cneg; \
        x64_u64x8 p2 = ((i_) == 0) ? p2_0 : p2_1; \
        X64_IFMA8_PERM(0xE1, v, sw); \
        negv = p2 - v; \
        cneg = x64_ifma8_blend(0x44u, sw, negv); \
        C[i_] = x64_ifma8_blend(km, v, cneg); \
    } while (0)
    X64_IFMA8_STEP5(_LN8);
#undef _LN8
}

uECC_MAYBE_UNUSED uECC_X64_TARGET_IFMA
static void x64_ed25519_scalarmult_base_desktop_ifma(uint64_t X_out[4],
                                                     uint64_t Y_out[4],
                                                     uint64_t Z_out[4],
                                                     const uint64_t Z_init[4],
                                                     const uint8_t scalar[32]) {
    static const uint64_t d2_51[5] = {
        0x00069B9426B2F159ull, 0x00035050762ADD7Aull, 0x0003CF44C0038052ull,
        0x0006738CC7407977ull, 0x0002406D9DC56DFFull
    };
    int8_t d[43];
    uint64_t z_51[5];
    uint64_t na[12], nb[12];
    x64_u64x8 P8[5], C8[5];
    x64_u64x4 PA[5], PB[5], C4[5], d2_v[5];
    unsigned k;
    int i;

    x64_ed25519_recode_w6(d, scalar);
    x64_ifma_fe_to_51(z_51, Z_init);

    /* Initialize both independent accumulators to Z-blinded identity (0 : z : z : 0). */
    for (i = 0; i < 5; ++i) {
        x64_u64x8 v = { 0ull, z_51[i], z_51[i], 0ull, 0ull, z_51[i], z_51[i], 0ull };
        P8[i] = v;
    }

    /* 21 dual-accumulator steps covering windows 0..20 (Acc_A) and 21..41 (Acc_B). */
    for (k = 0u; k < 21u; ++k) {
        uint32_t neg_a = 0u, neg_b = 0u;
        uint32_t abs_a = x64_ed25519_digit_abs(d[k], &neg_a);
        uint32_t abs_b = x64_ed25519_digit_abs(d[k + 21u], &neg_b);
        x64_ed25519_sel_niels_zmm(na, x64_ed25519_dtbl + (size_t)k * 32u * 12u, 32u, abs_a);
        x64_ed25519_sel_niels_zmm(nb, x64_ed25519_dtbl + (size_t)(k + 21u) * 32u * 12u, 32u, abs_b);
        x64_ifma_load_niels8_cneg(C8, na, neg_a, nb, neg_b);
        x64_ifma_ed_add8(P8, C8);
    }

    /* Split 512-bit P8 into two 256-bit extended points PA and PB. */
    for (i = 0; i < 5; ++i) {
        x64_u64x4 lo, hi;
        __asm__ ("vextracti64x4 $0, %[s], %[d]" : [d] "=v"(lo) : [s] "v"(P8[i]));
        __asm__ ("vextracti64x4 $1, %[s], %[d]" : [d] "=v"(hi) : [s] "v"(P8[i]));
        PA[i] = lo;
        PB[i] = hi;
    }

    /* Add top window 42 (16 entries, d[42] in 0..16, always non-negative) to PA. */
    x64_ed25519_sel_niels_zmm(na, x64_ed25519_dtbl + (size_t)42u * 32u * 12u, 16u, (uint32_t)d[42]);
    x64_ifma_load_niels(C4, na);
    x64_ifma_ed_add(PA, C4);

    /* Final merge PA += PB (convert PB to cached, then complete extended+cached add). */
    for (i = 0; i < 5; ++i) {
        x64_u64x4 dv = { 0ull, 0ull, 0ull, d2_51[i] };
        d2_v[i] = dv;
    }
    x64_ifma_to_cached(C4, PB, d2_v);
    x64_ifma_ed_add(PA, C4);

    /* Extract (X, Y, Z) to 4x64-bit limbs. */
    {
        uint64_t lx[5], ly[5], lz[5];
        for (i = 0; i < 5; ++i) {
            uint64_t lanes[4] __attribute__((aligned(32)));
            __asm__ ("vmovdqa %[s], 0(%[p])" : : [s] "v"(PA[i]), [p] "r"(lanes) : "memory");
            lx[i] = lanes[0];
            ly[i] = lanes[1];
            lz[i] = lanes[2];
        }
        x64_ifma_51_to_fe(X_out, lx);
        x64_ifma_51_to_fe(Y_out, ly);
        x64_ifma_51_to_fe(Z_out, lz);
    }
    X64_WIPE(d);
}

#undef X64_IFMA8_PERM
#undef X64_IFMA8_STEP5
#undef X64_IFMA8_M51
#undef X64_IFMA8_2P0
#undef X64_IFMA8_2P1
#endif /* asm_x25519_x64_ifma */

/* ============================================================================
   Non-IFMA AVX2 / SSE2 + ADX/base 0-doubling w=6 fixed-base engine
   ============================================================================ */

#if !uECC_X64_STATIC_IFMA

#if uECC_X64_CAN_AVX2
uECC_MAYBE_UNUSED uECC_X64_TARGET_AVX2
static void x64_ed25519_sel_niels_avx2(uint64_t out[12],
                                       const uint64_t *tbl,
                                       uint32_t count,
                                       uint32_t abs_d) {
    uint64_t buf[12] __attribute__((aligned(32)));
    const uint64_t *p = tbl;
    uint32_t n = count;
    uint32_t one = 1u;
    buf[0] = 1ull; buf[1] = 0ull; buf[2] = 0ull; buf[3] = 0ull;
    buf[4] = 1ull; buf[5] = 0ull; buf[6] = 0ull; buf[7] = 0ull;
    buf[8] = 0ull; buf[9] = 0ull; buf[10] = 0ull; buf[11] = 0ull;

    __asm__ volatile (
        "vmovdqa      0(%[buf]), %%ymm0\n\t"
        "vmovdqa      32(%[buf]), %%ymm1\n\t"
        "vmovdqa      64(%[buf]), %%ymm2\n\t"
        "vmovd        %[tgt], %%xmm3\n\t"
        "vpbroadcastd %%xmm3, %%ymm3\n\t"
        "vmovd        %[one], %%xmm5\n\t"
        "vpbroadcastd %%xmm5, %%ymm5\n\t"
        "vmovdqa      %%ymm5, %%ymm4\n\t"   /* cur = 1 */
        "1:\n\t"
        "vmovdqa      0(%[p]), %%ymm7\n\t"
        "vmovdqa      32(%[p]), %%ymm8\n\t"
        "vmovdqa      64(%[p]), %%ymm9\n\t"
        "vpcmpeqd     %%ymm3, %%ymm4, %%ymm6\n\t"
        "vpaddd       %%ymm5, %%ymm4, %%ymm4\n\t"
        "vpxor        %%ymm0, %%ymm7, %%ymm7\n\t"
        "vpxor        %%ymm1, %%ymm8, %%ymm8\n\t"
        "vpxor        %%ymm2, %%ymm9, %%ymm9\n\t"
        "vpand        %%ymm6, %%ymm7, %%ymm7\n\t"
        "vpand        %%ymm6, %%ymm8, %%ymm8\n\t"
        "vpand        %%ymm6, %%ymm9, %%ymm9\n\t"
        "vpxor        %%ymm7, %%ymm0, %%ymm0\n\t"
        "vpxor        %%ymm8, %%ymm1, %%ymm1\n\t"
        "vpxor        %%ymm9, %%ymm2, %%ymm2\n\t"
        "addq         $96, %[p]\n\t"
        "decl         %[n]\n\t"
        "jnz          1b\n\t"
        "vmovdqa      %%ymm0, 0(%[buf])\n\t"
        "vmovdqa      %%ymm1, 32(%[buf])\n\t"
        "vmovdqa      %%ymm2, 64(%[buf])\n\t"
        : [p] "+&r"(p), [n] "+&r"(n)
        : [tgt] "r"(abs_d), [one] "r"(one), [buf] "r"(buf)
        : "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6",
          "ymm7", "ymm8", "ymm9", "cc", "memory"
    );
    out[0] = buf[0]; out[1] = buf[1]; out[2] = buf[2]; out[3] = buf[3];
    out[4] = buf[4]; out[5] = buf[5]; out[6] = buf[6]; out[7] = buf[7];
    out[8] = buf[8]; out[9] = buf[9]; out[10] = buf[10]; out[11] = buf[11];
}
#endif /* uECC_X64_CAN_AVX2 */

#if !uECC_X64_STATIC_AVX2
uECC_MAYBE_UNUSED
static void x64_ed25519_sel_niels_sse2(uint64_t out[12],
                                       const uint64_t *tbl,
                                       uint32_t count,
                                       uint32_t abs_d) {
    uint64_t buf[12] __attribute__((aligned(16)));
    const uint64_t *p = tbl;
    uint32_t n = count;
    uint32_t one = 1u;
    buf[0] = 1ull; buf[1] = 0ull; buf[2] = 0ull; buf[3] = 0ull;
    buf[4] = 1ull; buf[5] = 0ull; buf[6] = 0ull; buf[7] = 0ull;
    buf[8] = 0ull; buf[9] = 0ull; buf[10] = 0ull; buf[11] = 0ull;

    __asm__ volatile (
        "movdqa  0(%[buf]), %%xmm0\n\t"
        "movdqa  16(%[buf]), %%xmm1\n\t"
        "movdqa  32(%[buf]), %%xmm2\n\t"
        "movdqa  48(%[buf]), %%xmm3\n\t"
        "movdqa  64(%[buf]), %%xmm4\n\t"
        "movdqa  80(%[buf]), %%xmm5\n\t"
        "movd    %[tgt], %%xmm6\n\t"
        "pshufd  $0x00, %%xmm6, %%xmm6\n\t"
        "movd    %[one], %%xmm8\n\t"
        "pshufd  $0x00, %%xmm8, %%xmm8\n\t"
        "movdqa  %%xmm8, %%xmm7\n\t"         /* cur = 1 */
        "1:\n\t"
        "movdqa  %%xmm7, %%xmm9\n\t"
        "pcmpeqd %%xmm6, %%xmm9\n\t"
        "paddd   %%xmm8, %%xmm7\n\t"
        "movdqa  0(%[p]), %%xmm10\n\t"
        "movdqa  16(%[p]), %%xmm11\n\t"
        "movdqa  32(%[p]), %%xmm12\n\t"
        "movdqa  48(%[p]), %%xmm13\n\t"
        "movdqa  64(%[p]), %%xmm14\n\t"
        "movdqa  80(%[p]), %%xmm15\n\t"
        "pxor    %%xmm0, %%xmm10\n\t"
        "pxor    %%xmm1, %%xmm11\n\t"
        "pxor    %%xmm2, %%xmm12\n\t"
        "pxor    %%xmm3, %%xmm13\n\t"
        "pxor    %%xmm4, %%xmm14\n\t"
        "pxor    %%xmm5, %%xmm15\n\t"
        "pand    %%xmm9, %%xmm10\n\t"
        "pand    %%xmm9, %%xmm11\n\t"
        "pand    %%xmm9, %%xmm12\n\t"
        "pand    %%xmm9, %%xmm13\n\t"
        "pand    %%xmm9, %%xmm14\n\t"
        "pand    %%xmm9, %%xmm15\n\t"
        "pxor    %%xmm10, %%xmm0\n\t"
        "pxor    %%xmm11, %%xmm1\n\t"
        "pxor    %%xmm12, %%xmm2\n\t"
        "pxor    %%xmm13, %%xmm3\n\t"
        "pxor    %%xmm14, %%xmm4\n\t"
        "pxor    %%xmm15, %%xmm5\n\t"
        "addq    $96, %[p]\n\t"
        "decl    %[n]\n\t"
        "jnz     1b\n\t"
        "movdqa  %%xmm0, 0(%[buf])\n\t"
        "movdqa  %%xmm1, 16(%[buf])\n\t"
        "movdqa  %%xmm2, 32(%[buf])\n\t"
        "movdqa  %%xmm3, 48(%[buf])\n\t"
        "movdqa  %%xmm4, 64(%[buf])\n\t"
        "movdqa  %%xmm5, 80(%[buf])\n\t"
        : [p] "+&r"(p), [n] "+&r"(n)
        : [tgt] "r"(abs_d), [one] "r"(one), [buf] "r"(buf)
        : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
          "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
          "cc", "memory"
    );
    out[0] = buf[0]; out[1] = buf[1]; out[2] = buf[2]; out[3] = buf[3];
    out[4] = buf[4]; out[5] = buf[5]; out[6] = buf[6]; out[7] = buf[7];
    out[8] = buf[8]; out[9] = buf[9]; out[10] = buf[10]; out[11] = buf[11];
}
#endif /* !uECC_X64_STATIC_AVX2 */

uECC_MAYBE_UNUSED
static void x64_ed25519_scalarmult_base_desktop_base(uECC_word_t *X,
                                                     uECC_word_t *Y,
                                                     uECC_word_t *Z,
                                                     const uint8_t scalar[32],
                                                     int need_X) {
    int8_t d[43];
    uECC_word_t T[uECC_X25519_WORDS];
    uECC_word_t niels[3 * uECC_X25519_WORDS];
    uECC_word_t t0[uECC_X25519_WORDS], t1[uECC_X25519_WORDS], t2[uECC_X25519_WORDS];
    unsigned j;

    x64_ed25519_recode_w6(d, scalar);

    /* Z-blinded identity (0 : z : z : 0) */
    uECC_vli_clear(X, uECC_X25519_WORDS);
    (void)fe25519_random_z(Z);
    uECC_vli_set(Y, Z, uECC_X25519_WORDS);
    uECC_vli_clear(T, uECC_X25519_WORDS);

    for (j = 0u; j < 43u; ++j) {
        uint32_t neg = 0u;
        uint32_t abs_d = x64_ed25519_digit_abs(d[j], &neg);
        uint32_t cnt = (j == 42u) ? 16u : 32u;
        const uint64_t *win = x64_ed25519_dtbl + (size_t)j * 32u * 12u;

#if uECC_X64_STATIC_AVX2
        x64_ed25519_sel_niels_avx2(niels, win, cnt, abs_d);
#elif uECC_X64_CAN_AVX2
        if (uECC_X64_HAS_AVX2()) {
            x64_ed25519_sel_niels_avx2(niels, win, cnt, abs_d);
        } else {
            x64_ed25519_sel_niels_sse2(niels, win, cnt, abs_d);
        }
#else
        x64_ed25519_sel_niels_sse2(niels, win, cnt, abs_d);
#endif
        /* Constant-time Niels negation when neg == 1: swap (yp, ym) and negate d2xy. */
        fe25519_cswap(niels, niels + uECC_X25519_WORDS, (uECC_word_t)neg);
        uECC_vli_clear(t1, uECC_X25519_WORDS);
        fe25519_sub(t0, t1, niels + 2u * uECC_X25519_WORDS);
        {
            uECC_word_t bn = (uECC_word_t)neg;
            uECC_word_t mask;
            unsigned w;
            uECC_BARRIER_R(bn);
            mask = (uECC_word_t)0 - bn;
            for (w = 0u; w < (unsigned)uECC_X25519_WORDS; ++w) {
                niels[2u * uECC_X25519_WORDS + w] ^=
                    (niels[2u * uECC_X25519_WORDS + w] ^ t0[w]) & mask;
            }
        }
        ed25519_ge_add_niels(X, Y, Z, T, niels, t0, t1, t2,
                             (j < 42u) ? 1 : 0, (j < 42u) ? 1 : need_X);
    }
    X64_WIPE(d);
}
#endif /* !uECC_X64_STATIC_IFMA */

uECC_MAYBE_UNUSED
static void x64_ed25519_scalarmult_base_desktop(uECC_word_t *X,
                                                uECC_word_t *Y,
                                                uECC_word_t *Z,
                                                const uint8_t scalar[32],
                                                int need_X) {
#if asm_x25519_x64_ifma
#if uECC_X64_STATIC_IFMA
    (void)need_X;
    (void)fe25519_random_z(Z);
    x64_ed25519_scalarmult_base_desktop_ifma(X, Y, Z, Z, scalar);
#else
    if (uECC_X64_HAS_IFMA()) {
        (void)fe25519_random_z(Z);
        x64_ed25519_scalarmult_base_desktop_ifma(X, Y, Z, Z, scalar);
        return;
    }
    x64_ed25519_scalarmult_base_desktop_base(X, Y, Z, scalar, need_X);
#endif
#else
    x64_ed25519_scalarmult_base_desktop_base(X, Y, Z, scalar, need_X);
#endif
}

#define asm_ed25519_scalarmult_base_desktop 1

#endif /* uECC_X64_DESKTOP_TABLES && uECC_X25519_COMB && x86-64 GNU asm */
#endif /* _UECC_ASM_X25519_X64_DESKTOP_H_ */
