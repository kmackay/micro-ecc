/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

/* 4-way AVX-512 IFMA (avx512f + avx512vl + avx512ifma, 256-bit ymm) radix-2^51
   F_{2^255-19} engine for x86-64 X25519 and Ed25519.

   - Uses 256-bit YMM registers (4 x 64-bit lanes) via AVX512VL to avoid 512-bit
     turbo frequency downclocking while running 4 independent field multiplies
     or squarings in parallel via vpmadd52luq / vpmadd52huq.
   - Entire X25519 Montgomery ladder, Ed25519 fixed-base scalar multiplication,
     and Ed25519 double scalar multiplication stay in 5x51-bit representation
     throughout, converting 4x64 <-> 5x51 only at entry and exit.
   - Constant-time conditional swaps use branchless kmovw + vpermq + vpblendmq.
   - Zero external headers (<immintrin.h> not required); compiles cleanly under
     GCC, Clang, and G++ with -std=c99 -Wall -Wextra -Wundef -Wconversion at -O0..-O3. */

#ifndef _UECC_ASM_X25519_X64_IFMA_H_
#define _UECC_ASM_X25519_X64_IFMA_H_

#if uECC_X64_CAN_IFMA && (uECC_OPTIMIZATION_LEVEL >= 5)

typedef uint64_t x64_u64x4 __attribute__((vector_size(32), aligned(32)));

#define X64_IFMA_M51 0x0007FFFFFFFFFFFFull
#define X64_IFMA_2P0 0x000FFFFFFFFFFFDAull /* 2^52 - 38 */
#define X64_IFMA_2P1 0x000FFFFFFFFFFFFEull /* 2^52 - 2 */

/* ---- Low-level AVX-512 IFMA / VL primitives (used strictly inside TARGET_IFMA fns) ---- */

uECC_X64_TARGET_IFMA
uECC_INLINE x64_u64x4 x64_ifma_madd52lo(x64_u64x4 acc, x64_u64x4 a, x64_u64x4 b) {
    __asm__ ("vpmadd52luq %[b], %[a], %[acc]"
             : [acc] "+v"(acc) : [a] "v"(a), [b] "v"(b));
    return acc;
}

uECC_X64_TARGET_IFMA
uECC_INLINE x64_u64x4 x64_ifma_madd52hi(x64_u64x4 acc, x64_u64x4 a, x64_u64x4 b) {
    __asm__ ("vpmadd52huq %[b], %[a], %[acc]"
             : [acc] "+v"(acc) : [a] "v"(a), [b] "v"(b));
    return acc;
}

#define X64_IFMA_PERM(imm_, src_) __extension__ ({ \
    x64_u64x4 _p_in = (src_); \
    x64_u64x4 _p_out; \
    __asm__ ("vpermq $" #imm_ ", %[ps], %[pd]" : [pd] "=v"(_p_out) : [ps] "v"(_p_in)); \
    _p_out; \
})

/* Constant 4-qword blend via immediate vpblendd (1-cycle p015, zero kmovw latency).
   Expand 4-bit qword mask (b3 b2 b1 b0) -> 8-bit dword mask (b3 b3 b2 b2 b1 b1 b0 b0). */
#define X64_Q2D_MASK(k_) ((((k_) & 1) ? 0x03 : 0) | (((k_) & 2) ? 0x0C : 0) | \
                          (((k_) & 4) ? 0x30 : 0) | (((k_) & 8) ? 0xC0 : 0))
#define X64_IFMA_BLEND(k_imm_, a_, b_) __extension__ ({ \
    x64_u64x4 _ba = (a_), _bb = (b_), _bo; \
    __asm__ ("vpblendd %[m], %[vb], %[va], %[vo]" \
             : [vo] "=x"(_bo) : [va] "x"(_ba), [vb] "x"(_bb), [m] "i"(X64_Q2D_MASK(k_imm_))); \
    _bo; \
})

#define X64_IFMA_STEP5(FN) do { FN(0); FN(1); FN(2); FN(3); FN(4); } while (0)

/* Constant-time swap of lanes (0,1) <-> (2,3) across all 5 limbs iff swap == 1. */
uECC_X64_TARGET_IFMA
uECC_INLINE void x64_ifma_cswap_pairs(x64_u64x4 s[5], uint64_t swap) {
    uint64_t sw = swap;
    uint32_t km;
    x64_u64x4 t0, t1, t2, t3, t4;
    uECC_BARRIER_R(sw);
    km = (uint32_t)(0u - (uint32_t)sw) & 0xFu;
    __asm__ volatile (
        "kmovw     %[m], %%k1\n\t"
        "vpermq    $0x4E, %[s0], %[t0]\n\t"
        "vpermq    $0x4E, %[s1], %[t1]\n\t"
        "vpermq    $0x4E, %[s2], %[t2]\n\t"
        "vpermq    $0x4E, %[s3], %[t3]\n\t"
        "vpermq    $0x4E, %[s4], %[t4]\n\t"
        "vpblendmq %[t0], %[s0], %[s0]%{%%k1%}\n\t"
        "vpblendmq %[t1], %[s1], %[s1]%{%%k1%}\n\t"
        "vpblendmq %[t2], %[s2], %[s2]%{%%k1%}\n\t"
        "vpblendmq %[t3], %[s3], %[s3]%{%%k1%}\n\t"
        "vpblendmq %[t4], %[s4], %[s4]%{%%k1%}\n\t"
        : [s0] "+&v"(s[0]), [s1] "+&v"(s[1]), [s2] "+&v"(s[2]), [s3] "+&v"(s[3]), [s4] "+&v"(s[4]),
          [t0] "=&v"(t0), [t1] "=&v"(t1), [t2] "=&v"(t2), [t3] "=&v"(t3), [t4] "=&v"(t4)
        : [m] "r"(km)
        : "k1"
    );
}

/* 19 * x = (x << 4) + (x << 1) + x (exact in 64-bit lanes for x < 2^59). */
uECC_X64_TARGET_IFMA
uECC_INLINE x64_u64x4 x64_ifma_mul19(x64_u64x4 x) {
    return (x << 4) + (x << 1) + x;
}

/* Single parallel carry pass across all 5 limbs (all 5 shifts independent). */
uECC_X64_TARGET_IFMA
uECC_INLINE void x64_ifma_carry_par(x64_u64x4 h[5]) {
    const x64_u64x4 m51 = { X64_IFMA_M51, X64_IFMA_M51, X64_IFMA_M51, X64_IFMA_M51 };
    x64_u64x4 c0 = h[0] >> 51;
    x64_u64x4 c1 = h[1] >> 51;
    x64_u64x4 c2 = h[2] >> 51;
    x64_u64x4 c3 = h[3] >> 51;
    x64_u64x4 c4 = h[4] >> 51;
    h[0] = (h[0] & m51) + x64_ifma_mul19(c4);
    h[1] = (h[1] & m51) + c0;
    h[2] = (h[2] & m51) + c1;
    h[3] = (h[3] & m51) + c2;
    h[4] = (h[4] & m51) + c3;
}

/* 4-way parallel F_{2^255-19} multiplication: out[lane] = a[lane] * b[lane] mod p.
   Requires all input limbs < 2^52; guarantees all output limbs < 2^51 + 40. */
uECC_X64_TARGET_IFMA
uECC_INLINE void x64_ifma_mul4(x64_u64x4 out[5], const x64_u64x4 a[5], const x64_u64x4 b[5]) {
    const x64_u64x4 z = { 0, 0, 0, 0 };
    x64_u64x4 lo, hi, ulo, uhi, phi, puhi;

    /* Column 0 + upper column 5 (wrapped *19) */
    lo  = x64_ifma_madd52lo(z, a[0], b[0]); hi  = x64_ifma_madd52hi(z, a[0], b[0]);
    ulo = x64_ifma_madd52lo(z, a[1], b[4]); uhi = x64_ifma_madd52hi(z, a[1], b[4]);
    ulo = x64_ifma_madd52lo(ulo, a[2], b[3]); uhi = x64_ifma_madd52hi(uhi, a[2], b[3]);
    ulo = x64_ifma_madd52lo(ulo, a[3], b[2]); uhi = x64_ifma_madd52hi(uhi, a[3], b[2]);
    ulo = x64_ifma_madd52lo(ulo, a[4], b[1]); uhi = x64_ifma_madd52hi(uhi, a[4], b[1]);
    out[0] = lo + x64_ifma_mul19(ulo);
    phi = hi; puhi = uhi;

    /* Column 1 + upper column 6 */
    lo  = x64_ifma_madd52lo(z, a[0], b[1]); hi  = x64_ifma_madd52hi(z, a[0], b[1]);
    lo  = x64_ifma_madd52lo(lo, a[1], b[0]); hi = x64_ifma_madd52hi(hi, a[1], b[0]);
    ulo = x64_ifma_madd52lo(z, a[2], b[4]); uhi = x64_ifma_madd52hi(z, a[2], b[4]);
    ulo = x64_ifma_madd52lo(ulo, a[3], b[3]); uhi = x64_ifma_madd52hi(uhi, a[3], b[3]);
    ulo = x64_ifma_madd52lo(ulo, a[4], b[2]); uhi = x64_ifma_madd52hi(uhi, a[4], b[2]);
    out[1] = lo + (phi << 1) + x64_ifma_mul19(ulo + (puhi << 1));
    phi = hi; puhi = uhi;

    /* Column 2 + upper column 7 */
    lo  = x64_ifma_madd52lo(z, a[0], b[2]); hi  = x64_ifma_madd52hi(z, a[0], b[2]);
    lo  = x64_ifma_madd52lo(lo, a[1], b[1]); hi = x64_ifma_madd52hi(hi, a[1], b[1]);
    lo  = x64_ifma_madd52lo(lo, a[2], b[0]); hi = x64_ifma_madd52hi(hi, a[2], b[0]);
    ulo = x64_ifma_madd52lo(z, a[3], b[4]); uhi = x64_ifma_madd52hi(z, a[3], b[4]);
    ulo = x64_ifma_madd52lo(ulo, a[4], b[3]); uhi = x64_ifma_madd52hi(uhi, a[4], b[3]);
    out[2] = lo + (phi << 1) + x64_ifma_mul19(ulo + (puhi << 1));
    phi = hi; puhi = uhi;

    /* Column 3 + upper column 8 */
    lo  = x64_ifma_madd52lo(z, a[0], b[3]); hi  = x64_ifma_madd52hi(z, a[0], b[3]);
    lo  = x64_ifma_madd52lo(lo, a[1], b[2]); hi = x64_ifma_madd52hi(hi, a[1], b[2]);
    lo  = x64_ifma_madd52lo(lo, a[2], b[1]); hi = x64_ifma_madd52hi(hi, a[2], b[1]);
    lo  = x64_ifma_madd52lo(lo, a[3], b[0]); hi = x64_ifma_madd52hi(hi, a[3], b[0]);
    ulo = x64_ifma_madd52lo(z, a[4], b[4]); uhi = x64_ifma_madd52hi(z, a[4], b[4]);
    out[3] = lo + (phi << 1) + x64_ifma_mul19(ulo + (puhi << 1));
    phi = hi; puhi = uhi;

    /* Column 4 + wrap hi4*38 back into out[0] */
    lo  = x64_ifma_madd52lo(z, a[0], b[4]); hi  = x64_ifma_madd52hi(z, a[0], b[4]);
    lo  = x64_ifma_madd52lo(lo, a[1], b[3]); hi = x64_ifma_madd52hi(hi, a[1], b[3]);
    lo  = x64_ifma_madd52lo(lo, a[2], b[2]); hi = x64_ifma_madd52hi(hi, a[2], b[2]);
    lo  = x64_ifma_madd52lo(lo, a[3], b[1]); hi = x64_ifma_madd52hi(hi, a[3], b[1]);
    lo  = x64_ifma_madd52lo(lo, a[4], b[0]); hi = x64_ifma_madd52hi(hi, a[4], b[0]);
    out[4] = lo + (phi << 1) + x64_ifma_mul19(puhi << 1);
    out[0] = out[0] + x64_ifma_mul19(hi << 1);

    x64_ifma_carry_par(out);
    x64_ifma_carry_par(out);
}

/* 4-way parallel F_{2^255-19} squaring: 15 vpmadd52 pairs (40% fewer than mul4).
   Requires all input limbs < 2^52; guarantees all output limbs < 2^51 + 40. */
uECC_X64_TARGET_IFMA
uECC_INLINE void x64_ifma_sq4(x64_u64x4 out[5], const x64_u64x4 a[5]) {
    const x64_u64x4 z = { 0, 0, 0, 0 };
    x64_u64x4 lo0 = z, lo1 = z, lo2 = z, lo3 = z, lo4 = z;
    x64_u64x4 hi0 = z, hi1 = z, hi2 = z, hi3 = z, hi4 = z;
    x64_u64x4 ulo0 = z, ulo1 = z, ulo2 = z, ulo3 = z;
    x64_u64x4 uhi0 = z, uhi1 = z, uhi2 = z, uhi3 = z;

    /* 10 off-diagonal products (i < j) */
    lo1  = x64_ifma_madd52lo(lo1,  a[0], a[1]); hi1  = x64_ifma_madd52hi(hi1,  a[0], a[1]);
    lo2  = x64_ifma_madd52lo(lo2,  a[0], a[2]); hi2  = x64_ifma_madd52hi(hi2,  a[0], a[2]);
    lo3  = x64_ifma_madd52lo(lo3,  a[0], a[3]); hi3  = x64_ifma_madd52hi(hi3,  a[0], a[3]);
    lo4  = x64_ifma_madd52lo(lo4,  a[0], a[4]); hi4  = x64_ifma_madd52hi(hi4,  a[0], a[4]);

    lo3  = x64_ifma_madd52lo(lo3,  a[1], a[2]); hi3  = x64_ifma_madd52hi(hi3,  a[1], a[2]);
    lo4  = x64_ifma_madd52lo(lo4,  a[1], a[3]); hi4  = x64_ifma_madd52hi(hi4,  a[1], a[3]);
    ulo0 = x64_ifma_madd52lo(ulo0, a[1], a[4]); uhi0 = x64_ifma_madd52hi(uhi0, a[1], a[4]);

    ulo0 = x64_ifma_madd52lo(ulo0, a[2], a[3]); uhi0 = x64_ifma_madd52hi(uhi0, a[2], a[3]);
    ulo1 = x64_ifma_madd52lo(ulo1, a[2], a[4]); uhi1 = x64_ifma_madd52hi(uhi1, a[2], a[4]);

    ulo2 = x64_ifma_madd52lo(ulo2, a[3], a[4]); uhi2 = x64_ifma_madd52hi(uhi2, a[3], a[4]);

    /* Double off-diagonals */
    lo1 += lo1; hi1 += hi1; lo2 += lo2; hi2 += hi2;
    lo3 += lo3; hi3 += hi3; lo4 += lo4; hi4 += hi4;
    ulo0 += ulo0; uhi0 += uhi0; ulo1 += ulo1; uhi1 += uhi1;
    ulo2 += ulo2; uhi2 += uhi2;

    /* 5 diagonal squares */
    lo0  = x64_ifma_madd52lo(lo0,  a[0], a[0]); hi0  = x64_ifma_madd52hi(hi0,  a[0], a[0]);
    lo2  = x64_ifma_madd52lo(lo2,  a[1], a[1]); hi2  = x64_ifma_madd52hi(hi2,  a[1], a[1]);
    lo4  = x64_ifma_madd52lo(lo4,  a[2], a[2]); hi4  = x64_ifma_madd52hi(hi4,  a[2], a[2]);
    ulo1 = x64_ifma_madd52lo(ulo1, a[3], a[3]); uhi1 = x64_ifma_madd52hi(uhi1, a[3], a[3]);
    ulo3 = x64_ifma_madd52lo(ulo3, a[4], a[4]); uhi3 = x64_ifma_madd52hi(uhi3, a[4], a[4]);

    out[0] = lo0 + x64_ifma_mul19(ulo0 + (hi4 << 1));
    out[1] = lo1 + (hi0 << 1) + x64_ifma_mul19(ulo1 + (uhi0 << 1));
    out[2] = lo2 + (hi1 << 1) + x64_ifma_mul19(ulo2 + (uhi1 << 1));
    out[3] = lo3 + (hi2 << 1) + x64_ifma_mul19(ulo3 + (uhi2 << 1));
    out[4] = lo4 + (hi3 << 1) + x64_ifma_mul19(uhi3 << 1);

    x64_ifma_carry_par(out);
    x64_ifma_carry_par(out);
}

/* 4-way multiply by small constant 121665 (< 2^17): 5 vpmadd52 pairs. */
uECC_X64_TARGET_IFMA
uECC_INLINE void x64_ifma_mul121665_4(x64_u64x4 out[5], const x64_u64x4 a[5]) {
    const x64_u64x4 z = { 0, 0, 0, 0 };
    const x64_u64x4 k = { 121665ull, 121665ull, 121665ull, 121665ull };
    x64_u64x4 lo0 = x64_ifma_madd52lo(z, a[0], k), hi0 = x64_ifma_madd52hi(z, a[0], k);
    x64_u64x4 lo1 = x64_ifma_madd52lo(z, a[1], k), hi1 = x64_ifma_madd52hi(z, a[1], k);
    x64_u64x4 lo2 = x64_ifma_madd52lo(z, a[2], k), hi2 = x64_ifma_madd52hi(z, a[2], k);
    x64_u64x4 lo3 = x64_ifma_madd52lo(z, a[3], k), hi3 = x64_ifma_madd52hi(z, a[3], k);
    x64_u64x4 lo4 = x64_ifma_madd52lo(z, a[4], k), hi4 = x64_ifma_madd52hi(z, a[4], k);
    out[0] = lo0 + x64_ifma_mul19(hi4 << 1);
    out[1] = lo1 + (hi0 << 1);
    out[2] = lo2 + (hi1 << 1);
    out[3] = lo3 + (hi2 << 1);
    out[4] = lo4 + (hi3 << 1);
    x64_ifma_carry_par(out);
    x64_ifma_carry_par(out);
}

/* Convert one packed 4x64 semi-reduced fe25519 to 5x51 limbs (each < 2^51). */
uECC_INLINE void x64_ifma_fe_to_51(uint64_t h[5], const uint64_t a[4]) {
    uint64_t h0 = a[0] & X64_IFMA_M51;
    uint64_t h1 = ((a[0] >> 51) | (a[1] << 13)) & X64_IFMA_M51;
    uint64_t h2 = ((a[1] >> 38) | (a[2] << 26)) & X64_IFMA_M51;
    uint64_t h3 = ((a[2] >> 25) | (a[3] << 39)) & X64_IFMA_M51;
    uint64_t h4 = (a[3] >> 12) & X64_IFMA_M51;
    uint64_t top = a[3] >> 63;
    h0 += 19ull * top;
    h1 += h0 >> 51; h0 &= X64_IFMA_M51;
    h2 += h1 >> 51; h1 &= X64_IFMA_M51;
    h[0] = h0; h[1] = h1; h[2] = h2; h[3] = h3; h[4] = h4;
}

/* Convert one 5x51 fe25519 back to packed 4x64 semi-reduced fe25519 (< 2^256). */
uECC_INLINE void x64_ifma_51_to_fe(uint64_t out[4], const uint64_t in[5]) {
    uint64_t h0 = in[0], h1 = in[1], h2 = in[2], h3 = in[3], h4 = in[4];
    uint64_t c;
    c = h0 >> 51; h0 &= X64_IFMA_M51; h1 += c;
    c = h1 >> 51; h1 &= X64_IFMA_M51; h2 += c;
    c = h2 >> 51; h2 &= X64_IFMA_M51; h3 += c;
    c = h3 >> 51; h3 &= X64_IFMA_M51; h4 += c;
    c = h4 >> 51; h4 &= X64_IFMA_M51; h0 += 19ull * c;
    c = h0 >> 51; h0 &= X64_IFMA_M51; h1 += c;
    c = h1 >> 51; h1 &= X64_IFMA_M51; h2 += c;
    c = h2 >> 51; h2 &= X64_IFMA_M51; h3 += c;
    c = h3 >> 51; h3 &= X64_IFMA_M51; h4 += c;
    out[0] = h0 | (h1 << 51);
    out[1] = (h1 >> 13) | (h2 << 38);
    out[2] = (h2 >> 26) | (h3 << 25);
    out[3] = (h3 >> 39) | (h4 << 12);
}

/* ============================================================================
   X25519 RFC 7748 Constant-Time Montgomery Ladder in 4-way AVX-512 IFMA
   ============================================================================ */

#if uECC_SUPPORTS_x25519
uECC_MAYBE_UNUSED uECC_X64_TARGET_IFMA
static void x64_x25519_ladder_ifma(uint64_t x2_out[4],
                                   uint64_t z2_out[4],
                                   const uint64_t x1_in[4],
                                   const uint64_t z3_init[4],
                                   const uint8_t k[32]) {
    const x64_u64x4 p2_0 = { X64_IFMA_2P0, X64_IFMA_2P0, X64_IFMA_2P0, X64_IFMA_2P0 };
    const x64_u64x4 p2_1 = { X64_IFMA_2P1, X64_IFMA_2P1, X64_IFMA_2P1, X64_IFMA_2P1 };
    uint64_t x1_51[5], x3_51[5], z3_51[5];
    x64_u64x4 S[5], X1[5];
    uint64_t swap = 0;
    int t, i;

    /* Initial randomized projective point: R0 = (z3, 0), R1 = (x1 * z3, z3). */
    x64_ifma_fe_to_51(x1_51, x1_in);
    x64_ifma_fe_to_51(z3_51, z3_init);
    /* Compute x3_init = x1 * z3 via IFMA lane 0, or multiply directly in 5x51. */
    {
        x64_u64x4 a[5], b[5], r[5];
        for (i = 0; i < 5; ++i) {
            a[i] = (x64_u64x4){ x1_51[i], 0, 0, 0 };
            b[i] = (x64_u64x4){ z3_51[i], 0, 0, 0 };
        }
        x64_ifma_mul4(r, a, b);
        for (i = 0; i < 5; ++i) {
            x3_51[i] = r[i][0];
        }
    }

    /* Pack S = (x2=z3, z2=0, x3=x1*z3, z3=z3) and broadcast X1 = (x1, x1, x1, x1). */
    for (i = 0; i < 5; ++i) {
        S[i] = (x64_u64x4){ z3_51[i], 0ull, x3_51[i], z3_51[i] };
        X1[i] = (x64_u64x4){ x1_51[i], x1_51[i], x1_51[i], x1_51[i] };
    }

    for (t = 254; t >= 0; --t) {
        uint64_t kt = (uint64_t)(((unsigned)k[t >> 3] >> (unsigned)(t & 7)) & 1u);
        x64_u64x4 abcd[5], op1[5], op2[5], m1[5], ste[5], st2[5], a24e[5], fvec[5], m2[5];

        swap ^= kt;
        x64_ifma_cswap_pairs(S, swap);
        swap = kt;

        /* A = x2+z2, B = x2-z2, C = x3+z3, D = x3-z3 -> abcd = (A, B, C, D) */
#define _L_ABCD(k_) do { \
            x64_u64x4 p2 = ((k_) == 0) ? p2_0 : p2_1; \
            x64_u64x4 sw = X64_IFMA_PERM(0xB1, S[k_]); \
            x64_u64x4 sm = S[k_] + sw; \
            x64_u64x4 df = S[k_] + p2 - sw; \
            abcd[k_] = X64_IFMA_BLEND(0xA, sm, X64_IFMA_PERM(0xB1, df)); \
        } while (0)
        X64_IFMA_STEP5(_L_ABCD);
#undef _L_ABCD
        x64_ifma_carry_par(abcd);

        /* Mul 1: (D*A, C*B, A*A, B*B) = (DA, CB, AA, BB) */
#define _L_M1(k_) do { \
            op1[k_] = X64_IFMA_PERM(0x4B, abcd[k_]); \
            op2[k_] = X64_IFMA_PERM(0x44, abcd[k_]); \
        } while (0)
        X64_IFMA_STEP5(_L_M1);
#undef _L_M1
        x64_ifma_mul4(m1, op1, op2);

        /* ste = (DA+CB, DA-CB, AA-BB, AA-BB) = (S, T, E, E) */
#define _L_STE(k_) do { \
            x64_u64x4 p2 = ((k_) == 0) ? p2_0 : p2_1; \
            x64_u64x4 sw = X64_IFMA_PERM(0xB1, m1[k_]); \
            x64_u64x4 sm = m1[k_] + sw; \
            x64_u64x4 df = m1[k_] + p2 - sw; \
            ste[k_] = X64_IFMA_BLEND(0xE, sm, X64_IFMA_PERM(0xA0, df)); \
        } while (0)
        X64_IFMA_STEP5(_L_STE);
#undef _L_STE
        x64_ifma_carry_par(ste);

        /* Sqr: st2 = (S^2=x3', T^2=T2, *, *) and a24e = 121665 * ste (lane 2 = 121665*E) */
        x64_ifma_sq4(st2, ste);
        x64_ifma_mul121665_4(a24e, ste);

        /* F = AA + 121665*E in lane 2 of fvec */
        fvec[0] = m1[0] + a24e[0]; fvec[1] = m1[1] + a24e[1];
        fvec[2] = m1[2] + a24e[2]; fvec[3] = m1[3] + a24e[3];
        fvec[4] = m1[4] + a24e[4];
        x64_ifma_carry_par(fvec);

        /* Mul 2: (AA*BB, E*F, *, T2*x1) = (x2', z2', *, z3') */
#define _L_M2(k_) do { \
            x64_u64x4 aa_l = X64_IFMA_PERM(0xAA, m1[k_]); \
            x64_u64x4 bb_l = X64_IFMA_PERM(0xFF, m1[k_]); \
            x64_u64x4 e_l  = X64_IFMA_PERM(0xAA, ste[k_]); \
            x64_u64x4 f_l  = X64_IFMA_PERM(0xAA, fvec[k_]); \
            x64_u64x4 t2_l = X64_IFMA_PERM(0x55, st2[k_]); \
            x64_u64x4 _o1a = X64_IFMA_BLEND(0x2, aa_l, e_l); \
            x64_u64x4 _o2a = X64_IFMA_BLEND(0x2, bb_l, f_l); \
            op1[k_] = X64_IFMA_BLEND(0xC, _o1a, t2_l); \
            op2[k_] = X64_IFMA_BLEND(0x8, _o2a, X1[k_]); \
        } while (0)
        X64_IFMA_STEP5(_L_M2);
#undef _L_M2
        x64_ifma_mul4(m2, op1, op2);

        /* Pack S_next = (x2', z2', x3', z3') */
#define _L_PACK(k_) do { \
            S[k_] = X64_IFMA_BLEND(0x4, m2[k_], X64_IFMA_PERM(0x00, st2[k_])); \
        } while (0)
        X64_IFMA_STEP5(_L_PACK);
#undef _L_PACK
    }

    x64_ifma_cswap_pairs(S, swap);

    {
        uint64_t x2_51[5], z2_51[5];
        for (i = 0; i < 5; ++i) {
            x2_51[i] = S[i][0];
            z2_51[i] = S[i][1];
        }
        x64_ifma_51_to_fe(x2_out, x2_51);
        x64_ifma_51_to_fe(z2_out, z2_51);
    }
}
#endif /* uECC_SUPPORTS_x25519 */

/* ============================================================================
   Ed25519 Extended Twisted Edwards 4-way AVX-512 IFMA Point Operations
   Point layout in P[0..4]: lane 0 = X, lane 1 = Y, lane 2 = Z, lane 3 = T.
   Cached / Niels layout in C[0..4]: lane 0 = Y+X, lane 1 = Y-X, lane 2 = 2dT, lane 3 = 2Z (2 for Niels).
   ============================================================================ */

#if uECC_X25519_COMB || uECC_SUPPORTS_ed25519

/* Complete unified doubling (a = -1): 1 sq4 + 1 mul4 (replaces 4S + 4M). */
uECC_X64_TARGET_IFMA
uECC_INLINE void x64_ifma_ed_dbl(x64_u64x4 P[5]) {
    const x64_u64x4 p2_0 = { X64_IFMA_2P0, X64_IFMA_2P0, X64_IFMA_2P0, X64_IFMA_2P0 };
    const x64_u64x4 p2_1 = { X64_IFMA_2P1, X64_IFMA_2P1, X64_IFMA_2P1, X64_IFMA_2P1 };
    x64_u64x4 sq_in[5], sq[5], y3[5], z3[5], x3[5], t3[5], v1[5], v2[5];

#define _D_SQIN(k_) do { \
        x64_u64x4 xy_sum = P[k_] + X64_IFMA_PERM(0xB1, P[k_]); \
        sq_in[k_] = X64_IFMA_BLEND(0x4, X64_IFMA_PERM(0x84, P[k_]), X64_IFMA_PERM(0x00, xy_sum)); \
    } while (0)
    X64_IFMA_STEP5(_D_SQIN);
#undef _D_SQIN
    x64_ifma_carry_par(sq_in);
    x64_ifma_sq4(sq, sq_in);

#define _D_YZ(k_) do { \
        x64_u64x4 p2 = ((k_) == 0) ? p2_0 : p2_1; \
        x64_u64x4 sw = X64_IFMA_PERM(0xB1, sq[k_]); \
        y3[k_] = sq[k_] + sw; \
        z3[k_] = sq[k_] + p2 - sw; \
    } while (0)
    X64_IFMA_STEP5(_D_YZ);
#undef _D_YZ
    x64_ifma_carry_par(y3);
    x64_ifma_carry_par(z3);

#define _D_XT(k_) do { \
        x64_u64x4 p2 = ((k_) == 0) ? p2_0 : p2_1; \
        x64_u64x4 b_v = sq[k_] + sq[k_]; \
        x3[k_] = sq[k_] + p2 - X64_IFMA_PERM(0x00, y3[k_]); \
        t3[k_] = b_v    + p2 - X64_IFMA_PERM(0x55, z3[k_]); \
    } while (0)
    X64_IFMA_STEP5(_D_XT);
#undef _D_XT
    x64_ifma_carry_par(x3);
    x64_ifma_carry_par(t3);

#define _D_V12(k_) do { \
        x64_u64x4 x3_l = X64_IFMA_PERM(0xAA, x3[k_]); \
        x64_u64x4 y3_l = X64_IFMA_PERM(0x00, y3[k_]); \
        x64_u64x4 z3_l = X64_IFMA_PERM(0x55, z3[k_]); \
        x64_u64x4 t3_l = X64_IFMA_PERM(0xFF, t3[k_]); \
        x64_u64x4 _v1a = X64_IFMA_BLEND(0x2, x3_l, y3_l); \
        x64_u64x4 _v2a = X64_IFMA_BLEND(0x2, t3_l, z3_l); \
        v1[k_] = X64_IFMA_BLEND(0x4, _v1a, z3_l); \
        v2[k_] = X64_IFMA_BLEND(0x8, _v2a, y3_l); \
    } while (0)
    X64_IFMA_STEP5(_D_V12);
#undef _D_V12
    x64_ifma_mul4(P, v1, v2);
}

/* Complete unified addition P += C (works identically for Niels (yp, ym, d2xy, 2)
   and Cached (Y+X, Y-X, 2dT, 2Z)): 2 mul4 (replaces 7M-8M). */
uECC_X64_TARGET_IFMA
uECC_INLINE void x64_ifma_ed_add(x64_u64x4 P[5], const x64_u64x4 C[5]) {
    const x64_u64x4 p2_0 = { X64_IFMA_2P0, X64_IFMA_2P0, X64_IFMA_2P0, X64_IFMA_2P0 };
    const x64_u64x4 p2_1 = { X64_IFMA_2P1, X64_IFMA_2P1, X64_IFMA_2P1, X64_IFMA_2P1 };
    x64_u64x4 u[5], m1[5], op1[5], op2[5];

#define _A_U(k_) do { \
        x64_u64x4 p2 = ((k_) == 0) ? p2_0 : p2_1; \
        x64_u64x4 psw = X64_IFMA_PERM(0xB1, P[k_]); \
        x64_u64x4 sm = P[k_] + psw; \
        x64_u64x4 df = psw + p2 - P[k_]; \
        x64_u64x4 _u0 = X64_IFMA_BLEND(0x1, X64_IFMA_PERM(0xB0, P[k_]), sm); \
        u[k_] = X64_IFMA_BLEND(0x2, _u0, X64_IFMA_PERM(0x00, df)); \
    } while (0)
    X64_IFMA_STEP5(_A_U);
#undef _A_U
    x64_ifma_carry_par(u);
    x64_ifma_mul4(m1, u, C);

#define _A_OP(k_) do { \
        x64_u64x4 p2 = ((k_) == 0) ? p2_0 : p2_1; \
        x64_u64x4 sw = X64_IFMA_PERM(0xB1, m1[k_]); \
        x64_u64x4 sm = m1[k_] + sw; \
        x64_u64x4 df = m1[k_] + p2 - sw; \
        op1[k_] = X64_IFMA_BLEND(0x2, X64_IFMA_PERM(0x30, df), X64_IFMA_PERM(0xAA, sm)); \
        op2[k_] = X64_IFMA_BLEND(0x1, X64_IFMA_PERM(0x20, sm), X64_IFMA_PERM(0xFF, df)); \
    } while (0)
    X64_IFMA_STEP5(_A_OP);
#undef _A_OP
    x64_ifma_carry_par(op1);
    x64_ifma_carry_par(op2);
    x64_ifma_mul4(P, op1, op2);
}

/* Load a packed 96-byte Niels point (yp, ym, d2xy) into 4-way IFMA format (yp, ym, d2xy, 2). */
uECC_X64_TARGET_IFMA
uECC_INLINE void x64_ifma_load_niels(x64_u64x4 C[5], const uint64_t niels[12]) {
    uint64_t yp[5], ym[5], d2[5];
    int i;
    x64_ifma_fe_to_51(yp, niels);
    x64_ifma_fe_to_51(ym, niels + 4);
    x64_ifma_fe_to_51(d2, niels + 8);
    C[0] = (x64_u64x4){ yp[0], ym[0], d2[0], 2ull };
    for (i = 1; i < 5; ++i) {
        C[i] = (x64_u64x4){ yp[i], ym[i], d2[i], 0ull };
    }
}

/* Convert extended IFMA point P = (X, Y, Z, T) to cached (Y+X, Y-X, 2d*T, 2*Z). */
uECC_X64_TARGET_IFMA
uECC_INLINE void x64_ifma_to_cached(x64_u64x4 C[5], const x64_u64x4 P[5], const x64_u64x4 d2_v[5]) {
    const x64_u64x4 p2_0 = { X64_IFMA_2P0, X64_IFMA_2P0, X64_IFMA_2P0, X64_IFMA_2P0 };
    const x64_u64x4 p2_1 = { X64_IFMA_2P1, X64_IFMA_2P1, X64_IFMA_2P1, X64_IFMA_2P1 };
    x64_u64x4 d2t[5];
    int i;
    /* Multiply lane 3 (T) by 2*d in d2_v */
    x64_ifma_mul4(d2t, P, d2_v); /* lane 3 = 2*d*T */
    for (i = 0; i < 5; ++i) {
        x64_u64x4 p2 = (i == 0) ? p2_0 : p2_1;
        x64_u64x4 psw = X64_IFMA_PERM(0xB1, P[i]);
        x64_u64x4 sm = P[i] + psw;                   /* lane 0 = Y + X */
        x64_u64x4 df = psw + p2 - P[i];              /* lane 0 = Y - X */
        x64_u64x4 z2 = P[i] + P[i];                  /* lane 2 = 2 * Z */
        x64_u64x4 c01 = X64_IFMA_BLEND(0x2, sm, X64_IFMA_PERM(0x00, df));
        x64_u64x4 c23 = X64_IFMA_BLEND(0x8, X64_IFMA_PERM(0xFF, d2t[i]), X64_IFMA_PERM(0xAA, z2));
        C[i] = X64_IFMA_BLEND(0xC, c01, c23);
    }
    x64_ifma_carry_par(C);
}

/* Negate a cached/Niels point (swap lane 0 <-> 1, negate lane 2 = 2p - lane2). */
uECC_X64_TARGET_IFMA
uECC_INLINE void x64_ifma_neg_cached(x64_u64x4 dst[5], const x64_u64x4 src[5]) {
    const x64_u64x4 p2_0 = { X64_IFMA_2P0, X64_IFMA_2P0, X64_IFMA_2P0, X64_IFMA_2P0 };
    const x64_u64x4 p2_1 = { X64_IFMA_2P1, X64_IFMA_2P1, X64_IFMA_2P1, X64_IFMA_2P1 };
#define _N_STEP(k_) do { \
        x64_u64x4 p2 = ((k_) == 0) ? p2_0 : p2_1; \
        x64_u64x4 sw = X64_IFMA_PERM(0xE1, src[k_]); \
        x64_u64x4 neg = p2 - src[k_]; \
        dst[k_] = X64_IFMA_BLEND(0x4, sw, neg); \
    } while (0)
    X64_IFMA_STEP5(_N_STEP);
#undef _N_STEP
    x64_ifma_carry_par(dst);
}

#endif /* uECC_X25519_COMB || uECC_SUPPORTS_ed25519 */

/* Fixed-base Ed25519/X25519 signed comb in 4-way AVX-512 IFMA. */
#if uECC_X25519_COMB && !uECC_X64_DESKTOP_TABLES
uECC_MAYBE_UNUSED uECC_X64_TARGET_IFMA
static void x64_ed25519_scalarmult_base_comb_ifma(uint64_t X_out[4],
                                                  uint64_t Y_out[4],
                                                  uint64_t Z_out[4],
                                                  const uint64_t Z_init[4],
                                                  const uint8_t scalar[32],
                                                  const uint64_t *comb_table,
                                                  const uint64_t *neg_B) {
    uint8_t m[33];
    uint64_t z_51[5];
    x64_u64x4 P[5], C[5];
    uint64_t niels[12];
    int j, t, i;
    unsigned u;
    const int b = uECC_X25519_COMB_D / uECC_X25519_COMB_TABLES;
#if uECC_SUPPORTS_ed25519
    uint64_t is_even = (uint64_t)((scalar[0] & 1u) ^ 1u);
#endif

    for (u = 0; u < 31u; ++u) {
        m[u] = (uint8_t)((scalar[u] >> 1) | (scalar[u + 1u] << 7));
    }
    m[31] = (uint8_t)((scalar[31] & 0x7Fu) >> 1);
    m[32] = 0;
#if (uECC_X25519_COMB_TEETH == 4)
    m[31] |= 0x80u;
#else
    m[32] |= 0x08u;
#endif

    /* Identity (0 : Z : Z : 0) in 5x51 IFMA lanes. */
    x64_ifma_fe_to_51(z_51, Z_init);
    for (i = 0; i < 5; ++i) {
        P[i] = (x64_u64x4){ 0ull, z_51[i], z_51[i], 0ull };
    }

    for (j = b - 1; j >= 0; --j) {
        if (j < b - 1) {
            x64_ifma_ed_dbl(P);
        }
        for (t = 0; t < uECC_X25519_COMB_TABLES; ++t) {
            int col = j + t * b;
            int top_pos = col + (uECC_X25519_COMB_TEETH - 1) * uECC_X25519_COMB_D;
            uint8_t neg = (uint8_t)((((unsigned)m[top_pos >> 3] >> (unsigned)(top_pos & 7)) & 1u) ^ 1u);
            uint8_t idx = 0;
            const uint64_t *tbl = comb_table +
                (unsigned)t * (unsigned)uECC_X25519_COMB_PTS * 12u;

            for (i = 0; i < uECC_X25519_COMB_TEETH - 1; ++i) {
                int pos = col + i * uECC_X25519_COMB_D;
                uint8_t bit = (uint8_t)(((unsigned)m[pos >> 3] >> (unsigned)(pos & 7)) & 1u);
                idx |= (uint8_t)((bit ^ neg) << i);
            }
            /* Inline AVX2-compatible 96-byte CT scan (valid under TARGET_IFMA). */
            {
                uint64_t one = 1u;
                const uint64_t *p = tbl;
                uint64_t cnt = (uint64_t)uECC_X25519_COMB_PTS;
                uint64_t idx64 = (uint64_t)idx;
                __asm__ volatile (
                    "vpxor       %%ymm0, %%ymm0, %%ymm0\n\t"
                    "vpxor       %%ymm1, %%ymm1, %%ymm1\n\t"
                    "vpxor       %%ymm7, %%ymm7, %%ymm7\n\t"
                    "vmovq       %[idx], %%xmm2\n\t"
                    "vpbroadcastq %%xmm2, %%ymm2\n\t"
                    "vpxor       %%ymm3, %%ymm3, %%ymm3\n\t"
                    "vmovq       %[one], %%xmm4\n\t"
                    "vpbroadcastq %%xmm4, %%ymm4\n\t"
                    "1:\n\t"
                    "vpcmpeqq    %%ymm2, %%ymm3, %%ymm5\n\t"
                    "vpand       0(%[p]), %%ymm5, %%ymm6\n\t"
                    "vpor        %%ymm6, %%ymm0, %%ymm0\n\t"
                    "vpand       32(%[p]), %%ymm5, %%ymm6\n\t"
                    "vpor        %%ymm6, %%ymm1, %%ymm1\n\t"
                    "vpand       64(%[p]), %%ymm5, %%ymm6\n\t"
                    "vpor        %%ymm6, %%ymm7, %%ymm7\n\t"
                    "vpaddq      %%ymm4, %%ymm3, %%ymm3\n\t"
                    "addq        $96, %[p]\n\t"
                    "decq        %[cnt]\n\t"
                    "jnz         1b\n\t"
                    "vmovdqu     %%ymm0, 0(%[out])\n\t"
                    "vmovdqu     %%ymm1, 32(%[out])\n\t"
                    "vmovdqu     %%ymm7, 64(%[out])\n\t"
                    : [p] "+&r"(p), [cnt] "+&r"(cnt)
                    : [out] "r"(niels), [idx] "r"(idx64), [one] "r"(one)
                    : "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6", "ymm7",
                      "cc", "memory"
                );
            }
            /* Load into IFMA and conditionally negate in 5x51 using vpblendmq! */
            x64_ifma_load_niels(C, niels);
            {
                x64_u64x4 Cneg[5];
                uint64_t ng = (uint64_t)neg;
                uint32_t km;
                x64_ifma_neg_cached(Cneg, C);
                uECC_BARRIER_R(ng);
                km = (uint32_t)(0u - (uint32_t)ng) & 0xFu;
                __asm__ volatile (
                    "kmovw     %[m], %%k1\n\t"
                    "vpblendmq %[n0], %[c0], %[c0]%{%%k1%}\n\t"
                    "vpblendmq %[n1], %[c1], %[c1]%{%%k1%}\n\t"
                    "vpblendmq %[n2], %[c2], %[c2]%{%%k1%}\n\t"
                    "vpblendmq %[n3], %[c3], %[c3]%{%%k1%}\n\t"
                    "vpblendmq %[n4], %[c4], %[c4]%{%%k1%}\n\t"
                    : [c0] "+&v"(C[0]), [c1] "+&v"(C[1]), [c2] "+&v"(C[2]), [c3] "+&v"(C[3]), [c4] "+&v"(C[4])
                    : [n0] "v"(Cneg[0]), [n1] "v"(Cneg[1]), [n2] "v"(Cneg[2]), [n3] "v"(Cneg[3]), [n4] "v"(Cneg[4]),
                      [m] "r"(km)
                    : "k1"
                );
            }
            x64_ifma_ed_add(P, C);
        }
    }

    /* Final even-scalar adjustment: add (-B if is_even else identity). */
#if uECC_SUPPORTS_ed25519
    {
        uint64_t mask;
        uECC_BARRIER_R(is_even);
        mask = (uint64_t)0 - is_even;
        uECC_BARRIER_G(mask);
        for (u = 0; u < 12u; ++u) {
            uint64_t id_w = (u == 0u || u == 4u) ? 1ull : 0ull;
            niels[u] = (neg_B[u] & mask) | (id_w & ~mask);
        }
    }
#else
    for (u = 0; u < 12u; ++u) {
        niels[u] = neg_B[u];
    }
#endif
    x64_ifma_load_niels(C, niels);
    x64_ifma_ed_add(P, C);

    {
        uint64_t x51[5], y51[5], z51[5];
        for (i = 0; i < 5; ++i) {
            x51[i] = P[i][0];
            y51[i] = P[i][1];
            z51[i] = P[i][2];
        }
        x64_ifma_51_to_fe(X_out, x51);
        x64_ifma_51_to_fe(Y_out, y51);
        x64_ifma_51_to_fe(Z_out, z51);
    }
    X64_WIPE(m);
}
#endif /* uECC_X25519_COMB */

/* Ed25519 double scalar multiplication [s]B - [k]A (vartime verify) in 4-way IFMA. */
#if uECC_SUPPORTS_ed25519
uECC_MAYBE_UNUSED uECC_X64_TARGET_IFMA
static void x64_ed25519_double_scalarmult_ifma(uint64_t Rx_out[4],
                                               uint64_t Ry_out[4],
                                               uint64_t Rz_out[4],
                                               const uint8_t *s,
                                               const uint8_t k[32],
                                               const uint64_t Ax_in[4],
                                               const uint64_t Ay_in[4],
                                               const uint64_t At_in[4],
                                               const uint64_t *B_odd,
                                               uint8_t wB,
                                               uint8_t wA,
                                               int8_t (*wmof_fn)(const uint8_t *, int *, uint8_t)) {
    /* Constant 2*d mod (2^255 - 19) in 5x51-bit limbs (broadcast in all lanes). */
    static const uint64_t d2_51[5] = {
        0x00069B9426B2F159ull, 0x00035050762ADD7Aull, 0x0003CF44C0038052ull,
        0x0006738CC7407977ull, 0x0002406D9DC56DFFull
    };
    x64_u64x4 d2_v[5];
    x64_u64x4 tabA[16][5]; /* up to wA = 6 (16 odd multiples); covers wA = 4, 5, 6 */
    x64_u64x4 P[5], A2[5], A2c[5], cur[5], C[5];
    uint64_t ax51[5], ay51[5], at51[5];
    int spos = 256, kpos = 256;
    int8_t sd = 0, kd;
    int i, j;
    unsigned n_a = 1u << (wA - 2u);

    for (j = 0; j < 5; ++j) {
        d2_v[j] = (x64_u64x4){ d2_51[j], d2_51[j], d2_51[j], d2_51[j] };
    }

    /* Negate A -> -A = (-Ax, Ay, 1, -At) in 5x51, then build cached odd multiples of -A. */
    x64_ifma_fe_to_51(ax51, Ax_in);
    x64_ifma_fe_to_51(ay51, Ay_in);
    x64_ifma_fe_to_51(at51, At_in);
    {
        const uint64_t p2[5] = { X64_IFMA_2P0, X64_IFMA_2P1, X64_IFMA_2P1, X64_IFMA_2P1, X64_IFMA_2P1 };
        for (j = 0; j < 5; ++j) {
            cur[j] = (x64_u64x4){ p2[j] - ax51[j], ay51[j], (j == 0) ? 1ull : 0ull, p2[j] - at51[j] };
        }
        x64_ifma_carry_par(cur);
    }

    x64_ifma_to_cached(tabA[0], cur, d2_v);
    if (n_a > 1u) {
        unsigned idx;
        for (j = 0; j < 5; ++j) { A2[j] = cur[j]; }
        x64_ifma_ed_dbl(A2);
        x64_ifma_to_cached(A2c, A2, d2_v);
        for (idx = 1u; idx < n_a; ++idx) {
            x64_ifma_ed_add(cur, A2c);
            x64_ifma_to_cached(tabA[idx], cur, d2_v);
        }
    }

    /* Identity (0 : 1 : 1 : 0). */
    P[0] = (x64_u64x4){ 0ull, 1ull, 1ull, 0ull };
    for (j = 1; j < 5; ++j) {
        P[j] = (x64_u64x4){ 0ull, 0ull, 0ull, 0ull };
    }

    if (s) {
        sd = wmof_fn(s, &spos, wB);
    } else {
        spos = -1;
        sd = 0;
    }
    kd = wmof_fn(k, &kpos, wA);
    i = (spos > kpos) ? spos : kpos;

    while (i >= 0) {
        if (i == spos) {
            int mag = (sd < 0) ? -sd : sd;
            unsigned idx = (unsigned)(mag >> 1);
            x64_ifma_load_niels(C, B_odd + idx * 12u);
            if (sd < 0) {
                x64_ifma_neg_cached(C, C);
            }
            x64_ifma_ed_add(P, C);
            --spos;
            sd = wmof_fn(s, &spos, wB);
        }
        if (i == kpos) {
            int mag = (kd < 0) ? -kd : kd;
            unsigned idx = (unsigned)(mag >> 1);
            if (kd < 0) {
                x64_ifma_neg_cached(C, tabA[idx]);
                x64_ifma_ed_add(P, C);
            } else {
                x64_ifma_ed_add(P, tabA[idx]);
            }
            --kpos;
            kd = wmof_fn(k, &kpos, wA);
        }
        --i;
        if (i >= 0) {
            x64_ifma_ed_dbl(P);
        }
    }

    {
        uint64_t x51[5], y51[5], z51[5];
        for (j = 0; j < 5; ++j) {
            x51[j] = P[j][0];
            y51[j] = P[j][1];
            z51[j] = P[j][2];
        }
        x64_ifma_51_to_fe(Rx_out, x51);
        x64_ifma_51_to_fe(Ry_out, y51);
        x64_ifma_51_to_fe(Rz_out, z51);
    }
}
#endif /* uECC_SUPPORTS_ed25519 */

#define asm_x25519_x64_ifma 1

#undef X64_IFMA_STEP5
#undef X64_IFMA_PERM
#undef X64_IFMA_BLEND
#undef X64_Q2D_MASK
#undef X64_IFMA_M51
#undef X64_IFMA_2P0
#undef X64_IFMA_2P1

#endif /* uECC_X64_CAN_IFMA && (uECC_OPTIMIZATION_LEVEL >= 5) */
#endif /* _UECC_ASM_X25519_X64_IFMA_H_ */
