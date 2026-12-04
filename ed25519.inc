/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */
/* RFC 8032 Ed25519 signatures (PureEdDSA, optional Ed25519ctx/Ed25519ph) and
   RFC 7748 Section 4.1 Ed25519 -> X25519 key conversion.
   Included by x25519.inc when uECC_SUPPORTS_ed25519 != 0. */

#ifndef _UECC_ED25519_H_
#define _UECC_ED25519_H_

#include "sha512.inc"
#include "ed25519_verify_tables.inc"

/* ---- Ed25519 field helpers ---- */

static void ed25519_load_rom(uECC_word_t *dst, const uECC_word_t *src_rom) {
    wordcount_t i;
    for (i = 0; i < uECC_X25519_WORDS; ++i) {
        dst[i] = uECC_COMB_READ_WORD(src_rom + i);
    }
}

static void ed25519_load_niels_rom(uECC_word_t *dst, const uECC_word_t *src_rom) {
    unsigned i;
    for (i = 0; i < 3u * uECC_X25519_WORDS; ++i) {
        dst[i] = uECC_COMB_READ_WORD(src_rom + i);
    }
}

static void fe25519_neg(uECC_word_t *r, const uECC_word_t *a) {
    uECC_word_t zero[uECC_X25519_WORDS];
    uECC_vli_clear(zero, uECC_X25519_WORDS);
    fe25519_sub(r, zero, a);
}

/* Constant-time check for a == 0 (mod p = 2^255 - 19). */
uECC_NOINLINE static int fe25519_is_zero(const uECC_word_t *a) {
    uECC_word_t tmp[uECC_X25519_WORDS];
    uECC_word_t acc = 0;
    wordcount_t i;
    uECC_vli_set(tmp, a, uECC_X25519_WORDS);
    fe25519_canonical(tmp);
    for (i = 0; i < uECC_X25519_WORDS; ++i) {
        acc |= tmp[i];
    }
    acc = (uECC_word_t)(ct_is_nonzero_bit(acc) ^ 1u);
    uECC_BARRIER_R(acc);
    return (int)acc;
}

/* Computes out = z^((p - 5) / 8) = z^(2^252 - 3) mod p. */
uECC_NOINLINE static void fe25519_pow22523(uECC_word_t *out, const uECC_word_t *z) {
    uECC_word_t t2[uECC_X25519_WORDS];
    fe25519_pow250m1(t2, 0, z);
    fe25519_sq_n(t2, t2, 2);
    fe25519_mul(out, t2, z);
}

/* ---- Scalar arithmetic modulo L = 2^252 + 27742317777372353535851937790883648493 ---- */

/* Load 32 little-endian bytes into uECC_X25519_WORDS words, preserving ALL 256 bits. */
static void sc25519_from_bytes(uECC_word_t *out, const uint8_t in[32]) {
    unsigned i;
#if (uECC_WORD_SIZE == 1)
    for (i = 0; i < 32u; ++i) {
        out[i] = in[i];
    }
#elif (uECC_WORD_SIZE == 2)
    for (i = 0; i < 16u; ++i) {
        out[i] = (uint16_t)((uint16_t)in[2u * i] | ((uint16_t)in[2u * i + 1u] << 8));
    }
#elif (uECC_WORD_SIZE == 4)
    for (i = 0; i < 8u; ++i) {
        out[i] = (uint32_t)in[4u * i] |
                 ((uint32_t)in[4u * i + 1u] << 8) |
                 ((uint32_t)in[4u * i + 2u] << 16) |
                 ((uint32_t)in[4u * i + 3u] << 24);
    }
#else /* uECC_WORD_SIZE == 8 */
    for (i = 0; i < 4u; ++i) {
        out[i] = (uint64_t)in[8u * i] |
                 ((uint64_t)in[8u * i + 1u] << 8) |
                 ((uint64_t)in[8u * i + 2u] << 16) |
                 ((uint64_t)in[8u * i + 3u] << 24) |
                 ((uint64_t)in[8u * i + 4u] << 32) |
                 ((uint64_t)in[8u * i + 5u] << 40) |
                 ((uint64_t)in[8u * i + 6u] << 48) |
                 ((uint64_t)in[8u * i + 7u] << 56);
    }
#endif
}

/* 256x256 -> 512-bit unsigned multiply for mod-L scalar reduction.
   Reuses uECC_vli_mult when already linked; uses a tiny schoolbook loop in standalone
   fused-fe25519 builds to avoid pulling in a large unrolled generic multiplier. */
#if uECC_HAS_WEIERSTRASS || (!asm_fe25519_mul && !uECC_X25519_X64_ASM && !uECC_X25519_ARM_FUSED && !((uECC_WORD_SIZE == 8) && SUPPORTS_INT128 && (uECC_OPTIMIZATION_LEVEL >= 1)))
static void sc25519_mult256(uECC_word_t *out, const uECC_word_t *a, const uECC_word_t *b) {
    uECC_vli_mult(out, a, b, uECC_X25519_WORDS);
}
#else
uECC_NOINLINE static void sc25519_mult256(uECC_word_t *out,
                                          const uECC_word_t *a,
                                          const uECC_word_t *b) {
    unsigned i, j;
    for (i = 0; i < 2u * uECC_X25519_WORDS; ++i) {
        out[i] = 0;
    }
    for (i = 0; i < uECC_X25519_WORDS; ++i) {
        uECC_word_t carry = 0;
        uECC_word_t ai = a[i];
        for (j = 0; j < uECC_X25519_WORDS; ++j) {
#if (uECC_WORD_SIZE == 8) && !SUPPORTS_INT128
            uECC_word_t r0 = out[i + j], r1 = 0, r2 = 0;
            muladd(ai, b[j], &r0, &r1, &r2);
            r0 += carry;
            carry = r1 + (uECC_word_t)uECC_WORD_LT(r0, carry);
            out[i + j] = r0;
#else
            uECC_dword_t prod = (uECC_dword_t)(uECC_MUL_WORD(ai, b[j]) +
                                (uECC_dword_t)out[i + j] + (uECC_dword_t)carry);
            out[i + j] = (uECC_word_t)prod;
            carry = (uECC_word_t)(prod >> uECC_WORD_BITS);
#endif
        }
        out[i + uECC_X25519_WORDS] = carry;
    }
}
#endif

/* Constant-time reduce a 256-bit integer a modulo L = 2^252 + c (c < 2^125).
   Since h = a >> 252 <= 15, (a & (2^252-1)) - h*c lies in (-L, L), requiring at most
   one constant-time conditional add of L. */
static void sc25519_reduce256(uECC_word_t *a) {
    uECC_word_t hc[uECC_X25519_WORDS];
    uECC_word_t h = (uECC_word_t)(a[uECC_X25519_WORDS - 1] >> (uECC_WORD_BITS - 4));
    uECC_word_t carry = 0;
    uECC_word_t borrow, mask;
    unsigned i;

    a[uECC_X25519_WORDS - 1] &= (uECC_word_t)(((uECC_word_t)1u << (uECC_WORD_BITS - 4)) - 1u);
    uECC_vli_clear(hc, uECC_X25519_WORDS);
#if (uECC_PLATFORM == uECC_msp430) && (uECC_MSP430_HWMULT == 0)
    /* Branchless 4-bit multiply h * L_c without calling variable-time __mspabi_mpyl. */
    (void)carry;
    {
        uECC_word_t Lc[uECC_X25519_WORDS / 2 + 1];
        unsigned b;
        for (i = 0; i < (unsigned)(uECC_X25519_WORDS / 2); ++i) {
            Lc[i] = uECC_COMB_READ_WORD(ed25519_L_c + i);
        }
        Lc[uECC_X25519_WORDS / 2] = 0;
        for (b = 0; b < 4u; ++b) {
            uECC_word_t bmask = (uECC_word_t)0 - (uECC_word_t)((h >> b) & 1u);
            uECC_word_t c = 0;
            uECC_BARRIER_G(bmask);
            for (i = 0; i <= (unsigned)(uECC_X25519_WORDS / 2); ++i) {
                uint32_t sum = (uint32_t)hc[i] + (uint32_t)(Lc[i] & bmask) + (uint32_t)c;
                hc[i] = (uECC_word_t)sum;
                c = (uECC_word_t)(sum >> 16);
            }
            c = 0;
            for (i = 0; i <= (unsigned)(uECC_X25519_WORDS / 2); ++i) {
                uECC_word_t nxt = (uECC_word_t)(Lc[i] >> 15);
                Lc[i] = (uECC_word_t)((Lc[i] << 1) | c);
                c = nxt;
            }
        }
    }
#else
    for (i = 0; i < (unsigned)(uECC_X25519_WORDS / 2); ++i) {
        uECC_word_t ci = uECC_COMB_READ_WORD(ed25519_L_c + i);
#if (uECC_WORD_SIZE == 8) && !SUPPORTS_INT128
        uECC_word_t r0 = carry, r1 = 0, r2 = 0;
        muladd(ci, h, &r0, &r1, &r2);
        hc[i] = r0;
        carry = r1;
#else
        uECC_dword_t prod = (uECC_dword_t)(uECC_MUL_WORD(ci, h) + (uECC_dword_t)carry);
        hc[i] = (uECC_word_t)prod;
        carry = (uECC_word_t)(prod >> uECC_WORD_BITS);
#endif
    }
    hc[uECC_X25519_WORDS / 2] = carry;
#endif

    borrow = uECC_vli_sub(a, a, hc, uECC_X25519_WORDS);
    mask = (uECC_word_t)0 - borrow;
    uECC_BARRIER_G(mask);
    for (i = 0; i < uECC_X25519_WORDS; ++i) {
        hc[i] = uECC_COMB_READ_WORD(ed25519_L + i) & mask;
    }
    uECC_vli_add(a, a, hc, uECC_X25519_WORDS);
}

/* Constant-time Barrett reduction of any 508-bit integer T < 2^508 modulo L.
   Uses mu = floor(2^508 / L) < 2^256: q_hat = ((T >> 252) * mu) >> 256 satisfies
   0 <= T - q_hat * L < 3 * L < 2^255, so 2 CT conditional subtractions yield [0, L-1]. */
uECC_NOINLINE static void sc25519_reduce508(uECC_word_t *out,
                                            const uECC_word_t T[2 * uECC_X25519_WORDS]) {
    uECC_word_t Q[uECC_X25519_WORDS];
    uECC_word_t L_ram[uECC_X25519_WORDS];
    uECC_word_t P[2 * uECC_X25519_WORDS];
    uECC_word_t qL[2 * uECC_X25519_WORDS];
    unsigned i, step;

    for (i = 0; i < uECC_X25519_WORDS; ++i) {
        Q[i] = (uECC_word_t)((T[uECC_X25519_WORDS + i - 1u] >> (uECC_WORD_BITS - 4)) |
                             (T[uECC_X25519_WORDS + i] << 4));
    }
    ed25519_load_rom(L_ram, ed25519_L_mu);
    sc25519_mult256(P, Q, L_ram);

    ed25519_load_rom(L_ram, ed25519_L);
    sc25519_mult256(qL, P + uECC_X25519_WORDS, L_ram);

    uECC_vli_sub(out, T, qL, uECC_X25519_WORDS);

    for (step = 0; step < 2u; ++step) {
        uECC_word_t borrow = uECC_vli_sub(Q, out, L_ram, uECC_X25519_WORDS);
        uECC_word_t mask = (uECC_word_t)0 - borrow;
        uECC_BARRIER_G(mask);
        for (i = 0; i < uECC_X25519_WORDS; ++i) {
            out[i] = (uECC_word_t)((out[i] & mask) | (Q[i] & (uECC_word_t)~mask));
        }
    }
}

/* Constant-time reduce a 64-byte (512-bit) little-endian integer modulo L. */
uECC_NOINLINE static void sc25519_reduce64(uint8_t out[32], const uint8_t in[64]) {
    uECC_word_t xlo[uECC_X25519_WORDS];
    uECC_word_t xhi[uECC_X25519_WORDS];
    uECC_word_t r1[uECC_X25519_WORDS];
    uECC_word_t T[2 * uECC_X25519_WORDS];
    uECC_word_t carry;
    unsigned i;

    sc25519_from_bytes(xlo, in);
    sc25519_from_bytes(xhi, in + 32);
    sc25519_reduce256(xhi);
    ed25519_load_rom(r1, ed25519_L_R1);
    sc25519_mult256(T, xhi, r1);

    carry = uECC_vli_add(T, T, xlo, uECC_X25519_WORDS);
    for (i = uECC_X25519_WORDS; i < 2u * uECC_X25519_WORDS; ++i) {
        uECC_word_t sum = (uECC_word_t)(T[i] + carry);
        carry = (uECC_word_t)uECC_WORD_LT(sum, carry);
        T[i] = sum;
    }

    sc25519_reduce508(xlo, T);
    fe25519_to_bytes(out, xlo);
}

/* Constant-time out = (r + k * a) mod L for k < L, a < 2^255, r < L. */
uECC_NOINLINE static void sc25519_muladd(uint8_t out[32],
                                         const uint8_t k[32],
                                         const uint8_t a[32],
                                         const uint8_t r[32]) {
    uECC_word_t kw[uECC_X25519_WORDS];
    uECC_word_t aw[uECC_X25519_WORDS];
    uECC_word_t rw[uECC_X25519_WORDS];
    uECC_word_t T[2 * uECC_X25519_WORDS];
    uECC_word_t carry;
    unsigned i;

    sc25519_from_bytes(kw, k);
    sc25519_from_bytes(aw, a);
    sc25519_from_bytes(rw, r);
    sc25519_mult256(T, kw, aw);

    carry = uECC_vli_add(T, T, rw, uECC_X25519_WORDS);
    for (i = uECC_X25519_WORDS; i < 2u * uECC_X25519_WORDS; ++i) {
        uECC_word_t sum = (uECC_word_t)(T[i] + carry);
        carry = (uECC_word_t)uECC_WORD_LT(sum, carry);
        T[i] = sum;
    }

    sc25519_reduce508(kw, T);
    fe25519_to_bytes(out, kw);
}

/* Returns 1 iff little-endian 32-byte scalar s satisfies 0 <= s < L. */
static int sc25519_is_canonical(const uint8_t s[32]) {
    uECC_word_t sw[uECC_X25519_WORDS];
    uECC_word_t L_ram[uECC_X25519_WORDS];
    uECC_word_t tmp[uECC_X25519_WORDS];
    sc25519_from_bytes(sw, s);
    ed25519_load_rom(L_ram, ed25519_L);
    return (uECC_vli_sub(tmp, sw, L_ram, uECC_X25519_WORDS) != 0);
}

/* ---- Extended Twisted Edwards Point Operations ---- */

/* Extended projective cached addition (a = -1): cached = (Y+X, Y-X, 2*Z, 2*d*T).
   8M when need_T, 7M when !need_T. Complete and unified. */
uECC_NOINLINE static void ed25519_ge_add_cached(uECC_word_t *X,
                                                uECC_word_t *Y,
                                                uECC_word_t *Z,
                                                uECC_word_t *T,
                                                const uECC_word_t *cached,
                                                uECC_word_t *t0,
                                                uECC_word_t *t1,
                                                uECC_word_t *t2,
                                                int need_T) {
    fe25519_addsub(t0, t1, Y, X);                         /* Y1 + X1, Y1 - X1 */
    fe25519_mul(t0, t0, cached);                          /* B = (Y1 + X1) * (Y2 + X2) */
    fe25519_mul(t1, t1, cached + uECC_X25519_WORDS);      /* A = (Y1 - X1) * (Y2 - X2) */
    fe25519_mul(t2, T, cached + 3u * uECC_X25519_WORDS);  /* C = T1 * (2*d*T2) */
    fe25519_mul(T, Z, cached + 2u * uECC_X25519_WORDS);   /* D = Z1 * (2*Z2) */
    fe25519_addsub(Y, X, t0, t1);                         /* Y = H = B + A, X = E = B - A */
    fe25519_addsub(t0, t1, T, t2);                        /* t0 = G = D + C, t1 = F = D - C */
    if (need_T) {
        fe25519_mul(T, X, Y);                             /* T' = E * H */
    }
    fe25519_mul(X, X, t1);                                /* X' = E * F */
    fe25519_mul(Y, t0, Y);                                /* Y' = G * H */
    fe25519_mul(Z, t1, t0);                               /* Z' = F * G */
}

static void ed25519_ge_to_cached(uECC_word_t *cached,
                                 const uECC_word_t *X,
                                 const uECC_word_t *Y,
                                 const uECC_word_t *Z,
                                 const uECC_word_t *T,
                                 const uECC_word_t *d2) {
    fe25519_addsub(cached, cached + uECC_X25519_WORDS, Y, X);
    fe25519_add(cached + 2u * uECC_X25519_WORDS, Z, Z);
    fe25519_mul(cached + 3u * uECC_X25519_WORDS, T, d2);
}

/* Encode projective Ed25519 point (X : Y : Z) to canonical 32-byte RFC 8032 format. */
#if uECC_X25519_USE_SAFEGCD && uECC_PUB_INV_DISTINCT
uECC_NOINLINE static void ed25519_ge_to_bytes_internal(uint8_t out[32],
                                                       const uECC_word_t *X,
                                                       const uECC_word_t *Y,
                                                       const uECC_word_t *Z,
                                                       int pub) {
    uECC_word_t recip[uECC_X25519_WORDS];
    uECC_word_t x[uECC_X25519_WORDS];
    uECC_word_t y[uECC_X25519_WORDS];

    fe25519_inv_internal(recip, Z, pub);
    fe25519_mul(x, X, recip);
    fe25519_mul(y, Y, recip);
    fe25519_canonical(x);
    fe25519_canonical(y);
    fe25519_to_bytes(out, y);
    out[31] |= (uint8_t)((x[0] & 1u) << 7);
}
#define ed25519_ge_to_bytes(out, X, Y, Z)     ed25519_ge_to_bytes_internal((out), (X), (Y), (Z), 0)
#define ed25519_ge_to_bytes_pub(out, X, Y, Z) ed25519_ge_to_bytes_internal((out), (X), (Y), (Z), 1)
#else
uECC_NOINLINE static void ed25519_ge_to_bytes(uint8_t out[32],
                                              const uECC_word_t *X,
                                              const uECC_word_t *Y,
                                              const uECC_word_t *Z) {
    uECC_word_t recip[uECC_X25519_WORDS];
    uECC_word_t x[uECC_X25519_WORDS];
    uECC_word_t y[uECC_X25519_WORDS];

    fe25519_inv(recip, Z);
    fe25519_mul(x, X, recip);
    fe25519_mul(y, Y, recip);
    fe25519_canonical(x);
    fe25519_canonical(y);
    fe25519_to_bytes(out, y);
    out[31] |= (uint8_t)((x[0] & 1u) << 7);
}
#define ed25519_ge_to_bytes_pub ed25519_ge_to_bytes
#endif

/* Strict RFC 8032 Section 5.1.3 point decoding: rejects y >= p, non-curve points,
   and non-canonical negative zero (x == 0 && sign == 1). Returns 1 on success. */
uECC_NOINLINE static int ed25519_ge_from_bytes(uECC_word_t *X,
                                               uECC_word_t *Y,
                                               uECC_word_t *Z,
                                               uECC_word_t *T,
                                               const uint8_t s[32]) {
    uECC_word_t p[uECC_X25519_WORDS];
    uECC_word_t u[uECC_X25519_WORDS];
    uECC_word_t v[uECC_X25519_WORDS];
    uECC_word_t v3[uECC_X25519_WORDS];
    uECC_word_t tmp[uECC_X25519_WORDS];
    uint8_t sign = (uint8_t)(s[31] >> 7);
    wordcount_t i;

    /* Load y with bit 255 cleared and enforce canonical y < p = 2^255 - 19. */
    fe25519_from_bytes(Y, s);
    p[0] = (uECC_word_t)(~((uECC_word_t)18u));
    for (i = 1; i < uECC_X25519_WORDS - 1; ++i) {
        p[i] = (uECC_word_t)(~((uECC_word_t)0u));
    }
    p[uECC_X25519_WORDS - 1] = (uECC_word_t)(HIGH_BIT_SET - 1u);
    if (uECC_vli_sub(tmp, Y, p, uECC_X25519_WORDS) == 0) {
        return 0; /* y >= p: non-canonical encoding */
    }

    /* u = y^2 - 1, v = d * y^2 + 1 */
    uECC_vli_clear(Z, uECC_X25519_WORDS);
    Z[0] = 1u;
    fe25519_sq(tmp, Y);                    /* y^2 */
    fe25519_sub(u, tmp, Z);                /* u = y^2 - 1 */
    ed25519_load_rom(v, ed25519_d);
    fe25519_mul(v, v, tmp);                /* d * y^2 */
    fe25519_add(v, v, Z);                  /* v = d * y^2 + 1 */

    /* Candidate x = u * v^3 * (u * v^7)^((p - 5) / 8) */
    fe25519_sq(v3, v);                     /* v^2 */
    fe25519_mul(v3, v3, v);                /* v^3 */
    fe25519_sq(tmp, v3);                   /* v^6 */
    fe25519_mul(tmp, tmp, v);              /* v^7 */
    fe25519_mul(tmp, tmp, u);              /* u * v^7 */
    fe25519_pow22523(X, tmp);              /* (u * v^7)^((p - 5) / 8) */
    fe25519_mul(X, X, u);
    fe25519_mul(X, X, v3);                 /* candidate x */

    /* Verify v * x^2 == +/- u */
    fe25519_sq(tmp, X);
    fe25519_mul(v3, tmp, v);               /* v3 = v * x^2 */
    fe25519_sub(tmp, v3, u);
    if (!fe25519_is_zero(tmp)) {
        fe25519_add(tmp, v3, u);
        if (!fe25519_is_zero(tmp)) {
            return 0; /* not on curve */
        }
        ed25519_load_rom(tmp, ed25519_sqrt_m1);
        fe25519_mul(X, X, tmp);
    }

    fe25519_canonical(X);
    if (fe25519_is_zero(X)) {
        if (sign) {
            return 0; /* RFC 8032 Section 5.1.3: x == 0 with sign == 1 is invalid */
        }
    } else if ((uint8_t)(X[0] & 1u) != sign) {
        fe25519_neg(X, X);
    }

    fe25519_mul(T, X, Y);
    return 1;
}

/* ---- Constant-Time Fixed-Base Ed25519 Scalar Multiplication ([scalar]B) ---- */

#if !uECC_X25519_COMB
/* Zero-table constant-time signed-binary base-point multiplication for L0-L2.
   Works for any 255-bit scalar 0 <= scalar < 2^255 using only the single Niels point B. */
uECC_NOINLINE static void ed25519_scalarmult_base_bin(uECC_word_t *X,
                                                      uECC_word_t *Y,
                                                      uECC_word_t *Z,
                                                      const uint8_t scalar[32]) {
    uint8_t m[32];
    uECC_word_t T[uECC_X25519_WORDS];
    uECC_word_t B_niels[3 * uECC_X25519_WORDS];
    uECC_word_t niels[3 * uECC_X25519_WORDS];
    uECC_word_t t0[uECC_X25519_WORDS], t1[uECC_X25519_WORDS], t2[uECC_X25519_WORDS];
    uECC_word_t is_even = (uECC_word_t)((scalar[0] & 1u) ^ 1u);
    int i;
    unsigned u;

    for (u = 0; u < 31u; ++u) {
        m[u] = (uint8_t)((scalar[u] >> 1) | (scalar[u + 1u] << 7));
    }
    m[31] = (uint8_t)(((scalar[31] & 0x7Fu) >> 1) | 0x40u); /* bit 254 = 1 */

    ed25519_load_niels_rom(B_niels, ed25519_B_odd);

    /* Identity (0 : z : z : 0) with random projective Z if an RNG is set. */
    uECC_vli_clear(X, uECC_X25519_WORDS);
    (void)fe25519_random_z(Z);
    uECC_vli_set(Y, Z, uECC_X25519_WORDS);
    uECC_vli_clear(T, uECC_X25519_WORDS);

    for (i = 254; i >= 0; --i) {
        uECC_word_t neg = (uECC_word_t)(((m[i >> 3] >> (i & 7)) & 1u) ^ 1u);
        uECC_word_t nmask = (uECC_word_t)0 - neg;
        if (i < 254) {
            ed25519_ge_dbl(X, Y, Z, T, t0, t1, t2, 1);
        }
        for (u = 0; u < 3u * uECC_X25519_WORDS; ++u) {
            niels[u] = B_niels[u];
        }
        fe25519_cswap(niels, niels + uECC_X25519_WORDS, neg);
        fe25519_neg(t0, niels + 2u * uECC_X25519_WORDS);
        uECC_BARRIER_G(nmask);
        for (u = 0; u < uECC_X25519_WORDS; ++u) {
            uECC_word_t *d = niels + 2u * uECC_X25519_WORDS + u;
            *d ^= (uECC_word_t)((*d ^ t0[u]) & nmask);
        }
        ed25519_ge_add_niels(X, Y, Z, T, niels, t0, t1, t2, 1, 1);
    }

    /* Adjust [scalar + is_even]B -> [scalar]B by adding (-B if is_even else O). */
    {
        uECC_word_t mask = (uECC_word_t)0 - is_even;
        /* Form -B = (ym, yp, -d2xy) in B_niels. */
        fe25519_cswap(B_niels, B_niels + uECC_X25519_WORDS, 1u);
        fe25519_neg(B_niels + 2u * uECC_X25519_WORDS, B_niels + 2u * uECC_X25519_WORDS);
        uECC_BARRIER_G(mask);
        for (u = 0; u < 3u * uECC_X25519_WORDS; ++u) {
            uECC_word_t id_w = (u == 0 || u == (unsigned)uECC_X25519_WORDS) ? (uECC_word_t)1u : (uECC_word_t)0u;
            niels[u] = (uECC_word_t)((B_niels[u] & mask) | (id_w & (uECC_word_t)~mask));
        }
    }
    ed25519_ge_add_niels(X, Y, Z, T, niels, t0, t1, t2, 0, 1);
}
#endif /* !uECC_X25519_COMB */

uECC_NOINLINE static void ed25519_scalarmult_base_bytes(uint8_t out[32],
                                                        const uint8_t scalar[32]) {
    uECC_word_t X[uECC_X25519_WORDS];
    uECC_word_t Y[uECC_X25519_WORDS];
    uECC_word_t Z[uECC_X25519_WORDS];
#if uECC_X25519_COMB
    ed25519_scalarmult_base_comb(X, Y, Z, scalar, 1);
#else
    ed25519_scalarmult_base_bin(X, Y, Z, scalar);
#endif
    ed25519_ge_to_bytes(out, X, Y, Z);
}

/* ---- Variable-Time Multi-Scalar Multiplication ([s]B + [k](-A)) via On-the-Fly wMOF ---- */

static uint8_t ed25519_wmof_byte(const uint8_t k[32], int idx) {
    return (idx >= 0 && idx < 32) ? k[idx] : 0u;
}

static int8_t ed25519_wmof_next(const uint8_t k[32], int *pos, uint8_t w) {
    int i = *pos;
    int lo, bi;
    uint8_t b;
    unsigned v;
    uint8_t got;
    int d;

    if (i < 0) {
        return 0;
    }
    bi = i >> 3;
    b = (uint8_t)(i & 7);
    for (;;) {
        uint8_t cur = ed25519_wmof_byte(k, bi);
        uint8_t prev = ed25519_wmof_byte(k, bi - 1);
        uint8_t x = (uint8_t)(cur ^ (uint8_t)((cur << 1) | (prev >> 7)));
        uint8_t m = (uint8_t)(1u << b);
        x &= (uint8_t)(((unsigned)m << 1) - 1u);
        if (x) {
#if (uECC_PLATFORM == uECC_x86_64) && uECC_HAVE_GNU_ASM
            b = (uint8_t)(31 - __builtin_clz((unsigned)x));
#else
            while (!(x & m)) {
                m >>= 1;
                --b;
            }
#endif
            break;
        }
        if (bi == 0) {
            *pos = -1;
            return 0;
        }
        --bi;
        b = 7u;
    }
    i = (bi << 3) + (int)b;
    lo = i - (int)w + 1;
    if (lo > 0) {
        int s0 = lo - 1;
        bi = s0 >> 3;
        b = (uint8_t)(s0 & 7);
        v = 0;
        got = 0;
        while (got <= w) {
            v |= (unsigned)(ed25519_wmof_byte(k, bi) >> b) << got;
            got = (uint8_t)(got + 8u - b);
            b = 0;
            ++bi;
        }
    } else {
        v = (unsigned)k[0] << (unsigned)(1 - lo);
    }
    v &= (2u << w) - 1u;
    d = (int)(v >> 1) + (int)(v & 1u) - (int)((v >> w) << w);
    while (!(d & 1)) {
        d /= 2;
        ++lo;
    }
    *pos = lo;
    return (int8_t)d;
}

#define uECC_ED25519_VERIFY_A_PTS (1 << (uECC_ED25519_VERIFY_WA - 2))

/* Computes (X : Y : Z) = [s]B + [k](-A) where A = (Ax, Ay, 1, At) is affine.
   Public-data only (variable time). Zero digit buffers (on-the-fly wMOF). */
uECC_NOINLINE static void ed25519_double_scalarmult_vartime(uECC_word_t *X,
                                                            uECC_word_t *Y,
                                                            uECC_word_t *Z,
                                                            const uint8_t s[32],
                                                            const uint8_t k[32],
                                                            const uECC_word_t *Ax,
                                                            const uECC_word_t *Ay,
                                                            const uECC_word_t *At) {
    uECC_word_t T[uECC_X25519_WORDS];
#if (uECC_PLATFORM == uECC_pic18) && (uECC_ED25519_VERIFY_A_PTS > 2)
    /* Keep each auto array <= 128 B so XC8 fits every object inside a 256-byte RAM bank. */
    uECC_word_t tabA0[4 * uECC_X25519_WORDS];
    uECC_word_t tabA1[4 * uECC_X25519_WORDS];
    uECC_word_t tabA2[4 * uECC_X25519_WORDS];
    uECC_word_t tabA3[4 * uECC_X25519_WORDS];
    uECC_word_t *const tabA_ptrs[4] = { tabA0, tabA1, tabA2, tabA3 };
    #define uECC_ED25519_TABA(idx) (tabA_ptrs[(idx)])
#else
    uECC_word_t tabA[uECC_ED25519_VERIFY_A_PTS * 4 * uECC_X25519_WORDS];
    #define uECC_ED25519_TABA(idx) (tabA + (idx) * 4u * uECC_X25519_WORDS)
#endif
    uECC_word_t work[4 * uECC_X25519_WORDS];
    uECC_word_t t0[uECC_X25519_WORDS], t1[uECC_X25519_WORDS], t2[uECC_X25519_WORDS];
    uECC_word_t d2[uECC_X25519_WORDS];
    int spos = 256, kpos = 256, i;
    int8_t sd, kd;

#if asm_x25519_x64_ifma
    if (uECC_X64_HAS_IFMA()) {
        x64_ed25519_double_scalarmult_ifma(X, Y, Z, s, k, Ax, Ay, At,
                                           ed25519_B_odd,
                                           (uint8_t)uECC_ED25519_VERIFY_WB,
                                           (uint8_t)uECC_ED25519_VERIFY_WA,
                                           ed25519_wmof_next);
        return;
    }
#endif
    ed25519_load_rom(d2, ed25519_2d);

    /* tabA[0] = -A = (-Ax, Ay, 1, -At) in cached form (Y+X, Y-X, 2*Z, 2*d*T). */
    fe25519_neg(X, Ax);
    fe25519_neg(T, At);
    uECC_vli_set(Y, Ay, uECC_X25519_WORDS);
    uECC_vli_clear(Z, uECC_X25519_WORDS);
    Z[0] = 1u;
    ed25519_ge_to_cached(uECC_ED25519_TABA(0u), X, Y, Z, T, d2);

#if (uECC_ED25519_VERIFY_A_PTS > 1)
    {
        /* Precompute odd multiples {3, 5, ..., 2^(wA-1)-1} * (-A) via work = 2*(-A),
           reusing work and (X, Y, Z, T) to save 256 B of stack across all targets. */
        unsigned j;

        ed25519_ge_dbl(X, Y, Z, T, t0, t1, t2, 1); /* 2*(-A) */
        ed25519_ge_to_cached(work, X, Y, Z, T, d2);

        /* Reload -A into (X, Y, Z, T) and step by +2*(-A). */
        fe25519_neg(X, Ax);
        fe25519_neg(T, At);
        uECC_vli_set(Y, Ay, uECC_X25519_WORDS);
        uECC_vli_clear(Z, uECC_X25519_WORDS);
        Z[0] = 1u;

        for (j = 1u; j < (unsigned)uECC_ED25519_VERIFY_A_PTS; ++j) {
            ed25519_ge_add_cached(X, Y, Z, T, work, t0, t1, t2, 1);
            ed25519_ge_to_cached(uECC_ED25519_TABA(j), X, Y, Z, T, d2);
        }
    }
#endif

    /* Identity (0 : 1 : 1 : 0). */
    uECC_vli_clear(X, uECC_X25519_WORDS);
    uECC_vli_clear(Y, uECC_X25519_WORDS);
    Y[0] = 1u;
    uECC_vli_clear(Z, uECC_X25519_WORDS);
    Z[0] = 1u;
    uECC_vli_clear(T, uECC_X25519_WORDS);

#if uECC_SUPPORTS_x25519
    if (s) {
        sd = ed25519_wmof_next(s, &spos, uECC_ED25519_VERIFY_WB);
    } else {
        spos = -1;
        sd = 0;
    }
#else
    sd = ed25519_wmof_next(s, &spos, uECC_ED25519_VERIFY_WB);
#endif
    kd = ed25519_wmof_next(k, &kpos, uECC_ED25519_VERIFY_WA);
    i = (spos > kpos) ? spos : kpos;

    while (i >= 0) {
        int do_s = (i == spos);
        int do_k = (i == kpos);
        if (do_s) {
            int mag = (sd < 0) ? -sd : sd;
            unsigned idx = (unsigned)(mag >> 1);
            ed25519_load_niels_rom(work, ed25519_B_odd + idx * 3u * uECC_X25519_WORDS);
            if (sd < 0) {
                uECC_vli_set(t0, work, uECC_X25519_WORDS);
                uECC_vli_set(work, work + uECC_X25519_WORDS, uECC_X25519_WORDS);
                uECC_vli_set(work + uECC_X25519_WORDS, t0, uECC_X25519_WORDS);
                fe25519_neg(work + 2u * uECC_X25519_WORDS, work + 2u * uECC_X25519_WORDS);
            }
            ed25519_ge_add_niels(X, Y, Z, T, work, t0, t1, t2, do_k, 1);
            --spos;
            sd = ed25519_wmof_next(s, &spos, uECC_ED25519_VERIFY_WB);
        }
        if (do_k) {
            int mag = (kd < 0) ? -kd : kd;
            unsigned idx = (unsigned)(mag >> 1);
            const uECC_word_t *src = uECC_ED25519_TABA(idx);
            if (kd < 0) {
                uECC_vli_set(work, src + uECC_X25519_WORDS, uECC_X25519_WORDS);
                uECC_vli_set(work + uECC_X25519_WORDS, src, uECC_X25519_WORDS);
                uECC_vli_set(work + 2u * uECC_X25519_WORDS, src + 2u * uECC_X25519_WORDS, uECC_X25519_WORDS);
                fe25519_neg(work + 3u * uECC_X25519_WORDS, src + 3u * uECC_X25519_WORDS);
                src = work;
            }
            ed25519_ge_add_cached(X, Y, Z, T, src, t0, t1, t2, 0);
            --kpos;
            kd = ed25519_wmof_next(k, &kpos, uECC_ED25519_VERIFY_WA);
        }
        --i;
        if (i >= 0) {
            ed25519_ge_dbl(X, Y, Z, T, t0, t1, t2, (i == spos) || (i == kpos));
        }
    }
#undef uECC_ED25519_TABA
}

/* ---- RFC 8032 Signing & Verification ---- */

#if uECC_SUPPORT_ED25519_CONTEXT
static void ed25519_update_dom2(ed25519_sha512_ctx *sha,
                                int phflag,
                                const uint8_t *context,
                                uint8_t context_size) {
    /* Exact 32-byte RFC 8032 Section 5.1 domain string (no NUL terminator). */
    static const uint8_t dom2_prefix[32] = {
        'S','i','g','E','d','2','5','5','1','9',' ','n','o',' ',
        'E','d','2','5','5','1','9',' ','c','o','l','l','i','s','i','o','n','s'
    };
    uint8_t hdr[2];
    if (phflag < 0) {
        return;
    }
    hdr[0] = (uint8_t)phflag;
    hdr[1] = context_size;
    ed25519_sha512_update(sha, dom2_prefix, 32u);
    ed25519_sha512_update(sha, hdr, 2u);
    if (context_size > 0u) {
        ed25519_sha512_update(sha, context, (size_t)context_size);
    }
}
#endif /* uECC_SUPPORT_ED25519_CONTEXT */

uECC_NOINLINE static void ed25519_sign_internal(const uint8_t *private_key,
                                                const uint8_t *public_key_opt,
                                                const uint8_t *message,
                                                size_t message_size,
#if uECC_SUPPORT_ED25519_CONTEXT
                                                int phflag,
                                                const uint8_t *context,
                                                uint8_t context_size,
#endif
                                                uint8_t *signature) {
    ed25519_sha512_ctx sha;
    uint8_t az[64];
    uint8_t hram[64];
    uint8_t A_bytes[32];
    uint8_t r_bytes[32];
    uint8_t R_bytes[32];
    uint8_t k_bytes[32];
    uint8_t S_bytes[32];
    unsigned i;

    /* 1. Expand 32-byte seed -> (a, prefix) and clamp a per RFC 8032 Section 5.1.5. */
    ed25519_sha512_init(&sha);
    ed25519_sha512_update(&sha, private_key, 32u);
    ed25519_sha512_final(&sha, az);
    az[0] &= 248u;
    az[31] &= 127u;
    az[31] |= 64u;

    /* 2. Public key A (use caller's cached A if supplied, else derive [a]B). */
    if (public_key_opt) {
        for (i = 0; i < 32u; ++i) {
            A_bytes[i] = public_key_opt[i];
        }
    } else {
        ed25519_scalarmult_base_bytes(A_bytes, az);
    }

    /* 3. Nonce r = SHA-512([dom2] || prefix || M) mod L. */
    ed25519_sha512_init(&sha);
#if uECC_SUPPORT_ED25519_CONTEXT
    ed25519_update_dom2(&sha, phflag, context, context_size);
#endif
    ed25519_sha512_update(&sha, az + 32, 32u);
    if (message_size > 0u) {
        ed25519_sha512_update(&sha, message, message_size);
    }
    ed25519_sha512_final(&sha, hram);
    sc25519_reduce64(r_bytes, hram);

    /* 4. Commitment R = [r]B (constant time). */
    ed25519_scalarmult_base_bytes(R_bytes, r_bytes);

    /* 5. Challenge k = SHA-512([dom2] || R || A || M) mod L. */
    ed25519_sha512_init(&sha);
#if uECC_SUPPORT_ED25519_CONTEXT
    ed25519_update_dom2(&sha, phflag, context, context_size);
#endif
    ed25519_sha512_update(&sha, R_bytes, 32u);
    ed25519_sha512_update(&sha, A_bytes, 32u);
    if (message_size > 0u) {
        ed25519_sha512_update(&sha, message, message_size);
    }
    ed25519_sha512_final(&sha, hram);
    sc25519_reduce64(k_bytes, hram);

    /* 6. S = (r + k * a) mod L (constant time). */
    sc25519_muladd(S_bytes, k_bytes, az, r_bytes);

    for (i = 0; i < 32u; ++i) {
        signature[i] = R_bytes[i];
        signature[32u + i] = S_bytes[i];
    }
}

/* Returns 1 iff valid Ed25519 projective point (X : Y : Z) has small order dividing 8
   ([8]P == O). Since [8]P lies in the odd-order subgroup G_L (so (0, -1) of order 2 cannot
   occur) and ed25519_ge_dbl is complete with Z != 0, [8]P == O iff X_8 == 0 (mod p).
   Destroys (X, Y, Z) in place. */
uECC_NOINLINE static uint8_t ed25519_ge_is_small_order(uECC_word_t *X,
                                                       uECC_word_t *Y,
                                                       uECC_word_t *Z) {
    uECC_word_t t0[uECC_X25519_WORDS], t1[uECC_X25519_WORDS], t2[uECC_X25519_WORDS];
    uint8_t i;
    for (i = 0; i < 3u; ++i) {
        ed25519_ge_dbl(X, Y, Z, t0, t0, t1, t2, 0);
    }
    return (uint8_t)fe25519_is_zero(X);
}

uECC_NOINLINE static int ed25519_verify_internal(const uint8_t *public_key,
                                                 const uint8_t *message,
                                                 size_t message_size,
#if uECC_SUPPORT_ED25519_CONTEXT
                                                 int phflag,
                                                 const uint8_t *context,
                                                 uint8_t context_size,
#endif
                                                 const uint8_t *signature) {
    ed25519_sha512_ctx sha;
    uECC_word_t Ax[uECC_X25519_WORDS], Ay[uECC_X25519_WORDS];
    uECC_word_t Az[uECC_X25519_WORDS], At[uECC_X25519_WORDS];
    uECC_word_t Rx[uECC_X25519_WORDS], Ry[uECC_X25519_WORDS], Rz[uECC_X25519_WORDS];
    uint8_t hram[64];
    uint8_t k_bytes[32];
    uint8_t R_check[32];
    uint8_t diff = 0;
    unsigned i;

    /* 1. Reject non-canonical S >= L (RFC 8032 Section 5.1.7 / malleability). */
    if (!sc25519_is_canonical(signature + 32)) {
        return 0;
    }

    /* 2. Strictly decode public key A and reject small-order torsion keys ([8]A == O). */
    if (!ed25519_ge_from_bytes(Ax, Ay, Az, At, public_key)) {
        return 0;
    }
    uECC_vli_set(Rx, Ax, uECC_X25519_WORDS);
    uECC_vli_set(Ry, Ay, uECC_X25519_WORDS);
    if (ed25519_ge_is_small_order(Rx, Ry, Az)) {
        return 0;
    }

    /* 3. Compute k = SHA-512([dom2] || R || A || M) mod L. */
    ed25519_sha512_init(&sha);
#if uECC_SUPPORT_ED25519_CONTEXT
    ed25519_update_dom2(&sha, phflag, context, context_size);
#endif
    ed25519_sha512_update(&sha, signature, 32u);
    ed25519_sha512_update(&sha, public_key, 32u);
    if (message_size > 0u) {
        ed25519_sha512_update(&sha, message, message_size);
    }
    ed25519_sha512_final(&sha, hram);
    sc25519_reduce64(k_bytes, hram);

    /* 4. Compute R' = [S]B - [k]A, compare canonical encoding against signature[0..31],
          and reject small-order commitments ([8]R' == O). */
    ed25519_double_scalarmult_vartime(Rx, Ry, Rz, signature + 32, k_bytes, Ax, Ay, At);
    ed25519_ge_to_bytes_pub(R_check, Rx, Ry, Rz);

    for (i = 0; i < 32u; ++i) {
        diff |= (uint8_t)(R_check[i] ^ signature[i]);
    }
    if (diff != 0 || ed25519_ge_is_small_order(Rx, Ry, Rz)) {
        return 0;
    }
    return 1;
}

/* ---- Public Ed25519 API ---- */

void uECC_ed25519_public_key(const uint8_t *private_key, uint8_t *public_key) {
    ed25519_sha512_ctx sha;
    uint8_t az[64];

    ed25519_sha512_init(&sha);
    ed25519_sha512_update(&sha, private_key, 32u);
    ed25519_sha512_final(&sha, az);
    az[0] &= 248u;
    az[31] &= 127u;
    az[31] |= 64u;

    ed25519_scalarmult_base_bytes(public_key, az);
}

int uECC_ed25519_make_key(uint8_t *public_key, uint8_t *private_key) {
    if (!c25519_gen_random_key(private_key)) {
        return 0;
    }
    uECC_ed25519_public_key(private_key, public_key);
    return 1;
}

int uECC_ed25519_valid_public_key(const uint8_t *public_key) {
    uECC_word_t X[uECC_X25519_WORDS], Y[uECC_X25519_WORDS];
    uECC_word_t Z[uECC_X25519_WORDS], T[uECC_X25519_WORDS];
    if (!ed25519_ge_from_bytes(X, Y, Z, T, public_key)) {
        return 0;
    }
    return !ed25519_ge_is_small_order(X, Y, Z);
}

void uECC_ed25519_sign(const uint8_t *private_key,
                       const uint8_t *message,
                       size_t message_size,
                       uint8_t *signature) {
#if uECC_SUPPORT_ED25519_CONTEXT
    ed25519_sign_internal(private_key, 0, message, message_size, -1, 0, 0, signature);
#else
    ed25519_sign_internal(private_key, 0, message, message_size, signature);
#endif
}

void uECC_ed25519_sign_with_public_key(const uint8_t *private_key,
                                       const uint8_t *public_key,
                                       const uint8_t *message,
                                       size_t message_size,
                                       uint8_t *signature) {
#if uECC_SUPPORT_ED25519_CONTEXT
    ed25519_sign_internal(private_key, public_key, message, message_size, -1, 0, 0, signature);
#else
    ed25519_sign_internal(private_key, public_key, message, message_size, signature);
#endif
}

int uECC_ed25519_verify(const uint8_t *public_key,
                        const uint8_t *message,
                        size_t message_size,
                        const uint8_t *signature) {
#if uECC_SUPPORT_ED25519_CONTEXT
    return ed25519_verify_internal(public_key, message, message_size, -1, 0, 0, signature);
#else
    return ed25519_verify_internal(public_key, message, message_size, signature);
#endif
}

#if uECC_SUPPORT_ED25519_CONTEXT
void uECC_ed25519ctx_sign(const uint8_t *private_key,
                          const uint8_t *message,
                          size_t message_size,
                          const uint8_t *context,
                          uint8_t context_size,
                          uint8_t *signature) {
    ed25519_sign_internal(private_key, 0, message, message_size,
                          0, context, context_size, signature);
}

void uECC_ed25519ctx_sign_with_public_key(const uint8_t *private_key,
                                          const uint8_t *public_key,
                                          const uint8_t *message,
                                          size_t message_size,
                                          const uint8_t *context,
                                          uint8_t context_size,
                                          uint8_t *signature) {
    ed25519_sign_internal(private_key, public_key, message, message_size,
                          0, context, context_size, signature);
}

int uECC_ed25519ctx_verify(const uint8_t *public_key,
                           const uint8_t *message,
                           size_t message_size,
                           const uint8_t *context,
                           uint8_t context_size,
                           const uint8_t *signature) {
    return ed25519_verify_internal(public_key, message, message_size,
                                   0, context, context_size, signature);
}

void uECC_ed25519ph_sign(const uint8_t *private_key,
                         const uint8_t *message_hash,
                         const uint8_t *context,
                         uint8_t context_size,
                         uint8_t *signature) {
    ed25519_sign_internal(private_key, 0, message_hash, 64u,
                          1, context, context_size, signature);
}

void uECC_ed25519ph_sign_with_public_key(const uint8_t *private_key,
                                         const uint8_t *public_key,
                                         const uint8_t *message_hash,
                                         const uint8_t *context,
                                         uint8_t context_size,
                                         uint8_t *signature) {
    ed25519_sign_internal(private_key, public_key, message_hash, 64u,
                          1, context, context_size, signature);
}

int uECC_ed25519ph_verify(const uint8_t *public_key,
                          const uint8_t *message_hash,
                          const uint8_t *context,
                          uint8_t context_size,
                          const uint8_t *signature) {
    return ed25519_verify_internal(public_key, message_hash, 64u,
                                   1, context, context_size, signature);
}
#endif /* uECC_SUPPORT_ED25519_CONTEXT */

#if uECC_SUPPORTS_x25519
/* ---- RFC 7748 Section 4.1 Ed25519 -> X25519 Key Conversion ---- */

void uECC_ed25519_private_key_to_x25519(const uint8_t *ed25519_private_key,
                                        uint8_t *x25519_private_key) {
    ed25519_sha512_ctx sha;
    uint8_t az[64];
    unsigned i;

    ed25519_sha512_init(&sha);
    ed25519_sha512_update(&sha, ed25519_private_key, 32u);
    ed25519_sha512_final(&sha, az);
    az[0] &= 248u;
    az[31] &= 127u;
    az[31] |= 64u;
    for (i = 0; i < 32u; ++i) {
        x25519_private_key[i] = az[i];
    }
}

int uECC_ed25519_public_key_to_x25519(const uint8_t *ed25519_public_key,
                                      uint8_t *x25519_public_key) {
    uECC_word_t Ax[uECC_X25519_WORDS], Ay[uECC_X25519_WORDS];
    uECC_word_t Az[uECC_X25519_WORDS], At[uECC_X25519_WORDS];
    uECC_word_t Lx[uECC_X25519_WORDS], Ly[uECC_X25519_WORDS], Lz[uECC_X25519_WORDS];
    uECC_word_t one[uECC_X25519_WORDS], num[uECC_X25519_WORDS], den[uECC_X25519_WORDS];
    uint8_t L_bytes[32];

    /* 1. Strictly decode canonical Ed25519 point A. */
    if (!ed25519_ge_from_bytes(Ax, Ay, Az, At, ed25519_public_key)) {
        return 0;
    }

    /* 2. Reject x == 0 points: identity (0, 1) [so 1 - y != 0] and order-2 (0, -1). */
    if (fe25519_is_zero(Ax)) {
        return 0;
    }

    /* 3. Strict prime-order subgroup check: order(A) == L iff A != O and [L]A == O.
          Rejects all 8 small-order torsion points AND all mixed-order points. */
    ed25519_load_rom(Lx, ed25519_L);
    fe25519_to_bytes(L_bytes, Lx);
    ed25519_double_scalarmult_vartime(Lx, Ly, Lz, (const uint8_t *)0, L_bytes, Ax, Ay, At);
    fe25519_sub(Ly, Ly, Lz);
    if (!fe25519_is_zero(Lx) || !fe25519_is_zero(Ly)) {
        return 0; /* non-trivial torsion component */
    }

    /* 4. Birational map u = (1 + y) / (1 - y) mod (2^255 - 19). */
    uECC_vli_clear(one, uECC_X25519_WORDS);
    one[0] = 1u;
    fe25519_addsub(num, den, one, Ay); /* num = 1 + y, den = 1 - y */
    fe25519_inv_pub(Lx, den);
    fe25519_mul(num, num, Lx);
    fe25519_canonical(num);
    fe25519_to_bytes(x25519_public_key, num);
    return 1;
}
#endif /* uECC_SUPPORTS_x25519 */

#endif /* _UECC_ED25519_H_ */
