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

uECC_MAYBE_UNUSED static void ed25519_load_niels_rom(uECC_word_t *dst, const uECC_word_t *src_rom) {
    unsigned i;
    for (i = 0; i < 3u * uECC_X25519_WORDS; ++i) {
        dst[i] = uECC_COMB_READ_WORD(src_rom + i);
    }
}


#if uECC_LOW_RAM_CT
uECC_NOINLINE
#endif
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
#if uECC_HAS_WEIERSTRASS || (!asm_fe25519_mul && !uECC_X25519_X64_ASM && !uECC_ARM64_ASM && !((uECC_WORD_SIZE == 8) && SUPPORTS_INT128 && (uECC_OPTIMIZATION_LEVEL >= 1)))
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

#if uECC_SC25519_FOLD
/* Constant-time conditional add of L to out[0..uECC_X25519_WORDS-1] if cond != 0,
   using dead scratch[0..uECC_X25519_WORDS-1] to hold (L & mask). */
static void sc25519_cadd_L(uECC_word_t *out, uECC_word_t *scratch, uECC_word_t cond) {
    uECC_word_t mask = FE25519_BIT_MASK(cond);
    unsigned i;
    uECC_BARRIER_G(mask);
    for (i = 0; i < uECC_X25519_WORDS; ++i) {
        scratch[i] = (uECC_word_t)(uECC_COMB_READ_WORD(ed25519_L + i) & mask);
    }
    uECC_vli_add(out, out, scratch, uECC_X25519_WORDS);
}

/* Constant-time half-width folded reduction of any 512-bit integer T < 2^512 modulo
   L = 2^252 + c (c = ed25519_L_c < 2^125). Safe when out == T.
   Using 2^252 == -c (mod L):
     Fold 1: P1 = (T >> 252) * c         (260x125 -> <= 385 bits)
     Fold 2: P2 = (P1 >> 252) * c        (133x125 -> <= 257 bits, q2 = P2 >> 252 <= 27)
     Combine: R1 = (T mod 2^252) + (P2 mod 2^252) - (P1 mod 2^252) + borrow1 * L  in [0, 2^253-2]
     Final:  q = q2 + (R1 >> 252) <= 28; out = (R1 mod 2^252) - q * c + borrow2 * L  in [0, L-1]. */
#if uECC_LOW_RAM_CT
uECC_CT_NOINLINE
#else
uECC_NOINLINE
#endif
static void sc25519_reduce512(uECC_word_t *out,
                              const uECC_word_t T[2 * uECC_X25519_WORDS]) {
    enum {
        W = uECC_X25519_WORDS,
        HW = uECC_X25519_WORDS / 2
    };
    const uECC_word_t top4_mask = (uECC_word_t)(((uECC_word_t)1u << (uECC_WORD_BITS - 4)) - 1u);
    uECC_word_t Lc[HW];
    uECC_word_t P1[W + HW + 1];
    uECC_word_t P2[W + 1];
    uECC_word_t q2, h3, q, borrow;
    unsigned i, j;

    for (j = 0; j < (unsigned)HW; ++j) {
        Lc[j] = uECC_COMB_READ_WORD(ed25519_L_c + j);
    }

#if (uECC_PLATFORM == uECC_pic18)
    /* On PIC18, uECC_vli_mult(..., HW=16) dispatches to the fast looped MULWF asm
       (3 x 16x16 = 0.75 of one 32x32 mult), avoiding slow XC8 nested C byte loops. */
    {
        uECC_word_t H[HW];
        uECC_word_t carry, htop;

        /* Fold 1 low half: P1[0..W-1] = H1_lo[0..HW-1] * c */
        for (i = 0; i < (unsigned)HW; ++i) {
            H[i] = (uECC_word_t)((T[(unsigned)W + i - 1u] >> (uECC_WORD_BITS - 4)) |
                                 (T[(unsigned)W + i] << 4));
        }
        uECC_vli_mult(P1, H, Lc, HW);

        /* Fold 1 high half: P2[0..W-1] = H1_hi[0..HW-1] * c, accumulate at P1[HW..W+HW] */
        for (i = 0; i < (unsigned)HW; ++i) {
            H[i] = (uECC_word_t)((T[(unsigned)W + (unsigned)HW + i - 1u] >> (uECC_WORD_BITS - 4)) |
                                 (T[(unsigned)W + (unsigned)HW + i] << 4));
        }
        uECC_vli_mult(P2, H, Lc, HW);
        carry = uECC_vli_add(P1 + HW, P1 + HW, P2, HW);
        for (j = 0; j < (unsigned)HW; ++j) {
            uECC_dword_t s = (uECC_dword_t)P2[(unsigned)HW + j] + (uECC_dword_t)carry;
            P1[(unsigned)W + j] = (uECC_word_t)s;
            carry = (uECC_word_t)(s >> uECC_WORD_BITS);
        }
        P1[(unsigned)W + (unsigned)HW] = carry;

        /* Fold 1 top 4-bit nibble: htop = T[2*W - 1] >> 4 (<= 15), add htop * c at P1[W..W+HW] */
        htop = (uECC_word_t)(T[2u * (unsigned)W - 1u] >> (uECC_WORD_BITS - 4));
        carry = 0;
        for (j = 0; j < (unsigned)HW; ++j) {
            uECC_dword_t prod = (uECC_dword_t)(uECC_MUL_WORD(htop, Lc[j]) +
                                (uECC_dword_t)P1[(unsigned)W + j] + (uECC_dword_t)carry);
            P1[(unsigned)W + j] = (uECC_word_t)prod;
            carry = (uECC_word_t)(prod >> uECC_WORD_BITS);
        }
        P1[(unsigned)W + (unsigned)HW] = (uECC_word_t)(P1[(unsigned)W + (unsigned)HW] + carry);

        /* Fold 2: P2[0..W] = H2 * c, where H2 = P1 >> 252 (HW bytes + htop <= 20). */
        for (i = 0; i < (unsigned)HW; ++i) {
            H[i] = (uECC_word_t)((P1[(unsigned)W + i - 1u] >> (uECC_WORD_BITS - 4)) |
                                 (P1[(unsigned)W + i] << 4));
        }
        htop = (uECC_word_t)((P1[(unsigned)W + (unsigned)HW - 1u] >> (uECC_WORD_BITS - 4)) |
                             (P1[(unsigned)W + (unsigned)HW] << 4));
        uECC_vli_mult(P2, H, Lc, HW);
        carry = 0;
        for (j = 0; j < (unsigned)HW; ++j) {
            uECC_dword_t prod = (uECC_dword_t)(uECC_MUL_WORD(htop, Lc[j]) +
                                (uECC_dword_t)P2[(unsigned)HW + j] + (uECC_dword_t)carry);
            P2[(unsigned)HW + j] = (uECC_word_t)prod;
            carry = (uECC_word_t)(prod >> uECC_WORD_BITS);
        }
        P2[(unsigned)W] = carry;
    }
#else
    /* Fold 1: P1 = H1 * c, where H1 = T >> 252 (W + 1 words, top word <= 15). */
    for (i = 0; i < (unsigned)(W + HW + 1); ++i) {
        P1[i] = 0;
    }
    for (i = 0; i <= (unsigned)W; ++i) {
        uECC_word_t ai = (uECC_word_t)((i < (unsigned)W)
            ? ((T[(unsigned)W + i - 1u] >> (uECC_WORD_BITS - 4)) |
               (T[(unsigned)W + i] << 4))
            : (T[2u * (unsigned)W - 1u] >> (uECC_WORD_BITS - 4)));
        uECC_word_t carry = 0;
        for (j = 0; j < (unsigned)HW; ++j) {
#if (uECC_WORD_SIZE == 8) && !SUPPORTS_INT128
            uECC_word_t r0 = P1[i + j], r1 = 0, r2 = 0;
            muladd(ai, Lc[j], &r0, &r1, &r2);
            r0 += carry;
            carry = (uECC_word_t)(r1 + (uECC_word_t)uECC_WORD_LT(r0, carry));
            P1[i + j] = r0;
#else
            uECC_dword_t prod = (uECC_dword_t)(uECC_MUL_WORD(ai, Lc[j]) +
                                (uECC_dword_t)P1[i + j] + (uECC_dword_t)carry);
            P1[i + j] = (uECC_word_t)prod;
            carry = (uECC_word_t)(prod >> uECC_WORD_BITS);
#endif
        }
        P1[i + (unsigned)HW] = carry;
    }

    /* Fold 2: P2 = H2 * c, where H2 = P1 >> 252 (HW + 1 words, top word <= 20). */
    for (i = 0; i < (unsigned)(W + 1); ++i) {
        P2[i] = 0;
    }
    for (i = 0; i <= (unsigned)HW; ++i) {
        uECC_word_t ai = (uECC_word_t)((P1[(unsigned)W + i - 1u] >> (uECC_WORD_BITS - 4)) |
                                       (P1[(unsigned)W + i] << 4));
        uECC_word_t carry = 0;
        for (j = 0; j < (unsigned)HW; ++j) {
#if (uECC_WORD_SIZE == 8) && !SUPPORTS_INT128
            uECC_word_t r0 = P2[i + j], r1 = 0, r2 = 0;
            muladd(ai, Lc[j], &r0, &r1, &r2);
            r0 += carry;
            carry = (uECC_word_t)(r1 + (uECC_word_t)uECC_WORD_LT(r0, carry));
            P2[i + j] = r0;
#else
            uECC_dword_t prod = (uECC_dword_t)(uECC_MUL_WORD(ai, Lc[j]) +
                                (uECC_dword_t)P2[i + j] + (uECC_dword_t)carry);
            P2[i + j] = (uECC_word_t)prod;
            carry = (uECC_word_t)(prod >> uECC_WORD_BITS);
#endif
        }
        P2[i + (unsigned)HW] = carry;
    }
#endif

    /* Extract q2 = P2 >> 252 (<= 27) and mask P1, P2, X0 to 252 bits. */
    q2 = (uECC_word_t)((P2[(unsigned)W - 1u] >> (uECC_WORD_BITS - 4)) |
                       (P2[(unsigned)W] << 4));
    P1[(unsigned)W - 1u] &= top4_mask;
    P2[(unsigned)W - 1u] &= top4_mask;

    uECC_vli_set(out, T, uECC_X25519_WORDS);
    out[(unsigned)W - 1u] &= top4_mask;

    /* out = (X0 + P2_lo) - P1_lo + borrow1 * L, lying in [0, 2^253 - 2]. */
    uECC_vli_add(out, out, P2, uECC_X25519_WORDS);
    borrow = uECC_vli_sub(out, out, P1, uECC_X25519_WORDS);
    sc25519_cadd_L(out, P1, borrow);

    /* Final fold: h3 = out >> 252 in {0, 1}, q = q2 + h3 <= 28.
       out_lo - q*c lies in (-L, L), so one CT add of L lands in [0, L - 1]. */
    h3 = (uECC_word_t)(out[(unsigned)W - 1u] >> (uECC_WORD_BITS - 4));
    out[(unsigned)W - 1u] &= top4_mask;
    q = (uECC_word_t)(q2 + h3);

    {
        uECC_word_t carry = 0;
        for (j = 0; j < (unsigned)HW; ++j) {
#if (uECC_WORD_SIZE == 8) && !SUPPORTS_INT128
            uECC_word_t r0 = carry, r1 = 0, r2 = 0;
            muladd(Lc[j], q, &r0, &r1, &r2);
            P1[j] = r0;
            carry = r1;
#else
            uECC_dword_t prod = (uECC_dword_t)(uECC_MUL_WORD(Lc[j], q) + (uECC_dword_t)carry);
            P1[j] = (uECC_word_t)prod;
            carry = (uECC_word_t)(prod >> uECC_WORD_BITS);
#endif
        }
        P1[(unsigned)HW] = carry;
        for (j = (unsigned)HW + 1u; j < (unsigned)W; ++j) {
            P1[j] = 0;
        }
    }

    borrow = uECC_vli_sub(out, out, P1, uECC_X25519_WORDS);
    sc25519_cadd_L(out, P1, borrow);
}

/* Constant-time reduce a 64-byte (512-bit) little-endian integer modulo L. */
#if uECC_LOW_RAM_CT
uECC_CT_NOINLINE
#else
uECC_NOINLINE
#endif
static void sc25519_reduce64(uint8_t out[32], const uint8_t in[64]) {
    uECC_word_t T[2 * uECC_X25519_WORDS];
    sc25519_from_bytes(T, in);
    sc25519_from_bytes(T + uECC_X25519_WORDS, in + 32);
    sc25519_reduce512(T, T);
    fe25519_to_bytes(out, T);
}

/* Constant-time out = (r + k * a) mod L for any 32-byte inputs k, a, r. */
uECC_NOINLINE static void sc25519_muladd(uint8_t out[32],
                                         const uint8_t k[32],
                                         const uint8_t a[32],
                                         const uint8_t r[32]) {
    uECC_word_t kw[uECC_X25519_WORDS];
    uECC_word_t aw[uECC_X25519_WORDS];
    uECC_word_t T[2 * uECC_X25519_WORDS];
    uECC_word_t carry;
    unsigned i;

    sc25519_from_bytes(kw, k);
    sc25519_from_bytes(aw, a);
    sc25519_mult256(T, kw, aw);

    /* Reuse dead aw to hold rw (out is not written until fe25519_to_bytes below). */
    sc25519_from_bytes(aw, r);
    carry = uECC_vli_add(T, T, aw, uECC_X25519_WORDS);
    for (i = uECC_X25519_WORDS; i < 2u * uECC_X25519_WORDS; ++i) {
        uECC_word_t sum = (uECC_word_t)(T[i] + carry);
        carry = (uECC_word_t)uECC_WORD_LT(sum, carry);
        T[i] = sum;
    }

    sc25519_reduce512(kw, T);
    fe25519_to_bytes(out, kw);
}
#else /* !uECC_SC25519_FOLD */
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
            uECC_word_t bmask = FE25519_BIT_MASK((h >> b) & 1u);
            uECC_word_t c = 0;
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
    mask = FE25519_BIT_MASK(borrow);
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
#if !uECC_LOW_RAM_CT
    uECC_word_t qL[2 * uECC_X25519_WORDS];
#endif
    unsigned i, step;

    for (i = 0; i < uECC_X25519_WORDS; ++i) {
        Q[i] = (uECC_word_t)((T[uECC_X25519_WORDS + i - 1u] >> (uECC_WORD_BITS - 4)) |
                             (T[uECC_X25519_WORDS + i] << 4));
    }
    ed25519_load_rom(L_ram, ed25519_L_mu);
    sc25519_mult256(P, Q, L_ram);

    ed25519_load_rom(L_ram, ed25519_L);
#if uECC_LOW_RAM_CT
    uECC_vli_set(Q, P + uECC_X25519_WORDS, uECC_X25519_WORDS);
    sc25519_mult256(P, Q, L_ram);
    uECC_vli_sub(out, T, P, uECC_X25519_WORDS);
#else
    sc25519_mult256(qL, P + uECC_X25519_WORDS, L_ram);

    uECC_vli_sub(out, T, qL, uECC_X25519_WORDS);
#endif

    for (step = 0; step < 2u; ++step) {
        uECC_word_t borrow = uECC_vli_sub(Q, out, L_ram, uECC_X25519_WORDS);
        uECC_word_t mask = FE25519_BIT_MASK(borrow);
        for (i = 0; i < uECC_X25519_WORDS; ++i) {
            out[i] = (uECC_word_t)((out[i] & mask) | (Q[i] & (uECC_word_t)~mask));
        }
    }
}

/* Constant-time reduce a 64-byte (512-bit) little-endian integer modulo L. */
#if uECC_LOW_RAM_CT
uECC_CT_NOINLINE
#else
uECC_NOINLINE
#endif
static void sc25519_reduce64(uint8_t out[32], const uint8_t in[64]) {
#if uECC_LOW_RAM_CT
    uECC_word_t xhi[uECC_X25519_WORDS];
    uECC_word_t r1[uECC_X25519_WORDS];
    uECC_word_t T[2 * uECC_X25519_WORDS];
    uECC_word_t carry;
    unsigned i;

    sc25519_from_bytes(xhi, in + 32);
    sc25519_reduce256(xhi);
    ed25519_load_rom(r1, ed25519_L_R1);
    sc25519_mult256(T, xhi, r1);

    /* Reuse dead r1 to hold xlo. */
    sc25519_from_bytes(r1, in);
    carry = uECC_vli_add(T, T, r1, uECC_X25519_WORDS);
    for (i = uECC_X25519_WORDS; i < 2u * uECC_X25519_WORDS; ++i) {
        uECC_word_t sum = (uECC_word_t)(T[i] + carry);
        carry = (uECC_word_t)uECC_WORD_LT(sum, carry);
        T[i] = sum;
    }

    sc25519_reduce508(r1, T);
    fe25519_to_bytes(out, r1);
#else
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
#endif
}

/* Constant-time out = (r + k * a) mod L for k < L, a < 2^255, r < L. */
uECC_NOINLINE static void sc25519_muladd(uint8_t out[32],
                                         const uint8_t k[32],
                                         const uint8_t a[32],
                                         const uint8_t r[32]) {
#if uECC_LOW_RAM_CT
    uECC_word_t kw[uECC_X25519_WORDS];
    uECC_word_t aw[uECC_X25519_WORDS];
    uECC_word_t T[2 * uECC_X25519_WORDS];
    uECC_word_t carry;
    unsigned i;

    sc25519_from_bytes(kw, k);
    sc25519_from_bytes(aw, a);
    sc25519_mult256(T, kw, aw);

    /* Reuse dead aw to hold rw (out is not written until fe25519_to_bytes below). */
    sc25519_from_bytes(aw, r);
    carry = uECC_vli_add(T, T, aw, uECC_X25519_WORDS);
    for (i = uECC_X25519_WORDS; i < 2u * uECC_X25519_WORDS; ++i) {
        uECC_word_t sum = (uECC_word_t)(T[i] + carry);
        carry = (uECC_word_t)uECC_WORD_LT(sum, carry);
        T[i] = sum;
    }

    sc25519_reduce508(kw, T);
    fe25519_to_bytes(out, kw);
#else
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
#endif
}

#endif /* uECC_SC25519_FOLD */

/* Returns 1 iff little-endian 32-byte scalar s satisfies 0 <= s < L. */
static int sc25519_is_canonical(const uint8_t s[32]) {
#if uECC_LOW_RAM_CT
    int i;
    if (s[31] != 0x10u) {
        return (s[31] < 0x10u);
    }
    for (i = 30; i >= 16; --i) {
        if (s[i] != 0u) {
            return 0;
        }
    }
    for (i = 15; i >= 0; --i) {
        uECC_word_t w = uECC_COMB_READ_WORD(ed25519_L_c + ((unsigned)i / uECC_WORD_SIZE));
        uint8_t lb = (uint8_t)(w >> (((unsigned)i % uECC_WORD_SIZE) * 8u));
        if (s[i] != lb) {
            return (s[i] < lb);
        }
    }
    return 0;
#else
    uECC_word_t sw[uECC_X25519_WORDS];
    uECC_word_t L_ram[uECC_X25519_WORDS];
    uECC_word_t tmp[uECC_X25519_WORDS];
    sc25519_from_bytes(sw, s);
    ed25519_load_rom(L_ram, ed25519_L);
    return (uECC_vli_sub(tmp, sw, L_ram, uECC_X25519_WORDS) != 0);
#endif
}

/* ---- Extended Twisted Edwards Point Operations ---- */

/* Extended projective cached addition (a = -1): cached = (Y+X, Y-X, 2*Z, 2*d*T).
   8M when need_T, 7M when !need_T. Complete and unified. */
uECC_MAYBE_UNUSED uECC_NOINLINE static void ed25519_ge_add_cached(uECC_word_t *X,
                                                uECC_word_t *Y,
                                                uECC_word_t *Z,
                                                uECC_word_t *T,
                                                const uECC_word_t *cached,
                                                uECC_word_t *t0,
                                                uECC_word_t *t1,
                                                uECC_word_t *t2,
                                                int need_T) {
#if uECC_POINT_VM
    /* regs: 0=Y, 1=X, 2=Z, 3=T, 4=t0, 5=t1, 6=t2, 7=Y2+X2, 8=Y2-X2, 9=2dT2, 10=2Z2 */
    static const uint8_t prog_body[] uECC_COMB_PROGMEM = {
        FE25519_VM_ADDSUB(4, 0, 1),  /* t0 = Y1+X1, t1 = Y1-X1 */
        FE25519_VM_MUL(4, 4, 7),     /* t0 = B */
        FE25519_VM_MUL(5, 5, 8),     /* t1 = A */
        FE25519_VM_MUL(6, 3, 9),     /* t2 = C */
        FE25519_VM_MUL(3, 2, 10),    /* T = D = Z1 * (2*Z2) */
        FE25519_VM_ADDSUB(0, 4, 5),  /* Y = H = B+A, X = E = B-A */
        FE25519_VM_ADDSUB(4, 3, 6),  /* t0 = G = D+C, t1 = F = D-C */
        FE25519_VM_END
    };
    uECC_word_t *regs[11] = {
        Y, X, Z, T, t0, t1, t2,
        (uECC_word_t *)cached,
        (uECC_word_t *)(cached + uECC_X25519_WORDS),
        (uECC_word_t *)(cached + 3u * uECC_X25519_WORDS),
        (uECC_word_t *)(cached + 2u * uECC_X25519_WORDS)
    };
    fe25519_vm_exec(prog_body, regs);
    fe25519_vm_exec(prog_ed25519_add_tail + (need_T ? 0 : 2), regs);
#else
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
#endif
}

uECC_MAYBE_UNUSED static void ed25519_ge_to_cached(uECC_word_t *cached,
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
#if uECC_LOW_RAM_CT
    fe25519_inv_internal(recip, Z, pub);
    fe25519_mul(x, X, recip);
    fe25519_mul(recip, Y, recip);
    fe25519_canonical(x);
    fe25519_canonical(recip);
    fe25519_to_bytes(out, recip);
    out[31] |= (uint8_t)((x[0] & 1u) << 7);
#else
    uECC_word_t y[uECC_X25519_WORDS];

    fe25519_inv_internal(recip, Z, pub);
    fe25519_mul(x, X, recip);
    fe25519_mul(y, Y, recip);
    fe25519_canonical(x);
    fe25519_canonical(y);
    fe25519_to_bytes(out, y);
    out[31] |= (uint8_t)((x[0] & 1u) << 7);
#endif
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
#if uECC_LOW_RAM_CT
    fe25519_inv(recip, Z);
    fe25519_mul(x, X, recip);
    fe25519_mul(recip, Y, recip);
    fe25519_canonical(x);
    fe25519_canonical(recip);
    fe25519_to_bytes(out, recip);
    out[31] |= (uint8_t)((x[0] & 1u) << 7);
#else
    uECC_word_t y[uECC_X25519_WORDS];

    fe25519_inv(recip, Z);
    fe25519_mul(x, X, recip);
    fe25519_mul(y, Y, recip);
    fe25519_canonical(x);
    fe25519_canonical(y);
    fe25519_to_bytes(out, y);
    out[31] |= (uint8_t)((x[0] & 1u) << 7);
#endif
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
#if !uECC_LOW_RAM_CT
    uECC_word_t p[uECC_X25519_WORDS];
#endif
    uECC_word_t u[uECC_X25519_WORDS];
    uECC_word_t v[uECC_X25519_WORDS];
    uECC_word_t v3[uECC_X25519_WORDS];
    uECC_word_t tmp[uECC_X25519_WORDS];
    uint8_t sign = (uint8_t)(s[31] >> 7);
    wordcount_t i;

    /* Load y with bit 255 cleared and enforce canonical y < p = 2^255 - 19. */
#if uECC_LOW_RAM_CT
    if ((uint8_t)(s[31] & 0x7Fu) == 0x7Fu && s[0] >= 0xEDu) {
        uint8_t all_ff = 0xFFu;
        for (i = 1; i < 31; ++i) {
            all_ff &= s[i];
        }
        if (all_ff == 0xFFu) {
            return 0; /* y >= p: non-canonical encoding */
        }
    }
    fe25519_from_bytes(Y, s);
#else
    fe25519_from_bytes(Y, s);
    p[0] = (uECC_word_t)(~((uECC_word_t)18u));
    for (i = 1; i < uECC_X25519_WORDS - 1; ++i) {
        p[i] = (uECC_word_t)(~((uECC_word_t)0u));
    }
    p[uECC_X25519_WORDS - 1] = (uECC_word_t)(HIGH_BIT_SET - 1u);
    if (uECC_vli_sub(tmp, Y, p, uECC_X25519_WORDS) == 0) {
        return 0; /* y >= p: non-canonical encoding */
    }
#endif

    /* u = y^2 - 1, v = d * y^2 + 1 */
    uECC_vli_clear(Z, uECC_X25519_WORDS);
    Z[0] = 1u;
#if uECC_POINT_VM
    {
        ed25519_load_rom(v, ed25519_d);
        /* regs: 0=X, 1=Y, 2=Z, 3=u, 4=v, 5=v3, 6=tmp */
        static const uint8_t prog_dec_a[] uECC_COMB_PROGMEM = {
            FE25519_VM_SQ(6, 1),     /* tmp = y^2 */
            FE25519_VM_SUB(3, 6, 2), /* u = y^2 - 1 */
            FE25519_VM_MUL(4, 4, 6), /* v = d * y^2 */
            FE25519_VM_ADD(4, 4, 2), /* v = d * y^2 + 1 */
            FE25519_VM_SQ(5, 4),     /* v3 = v^2 */
            FE25519_VM_MUL(5, 5, 4), /* v3 = v^3 */
            FE25519_VM_SQ(6, 5),     /* tmp = v^6 */
            FE25519_VM_MUL(6, 6, 4), /* tmp = v^7 */
            FE25519_VM_MUL(6, 6, 3), /* tmp = u * v^7 */
            FE25519_VM_END
        };
        static const uint8_t prog_dec_b[] uECC_COMB_PROGMEM = {
            FE25519_VM_MUL(0, 0, 3), /* X = X * u */
            FE25519_VM_MUL(0, 0, 5), /* X = candidate x */
            FE25519_VM_SQ(6, 0),     /* tmp = x^2 */
            FE25519_VM_MUL(5, 6, 4), /* v3 = v * x^2 */
            FE25519_VM_SUB(6, 5, 3), /* tmp = v*x^2 - u */
            FE25519_VM_END
        };
        uECC_word_t *regs[7] = {X, Y, Z, u, v, v3, tmp};
        fe25519_vm_exec(prog_dec_a, regs);
        fe25519_pow22523(X, tmp);    /* (u * v^7)^((p - 5) / 8) */
        fe25519_vm_exec(prog_dec_b, regs);
    }
#else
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
#endif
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
#if asm_x25519_rvv || asm_x25519_arm_neon
    (void)fe25519_random_z(Z);
#if asm_x25519_rvv
    rvv_ed25519_scalarmult_base_bin(X, Y, Z, Z, scalar, ed25519_B_odd);
#else
    neon_ed25519_scalarmult_base_bin(X, Y, Z, Z, scalar, ed25519_B_odd);
#endif
#else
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
        uECC_word_t neg = (uECC_word_t)((((unsigned)m[i >> 3] >> (i & 7)) & 1u) ^ 1u);
        uECC_word_t nmask = FE25519_BIT_MASK(neg);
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
        uECC_word_t mask = FE25519_BIT_MASK(is_even);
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
#endif /* asm_x25519_rvv || asm_x25519_arm_neon */
}
#endif /* !uECC_X25519_COMB */

#if uECC_LOW_RAM_CT
uECC_CT_NOINLINE
#else
uECC_NOINLINE
#endif
static void ed25519_scalarmult_base_bytes(uint8_t out[32],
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

#if uECC_USE_SHARED_WMOF_LE
static int8_t ed25519_wmof_next(const uint8_t k[32], int *pos, uint8_t w) {
    bitcount_t bpos = (bitcount_t)*pos;
    int8_t d = wmof_next_le(k, &bpos, w, (wordcount_t)(32 / uECC_WORD_SIZE));
    *pos = (int)bpos;
    return d;
}
#else
static uint8_t ed25519_wmof_byte(const uint8_t k[32], int idx) {
    return (uint8_t)((idx >= 0 && idx < 32) ? k[idx] : 0u);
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
#if uECC_HW_CLZ_32
            b = (uint8_t)(31 - __builtin_clz((unsigned)x));
#elif uECC_HW_CLZ_16_PIC24
            {
                uint16_t r_;
                __asm__("ff1l %1, %0" : "=r"(r_) : "r"((uint16_t)x) : "cc");
                b = (uint8_t)(16u - r_);
            }
#elif (((uECC_PLATFORM == uECC_x86_64) || uECC_ARM64_ASM) && uECC_HAVE_GNU_ASM) || uECC_RV_HAS_ZBB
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
#endif /* uECC_USE_SHARED_WMOF_LE */

#define uECC_ED25519_VERIFY_A_PTS (1 << (uECC_ED25519_VERIFY_WA - 2))

#if (uECC_ED25519_VERIFY_COMB_REUSE || (uECC_ED25519_HALFSIZE_VERIFY && uECC_X25519_COMB)) && !uECC_DESKTOP_TABLES && !asm_x25519_rvv && !asm_x25519_arm_neon
/* Returns bit pos of the signed-binary encoding m = (s >> 1) | 2^(wd - 1) for public s < 2^255. */
static uint8_t ed25519_comb_mbit(const uint8_t s[32], int pos) {
    if (pos == uECC_X25519_COMB_TEETH * uECC_X25519_COMB_D - 1) {
        return 1u;
    }
    if (pos >= 254) {
        return 0u;
    }
    ++pos;
    return (uint8_t)(((unsigned)s[pos >> 3] >> (pos & 7)) & 1u);
}
#endif

#if !uECC_ED25519_HALFSIZE_VERIFY
/* Computes (X : Y : Z) = [s]B + [k](-A) where A = (Ax, Ay, 1, At) is affine.
   Public-data only (variable time). Zero digit buffers (on-the-fly wMOF). */
#if uECC_LOW_RAM_CT
uECC_CT_NOINLINE
#else
uECC_NOINLINE
#endif
static void ed25519_double_scalarmult_vartime(uECC_word_t *X,
                                                            uECC_word_t *Y,
                                                            uECC_word_t *Z,
                                                            const uint8_t s[32],
                                                            const uint8_t k[32],
                                                            const uECC_word_t *Ax,
                                                            const uECC_word_t *Ay,
                                                            const uECC_word_t *At) {
#if asm_x25519_rvv || asm_x25519_arm_neon
#if asm_x25519_rvv
    rvv_ed25519_double_scalarmult(
#else
    neon_ed25519_double_scalarmult(
#endif
        X, Y, Z, s, k, Ax, Ay, At,
#if uECC_ED25519_VERIFY_COMB_REUSE
                                      (const uECC_word_t *)0,
                                      (uint8_t)0u,
#else
                                      ed25519_B_odd,
                                      (uint8_t)uECC_ED25519_VERIFY_WB,
#endif
                                      (uint8_t)uECC_ED25519_VERIFY_WA,
                                      ed25519_wmof_next);
#else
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
#if !(uECC_ED25519_VERIFY_COMB_REUSE && !uECC_DESKTOP_TABLES)
    int spos = 256, kpos = 256, i;
    int8_t sd, kd;
#else
    int kpos = 256, i;
    int8_t kd;
#endif
#if asm_x25519_x64_ifma
    if (uECC_X64_HAS_IFMA()) {
        x64_ed25519_double_scalarmult_ifma(X, Y, Z, s, k, Ax, Ay, At,
#if uECC_ED25519_VERIFY_COMB_REUSE && uECC_X64_DESKTOP_TABLES
                                           x64_ed25519_dtbl,
                                           (uint8_t)6u,
#elif uECC_ED25519_VERIFY_COMB_REUSE
                                           (const uint64_t *)0,
                                           (uint8_t)0u,
#else
                                           ed25519_B_odd,
                                           (uint8_t)uECC_ED25519_VERIFY_WB,
#endif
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

#if uECC_ED25519_VERIFY_COMB_REUSE && !uECC_DESKTOP_TABLES
    {
        const int b = uECC_X25519_COMB_D / uECC_X25519_COMB_TABLES;
        int s_nz = 0;
#if uECC_SUPPORTS_x25519
        if (s)
#endif
        {
            unsigned u;
            uint8_t acc = 0;
            for (u = 0; u < 32u; ++u) {
                acc |= s[u];
                uECC_LOOP_BARRIER(u);
            }
            s_nz = (acc != 0);
        }
        kd = ed25519_wmof_next(k, &kpos, uECC_ED25519_VERIFY_WA);
        i = kpos;
        if (s_nz && (b - 1 > i)) {
            i = b - 1;
        }

        while (i >= 0) {
            int do_s = s_nz && (i < b);
            int do_k = (i == kpos);
            int do_neg_b = (i == 0) && s_nz && !(s[0] & 1u);
            if (do_s) {
                int lim = uECC_X25519_COMB_TABLES + do_neg_b;
                int t;
                for (t = 0; t < lim; ++t) {
                    uint8_t neg = 0;
                    const uECC_word_t *pt;
                    if (t < uECC_X25519_COMB_TABLES) {
                        int col = i + t * b;
                        int top_pos = col + (uECC_X25519_COMB_TEETH - 1) * uECC_X25519_COMB_D;
                        uint8_t idx = 0;
                        int r;
                        neg = (uint8_t)(ed25519_comb_mbit(s, top_pos) ^ 1u);
                        for (r = 0; r < uECC_X25519_COMB_TEETH - 1; ++r) {
                            int p = col + r * uECC_X25519_COMB_D + 1;
                            uint8_t bit = (uint8_t)(((unsigned)s[p >> 3] >> (p & 7)) & 1u);
                            idx |= (uint8_t)((bit ^ neg) << r);
                            uECC_LOOP_BARRIER(r);
                        }
                        pt = x25519_comb_table +
                             ((unsigned)t * (unsigned)uECC_X25519_COMB_PTS + (unsigned)idx) *
                             (unsigned)3 * uECC_X25519_WORDS;
                    } else {
                        pt = x25519_comb_neg_B;
                    }
                    uECC_LOOP_BARRIER(neg);
                    ed25519_load_niels_rom(work, pt);
                    if (neg) {
                        uECC_vli_set(t0, work, uECC_X25519_WORDS);
                        uECC_vli_set(work, work + uECC_X25519_WORDS, uECC_X25519_WORDS);
                        uECC_vli_set(work + uECC_X25519_WORDS, t0, uECC_X25519_WORDS);
                        fe25519_neg(work + 2u * uECC_X25519_WORDS, work + 2u * uECC_X25519_WORDS);
                    }
                    ed25519_ge_add_niels(X, Y, Z, T, work, t0, t1, t2,
                                         (t < lim - 1) || do_k, 1);
                    uECC_LOOP_BARRIER(t);
                }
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
                ed25519_ge_dbl(X, Y, Z, T, t0, t1, t2, (s_nz && (i < b)) || (i == kpos));
            }
        }
    }
#else /* !uECC_ED25519_VERIFY_COMB_REUSE || uECC_DESKTOP_TABLES */
#if uECC_ED25519_VERIFY_COMB_REUSE
    #define uECC_ED25519_EFF_WB 6
#else
    #define uECC_ED25519_EFF_WB uECC_ED25519_VERIFY_WB
#endif
#if uECC_SUPPORTS_x25519
    if (s) {
        sd = ed25519_wmof_next(s, &spos, uECC_ED25519_EFF_WB);
    } else {
        spos = -1;
        sd = 0;
    }
#else
    sd = ed25519_wmof_next(s, &spos, uECC_ED25519_EFF_WB);
#endif
    kd = ed25519_wmof_next(k, &kpos, uECC_ED25519_VERIFY_WA);
    i = (spos > kpos) ? spos : kpos;

    while (i >= 0) {
        int do_s = (i == spos);
        int do_k = (i == kpos);
        if (do_s) {
            int mag = (sd < 0) ? -sd : sd;
            unsigned idx = (unsigned)(mag >> 1);
#if uECC_ED25519_VERIFY_COMB_REUSE
            ed25519_load_niels_rom(work, x64_ed25519_dtbl + (size_t)idx * 24u);
#else
            ed25519_load_niels_rom(work, ed25519_B_odd + idx * 3u * uECC_X25519_WORDS);
#endif
            if (sd < 0) {
                uECC_vli_set(t0, work, uECC_X25519_WORDS);
                uECC_vli_set(work, work + uECC_X25519_WORDS, uECC_X25519_WORDS);
                uECC_vli_set(work + uECC_X25519_WORDS, t0, uECC_X25519_WORDS);
                fe25519_neg(work + 2u * uECC_X25519_WORDS, work + 2u * uECC_X25519_WORDS);
            }
            ed25519_ge_add_niels(X, Y, Z, T, work, t0, t1, t2, do_k, 1);
            --spos;
            sd = ed25519_wmof_next(s, &spos, uECC_ED25519_EFF_WB);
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
#undef uECC_ED25519_EFF_WB
#endif /* uECC_ED25519_VERIFY_COMB_REUSE && !uECC_DESKTOP_TABLES */
#undef uECC_ED25519_TABA
#endif /* asm_x25519_rvv || asm_x25519_arm_neon */
}

#else /* uECC_ED25519_HALFSIZE_VERIFY */
/* ---- Half-Size Scalar Ed25519 Verification (Pornin 2020/454, Lattice mod 8*L) ---- */

#define uECC_ED25519_LAT_WORDS (uECC_X25519_WORDS + 1)

/* Use widening-multiply fused q*2^bs steps on 32-bit targets and 16-bit HW-mult targets:
   avoids software variable-shift loops (MSP430) and cuts Lagrange iterations from ~85 to ~53. */
#define uECC_ED25519_LAT_MUL_SHL \
    (!((uECC_WORD_SIZE == 8) && SUPPORTS_INT128) && \
     ((uECC_WORD_SIZE == 4) || \
      ((uECC_WORD_SIZE == 2) && \
       ((uECC_PLATFORM != uECC_msp430) || uECC_MSP430_HWMULT))))

static unsigned ed25519_lat_wbitlen(uECC_word_t w) {
#if (uECC_WORD_SIZE == 8) && (defined(__GNUC__) || defined(__clang__))
    return (unsigned)(64 - __builtin_clzll((unsigned long long)w));
#elif (uECC_WORD_SIZE == 8)
    unsigned b = 1u;
    if (w >= 0x100000000ull) { w >>= 32; b += 32u; }
    if (w >= 0x10000ull)     { w >>= 16; b += 16u; }
    if (w >= 0x100ull)       { w >>= 8;  b += 8u;  }
    if (w >= 0x10ull)        { w >>= 4;  b += 4u;  }
    if (w >= 0x4ull)         { w >>= 2;  b += 2u;  }
    if (w >= 0x2ull)         { b += 1u; }
    return b;
#elif (uECC_WORD_SIZE == 4) && (defined(__GNUC__) || defined(__clang__))
    return (unsigned)(sizeof(unsigned) * 8u - (unsigned)__builtin_clz((unsigned)w));
#elif (uECC_WORD_SIZE == 4)
    unsigned b = 1u;
    if (w >= 0x10000ul) { w >>= 16; b += 16u; }
    if (w >= 0x100ul)   { w >>= 8;  b += 8u;  }
    if (w >= 0x10ul)    { w >>= 4;  b += 4u;  }
    if (w >= 0x4ul)     { w >>= 2;  b += 2u;  }
    if (w >= 0x2ul)     { b += 1u; }
    return b;
#elif (uECC_WORD_SIZE == 2)
    unsigned b = 1u;
    if (w >= 0x100u) { w = (uECC_word_t)(w >> 8); b += 8u; }
    if (w >= 0x10u)  { w = (uECC_word_t)(w >> 4); b += 4u; }
    if (w >= 0x4u)   { w = (uECC_word_t)(w >> 2); b += 2u; }
    if (w >= 0x2u)   { b += 1u; }
    return b;
#else /* uECC_WORD_SIZE == 1 */
    unsigned b = 1u;
    if (w >= 0x10u) { w = (uECC_word_t)(w >> 4); b += 4u; }
    if (w >= 0x4u)  { w = (uECC_word_t)(w >> 2); b += 2u; }
    if (w >= 0x2u)  { b += 1u; }
    return b;
#endif
}

#if !((uECC_WORD_SIZE == 8) && SUPPORTS_INT128)
static unsigned ed25519_lat_bl32(uint32_t x) {
    if (x == 0u) {
        return 0u;
    }
#if (uECC_WORD_SIZE >= 4) && (defined(__GNUC__) || defined(__clang__))
    return (unsigned)(sizeof(unsigned) * 8u - (unsigned)__builtin_clz((unsigned)x));
#elif (uECC_WORD_SIZE == 4)
    return ed25519_lat_wbitlen((uECC_word_t)x);
#elif (uECC_WORD_SIZE == 2)
    {
        uint16_t hi = (uint16_t)(x >> 16);
        return hi ? (16u + ed25519_lat_wbitlen(hi)) : ed25519_lat_wbitlen((uint16_t)x);
    }
#elif (uECC_WORD_SIZE == 1)
    {
        uint16_t hi = (uint16_t)(x >> 16);
        uint8_t b3 = (uint8_t)(hi >> 8);
        uint8_t b2 = (uint8_t)hi;
        uint8_t b1 = (uint8_t)(x >> 8);
        if (b3) { return 24u + ed25519_lat_wbitlen(b3); }
        if (b2) { return 16u + ed25519_lat_wbitlen(b2); }
        if (b1) { return 8u + ed25519_lat_wbitlen(b1); }
        return ed25519_lat_wbitlen((uint8_t)x);
    }
#else
    return ed25519_lat_wbitlen((uECC_word_t)x);
#endif
}
#endif /* !((uECC_WORD_SIZE == 8) && SUPPORTS_INT128) */

/* Signed bit-length upper bound in [bl(|x|), bl(|x|) + 1] (0 iff x == 0). */
static unsigned ed25519_lat_sbitlen(const uECC_word_t *x) {
    uECC_word_t neg = (uECC_word_t)(x[uECC_ED25519_LAT_WORDS - 1] >> (uECC_WORD_BITS - 1));
    uECC_word_t mask = (uECC_word_t)((uECC_word_t)0 - neg);
    int i;
    for (i = uECC_ED25519_LAT_WORDS - 1; i >= 0; --i) {
        uECC_word_t w = (uECC_word_t)(x[i] ^ mask);
        if (w != 0u) {
            return (unsigned)i * (unsigned)uECC_WORD_BITS +
                   ed25519_lat_wbitlen(w) + (unsigned)neg;
        }
    }
    return (unsigned)neg;
}

#if !((uECC_WORD_SIZE == 8) && SUPPORTS_INT128)
/* Exact signed arithmetic right shift (x >> sh) for sh >= max(0, bu - 14),
   returning a value in [-8192, +16383]. */
static int16_t ed25519_lat_top14(const uECC_word_t *x, unsigned sh) {
    unsigned ws = sh / (unsigned)uECC_WORD_BITS;
    unsigned bs = sh % (unsigned)uECC_WORD_BITS;
    uECC_word_t fill = (uECC_word_t)((uECC_word_t)0 -
        (uECC_word_t)(x[uECC_ED25519_LAT_WORDS - 1] >> (uECC_WORD_BITS - 1)));
    uint16_t r;
#if (uECC_WORD_SIZE == 8) || (uECC_WORD_SIZE == 4)
    uECC_word_t lo = (ws < (unsigned)uECC_ED25519_LAT_WORDS) ? x[ws] : fill;
    uECC_word_t hi = (ws + 1u < (unsigned)uECC_ED25519_LAT_WORDS) ? x[ws + 1u] : fill;
    uECC_word_t w = (bs == 0u) ? lo : (uECC_word_t)((lo >> bs) | (hi << ((unsigned)uECC_WORD_BITS - bs)));
    r = (uint16_t)w;
#elif (uECC_WORD_SIZE == 2)
    uint16_t lo = (ws < (unsigned)uECC_ED25519_LAT_WORDS) ? x[ws] : fill;
    uint16_t hi = (ws + 1u < (unsigned)uECC_ED25519_LAT_WORDS) ? x[ws + 1u] : fill;
    if (bs == 0u) {
        r = lo;
    } else {
#if uECC_ED25519_LAT_MUL_SHL
        uint16_t rmul = (uint16_t)(1u << (16u - bs));
        r = (uint16_t)((uint16_t)(((uint32_t)lo * rmul) >> 16) | (uint16_t)(hi * rmul));
#else
        r = (uint16_t)((lo >> bs) | (uint16_t)(hi << (16u - bs)));
#endif
    }
#else /* uECC_WORD_SIZE == 1 */
    uint16_t w0 = (ws < (unsigned)uECC_ED25519_LAT_WORDS) ? (uint16_t)x[ws] : (uint16_t)fill;
    uint16_t w1 = (ws + 1u < (unsigned)uECC_ED25519_LAT_WORDS) ? (uint16_t)x[ws + 1u] : (uint16_t)fill;
    uint16_t w2 = (ws + 2u < (unsigned)uECC_ED25519_LAT_WORDS) ? (uint16_t)x[ws + 2u] : (uint16_t)fill;
    r = (bs == 0u)
        ? (uint16_t)(w0 | (uint16_t)(w1 << 8))
        : (uint16_t)((w0 >> bs) | (uint16_t)(w1 << (8u - bs)) | (uint16_t)(w2 << (16u - bs)));
#endif
    return (int16_t)r;
}
#endif /* !((uECC_WORD_SIZE == 8) && SUPPORTS_INT128) */

#if uECC_ED25519_LAT_MUL_SHL
/* Two's-complement u = do_sub ? (u - mul * (v << (ws*W))) : (u + mul * (v << (ws*W))). */
static void ed25519_lat_addsub_mul_shl(uECC_word_t *u,
                                       const uECC_word_t *v,
                                       unsigned ws,
                                       uECC_word_t mul,
                                       int do_sub) {
    uECC_word_t prev = 0u;
    uECC_word_t cb = 0u;
    unsigned i;

    if (ws >= (unsigned)uECC_ED25519_LAT_WORDS) {
        return;
    }
    for (i = ws; i < (unsigned)uECC_ED25519_LAT_WORDS; ++i) {
        uECC_dword_t prod = (uECC_dword_t)(uECC_MUL_WORD(v[i - ws], mul) + (uECC_dword_t)prev);
        uECC_word_t vw = (uECC_word_t)prod;
        prev = (uECC_word_t)(prod >> uECC_WORD_BITS);
        if (do_sub) {
            uECC_word_t d1 = (uECC_word_t)(u[i] - vw);
            uECC_word_t b1 = (uECC_word_t)(d1 > u[i]);
            uECC_word_t d2 = (uECC_word_t)(d1 - cb);
            cb = (uECC_word_t)(b1 | (uECC_word_t)(d2 > d1));
            u[i] = d2;
        } else {
            uECC_word_t s1 = (uECC_word_t)(u[i] + vw);
            uECC_word_t c1 = (uECC_word_t)(s1 < u[i]);
            uECC_word_t s2 = (uECC_word_t)(s1 + cb);
            cb = (uECC_word_t)(c1 | (uECC_word_t)(s2 < s1));
            u[i] = s2;
        }
    }
}
#else
/* Two's-complement u = do_sub ? (u - (v << s)) : (u + (v << s)). */
static void ed25519_lat_addsub_shl(uECC_word_t *u,
                                   const uECC_word_t *v,
                                   unsigned s,
                                   int do_sub) {
    unsigned ws = s / (unsigned)uECC_WORD_BITS;
    unsigned bs = s % (unsigned)uECC_WORD_BITS;
    uECC_word_t prev_hi = 0u;
    uECC_word_t cb = 0u;
    unsigned i;

    if (ws >= (unsigned)uECC_ED25519_LAT_WORDS) {
        return;
    }
    for (i = ws; i < (unsigned)uECC_ED25519_LAT_WORDS; ++i) {
        uECC_word_t cur = v[i - ws];
        uECC_word_t vw;
        if (bs == 0u) {
            vw = cur;
        } else {
            vw = (uECC_word_t)((cur << bs) | prev_hi);
            prev_hi = (uECC_word_t)(cur >> ((unsigned)uECC_WORD_BITS - bs));
        }
        if (do_sub) {
            uECC_word_t d1 = (uECC_word_t)(u[i] - vw);
            uECC_word_t b1 = (uECC_word_t)(d1 > u[i]);
            uECC_word_t d2 = (uECC_word_t)(d1 - cb);
            cb = (uECC_word_t)(b1 | (uECC_word_t)(d2 > d1));
            u[i] = d2;
        } else {
            uECC_word_t s1 = (uECC_word_t)(u[i] + vw);
            uECC_word_t c1 = (uECC_word_t)(s1 < u[i]);
            uECC_word_t s2 = (uECC_word_t)(s1 + cb);
            cb = (uECC_word_t)(c1 | (uECC_word_t)(s2 < s1));
            u[i] = s2;
        }
    }
}
#endif

/* Exact absolute value and unsigned bit-length check (<= 132 bits). */
static int ed25519_lat_abs_check132(uECC_word_t a[uECC_ED25519_LAT_WORDS],
                                    unsigned *bl_out,
                                    const uECC_word_t *x) {
    uECC_word_t neg = (uECC_word_t)(x[uECC_ED25519_LAT_WORDS - 1] >> (uECC_WORD_BITS - 1));
    unsigned i;
    if (neg) {
        uECC_word_t carry = 1u;
        for (i = 0u; i < (unsigned)uECC_ED25519_LAT_WORDS; ++i) {
            uECC_word_t inv = (uECC_word_t)(~x[i]);
            uECC_word_t sum = (uECC_word_t)(inv + carry);
            carry = (uECC_word_t)(sum < inv);
            a[i] = sum;
        }
    } else {
        for (i = 0u; i < (unsigned)uECC_ED25519_LAT_WORDS; ++i) {
            a[i] = x[i];
        }
    }
    for (i = (unsigned)uECC_ED25519_LAT_WORDS; i > 0u; --i) {
        uECC_word_t w = a[i - 1u];
        if (w != 0u) {
            *bl_out = (i - 1u) * (unsigned)uECC_WORD_BITS + ed25519_lat_wbitlen(w);
            return (*bl_out <= 132u);
        }
    }
    *bl_out = 0u;
    return 1;
}

static void ed25519_lat_try_cand(uint8_t v0_out[32],
                                 uint8_t v1_out[32],
                                 int *v1_neg_out,
                                 unsigned *best_bl,
                                 const uECC_word_t *c0,
                                 const uECC_word_t *c1) {
    uECC_word_t a0[uECC_ED25519_LAT_WORDS];
    uECC_word_t a1[uECC_ED25519_LAT_WORDS];
    unsigned bl0, bl1, bl;
    int neg0, neg1;

    if ((c0[0] & 1u) == 0u) {
        return; /* Must have odd v0 so gcd(v0, 8*L) == 1. */
    }
    if (!ed25519_lat_abs_check132(a0, &bl0, c0) || bl0 == 0u) {
        return;
    }
    if (!ed25519_lat_abs_check132(a1, &bl1, c1)) {
        return;
    }
    bl = (bl0 > bl1) ? bl0 : bl1;
    if (bl < *best_bl) {
        neg0 = (int)(c0[uECC_ED25519_LAT_WORDS - 1] >> (uECC_WORD_BITS - 1));
        neg1 = (int)(c1[uECC_ED25519_LAT_WORDS - 1] >> (uECC_WORD_BITS - 1));
        fe25519_to_bytes(v0_out, a0);
        fe25519_to_bytes(v1_out, a1);
        *v1_neg_out = (bl1 != 0u) ? (neg0 ^ neg1) : 0;
        *best_bl = bl;
    }
}

#if (uECC_WORD_SIZE == 8) && SUPPORTS_INT128
/* Exact signed 64-bit top bits (x >> sh) for 5-word two's-complement x. */
static int64_t ed25519_lat_top64(const uint64_t x[5], unsigned sh) {
    unsigned ws = sh >> 6;
    unsigned bs = sh & 63u;
    uint64_t fill = (uint64_t)0 - (x[4] >> 63);
    uint64_t lo = (ws < 5u) ? x[ws] : fill;
    uint64_t hi = (ws + 1u < 5u) ? x[ws + 1u] : fill;
    uint64_t r = (bs == 0u) ? lo : ((lo >> bs) | (hi << (64u - bs)));
    return (int64_t)r;
}

/* Exact 5-word two's-complement linear combination out = a * u + b * v (|a|,|b| < 2^28). */
uECC_CT_NOINLINE static void ed25519_lat_lincomb5(uint64_t out[5],
                                 int64_t a, const uint64_t u[5],
                                 int64_t b, const uint64_t v[5]) {
    uECC_sdword_t carry = 0;
    unsigned i;
    for (i = 0u; i < 5u; ++i) {
        uECC_sdword_t acc = carry + (uECC_sdword_t)a * (uECC_sdword_t)u[i] +
                                    (uECC_sdword_t)b * (uECC_sdword_t)v[i];
        out[i] = (uint64_t)acc;
        carry = acc >> 64;
    }
}

static unsigned ed25519_lat_bl64(uint64_t x) {
    if (x == 0ull) { return 0u; }
#if defined(__GNUC__) || defined(__clang__)
    return (unsigned)(64 - __builtin_clzll((unsigned long long)x));
#else
    return ed25519_lat_wbitlen(x);
#endif
}

/* 2D Lagrange lattice reduction mod 8*L for k_bytes < L (Pornin 2020/454, Lehmer 2x2).
   Runs ~5 outer iterations (register-only 2x2 inner loop) and reclaims its ~160 B frame. */
uECC_CT_NOINLINE static int ed25519_lattice_reduce_8L(uint8_t v0_out[32],
                                                      uint8_t v1_out[32],
                                                      int *v1_neg_out,
                                                      const uint8_t k_bytes[32]) {
    uint64_t u0[5], u1[5], v0[5], v1[5];
    uint64_t *pu0 = u0, *pu1 = u1, *pv0 = v0, *pv1 = v1;
    unsigned iter, i, best_bl = 133u;

    /* Initial basis of {(c0, c1) : c0 * k == c1 (mod 8*L)}: u = (0, 8*L), v = (1, k). */
    uECC_vli_clear(u0, 5);
    {
        uint64_t carry = 0ull;
        for (i = 0u; i < 4u; ++i) {
            uint64_t w = uECC_COMB_READ_WORD(ed25519_L + i);
            u1[i] = (w << 3) | carry;
            carry = w >> 61;
        }
        u1[4] = carry;
    }
    uECC_vli_clear(v0, 5);
    v0[0] = 1ull;
    sc25519_from_bytes(v1, k_bytes);
    v1[4] = 0ull;

    for (iter = 0u; iter < 80u; ++iter) {
        unsigned bu0 = ed25519_lat_sbitlen(pu0);
        unsigned bu1 = ed25519_lat_sbitlen(pu1);
        unsigned bv0 = ed25519_lat_sbitlen(pv0);
        unsigned bv1 = ed25519_lat_sbitlen(pv1);
        unsigned bu = (bu0 > bu1) ? bu0 : bu1;
        unsigned bv = (bv0 > bv1) ? bv0 : bv1;
        unsigned sh;
        int64_t hu0, hu1, hv0, hv1;
        int64_t a00 = 1, a01 = 0, a10 = 0, a11 = 1;
        int did_inner = 0;

        if (bu + 1u < bv) {
            uint64_t *tmp = pu0; pu0 = pv0; pv0 = tmp;
            tmp = pu1; pu1 = pv1; pv1 = tmp;
            { unsigned bt = bu; bu = bv; bv = bt; }
        } else if (bv + 1u >= bu) {
            unsigned mb = (bu > bv) ? bu : bv;
            unsigned sc = (mb > 29u) ? (mb - 29u) : 0u;
            int64_t cu0 = ed25519_lat_top64(pu0, sc);
            int64_t cu1 = ed25519_lat_top64(pu1, sc);
            int64_t cv0 = ed25519_lat_top64(pv0, sc);
            int64_t cv1 = ed25519_lat_top64(pv1, sc);
            if ((uint64_t)(cu0 * cu0 + cu1 * cu1) < (uint64_t)(cv0 * cv0 + cv1 * cv1)) {
                uint64_t *tmp = pu0; pu0 = pv0; pv0 = tmp;
                tmp = pu1; pu1 = pv1; pv1 = tmp;
                { unsigned bt = bu; bu = bv; bv = bt; }
            }
        }

        if (bv <= 128u && (pv0[0] & 1ull)) {
            break;
        }
        if (bv <= 122u && !(pv0[0] & 1ull)) {
            return 0;
        }

        /* Register-only 2x2 Lehmer inner loop on top 58 bits. */
        sh = (bu > 58u) ? (bu - 58u) : 0u;
        hu0 = ed25519_lat_top64(pu0, sh);
        hu1 = ed25519_lat_top64(pu1, sh);
        hv0 = ed25519_lat_top64(pv0, sh);
        hv1 = ed25519_lat_top64(pv1, sh);

        for (;;) {
            uint64_t au0 = (uint64_t)(hu0 < 0 ? -hu0 : hu0);
            uint64_t au1 = (uint64_t)(hu1 < 0 ? -hu1 : hu1);
            uint64_t av0 = (uint64_t)(hv0 < 0 ? -hv0 : hv0);
            uint64_t av1 = (uint64_t)(hv1 < 0 ? -hv1 : hv1);
            uint64_t mu = (au0 > au1) ? au0 : au1;
            uint64_t mv = (av0 > av1) ? av0 : av1;
            unsigned bhu, bhv, su, sv;
            int64_t tu0, tu1, tv0, tv1, p, qs, na00, na01;
            uint64_t ap, nv, q;
            int diff;

            if (mv < (1ull << 30)) {
                break;
            }
            if (mu < mv) {
                int64_t t;
                t = hu0; hu0 = hv0; hv0 = t;
                t = hu1; hu1 = hv1; hv1 = t;
                t = a00; a00 = a10; a10 = t;
                t = a01; a01 = a11; a11 = t;
                { uint64_t mt = mu; mu = mv; mv = mt; }
            }
            bhu = ed25519_lat_bl64(mu);
            bhv = ed25519_lat_bl64(mv);
            if (bhv < 30u) {
                break;
            }
            su = (bhu > 29u) ? (bhu - 29u) : 0u;
            sv = (bhv > 29u) ? (bhv - 29u) : 0u;
            tu0 = hu0 >> su; tu1 = hu1 >> su;
            tv0 = hv0 >> sv; tv1 = hv1 >> sv;
            p = tu0 * tv0 + tu1 * tv1;
            nv = (uint64_t)(tv0 * tv0 + tv1 * tv1);
            if (nv == 0ull || p == 0) {
                break;
            }
            ap = (uint64_t)(p < 0 ? -p : p);
            diff = (int)su - (int)sv;
            if (diff <= 0) {
                uint64_t denom = nv << (unsigned)(-diff);
                if ((ap << 1) <= denom + (denom >> 4)) {
                    break;
                }
                q = (ap + (denom >> 1)) / denom;
                if (q == 0ull) { q = 1ull; }
            } else {
                unsigned ab = ed25519_lat_bl64(ap);
                unsigned k_sh = (ab < 62u) ? (62u - ab) : 0u;
                unsigned s;
                if (k_sh > (unsigned)diff) { k_sh = (unsigned)diff; }
                s = (unsigned)diff - k_sh;
                if (s >= 28u) { break; }
                q = ((ap << k_sh) + (nv >> 1)) / nv;
                if (q == 0ull || (ed25519_lat_bl64(q) + s) > 27u) { break; }
                q <<= s;
            }
            if (q > (1ull << 27) || (ed25519_lat_bl64(q) + bhv) > 61u) {
                break;
            }
            qs = (p < 0) ? -(int64_t)q : (int64_t)q;
            na00 = a00 - qs * a10;
            na01 = a01 - qs * a11;
            if ((uint64_t)(na00 < 0 ? -na00 : na00) >= (1ull << 27) ||
                (uint64_t)(na01 < 0 ? -na01 : na01) >= (1ull << 27)) {
                break;
            }
            hu0 -= qs * hv0;
            hu1 -= qs * hv1;
            a00 = na00;
            a01 = na01;
            did_inner = 1;
        }

        if (did_inner) {
            uint64_t nu0[5], nu1[5], nv0[5], nv1[5];
            ed25519_lat_lincomb5(nu0, a00, pu0, a01, pv0);
            ed25519_lat_lincomb5(nu1, a00, pu1, a01, pv1);
            ed25519_lat_lincomb5(nv0, a10, pu0, a11, pv0);
            ed25519_lat_lincomb5(nv1, a10, pu1, a11, pv1);
            for (i = 0u; i < 5u; ++i) {
                pu0[i] = nu0[i]; pu1[i] = nu1[i];
                pv0[i] = nv0[i]; pv1[i] = nv1[i];
            }
            continue;
        }

        /* Single exact outer step (when bu - bv > 28 or near termination). */
        {
            unsigned su = (bu > 29u) ? (bu - 29u) : 0u;
            unsigned sv = (bv > 29u) ? (bv - 29u) : 0u;
            int64_t tu0 = ed25519_lat_top64(pu0, su);
            int64_t tu1 = ed25519_lat_top64(pu1, su);
            int64_t tv0 = ed25519_lat_top64(pv0, sv);
            int64_t tv1 = ed25519_lat_top64(pv1, sv);
            int64_t p = tu0 * tv0 + tu1 * tv1;
            uint64_t nv = (uint64_t)(tv0 * tv0 + tv1 * tv1);
            uint64_t ap, q;
            unsigned s;
            int diff;
            if (nv == 0ull || p == 0) {
                break;
            }
            ap = (uint64_t)(p < 0 ? -p : p);
            diff = (int)su - (int)sv;
            if (diff <= 0) {
                uint64_t denom = nv << (unsigned)(-diff);
                if ((ap << 1) <= denom + (denom >> 4)) {
                    break;
                }
                q = (ap + (denom >> 1)) / denom;
                if (q == 0ull) { q = 1ull; }
                s = 0u;
            } else {
                unsigned ab = ed25519_lat_bl64(ap);
                unsigned k_sh = (ab < 62u) ? (62u - ab) : 0u;
                uint64_t num;
                if (k_sh > (unsigned)diff) { k_sh = (unsigned)diff; }
                s = (unsigned)diff - k_sh;
                num = ap << k_sh;
                if (s == 0u) {
                    if (num <= (nv >> 1) + (nv >> 4)) { break; }
                    q = (num + (nv >> 1)) / nv;
                    if (q == 0ull) { q = 1ull; }
                } else {
                    q = num / nv;
                    if (q == 0ull) {
                        --s;
                        q = ((num << 1) + (nv >> 1)) / nv;
                        if (q == 0ull) { q = 1ull; }
                    }
                }
            }
            if (q >= (1ull << 28)) {
                unsigned shq = ed25519_lat_bl64(q) - 27u;
                q >>= shq;
                s += shq;
            }
            if (bv + s + ed25519_lat_bl64(q) >= 316u) {
                break;
            }
            {
                uint64_t v0s[5], v1s[5], out0[5], out1[5];
                unsigned ws = s >> 6, bs = s & 63u;
                int64_t qs = (p > 0) ? -(int64_t)q : (int64_t)q;
                uint64_t ph0 = 0ull, ph1 = 0ull;
                for (i = 0u; i < 5u; ++i) {
                    if (i < ws) {
                        v0s[i] = 0ull; v1s[i] = 0ull;
                    } else if (bs == 0u) {
                        v0s[i] = pv0[i - ws]; v1s[i] = pv1[i - ws];
                    } else {
                        uint64_t c0 = pv0[i - ws], c1 = pv1[i - ws];
                        v0s[i] = (c0 << bs) | ph0; ph0 = c0 >> (64u - bs);
                        v1s[i] = (c1 << bs) | ph1; ph1 = c1 >> (64u - bs);
                    }
                }
                ed25519_lat_lincomb5(out0, 1, pu0, qs, v0s);
                ed25519_lat_lincomb5(out1, 1, pu1, qs, v1s);
                for (i = 0u; i < 5u; ++i) { pu0[i] = out0[i]; pu1[i] = out1[i]; }
            }
        }
    }

    ed25519_lat_try_cand(v0_out, v1_out, v1_neg_out, &best_bl, pv0, pv1);
    if (best_bl > 128u) {
        ed25519_lat_try_cand(v0_out, v1_out, v1_neg_out, &best_bl, pu0, pu1);
        ed25519_lat_addsub_shl(pu0, pv0, 0u, 0);
        ed25519_lat_addsub_shl(pu1, pv1, 0u, 0);
        ed25519_lat_try_cand(v0_out, v1_out, v1_neg_out, &best_bl, pu0, pu1);
        ed25519_lat_addsub_shl(pu0, pv0, 1u, 1);
        ed25519_lat_addsub_shl(pu1, pv1, 1u, 1);
        ed25519_lat_try_cand(v0_out, v1_out, v1_neg_out, &best_bl, pu0, pu1);
    }
    return (best_bl <= 132u);
}
#else /* !((uECC_WORD_SIZE == 8) && SUPPORTS_INT128) */
/* 2D Lagrange lattice reduction mod 8*L for k_bytes < L (Pornin 2020/454).
   Finds odd v0 > 0 and signed v1 = (-1)^(*v1_neg_out) * |v1| with v0 * k == v1 (mod 8*L)
   and max(v0, |v1|) < 2^132. Outlined so its ~140 B stack frame is reclaimed before MSM.
   Returns 1 on success, 0 to trigger full-size fallback. */
uECC_CT_NOINLINE static int ed25519_lattice_reduce_8L(uint8_t v0_out[32],
                                                      uint8_t v1_out[32],
                                                      int *v1_neg_out,
                                                      const uint8_t k_bytes[32]) {
    uECC_word_t u0[uECC_ED25519_LAT_WORDS];
    uECC_word_t u1[uECC_ED25519_LAT_WORDS];
    uECC_word_t v0[uECC_ED25519_LAT_WORDS];
    uECC_word_t v1[uECC_ED25519_LAT_WORDS];
    uECC_word_t *pu0 = u0, *pu1 = u1, *pv0 = v0, *pv1 = v1;
    unsigned bu, bv, iter, i, best_bl = 133u;

    /* Initial basis of {(c0, c1) : c0 * k == c1 (mod 8*L)}: u = (0, 8*L), v = (1, k). */
    uECC_vli_clear(u0, uECC_X25519_WORDS);
    u0[uECC_X25519_WORDS] = 0u;
    {
        uECC_word_t carry = 0u;
        for (i = 0u; i < (unsigned)uECC_X25519_WORDS; ++i) {
            uECC_word_t w = uECC_COMB_READ_WORD(ed25519_L + i);
            u1[i] = (uECC_word_t)((w << 3) | carry);
            carry = (uECC_word_t)(w >> (uECC_WORD_BITS - 3));
        }
        u1[uECC_X25519_WORDS] = carry; /* 0 since 8*L < 2^256 */
    }
    uECC_vli_clear(v0, uECC_X25519_WORDS);
    v0[uECC_X25519_WORDS] = 0u;
    v0[0] = 1u;
    sc25519_from_bytes(v1, k_bytes);
    v1[uECC_X25519_WORDS] = 0u;

    bu = 256u;
    bv = ed25519_lat_sbitlen(v1);
    if (bv < 1u) {
        bv = 1u;
    }

    for (iter = 0u; iter < 200u; ++iter) {
        unsigned su, sv, s;
        int16_t hu0, hu1, hv0, hv1;
        int32_t p;
        uint32_t ap, nv, lhs, rhs;
        int diff, d, e;
#if uECC_ED25519_LAT_MUL_SHL
        uint16_t q;
#endif

        /* Ensure ||u|| >= ||v|| using a single top14 extraction per coordinate. */
        if (bu + 1u < bv) {
            uECC_word_t *tmp = pu0; pu0 = pv0; pv0 = tmp;
            tmp = pu1; pu1 = pv1; pv1 = tmp;
            { unsigned bt = bu; bu = bv; bv = bt; }
        }
        su = (bu > 14u) ? (bu - 14u) : 0u;
        sv = (bv > 14u) ? (bv - 14u) : 0u;
        hu0 = ed25519_lat_top14(pu0, su);
        hu1 = ed25519_lat_top14(pu1, su);
        hv0 = ed25519_lat_top14(pv0, sv);
        hv1 = ed25519_lat_top14(pv1, sv);
        nv = (uint32_t)((int32_t)hv0 * hv0 + (int32_t)hv1 * hv1);
        if (bv + 1u >= bu) {
            uint32_t nu = (uint32_t)((int32_t)hu0 * hu0 + (int32_t)hu1 * hu1);
            int do_swap = (su == sv) ? (nu < nv)
                        : ((su > sv) ? ((nu << 2) < nv) : (nu < (nv << 2)));
            if (do_swap) {
                uECC_word_t *tmp = pu0; pu0 = pv0; pv0 = tmp;
                tmp = pu1; pu1 = pv1; pv1 = tmp;
                { unsigned bt = bu; bu = bv; bv = bt; }
                { unsigned st = su; su = sv; sv = st; }
                { int16_t ht = hu0; hu0 = hv0; hv0 = ht; }
                { int16_t ht = hu1; hu1 = hv1; hv1 = ht; }
                nv = nu;
            }
        }

        /* Early exits: found <=128b odd v0, OR even v0 <= 122b proves no odd vector < 2^132. */
        if (bv <= 128u && (pv0[0] & 1u)) {
            break;
        }
        if (bv <= 122u && !(pv0[0] & 1u)) {
            return 0;
        }

        p = (int32_t)hu0 * hv0 + (int32_t)hu1 * hv1;
        if (nv == 0u || p == 0) {
            break;
        }
        ap = (uint32_t)((p < 0) ? -p : p);
        diff = (int)su - (int)sv;
        d = (int)ed25519_lat_bl32(ap) - (int)ed25519_lat_bl32(nv);
        e = diff + d;
        if (e < -1) {
            break;
        }
        if (d >= 0) {
            lhs = ap;
            rhs = nv << (unsigned)d;
        } else {
            lhs = ap << (unsigned)(-d);
            rhs = nv;
        }
#if uECC_ED25519_LAT_MUL_SHL
        if (lhs < rhs) {
            lhs <<= 1;
            --e;
        }
        if (e < -1) {
            break;
        }
        if (e == -1) {
            if (lhs > rhs + (rhs >> 3)) {
                q = 1u;
                s = 0u;
            } else {
                break;
            }
        } else {
            unsigned nb = (e < 5) ? (unsigned)e : 5u;
            unsigned j;
            uint32_t rem = lhs - rhs;
            q = 1u;
            for (j = 0u; j < nb; ++j) {
                rem <<= 1;
                q = (uint16_t)(q << 1);
                if (rem >= rhs) {
                    q |= 1u;
                    rem -= rhs;
                }
            }
            if ((rem << 1) >= rhs) {
                ++q;
            }
            s = (unsigned)e - nb;
            while ((q & 1u) == 0u) {
                q >>= 1;
                ++s;
            }
        }
        while (((s & ((unsigned)uECC_WORD_BITS - 1u)) + ed25519_lat_wbitlen((uECC_word_t)q)) >
               (unsigned)uECC_WORD_BITS) {
            q = (uint16_t)((q + 1u) >> 1);
            ++s;
        }
        if (bv + s + ed25519_lat_wbitlen((uECC_word_t)q) >=
            (unsigned)uECC_ED25519_LAT_WORDS * (unsigned)uECC_WORD_BITS - 2u) {
            break;
        }
        {
            unsigned ws = s / (unsigned)uECC_WORD_BITS;
            uECC_word_t mul = (uECC_word_t)((uECC_word_t)q << (s % (unsigned)uECC_WORD_BITS));
            ed25519_lat_addsub_mul_shl(pu0, pv0, ws, mul, (p > 0));
            ed25519_lat_addsub_mul_shl(pu1, pv1, ws, mul, (p > 0));
        }
#else
        if (e == -1) {
            if (lhs > rhs + (rhs >> 3)) {
                s = 0u;
            } else {
                break;
            }
        } else if (e == 0) {
            s = (lhs >= rhs + (rhs >> 1)) ? 1u : 0u;
        } else {
            if (lhs >= rhs + (rhs >> 1)) {
                s = (unsigned)(e + 1);
            } else if (lhs >= rhs - (rhs >> 2)) {
                s = (unsigned)e;
            } else {
                s = (unsigned)(e - 1);
            }
        }
        if (bv + s >= (unsigned)uECC_ED25519_LAT_WORDS * (unsigned)uECC_WORD_BITS - 2u) {
            break;
        }
        ed25519_lat_addsub_shl(pu0, pv0, s, (p > 0));
        ed25519_lat_addsub_shl(pu1, pv1, s, (p > 0));
#endif
        {
            unsigned bu0 = ed25519_lat_sbitlen(pu0);
            unsigned bu1 = ed25519_lat_sbitlen(pu1);
            bu = (bu0 > bu1) ? bu0 : bu1;
        }
    }

    ed25519_lat_try_cand(v0_out, v1_out, v1_neg_out, &best_bl, pv0, pv1);
    if (best_bl > 128u) {
        ed25519_lat_try_cand(v0_out, v1_out, v1_neg_out, &best_bl, pu0, pu1);
#if uECC_ED25519_LAT_MUL_SHL
        ed25519_lat_addsub_mul_shl(pu0, pv0, 0u, (uECC_word_t)1u, 0);
        ed25519_lat_addsub_mul_shl(pu1, pv1, 0u, (uECC_word_t)1u, 0);
        ed25519_lat_try_cand(v0_out, v1_out, v1_neg_out, &best_bl, pu0, pu1);
        ed25519_lat_addsub_mul_shl(pu0, pv0, 0u, (uECC_word_t)2u, 1);
        ed25519_lat_addsub_mul_shl(pu1, pv1, 0u, (uECC_word_t)2u, 1);
#else
        ed25519_lat_addsub_shl(pu0, pv0, 0u, 0);
        ed25519_lat_addsub_shl(pu1, pv1, 0u, 0);
        ed25519_lat_try_cand(v0_out, v1_out, v1_neg_out, &best_bl, pu0, pu1);
        ed25519_lat_addsub_shl(pu0, pv0, 1u, 1);
        ed25519_lat_addsub_shl(pu1, pv1, 1u, 1);
#endif
        ed25519_lat_try_cand(v0_out, v1_out, v1_neg_out, &best_bl, pu0, pu1);
    }
    return (best_bl <= 132u);
}

#endif /* (uECC_WORD_SIZE == 8) && SUPPORTS_INT128 */

/* Cap on-stack odd-multiple table width at w=4 (4 pts = 512 B each) for ~128-bit scalars;
   w=5 saves < 2 M while doubling RAM. */
#if (uECC_ED25519_VERIFY_WA > 4)
    #define uECC_ED25519_HALF_W 4
#else
    #define uECC_ED25519_HALF_W uECC_ED25519_VERIFY_WA
#endif
#define uECC_ED25519_HALF_PTS (1 << (uECC_ED25519_HALF_W - 2))

#if !asm_x25519_rvv && !asm_x25519_arm_neon
/* Shared helpers for compact half-size MSM on embedded and desktop targets. */
uECC_NOINLINE static void ed25519_ge_add_cached_signed(uECC_word_t *X,
                                                       uECC_word_t *Y,
                                                       uECC_word_t *Z,
                                                       uECC_word_t *T,
                                                       const uECC_word_t *src,
                                                       int neg,
                                                       uECC_word_t *work,
                                                       uECC_word_t *t0,
                                                       uECC_word_t *t1,
                                                       uECC_word_t *t2,
                                                       int need_T) {
    if (neg) {
        uECC_vli_set(work, src + uECC_X25519_WORDS, uECC_X25519_WORDS);
        uECC_vli_set(work + uECC_X25519_WORDS, src, uECC_X25519_WORDS);
        uECC_vli_set(work + 2u * uECC_X25519_WORDS, src + 2u * uECC_X25519_WORDS, uECC_X25519_WORDS);
        fe25519_neg(work + 3u * uECC_X25519_WORDS, src + 3u * uECC_X25519_WORDS);
        src = work;
    }
    ed25519_ge_add_cached(X, Y, Z, T, src, t0, t1, t2, need_T);
}


uECC_MAYBE_UNUSED uECC_NOINLINE static void ed25519_ge_add_niels_rom_signed(uECC_word_t *X,
                                                          uECC_word_t *Y,
                                                          uECC_word_t *Z,
                                                          uECC_word_t *T,
                                                          const uECC_word_t *rom_pt,
                                                          int neg,
                                                          uECC_word_t *work,
                                                          uECC_word_t *t0,
                                                          uECC_word_t *t1,
                                                          uECC_word_t *t2,
                                                          int need_T) {
    ed25519_load_niels_rom(work, rom_pt);
    if (neg) {
        uECC_vli_set(t0, work, uECC_X25519_WORDS);
        uECC_vli_set(work, work + uECC_X25519_WORDS, uECC_X25519_WORDS);
        uECC_vli_set(work + uECC_X25519_WORDS, t0, uECC_X25519_WORDS);
        fe25519_neg(work + 2u * uECC_X25519_WORDS, work + 2u * uECC_X25519_WORDS);
    }
    ed25519_ge_add_niels(X, Y, Z, T, work, t0, t1, t2, need_T, 1);
}
#endif /* !asm_x25519_rvv && !asm_x25519_arm_neon */

/* Unified Ed25519 multi-scalar multiplication:
   (X : Y : Z) = [w]B + [v0](-R) + [v1](v1_neg ? +A : -A).
   Supports optional w == NULL and v0 == NULL (serves normal half-size verify at max_pos=134,
   fallback verify at max_pos=256 with v0=NULL, and Ed25519->X25519 subgroup check with w=v0=NULL).
   Safe when (X, Y, Z) aliases (Rx, Ry, Rt): inputs are consumed into tabR/tabA first. */
#if uECC_LOW_RAM_CT
uECC_CT_NOINLINE
#else
uECC_NOINLINE
#endif
static void ed25519_halfsize_scalarmult_vartime(uECC_word_t *X,
                                                uECC_word_t *Y,
                                                uECC_word_t *Z,
                                                const uint8_t *w,
                                                const uint8_t *v0,
                                                const uint8_t v1[32],
                                                int v1_neg,
                                                int max_pos,
                                                const uECC_word_t *Ax,
                                                const uECC_word_t *Ay,
                                                const uECC_word_t *At,
                                                const uECC_word_t *Rx,
                                                const uECC_word_t *Ry,
                                                const uECC_word_t *Rt) {
#if asm_x25519_rvv || asm_x25519_arm_neon
#if asm_x25519_rvv
    rvv_ed25519_halfsize_scalarmult(
#else
    neon_ed25519_halfsize_scalarmult(
#endif
        X, Y, Z, w, v0, v1, v1_neg, max_pos, Ax, Ay, At, Rx, Ry, Rt,
#if !uECC_X25519_COMB
        ed25519_B_odd, ed25519_B128, (uint8_t)uECC_ED25519_VERIFY_WB,
#else
        (const uECC_word_t *)0, (const uECC_word_t *)0, (uint8_t)0u,
#endif
        (uint8_t)uECC_ED25519_HALF_W, ed25519_wmof_next);
#else
    uECC_word_t T[uECC_X25519_WORDS];
#if (uECC_PLATFORM == uECC_pic18) && (uECC_ED25519_HALF_PTS == 4)
    uECC_word_t tabR0[4 * uECC_X25519_WORDS], tabR1[4 * uECC_X25519_WORDS];
    uECC_word_t tabR2[4 * uECC_X25519_WORDS], tabR3[4 * uECC_X25519_WORDS];
    uECC_word_t tabA0[4 * uECC_X25519_WORDS], tabA1[4 * uECC_X25519_WORDS];
    uECC_word_t tabA2[4 * uECC_X25519_WORDS], tabA3[4 * uECC_X25519_WORDS];
    uECC_word_t *const tabR_ptrs[4] = { tabR0, tabR1, tabR2, tabR3 };
    uECC_word_t *const tabA_ptrs[4] = { tabA0, tabA1, tabA2, tabA3 };
    #define uECC_ED25519_HTABR(idx) (tabR_ptrs[(idx)])
    #define uECC_ED25519_HTABA(idx) (tabA_ptrs[(idx)])
#elif (uECC_PLATFORM == uECC_pic18) && (uECC_ED25519_HALF_PTS == 2)
    uECC_word_t tabR0[4 * uECC_X25519_WORDS], tabR1[4 * uECC_X25519_WORDS];
    uECC_word_t tabA0[4 * uECC_X25519_WORDS], tabA1[4 * uECC_X25519_WORDS];
    uECC_word_t *const tabR_ptrs[2] = { tabR0, tabR1 };
    uECC_word_t *const tabA_ptrs[2] = { tabA0, tabA1 };
    #define uECC_ED25519_HTABR(idx) (tabR_ptrs[(idx)])
    #define uECC_ED25519_HTABA(idx) (tabA_ptrs[(idx)])
#else
    uECC_word_t tabR[uECC_ED25519_HALF_PTS * 4 * uECC_X25519_WORDS];
    uECC_word_t tabA[uECC_ED25519_HALF_PTS * 4 * uECC_X25519_WORDS];
    #define uECC_ED25519_HTABR(idx) (tabR + (idx) * 4u * uECC_X25519_WORDS)
    #define uECC_ED25519_HTABA(idx) (tabA + (idx) * 4u * uECC_X25519_WORDS)
#endif
    uECC_word_t work[4 * uECC_X25519_WORDS];
    uECC_word_t t0[uECC_X25519_WORDS], t1[uECC_X25519_WORDS], t2[uECC_X25519_WORDS];
    uECC_word_t d2[uECC_X25519_WORDS];
    int rpos = v0 ? max_pos : -1;
    int apos = max_pos;
    int i;
    int8_t rd = 0, ad;
#if asm_x25519_x64_ifma
    if (uECC_X64_HAS_IFMA()) {
        x64_ed25519_halfsize_scalarmult_ifma(
            X, Y, Z,
#if uECC_X64_DESKTOP_TABLES && uECC_X25519_COMB
            T,
#else
            (uint64_t *)0,
#endif
            w, v0, v1, v1_neg, max_pos, Ax, Ay, At, Rx, Ry, Rt,
#if !uECC_X25519_COMB
            ed25519_B_odd, ed25519_B128, (uint8_t)uECC_ED25519_VERIFY_WB,
#else
            (const uint64_t *)0, (const uint64_t *)0, (uint8_t)0u,
#endif
            (uint8_t)uECC_ED25519_HALF_W, ed25519_wmof_next);
#if uECC_X64_DESKTOP_TABLES && uECC_X25519_COMB
        if (w) {
            x64_ed25519_add_base_desktop_ifma_vt(X, Y, Z, T, w);
        }
#endif
        return;
    }
#endif

    ed25519_load_rom(d2, ed25519_2d);

    /* Build cached odd multiples of -R (if v0 != NULL) and A_eff = (v1_neg ? +A : -A).
       Read Rx/Ry/Rt first so (X, Y, Z) may safely alias (Rx, Ry, Rt). */
    {
        unsigned which;
        for (which = (v0 ? 0u : 1u); which < 2u; ++which) {
            const uECC_word_t *Px = (which == 0u) ? Rx : Ax;
            const uECC_word_t *Py = (which == 0u) ? Ry : Ay;
            const uECC_word_t *Pt = (which == 0u) ? Rt : At;
            int keep_pos = (which == 1u) && v1_neg;
            uECC_word_t px[uECC_X25519_WORDS], py[uECC_X25519_WORDS];
            uECC_word_t pz[uECC_X25519_WORDS], pt[uECC_X25519_WORDS];
            if (keep_pos) {
                uECC_vli_set(px, Px, uECC_X25519_WORDS);
                uECC_vli_set(pt, Pt, uECC_X25519_WORDS);
            } else {
                fe25519_neg(px, Px);
                fe25519_neg(pt, Pt);
            }
            uECC_vli_set(py, Py, uECC_X25519_WORDS);
            uECC_vli_clear(pz, uECC_X25519_WORDS);
            pz[0] = 1u;
            ed25519_ge_to_cached((which == 0u) ? uECC_ED25519_HTABR(0u) : uECC_ED25519_HTABA(0u),
                                 px, py, pz, pt, d2);
#if (uECC_ED25519_HALF_PTS > 1)
            {
                unsigned j;
                uECC_vli_set(X, px, uECC_X25519_WORDS);
                uECC_vli_set(Y, py, uECC_X25519_WORDS);
                uECC_vli_set(Z, pz, uECC_X25519_WORDS);
                uECC_vli_set(T, pt, uECC_X25519_WORDS);
                ed25519_ge_dbl(X, Y, Z, T, t0, t1, t2, 1);
                ed25519_ge_to_cached(work, X, Y, Z, T, d2);
                for (j = 1u; j < (unsigned)uECC_ED25519_HALF_PTS; ++j) {
                    ed25519_ge_add_cached(px, py, pz, pt, work, t0, t1, t2, 1);
                    ed25519_ge_to_cached((which == 0u) ? uECC_ED25519_HTABR(j) : uECC_ED25519_HTABA(j),
                                         px, py, pz, pt, d2);
                }
            }
#endif
        }
    }

    /* Identity (0 : 1 : 1 : 0). */
    uECC_vli_clear(X, uECC_X25519_WORDS);
    uECC_vli_clear(Y, uECC_X25519_WORDS);
    Y[0] = 1u;
    uECC_vli_clear(Z, uECC_X25519_WORDS);
    Z[0] = 1u;
    uECC_vli_clear(T, uECC_X25519_WORDS);

    if (v0) {
        rd = ed25519_wmof_next(v0, &rpos, uECC_ED25519_HALF_W);
    }
    ad = ed25519_wmof_next(v1, &apos, uECC_ED25519_HALF_W);

#if uECC_DESKTOP_TABLES && uECC_X25519_COMB
    /* Desktop table path: ~128 doublings for [v0](-R) + [v1]A_eff, then 0-doubling [w]B. */
    i = (rpos > apos) ? rpos : apos;
    while (i >= 0) {
        int do_r = (i == rpos);
        int do_a = (i == apos);
        int need_end_T = (i == 0) && (w != 0);
        if (do_r) {
            int mag = (rd < 0) ? -rd : rd;
            ed25519_ge_add_cached_signed(X, Y, Z, T, uECC_ED25519_HTABR((unsigned)(mag >> 1)),
                                         (rd < 0), work, t0, t1, t2, do_a || need_end_T);
            --rpos;
            rd = ed25519_wmof_next(v0, &rpos, uECC_ED25519_HALF_W);
        }
        if (do_a) {
            int mag = (ad < 0) ? -ad : ad;
            ed25519_ge_add_cached_signed(X, Y, Z, T, uECC_ED25519_HTABA((unsigned)(mag >> 1)),
                                         (ad < 0), work, t0, t1, t2, need_end_T);
            --apos;
            ad = ed25519_wmof_next(v1, &apos, uECC_ED25519_HALF_W);
        }
        --i;
        if (i >= 0) {
            ed25519_ge_dbl(X, Y, Z, T, t0, t1, t2,
                           (i == rpos) || (i == apos) || ((i == 0) && (w != 0)));
        }
    }
    if (w) {
        int8_t d[43];
        unsigned u;
#if uECC_X64_DESKTOP_TABLES
        x64_ed25519_recode_w6(d, w);
#else
        arm64_ed25519_recode_w6(d, w);
#endif
        for (u = 0u; u < 43u; ++u) {
            int dv = (int)d[u];
            if (dv != 0) {
                int neg = (dv < 0);
                unsigned mag = (unsigned)(neg ? -dv : dv);
                const uECC_word_t *pt = x64_ed25519_dtbl +
                    ((size_t)u * 32u + (size_t)(mag - 1u)) * (size_t)12;
                ed25519_ge_add_niels_rom_signed(X, Y, Z, T, pt, neg, work, t0, t1, t2, (u < 42u));
            }
        }
    }
#elif uECC_X25519_COMB
    /* Comb-interleaved path: fold [w]B into bottom b <= 64 iterations (0 extra doublings/ROM). */
    {
        const int b = uECC_X25519_COMB_D / uECC_X25519_COMB_TABLES;
        int w_nz = 0;
        if (w) {
            unsigned u;
            uint8_t acc = 0u;
            for (u = 0u; u < 32u; ++u) {
                acc |= w[u];
                uECC_LOOP_BARRIER(u);
            }
            w_nz = (acc != 0u);
        }
        i = (rpos > apos) ? rpos : apos;
        if (w_nz && (b - 1 > i)) {
            i = b - 1;
        }
        while (i >= 0) {
            int do_w = w_nz && (i < b);
            int do_r = (i == rpos);
            int do_a = (i == apos);
            int do_neg_b = (i == 0) && w_nz && !(w[0] & 1u);
            if (do_w) {
                int lim = uECC_X25519_COMB_TABLES + do_neg_b;
                int t;
                for (t = 0; t < lim; ++t) {
                    uint8_t neg = 0u;
                    const uECC_word_t *pt;
                    if (t < uECC_X25519_COMB_TABLES) {
                        int col = i + t * b;
                        int top_pos = col + (uECC_X25519_COMB_TEETH - 1) * uECC_X25519_COMB_D;
                        uint8_t idx = 0u;
                        int r;
                        neg = (uint8_t)(ed25519_comb_mbit(w, top_pos) ^ 1u);
                        for (r = 0; r < uECC_X25519_COMB_TEETH - 1; ++r) {
                            int p = col + r * uECC_X25519_COMB_D + 1;
                            uint8_t bit = (uint8_t)(((unsigned)w[p >> 3] >> (p & 7)) & 1u);
                            idx |= (uint8_t)((bit ^ neg) << r);
                            uECC_LOOP_BARRIER(r);
                        }
                        pt = x25519_comb_table +
                             ((unsigned)t * (unsigned)uECC_X25519_COMB_PTS + (unsigned)idx) *
                             (unsigned)3 * uECC_X25519_WORDS;
                    } else {
                        pt = x25519_comb_neg_B;
                    }
                    uECC_LOOP_BARRIER(neg);
                    ed25519_ge_add_niels_rom_signed(X, Y, Z, T, pt, (int)neg,
                                                    work, t0, t1, t2,
                                                    (t < lim - 1) || do_r || do_a);
                    uECC_LOOP_BARRIER(t);
                }
            }
            if (do_r) {
                int mag = (rd < 0) ? -rd : rd;
                ed25519_ge_add_cached_signed(X, Y, Z, T, uECC_ED25519_HTABR((unsigned)(mag >> 1)),
                                             (rd < 0), work, t0, t1, t2, do_a);
                --rpos;
                rd = ed25519_wmof_next(v0, &rpos, uECC_ED25519_HALF_W);
            }
            if (do_a) {
                int mag = (ad < 0) ? -ad : ad;
                ed25519_ge_add_cached_signed(X, Y, Z, T, uECC_ED25519_HTABA((unsigned)(mag >> 1)),
                                             (ad < 0), work, t0, t1, t2, 0);
                --apos;
                ad = ed25519_wmof_next(v1, &apos, uECC_ED25519_HALF_W);
            }
            --i;
            if (i >= 0) {
                ed25519_ge_dbl(X, Y, Z, T, t0, t1, t2,
                               (w_nz && (i < b)) || (i == rpos) || (i == apos));
            }
        }
    }
#else /* !uECC_X25519_COMB */
    /* Split-w path for L0-L2: w = w0 + 2^128 * w1 via ed25519_B_odd and ed25519_B128. */
    {
        uint8_t w0_buf[32], w1_buf[32];
        int w0pos = -1, w1pos = -1;
        int8_t w0d = 0, w1d = 0;
        if (w) {
            unsigned u;
            for (u = 0u; u < 16u; ++u) {
                w0_buf[u] = w[u];
                w1_buf[u] = w[16u + u];
                w0_buf[16u + u] = 0u;
                w1_buf[16u + u] = 0u;
            }
            w0pos = 128;
            w1pos = 128;
            w0d = ed25519_wmof_next(w0_buf, &w0pos, uECC_ED25519_VERIFY_WB);
            w1d = ed25519_wmof_next(w1_buf, &w1pos, (uint8_t)2u);
        }
        i = (rpos > apos) ? rpos : apos;
        if (w0pos > i) { i = w0pos; }
        if (w1pos > i) { i = w1pos; }
        while (i >= 0) {
            int do_w0 = (i == w0pos);
            int do_w1 = (i == w1pos);
            int do_r = (i == rpos);
            int do_a = (i == apos);
            if (do_w0) {
                int mag = (w0d < 0) ? -w0d : w0d;
                unsigned idx = (unsigned)(mag >> 1);
                ed25519_ge_add_niels_rom_signed(X, Y, Z, T,
                                                ed25519_B_odd + idx * 3u * uECC_X25519_WORDS,
                                                (w0d < 0), work, t0, t1, t2, do_w1 || do_r || do_a);
                --w0pos;
                w0d = ed25519_wmof_next(w0_buf, &w0pos, uECC_ED25519_VERIFY_WB);
            }
            if (do_w1) {
                ed25519_ge_add_niels_rom_signed(X, Y, Z, T, ed25519_B128,
                                                (w1d < 0), work, t0, t1, t2, do_r || do_a);
                --w1pos;
                w1d = ed25519_wmof_next(w1_buf, &w1pos, (uint8_t)2u);
            }
            if (do_r) {
                int mag = (rd < 0) ? -rd : rd;
                ed25519_ge_add_cached_signed(X, Y, Z, T, uECC_ED25519_HTABR((unsigned)(mag >> 1)),
                                             (rd < 0), work, t0, t1, t2, do_a);
                --rpos;
                rd = ed25519_wmof_next(v0, &rpos, uECC_ED25519_HALF_W);
            }
            if (do_a) {
                int mag = (ad < 0) ? -ad : ad;
                ed25519_ge_add_cached_signed(X, Y, Z, T, uECC_ED25519_HTABA((unsigned)(mag >> 1)),
                                             (ad < 0), work, t0, t1, t2, 0);
                --apos;
                ad = ed25519_wmof_next(v1, &apos, uECC_ED25519_HALF_W);
            }
            --i;
            if (i >= 0) {
                ed25519_ge_dbl(X, Y, Z, T, t0, t1, t2,
                               (i == w0pos) || (i == w1pos) || (i == rpos) || (i == apos));
            }
        }
    }
#endif
#undef uECC_ED25519_HTABR
#undef uECC_ED25519_HTABA
#endif /* asm_x25519_rvv || asm_x25519_arm_neon */
}

/* Full-size verification fallback when lattice reduction yields no odd v0 with |v0|,|v1| < 2^132.
   Checks [S]B - [k]A == R projectively (zero field inversion); A and R are already verified
   canonical, on-curve, and non-small-order. Outlined to keep Qx/Qy/Qz off the normal path. */
uECC_CT_NOINLINE static int ed25519_verify_fallback(const uint8_t S_bytes[32],
                                                 const uint8_t k_bytes[32],
                                                 const uECC_word_t *Ax,
                                                 const uECC_word_t *Ay,
                                                 const uECC_word_t *At,
                                                 const uECC_word_t *Rx,
                                                 const uECC_word_t *Ry) {
    uECC_word_t Qx[uECC_X25519_WORDS], Qy[uECC_X25519_WORDS], Qz[uECC_X25519_WORDS];
    uECC_word_t tmp[uECC_X25519_WORDS];

    ed25519_halfsize_scalarmult_vartime(Qx, Qy, Qz, S_bytes, (const uint8_t *)0, k_bytes, 0, 256,
                                        Ax, Ay, At, (const uECC_word_t *)0,
                                        (const uECC_word_t *)0, (const uECC_word_t *)0);
    fe25519_mul(tmp, Rx, Qz);
    fe25519_sub(Qx, Qx, tmp);
    if (!fe25519_is_zero(Qx)) {
        return 0;
    }
    fe25519_mul(tmp, Ry, Qz);
    fe25519_sub(Qy, Qy, tmp);
    return fe25519_is_zero(Qy);
}
#endif /* uECC_ED25519_HALFSIZE_VERIFY */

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

#if uECC_LOW_RAM_CT
/* Outlined SHA-512 helper: keeps ed25519_sha512_ctx (~208-216 B) out of sign/verify/public_key
   and sc25519_reduce64 stack frames so it is reclaimed before scalar multiplication or mod-L. */
uECC_CT_NOINLINE static void ed25519_sha512_parts(uint8_t out[64],
                                                  const uint8_t *p1_32,
                                                  const uint8_t *p2_32_opt,
                                                  const uint8_t *msg,
                                                  size_t msg_len
#if uECC_SUPPORT_ED25519_CONTEXT
                                                  , int phflag,
                                                  const uint8_t *context,
                                                  uint8_t context_size
#endif
                                                  ) {
    ed25519_sha512_ctx sha;
    ed25519_sha512_init(&sha);
#if uECC_SUPPORT_ED25519_CONTEXT
    ed25519_update_dom2(&sha, phflag, context, context_size);
#endif
    ed25519_sha512_update(&sha, p1_32, 32u);
    if (p2_32_opt) {
        ed25519_sha512_update(&sha, p2_32_opt, 32u);
    }
    if (msg_len > 0u) {
        ed25519_sha512_update(&sha, msg, msg_len);
    }
    ed25519_sha512_final(&sha, out);
}

/* Expand 32-byte seed -> clamped (a, prefix) in az[64] per RFC 8032 Section 5.1.5. */
uECC_CT_NOINLINE static void ed25519_expand_seed(uint8_t az[64],
                                                 const uint8_t private_key[32]) {
#if uECC_SUPPORT_ED25519_CONTEXT
    ed25519_sha512_parts(az, private_key, 0, 0, 0u, -1, 0, 0u);
#else
    ed25519_sha512_parts(az, private_key, 0, 0, 0u);
#endif
    az[0] &= 248u;
    az[31] &= 127u;
    az[31] |= 64u;
}

/* Outlined hash-to-scalar mod L: reclaims sha before sc25519_reduce64 and hram[64] before return.
   out may alias p1_32 or p2_32_opt (both are fully hashed before out is written). */
uECC_CT_NOINLINE static void ed25519_hash_mod_L(uint8_t out[32],
                                                const uint8_t *p1_32,
                                                const uint8_t *p2_32_opt,
                                                const uint8_t *msg,
                                                size_t msg_len
#if uECC_SUPPORT_ED25519_CONTEXT
                                                , int phflag,
                                                const uint8_t *context,
                                                uint8_t context_size
#endif
                                                ) {
    uint8_t hram[64];
#if uECC_SUPPORT_ED25519_CONTEXT
    ed25519_sha512_parts(hram, p1_32, p2_32_opt, msg, msg_len, phflag, context, context_size);
#else
    ed25519_sha512_parts(hram, p1_32, p2_32_opt, msg, msg_len);
#endif
    sc25519_reduce64(out, hram);
}

static void ed25519_hash_nonce(uint8_t r_out[32],
                               const uint8_t prefix[32],
                               const uint8_t *message,
                               size_t message_size
#if uECC_SUPPORT_ED25519_CONTEXT
                               , int phflag,
                               const uint8_t *context,
                               uint8_t context_size
#endif
                               ) {
#if uECC_SUPPORT_ED25519_CONTEXT
    ed25519_hash_mod_L(r_out, prefix, 0, message, message_size, phflag, context, context_size);
#else
    ed25519_hash_mod_L(r_out, prefix, 0, message, message_size);
#endif
}

static void ed25519_hash_k(uint8_t k_out[32],
                           const uint8_t R_bytes[32],
                           const uint8_t A_bytes[32],
                           const uint8_t *message,
                           size_t message_size
#if uECC_SUPPORT_ED25519_CONTEXT
                           , int phflag,
                           const uint8_t *context,
                           uint8_t context_size
#endif
                           ) {
#if uECC_SUPPORT_ED25519_CONTEXT
    ed25519_hash_mod_L(k_out, R_bytes, A_bytes, message, message_size, phflag, context, context_size);
#else
    ed25519_hash_mod_L(k_out, R_bytes, A_bytes, message, message_size);
#endif
}
#endif /* uECC_LOW_RAM_CT */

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
#if uECC_LOW_RAM_CT
    uint8_t az[64];
    uint8_t A_bytes[32];
    uint8_t R_bytes[32];
    const uint8_t *A_ptr;
    unsigned i;

    /* 1. Expand 32-byte seed -> clamped (a, prefix) in az[0..63]. */
    ed25519_expand_seed(az, private_key);

    /* 2. Public key A (use caller's cached A if supplied, else derive [a]B). */
    if (public_key_opt) {
        A_ptr = public_key_opt;
    } else {
        ed25519_scalarmult_base_bytes(A_bytes, az);
        A_ptr = A_bytes;
    }

    /* 3. Nonce r = SHA-512([dom2] || prefix || M) mod L -> reuse dead prefix slot az[32..63]. */
#if uECC_SUPPORT_ED25519_CONTEXT
    ed25519_hash_nonce(az + 32, az + 32, message, message_size, phflag, context, context_size);
#else
    ed25519_hash_nonce(az + 32, az + 32, message, message_size);
#endif

    /* 4. Commitment R = [r]B (constant time). */
    ed25519_scalarmult_base_bytes(R_bytes, az + 32);

    /* 5. Challenge k = SHA-512([dom2] || R || A || M) mod L -> reuse A_bytes slot. */
#if uECC_SUPPORT_ED25519_CONTEXT
    ed25519_hash_k(A_bytes, R_bytes, A_ptr, message, message_size, phflag, context, context_size);
#else
    ed25519_hash_k(A_bytes, R_bytes, A_ptr, message, message_size);
#endif

    /* 6. S = (r + k * a) mod L -> reuse r slot az[32..63] (constant time). */
    sc25519_muladd(az + 32, A_bytes, az, az + 32);

    for (i = 0; i < 32u; ++i) {
        signature[i] = R_bytes[i];
        signature[32u + i] = az[32u + i];
    }
#else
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
#endif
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

#if uECC_ED25519_HALFSIZE_VERIFY
/* Strict RFC 8032 point decode + non-small-order check ([8]P != O) with reclaimed Z/tx/ty frame. */
uECC_CT_NOINLINE static int ed25519_ge_from_bytes_nonsmall(uECC_word_t *X,
                                                        uECC_word_t *Y,
                                                        uECC_word_t *T,
                                                        const uint8_t s[32]) {
    uECC_word_t Z[uECC_X25519_WORDS];
    uECC_word_t tx[uECC_X25519_WORDS], ty[uECC_X25519_WORDS];
    if (!ed25519_ge_from_bytes(X, Y, Z, T, s)) {
        return 0;
    }
    uECC_vli_set(tx, X, uECC_X25519_WORDS);
    uECC_vli_set(ty, Y, uECC_X25519_WORDS);
    return !ed25519_ge_is_small_order(tx, ty, Z);
}

#if asm_x25519_x64_ifma
/* Strict parallel decode of both A and R using 2-lane SIMD pow22523 when IFMA is active. */
uECC_NOINLINE static int ed25519_ge_from_bytes_pair_nonsmall(uECC_word_t *Ax,
                                                             uECC_word_t *Ay,
                                                             uECC_word_t *At,
                                                             const uint8_t pub[32],
                                                             uECC_word_t *Rx,
                                                             uECC_word_t *Ry,
                                                             uECC_word_t *Rt,
                                                             const uint8_t sig[32]) {
    if (!uECC_X64_HAS_IFMA()) {
        return ed25519_ge_from_bytes_nonsmall(Ax, Ay, At, pub) &&
               ed25519_ge_from_bytes_nonsmall(Rx, Ry, Rt, sig);
    }
    {
        uECC_word_t p[uECC_X25519_WORDS], one[uECC_X25519_WORDS];
        uECC_word_t uA[uECC_X25519_WORDS], vA[uECC_X25519_WORDS], v3A[uECC_X25519_WORDS], zA[uECC_X25519_WORDS];
        uECC_word_t uR[uECC_X25519_WORDS], vR[uECC_X25519_WORDS], v3R[uECC_X25519_WORDS], zR[uECC_X25519_WORDS];
        uECC_word_t tmp[uECC_X25519_WORDS];
        uint8_t signA = (uint8_t)(pub[31] >> 7);
        uint8_t signR = (uint8_t)(sig[31] >> 7);
        wordcount_t i;

        fe25519_from_bytes(Ay, pub);
        fe25519_from_bytes(Ry, sig);
        p[0] = (uECC_word_t)(~((uECC_word_t)18u));
        for (i = 1; i < uECC_X25519_WORDS - 1; ++i) {
            p[i] = (uECC_word_t)(~((uECC_word_t)0u));
        }
        p[uECC_X25519_WORDS - 1] = (uECC_word_t)(HIGH_BIT_SET - 1u);
        if (uECC_vli_sub(tmp, Ay, p, uECC_X25519_WORDS) == 0 ||
            uECC_vli_sub(tmp, Ry, p, uECC_X25519_WORDS) == 0) {
            return 0;
        }

        uECC_vli_clear(one, uECC_X25519_WORDS);
        one[0] = 1u;

        /* uA = yA^2 - 1, vA = d * yA^2 + 1, zA = uA * vA^7 */
        fe25519_sq(tmp, Ay);
        fe25519_sub(uA, tmp, one);
        ed25519_load_rom(vA, ed25519_d);
        fe25519_mul(vA, vA, tmp);
        fe25519_add(vA, vA, one);
        fe25519_sq(v3A, vA);
        fe25519_mul(v3A, v3A, vA);
        fe25519_sq(zA, v3A);
        fe25519_mul(zA, zA, vA);
        fe25519_mul(zA, zA, uA);

        /* uR = yR^2 - 1, vR = d * yR^2 + 1, zR = uR * vR^7 */
        fe25519_sq(tmp, Ry);
        fe25519_sub(uR, tmp, one);
        ed25519_load_rom(vR, ed25519_d);
        fe25519_mul(vR, vR, tmp);
        fe25519_add(vR, vR, one);
        fe25519_sq(v3R, vR);
        fe25519_mul(v3R, v3R, vR);
        fe25519_sq(zR, v3R);
        fe25519_mul(zR, zR, vR);
        fe25519_mul(zR, zR, uR);

        /* Parallel 2-lane SIMD exponentiation: Ax = zA^((p-5)/8), Rx = zR^((p-5)/8). */
        x64_ed25519_pow22523_pair_ifma(Ax, Rx, zA, zR);

        /* Finish A */
        fe25519_mul(Ax, Ax, uA);
        fe25519_mul(Ax, Ax, v3A);
        fe25519_sq(tmp, Ax);
        fe25519_mul(v3A, tmp, vA);
        fe25519_sub(tmp, v3A, uA);
        if (!fe25519_is_zero(tmp)) {
            fe25519_add(tmp, v3A, uA);
            if (!fe25519_is_zero(tmp)) {
                return 0;
            }
            ed25519_load_rom(tmp, ed25519_sqrt_m1);
            fe25519_mul(Ax, Ax, tmp);
        }
        fe25519_canonical(Ax);
        if (fe25519_is_zero(Ax)) {
            if (signA) { return 0; }
        } else if ((uint8_t)(Ax[0] & 1u) != signA) {
            fe25519_neg(Ax, Ax);
        }
        fe25519_mul(At, Ax, Ay);

        /* Finish R */
        fe25519_mul(Rx, Rx, uR);
        fe25519_mul(Rx, Rx, v3R);
        fe25519_sq(tmp, Rx);
        fe25519_mul(v3R, tmp, vR);
        fe25519_sub(tmp, v3R, uR);
        if (!fe25519_is_zero(tmp)) {
            fe25519_add(tmp, v3R, uR);
            if (!fe25519_is_zero(tmp)) {
                return 0;
            }
            ed25519_load_rom(tmp, ed25519_sqrt_m1);
            fe25519_mul(Rx, Rx, tmp);
        }
        fe25519_canonical(Rx);
        if (fe25519_is_zero(Rx)) {
            if (signR) { return 0; }
        } else if ((uint8_t)(Rx[0] & 1u) != signR) {
            fe25519_neg(Rx, Rx);
        }
        fe25519_mul(Rt, Rx, Ry);

        /* Reject small-order torsion points [8]A == O or [8]R == O. */
        uECC_vli_set(uA, Ax, uECC_X25519_WORDS);
        uECC_vli_set(vA, Ay, uECC_X25519_WORDS);
        uECC_vli_set(zA, one, uECC_X25519_WORDS);
        if (ed25519_ge_is_small_order(uA, vA, zA)) {
            return 0;
        }
        uECC_vli_set(uR, Rx, uECC_X25519_WORDS);
        uECC_vli_set(vR, Ry, uECC_X25519_WORDS);
        uECC_vli_set(zR, one, uECC_X25519_WORDS);
        if (ed25519_ge_is_small_order(uR, vR, zR)) {
            return 0;
        }
        return 1;
    }
}
#endif /* asm_x25519_x64_ifma */
#endif /* uECC_ED25519_HALFSIZE_VERIFY */

uECC_NOINLINE static int ed25519_verify_internal(const uint8_t *public_key,
                                                 const uint8_t *message,
                                                 size_t message_size,
#if uECC_SUPPORT_ED25519_CONTEXT
                                                 int phflag,
                                                 const uint8_t *context,
                                                 uint8_t context_size,
#endif
                                                 const uint8_t *signature) {
#if uECC_ED25519_HALFSIZE_VERIFY
    uECC_word_t Ax[uECC_X25519_WORDS], Ay[uECC_X25519_WORDS], At[uECC_X25519_WORDS];
    uECC_word_t Rx[uECC_X25519_WORDS], Ry[uECC_X25519_WORDS], Rt[uECC_X25519_WORDS];
    uint8_t k_bytes[32];
    uint8_t v0_bytes[32];
    uint8_t v1_bytes[32];
    int v1_neg = 0;

    /* 1. Reject non-canonical S >= L (RFC 8032 Section 5.1.7 / malleability). */
    if (!sc25519_is_canonical(signature + 32)) {
        return 0;
    }

    /* 2. Strictly decode public key A and commitment R, rejecting small-order [8]A==O / [8]R==O. */
#if asm_x25519_x64_ifma
    if (!ed25519_ge_from_bytes_pair_nonsmall(Ax, Ay, At, public_key,
                                             Rx, Ry, Rt, signature)) {
        return 0;
    }
#else
    if (!ed25519_ge_from_bytes_nonsmall(Ax, Ay, At, public_key)) {
        return 0;
    }
    if (!ed25519_ge_from_bytes_nonsmall(Rx, Ry, Rt, signature)) {
        return 0;
    }
#endif

    /* 3. Compute k = SHA-512([dom2] || R || A || M) mod L. */
#if uECC_LOW_RAM_CT
#if uECC_SUPPORT_ED25519_CONTEXT
    ed25519_hash_k(k_bytes, signature, public_key, message, message_size,
                   phflag, context, context_size);
#else
    ed25519_hash_k(k_bytes, signature, public_key, message, message_size);
#endif
#else
    {
        ed25519_sha512_ctx sha;
        uint8_t hram[64];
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
    }
#endif

    /* 4. 2D Lagrange lattice reduction mod 8*L -> odd v0 > 0, signed v1 with v0*k == v1 (mod 8*L). */
    if (ed25519_lattice_reduce_8L(v0_bytes, v1_bytes, &v1_neg, k_bytes)) {
        unsigned i;
        /* Compute w = (v0 * S) mod L in dead k_bytes slot (zero r passed via k_bytes). */
        for (i = 0u; i < 32u; ++i) {
            k_bytes[i] = 0u;
        }
        sc25519_muladd(k_bytes, v0_bytes, signature + 32, k_bytes);

        /* 5. Compute Q = [w]B + [v0](-R) + [|v1|](v1_neg ? +A : -A) in ~128 doublings,
              then check projective identity Q == (0 : 1 : 1) (zero field inversion). */
        ed25519_halfsize_scalarmult_vartime(Rx, Ry, Rt, k_bytes, v0_bytes, v1_bytes, v1_neg, 134,
                                            Ax, Ay, At, Rx, Ry, Rt);
        fe25519_sub(Ry, Ry, Rt);
        return fe25519_is_zero(Rx) && fe25519_is_zero(Ry);
    }

    /* Fallback when no odd v0 with max(v0, |v1|) < 2^132 exists (e.g. adversarial k = L-1). */
    return ed25519_verify_fallback(signature + 32, k_bytes, Ax, Ay, At, Rx, Ry);
#elif uECC_LOW_RAM_CT
    uECC_word_t Ax[uECC_X25519_WORDS], Ay[uECC_X25519_WORDS], At[uECC_X25519_WORDS];
    uECC_word_t Rx[uECC_X25519_WORDS], Ry[uECC_X25519_WORDS], Rz[uECC_X25519_WORDS];
    uint8_t k_bytes[32];
    uint8_t diff = 0;
    unsigned i;

    /* 1. Reject non-canonical S >= L (RFC 8032 Section 5.1.7 / malleability). */
    if (!sc25519_is_canonical(signature + 32)) {
        return 0;
    }

    /* 2. Strictly decode public key A and reject small-order torsion keys ([8]A == O).
          Reuse Rz for Az (dead after small-order check). */
    if (!ed25519_ge_from_bytes(Ax, Ay, Rz, At, public_key)) {
        return 0;
    }
    uECC_vli_set(Rx, Ax, uECC_X25519_WORDS);
    uECC_vli_set(Ry, Ay, uECC_X25519_WORDS);
    if (ed25519_ge_is_small_order(Rx, Ry, Rz)) {
        return 0;
    }

    /* 3. Compute k = SHA-512([dom2] || R || A || M) mod L (outlined SHA-512 frame). */
#if uECC_SUPPORT_ED25519_CONTEXT
    ed25519_hash_k(k_bytes, signature, public_key, message, message_size,
                   phflag, context, context_size);
#else
    ed25519_hash_k(k_bytes, signature, public_key, message, message_size);
#endif

    /* 4. Compute R' = [S]B - [k]A, encode into dead k_bytes slot, compare against
          signature[0..31], and reject small-order commitments ([8]R' == O). */
    ed25519_double_scalarmult_vartime(Rx, Ry, Rz, signature + 32, k_bytes, Ax, Ay, At);
    ed25519_ge_to_bytes_pub(k_bytes, Rx, Ry, Rz);

    for (i = 0; i < 32u; ++i) {
        diff |= (uint8_t)(k_bytes[i] ^ signature[i]);
    }
    if (diff != 0 || ed25519_ge_is_small_order(Rx, Ry, Rz)) {
        return 0;
    }
    return 1;
#else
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
#endif
}

/* ---- Public Ed25519 API ---- */

uECC_NOINLINE
void uECC_ed25519_public_key(const uint8_t *private_key, uint8_t *public_key) {
#if uECC_LOW_RAM_CT
    uint8_t az[64];
    ed25519_expand_seed(az, private_key);
    ed25519_scalarmult_base_bytes(public_key, az);
#else
    ed25519_sha512_ctx sha;
    uint8_t az[64];

    ed25519_sha512_init(&sha);
    ed25519_sha512_update(&sha, private_key, 32u);
    ed25519_sha512_final(&sha, az);
    az[0] &= 248u;
    az[31] &= 127u;
    az[31] |= 64u;

    ed25519_scalarmult_base_bytes(public_key, az);
#endif
}

uECC_NOINLINE
int uECC_ed25519_make_key(uint8_t *public_key, uint8_t *private_key) {
    if (!c25519_gen_random_key(private_key)) {
        return 0;
    }
    uECC_ed25519_public_key(private_key, public_key);
    return 1;
}

uECC_NOINLINE
int uECC_ed25519_valid_public_key(const uint8_t *public_key) {
    uECC_word_t X[uECC_X25519_WORDS], Y[uECC_X25519_WORDS];
    uECC_word_t Z[uECC_X25519_WORDS], T[uECC_X25519_WORDS];
    if (!ed25519_ge_from_bytes(X, Y, Z, T, public_key)) {
        return 0;
    }
    return !ed25519_ge_is_small_order(X, Y, Z);
}

uECC_NOINLINE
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

uECC_NOINLINE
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

uECC_NOINLINE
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
uECC_NOINLINE
void uECC_ed25519ctx_sign(const uint8_t *private_key,
                          const uint8_t *message,
                          size_t message_size,
                          const uint8_t *context,
                          uint8_t context_size,
                          uint8_t *signature) {
    ed25519_sign_internal(private_key, 0, message, message_size,
                          0, context, context_size, signature);
}

uECC_NOINLINE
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

uECC_NOINLINE
int uECC_ed25519ctx_verify(const uint8_t *public_key,
                           const uint8_t *message,
                           size_t message_size,
                           const uint8_t *context,
                           uint8_t context_size,
                           const uint8_t *signature) {
    return ed25519_verify_internal(public_key, message, message_size,
                                   0, context, context_size, signature);
}

uECC_NOINLINE
void uECC_ed25519ph_sign(const uint8_t *private_key,
                         const uint8_t *message_hash,
                         const uint8_t *context,
                         uint8_t context_size,
                         uint8_t *signature) {
    ed25519_sign_internal(private_key, 0, message_hash, 64u,
                          1, context, context_size, signature);
}

uECC_NOINLINE
void uECC_ed25519ph_sign_with_public_key(const uint8_t *private_key,
                                         const uint8_t *public_key,
                                         const uint8_t *message_hash,
                                         const uint8_t *context,
                                         uint8_t context_size,
                                         uint8_t *signature) {
    ed25519_sign_internal(private_key, public_key, message_hash, 64u,
                          1, context, context_size, signature);
}

uECC_NOINLINE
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

uECC_NOINLINE
void uECC_ed25519_private_key_to_x25519(const uint8_t *ed25519_private_key,
                                        uint8_t *x25519_private_key) {
#if uECC_LOW_RAM_CT
    uint8_t az[64];
    unsigned i;

    ed25519_expand_seed(az, ed25519_private_key);
    for (i = 0; i < 32u; ++i) {
        x25519_private_key[i] = az[i];
    }
#else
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
#endif
}

#if uECC_USE_ED25519_FAST_SUBGROUP

/* sqrt(-121666) mod (2^255 - 19) = ed25519_sqrt_m1 * sqrt((A + 2) / 4), where A = 486662.
   Used in the 4-Tate pairing factor (r_half + sqrt(-1)) * (r_half + sqrt(-121666)). */
static const uECC_word_t ed25519_sqrt_m121666[uECC_X25519_WORDS] uECC_COMB_PROGMEM = {
#if (uECC_WORD_SIZE == 1)
    0xEAu, 0x40u, 0x5Du, 0x80u, 0xAAu, 0xFDu, 0xC8u, 0x99u,
    0xBEu, 0x72u, 0x41u, 0x5Au, 0x17u, 0x16u, 0x2Fu, 0x9Du,
    0x40u, 0xD8u, 0x01u, 0xFEu, 0x91u, 0x7Bu, 0xC2u, 0x16u,
    0xA2u, 0xFCu, 0xAFu, 0xCFu, 0x05u, 0x89u, 0x6Cu, 0x78u
#elif (uECC_WORD_SIZE == 2)
    0x40EAu, 0x805Du, 0xFDAAu, 0x99C8u, 0x72BEu, 0x5A41u, 0x1617u, 0x9D2Fu,
    0xD840u, 0xFE01u, 0x7B91u, 0x16C2u, 0xFCA2u, 0xCFAFu, 0x8905u, 0x786Cu
#elif (uECC_WORD_SIZE == 4)
    0x805D40EAul, 0x99C8FDAAul, 0x5A4172BEul, 0x9D2F1617ul,
    0xFE01D840ul, 0x16C27B91ul, 0xCFAFFCA2ul, 0x786C8905ul
#else /* uECC_WORD_SIZE == 8 */
    0x99C8FDAA805D40EAull, 0x9D2F16175A4172BEull,
    0x16C27B91FE01D840ull, 0x786C8905CFAFFCA2ull
#endif
};

/* Variable-time Legendre/Jacobi symbol (in / p) for public inputs modulo p = 2^255 - 19.
   Returns +1 if in is a nonzero quadratic residue, -1 if non-residue, 0 if in == 0 mod p.
   Strictly for public keys (uECC_ed25519_public_key_to_x25519); never called on secrets. */
#if (uECC_WORD_SIZE == 8) && SUPPORTS_INT128 && (uECC_OPTIMIZATION_LEVEL >= 2) && \
    (!uECC_LOW_RAM_CT || ((uECC_PLATFORM == uECC_arm64) && (uECC_OPTIMIZATION_LEVEL >= 6)))

static unsigned ed25519_ctz64(uint64_t x) {
#if (defined(__GNUC__) || defined(__clang__)) && (!defined(__riscv) || defined(__riscv_zbb))
    return (unsigned)__builtin_ctzll((unsigned long long)x);
#else
    unsigned n = 0u;
    if ((x & 0xFFFFFFFFull) == 0u) { n += 32u; x >>= 32; }
    if ((x & 0xFFFFull) == 0u)     { n += 16u; x >>= 16; }
    if ((x & 0xFFull) == 0u)       { n += 8u;  x >>= 8;  }
    if ((x & 0xFull) == 0u)        { n += 4u;  x >>= 4;  }
    if ((x & 0x3ull) == 0u)        { n += 2u;  x >>= 2;  }
    if ((x & 0x1ull) == 0u)        { n += 1u; }
    return n;
#endif
}

static unsigned ed25519_clz64(uint64_t x) {
#if (defined(__GNUC__) || defined(__clang__)) && (!defined(__riscv) || defined(__riscv_zbb))
    return (unsigned)__builtin_clzll((unsigned long long)x);
#else
    unsigned n = 0u;
    if ((x >> 32) == 0u) { n += 32u; x <<= 32; }
    if ((x >> 48) == 0u) { n += 16u; x <<= 16; }
    if ((x >> 56) == 0u) { n += 8u;  x <<= 8;  }
    if ((x >> 60) == 0u) { n += 4u;  x <<= 4;  }
    if ((x >> 62) == 0u) { n += 2u;  x <<= 2;  }
    if ((x >> 63) == 0u) { n += 1u; }
    return n;
#endif
}

/* 56-step Lehmer/Pornin binary Jacobi with branchless inner swaps and CTZ shift skipping.
   Tracks S(a, b) = (a / |b|); starting from a > 0, b > 0, the state (a < 0 && b < 0) is
   unreachable under (a, b) -> (a - b, b), swap, and a -> a/2, so exact quadratic reciprocity
   holds at every step using only the low 3 bits of (a, b). */
uECC_NOINLINE static int fe25519_jacobi(const uECC_word_t *in) {
    uint64_t a[4];
    uint64_t b[4];
    uint32_t ls = 0u;

    uECC_vli_set(a, in, 4);
    fe25519_canonical(a);
    if ((a[0] | a[1] | a[2] | a[3]) == 0u) {
        return 0;
    }
    b[0] = (uint64_t)(~((uint64_t)18u));
    b[1] = (uint64_t)(~((uint64_t)0u));
    b[2] = (uint64_t)(~((uint64_t)0u));
    b[3] = 0x7FFFFFFFFFFFFFFFull;

    for (;;) {
        uint64_t m = a[3] | b[3];
        unsigned top_idx = 3u;
        if (m == 0u) {
            m = a[2] | b[2];
            top_idx = 2u;
            if (m == 0u) {
                m = a[1] | b[1];
                top_idx = 1u;
                if (m == 0u) {
                    uint64_t aa = a[0];
                    uint64_t bb = b[0];
                    while (aa != 0u) {
                        unsigned k = ed25519_ctz64(aa);
                        ls ^= (uint32_t)((k & 1u) & (unsigned)((bb ^ (bb >> 1)) >> 1));
                        aa >>= k;
                        if (aa == 1u) {
                            return (ls & 1u) ? -1 : 1;
                        }
                        if (aa == bb) {
                            return 0;
                        }
                        {
                            uint64_t sw = (uint64_t)0u - (uint64_t)(aa < bb);
                            uint64_t t = (aa ^ bb) & sw;
                            aa ^= t;
                            bb ^= t;
                            ls ^= (uint32_t)((aa & bb & sw) >> 1);
                        }
                        aa -= bb;
                    }
                    return 0;
                }
            }
        }

        {
            unsigned lz = ed25519_clz64(m);
            uint64_t ah, bh;
            uint64_t al = a[0];
            uint64_t bl = b[0];
            uint64_t f0 = 1u, g0 = 0u, f1 = 0u, g1 = 1u;
            unsigned rem = 56u;

            if (lz == 0u) {
                ah = a[top_idx];
                bh = b[top_idx];
            } else {
                ah = (a[top_idx] << lz) | (a[top_idx - 1u] >> (64u - lz));
                bh = (b[top_idx] << lz) | (b[top_idx - 1u] >> (64u - lz));
            }

            for (;;) {
                unsigned z = al ? ed25519_ctz64(al) : rem;
                if (z > rem) {
                    z = rem;
                }
                ah >>= z;
                al >>= z;
                ls ^= (uint32_t)((z & 1u) & (unsigned)((bl ^ (bl >> 1)) >> 1));
                f1 <<= z;
                g1 <<= z;
                rem -= z;
                if (rem == 0u) {
                    break;
                }
                {
                    uint64_t sw = (uint64_t)0u - (uint64_t)(ah < bh);
                    uint64_t t;
                    t = (ah ^ bh) & sw; ah ^= t; bh ^= t;
                    t = (al ^ bl) & sw; al ^= t; bl ^= t;
                    t = (f0 ^ f1) & sw; f0 ^= t; f1 ^= t;
                    t = (g0 ^ g1) & sw; g0 ^= t; g1 ^= t;
                    ls ^= (uint32_t)((al & bl & sw) >> 1);
                }
                ah -= bh;
                al -= bl;
                f0 -= f1;
                g0 -= g1;
            }

            {
                uECC_sdword_t ca = 0, cb = 0;
                uint64_t na[4], nb[4];
                int64_t sf0 = (int64_t)f0, sg0 = (int64_t)g0;
                int64_t sf1 = (int64_t)f1, sg1 = (int64_t)g1;
                unsigned i;
                int na_neg, nb_neg;

                for (i = 0u; i <= top_idx; ++i) {
                    ca += (uECC_sdword_t)sf0 * (uECC_sdword_t)a[i] +
                          (uECC_sdword_t)sg0 * (uECC_sdword_t)b[i];
                    cb += (uECC_sdword_t)sf1 * (uECC_sdword_t)a[i] +
                          (uECC_sdword_t)sg1 * (uECC_sdword_t)b[i];
                    na[i] = (uint64_t)ca;
                    nb[i] = (uint64_t)cb;
                    ca >>= 64;
                    cb >>= 64;
                }
                na_neg = (ca < 0);
                nb_neg = (cb < 0);
                for (i = 0u; i < top_idx; ++i) {
                    a[i] = (na[i] >> 56) | (na[i + 1u] << 8);
                    b[i] = (nb[i] >> 56) | (nb[i + 1u] << 8);
                }
                a[top_idx] = (na[top_idx] >> 56) | ((uint64_t)ca << 8);
                b[top_idx] = (nb[top_idx] >> 56) | ((uint64_t)cb << 8);
                if (nb_neg) {
                    uint64_t c = 1u;
                    for (i = 0u; i <= top_idx; ++i) {
                        uint64_t v = ~b[i] + c;
                        c = (uint64_t)(v < c);
                        b[i] = v;
                    }
                }
                if (na_neg) {
                    uint64_t c = 1u;
                    for (i = 0u; i <= top_idx; ++i) {
                        uint64_t v = ~a[i] + c;
                        c = (uint64_t)(v < c);
                        a[i] = v;
                    }
                    if (b[0] & 2u) {
                        ls ^= 1u;
                    }
                }
            }
        }

        if ((a[0] | a[1] | a[2] | a[3]) == 0u) {
            return 0;
        }
    }
}

#elif (uECC_WORD_SIZE == 4) && (uECC_OPTIMIZATION_LEVEL >= 2) && !uECC_LOW_RAM_CT && !uECC_IS_ARM_THUMB

static unsigned ed25519_ctz32(uint32_t x) {
#if (defined(__GNUC__) || defined(__clang__)) && defined(__SIZEOF_INT__) && (__SIZEOF_INT__ == 4) && (!defined(__riscv) || defined(__riscv_zbb))
    return (unsigned)__builtin_ctz((unsigned int)x);
#else
    unsigned n = 0u;
    if ((x & 0xFFFFu) == 0u) { n += 16u; x >>= 16; }
    if ((x & 0xFFu) == 0u)   { n += 8u;  x >>= 8;  }
    if ((x & 0xFu) == 0u)    { n += 4u;  x >>= 4;  }
    if ((x & 0x3u) == 0u)    { n += 2u;  x >>= 2;  }
    if ((x & 0x1u) == 0u)    { n += 1u; }
    return n;
#endif
}

static unsigned ed25519_clz32(uint32_t x) {
#if (defined(__GNUC__) || defined(__clang__)) && defined(__SIZEOF_INT__) && (__SIZEOF_INT__ == 4) && (!defined(__riscv) || defined(__riscv_zbb))
    return (unsigned)__builtin_clz((unsigned int)x);
#else
    unsigned n = 0u;
    if ((x >> 16) == 0u) { n += 16u; x <<= 16; }
    if ((x >> 24) == 0u) { n += 8u;  x <<= 8;  }
    if ((x >> 28) == 0u) { n += 4u;  x <<= 4;  }
    if ((x >> 30) == 0u) { n += 2u;  x <<= 2;  }
    if ((x >> 31) == 0u) { n += 1u; }
    return n;
#endif
}

/* 26-step Lehmer/Pornin binary Jacobi for 32-bit targets with fast 32x32->64 multiply. */
uECC_NOINLINE static int fe25519_jacobi(const uECC_word_t *in) {
    uint32_t a[8];
    uint32_t b[8];
    uint32_t ls = 0u;
    unsigned i;

    uECC_vli_set(a, in, 8);
    fe25519_canonical(a);
    {
        uint32_t nz = 0u;
        for (i = 0u; i < 8u; ++i) {
            nz |= a[i];
        }
        if (nz == 0u) {
            return 0;
        }
    }
    b[0] = (uint32_t)(~((uint32_t)18u));
    for (i = 1u; i < 7u; ++i) {
        b[i] = (uint32_t)(~((uint32_t)0u));
    }
    b[7] = 0x7FFFFFFFul;

    for (;;) {
        unsigned top_idx = 7u;
        uint32_t m = a[7] | b[7];
        while (top_idx > 0u && m == 0u) {
            --top_idx;
            m = a[top_idx] | b[top_idx];
        }
        if (top_idx == 0u) {
            uint32_t aa = a[0];
            uint32_t bb = b[0];
            while (aa != 0u) {
                unsigned k = ed25519_ctz32(aa);
                ls ^= (k & 1u) & ((bb ^ (bb >> 1)) >> 1);
                aa >>= k;
                if (aa == 1u) {
                    return (ls & 1u) ? -1 : 1;
                }
                if (aa == bb) {
                    return 0;
                }
                {
                    uint32_t sw = (uint32_t)0u - (uint32_t)(aa < bb);
                    uint32_t t = (aa ^ bb) & sw;
                    aa ^= t;
                    bb ^= t;
                    ls ^= (aa & bb & sw) >> 1;
                }
                aa -= bb;
            }
            return 0;
        }

        {
            unsigned lz = ed25519_clz32(m);
            uint32_t ah, bh;
            uint32_t al = a[0];
            uint32_t bl = b[0];
            uint32_t f0 = 1u, g0 = 0u, f1 = 0u, g1 = 1u;
            unsigned rem = 26u;

            if (lz == 0u) {
                ah = a[top_idx];
                bh = b[top_idx];
            } else {
                ah = (a[top_idx] << lz) | (a[top_idx - 1u] >> (32u - lz));
                bh = (b[top_idx] << lz) | (b[top_idx - 1u] >> (32u - lz));
            }

            for (;;) {
                unsigned z = al ? ed25519_ctz32(al) : rem;
                if (z > rem) {
                    z = rem;
                }
                ah >>= z;
                al >>= z;
                ls ^= (z & 1u) & ((bl ^ (bl >> 1)) >> 1);
                f1 <<= z;
                g1 <<= z;
                rem -= z;
                if (rem == 0u) {
                    break;
                }
                {
                    uint32_t sw = (uint32_t)0u - (uint32_t)(ah < bh);
                    uint32_t t;
                    t = (ah ^ bh) & sw; ah ^= t; bh ^= t;
                    t = (al ^ bl) & sw; al ^= t; bl ^= t;
                    t = (f0 ^ f1) & sw; f0 ^= t; f1 ^= t;
                    t = (g0 ^ g1) & sw; g0 ^= t; g1 ^= t;
                    ls ^= (al & bl & sw) >> 1;
                }
                ah -= bh;
                al -= bl;
                f0 -= f1;
                g0 -= g1;
            }

            {
                int64_t ca = 0, cb = 0;
                uint32_t na[8], nb[8];
                int32_t sf0 = (int32_t)f0, sg0 = (int32_t)g0;
                int32_t sf1 = (int32_t)f1, sg1 = (int32_t)g1;
                int na_neg, nb_neg;

                for (i = 0u; i <= top_idx; ++i) {
                    ca += (int64_t)sf0 * (int64_t)a[i] + (int64_t)sg0 * (int64_t)b[i];
                    cb += (int64_t)sf1 * (int64_t)a[i] + (int64_t)sg1 * (int64_t)b[i];
                    na[i] = (uint32_t)ca;
                    nb[i] = (uint32_t)cb;
                    ca >>= 32;
                    cb >>= 32;
                }
                na_neg = (ca < 0);
                nb_neg = (cb < 0);
                for (i = 0u; i < top_idx; ++i) {
                    a[i] = (na[i] >> 26) | (na[i + 1u] << 6);
                    b[i] = (nb[i] >> 26) | (nb[i + 1u] << 6);
                }
                a[top_idx] = (na[top_idx] >> 26) | ((uint32_t)ca << 6);
                b[top_idx] = (nb[top_idx] >> 26) | ((uint32_t)cb << 6);
                if (nb_neg) {
                    uint32_t c = 1u;
                    for (i = 0u; i <= top_idx; ++i) {
                        uint32_t v = ~b[i] + c;
                        c = (uint32_t)(v < c);
                        b[i] = v;
                    }
                }
                if (na_neg) {
                    uint32_t c = 1u;
                    for (i = 0u; i <= top_idx; ++i) {
                        uint32_t v = ~a[i] + c;
                        c = (uint32_t)(v < c);
                        a[i] = v;
                    }
                    if (b[0] & 2u) {
                        ls ^= 1u;
                    }
                }
            }
        }

        {
            uint32_t nz = 0u;
            for (i = 0u; i < 8u; ++i) {
                nz |= a[i];
            }
            if (nz == 0u) {
                return 0;
            }
        }
    }
}

#else /* Compact 64-byte-RAM shrinking-length Stein Jacobi (8/16-bit MCUs, M0, L1, LOW_RAM_CT) */

uECC_NOINLINE static int fe25519_jacobi(const uECC_word_t *in) {
    uECC_word_t buf_a[uECC_X25519_WORDS];
    uECC_word_t buf_b[uECC_X25519_WORDS];
    uECC_word_t *pa = buf_a;
    uECC_word_t *pb = buf_b;
    wordcount_t len = uECC_X25519_WORDS;
    wordcount_t i;
    uint8_t flip = 0u;
    uECC_word_t nz = 0u;

    uECC_vli_set(buf_a, in, uECC_X25519_WORDS);
    fe25519_canonical(buf_a);
    for (i = 0; i < uECC_X25519_WORDS; ++i) {
        nz |= buf_a[i];
    }
    if (nz == 0u) {
        return 0;
    }

    /* Build p = 2^255 - 19 in buf_b (0 bytes .rodata). */
    buf_b[0] = (uECC_word_t)(~((uECC_word_t)18u));
    for (i = 1; i < uECC_X25519_WORDS - 1; ++i) {
        buf_b[i] = (uECC_word_t)(~((uECC_word_t)0u));
    }
    buf_b[uECC_X25519_WORDS - 1] = (uECC_word_t)(HIGH_BIT_SET - 1u);

    for (;;) {
        /* Whole-word trailing zero skip (uECC_WORD_BITS is always even -> no sign change). */
        while (pa[0] == 0u) {
            for (i = 0; i < len - 1; ++i) {
                pa[i] = pa[i + 1];
            }
            pa[len - 1] = 0u;
        }
        /* Remaining trailing zero bits. */
        while ((pa[0] & 1u) == 0u) {
            uECC_word_t carry = 0u;
            i = len;
            while (i-- > 0) {
                uECC_word_t w = pa[i];
                pa[i] = (uECC_word_t)((w >> 1) | carry);
                carry = (uECC_word_t)(w << (uECC_WORD_BITS - 1));
            }
            if ((pb[0] ^ (uECC_word_t)(pb[0] >> 1)) & 2u) {
                flip ^= 1u;
            }
        }
        /* Shrink active length. */
        while (len > 1 && (uECC_word_t)(pa[len - 1] | pb[len - 1]) == 0u) {
            --len;
        }
        /* Fast single-word endgame. */
        if (len == 1) {
            uECC_word_t a = pa[0];
            uECC_word_t b = pb[0];
            while (a != 1u) {
                if (a == b) {
                    return 0;
                }
                if (a < b) {
                    uECC_word_t t = a;
                    a = b;
                    b = t;
                    if (((a & b) & 3u) == 3u) {
                        flip ^= 1u;
                    }
                }
                a = (uECC_word_t)(a - b);
                while ((a & 1u) == 0u) {
                    a >>= 1;
                    if ((b ^ (uECC_word_t)(b >> 1)) & 2u) {
                        flip ^= 1u;
                    }
                }
            }
            return flip ? -1 : 1;
        }
        /* Early exit if pa == 1 while pb still spans > 1 word. */
        if (pa[0] == 1u) {
            uECC_word_t hi = 0u;
            for (i = 1; i < len; ++i) {
                hi |= pa[i];
            }
            if (hi == 0u) {
                return flip ? -1 : 1;
            }
        }
        /* Compare pa vs pb; pointer-swap if pa < pb. */
        {
            int cmp = 0;
            i = len;
            while (i-- > 0) {
                if (pa[i] != pb[i]) {
                    cmp = (pa[i] < pb[i]) ? -1 : 1;
                    break;
                }
            }
            if (cmp == 0) {
                return 0;
            }
            if (cmp < 0) {
                uECC_word_t *t = pa;
                pa = pb;
                pb = t;
                if (((pa[0] & pb[0]) & 3u) == 3u) {
                    flip ^= 1u;
                }
            }
        }
        /* pa -= pb (self-contained borrow loop for arbitrary 2 <= len <= uECC_X25519_WORDS). */
        {
            uECC_word_t borrow = 0u;
            for (i = 0; i < len; ++i) {
                uECC_word_t ai = pa[i];
                uECC_word_t bi = pb[i];
                uECC_word_t d = (uECC_word_t)(ai - bi);
                uECC_word_t b1 = (uECC_word_t)(d > ai);
                uECC_word_t d2 = (uECC_word_t)(d - borrow);
                borrow = (uECC_word_t)(b1 | (uECC_word_t)(d2 > d));
                pa[i] = d2;
            }
        }
    }
}

#endif /* fe25519_jacobi */
#endif /* uECC_USE_ED25519_FAST_SUBGROUP */

uECC_NOINLINE
int uECC_ed25519_public_key_to_x25519(const uint8_t *ed25519_public_key,
                                      uint8_t *x25519_public_key) {
#if uECC_USE_ED25519_FAST_SUBGROUP
    /* Divide-and-Pair prime-order subgroup check (Pornin 2022/1164 & Dai et al. 2026/749):
       Let u = N / Dy = (1 + y) / (1 - y) on Montgomery M: v^2 = u(u^2 + A*u + 1), A = 486662.
       1. Enforce canonical y < p and y != +/-1 (rejects identity (0, 1), order-2 (0, -1),
          and non-canonical x == 0 with sign == 1 regardless of the sign bit).
       2. P in 2*M(Fp) iff legendre(u) = legendre(N*Dy) == +1 and
          M4 = (N^2 + Dy^2 + A*N*Dy)/4 = 1 + 121665*N*Dy is a square s1^2.
          This also certifies P is on M(Fp) (not the twist) without decompressing x.
       3. Under the 2-isogeny phi: M -> M': Y'^2 = (x' + A)(x' - 2)(x' + 2) with kernel <(0, 0)>,
          choose the unique sign of s1 such that w4 = 1 + 121665*Dy + s1 satisfies
          legendre(w4 * Dy) == +1, giving preimage Q' in Im(phi) with x' - 2 = 4*(y + s1)/Dy.
       4. Compute t = 1 / sqrt(K4 * Dy) where K4 = y + s1 (pow22523 #2). Existence of t certifies
          Q' in 2*M'(Fp) (P in 4*M(Fp)) and yields both r_half = K4*t = sqrt(x' - 2)/2 and
          1/Dy = r_half*t (giving u = N / Dy with zero separate inversion).
       5. 4-Tate pairing on M': Q' in 4*M'(Fp) (P in 8*M(Fp) <=> [L]P == O) iff
          legendre((r_half + sqrt(-1)) * (r_half + sqrt(-121666))) == +1. */
    uECC_word_t Y[uECC_X25519_WORDS];
    uECC_word_t Dy[uECC_X25519_WORDS];
    uECC_word_t t0[uECC_X25519_WORDS];
    uECC_word_t t1[uECC_X25519_WORDS];
    uECC_word_t t2[uECC_X25519_WORDS];

    /* 1. Canonical y < p = 2^255 - 19 check on raw bytes (bit 255 is the x sign bit). */
    if ((uint8_t)(ed25519_public_key[31] & 0x7Fu) == 0x7Fu && ed25519_public_key[0] >= 0xEDu) {
        uint8_t all_ff = 0xFFu;
        unsigned i;
        for (i = 1u; i < 31u; ++i) {
            all_ff &= ed25519_public_key[i];
        }
        if (all_ff == 0xFFu) {
            return 0;
        }
    }
    fe25519_from_bytes(Y, ed25519_public_key);

    /* N = 1 + y (in t0), Dy = 1 - y (in Dy); reject x == 0 (y == +/-1). */
    uECC_vli_clear(t2, uECC_X25519_WORDS);
    t2[0] = 1u;
    fe25519_addsub(t0, Dy, t2, Y);
    if (fe25519_is_zero(t0) || fe25519_is_zero(Dy)) {
        return 0;
    }

    /* 2. Check legendre(u) = legendre(N * Dy) == +1 (early-rejects 50% of bad/odd-coset keys). */
    fe25519_mul(t1, t0, Dy);
    if (fe25519_jacobi(t1) != 1) {
        return 0;
    }

    /* M4 = 1 + 121665 * (N * Dy); compute s1 = sqrt(M4) via pow22523 #1. */
    fe25519_mul121665(t0, t1);
    fe25519_add(t1, t0, t2);
    fe25519_pow22523(t0, t1);
    fe25519_mul(t0, t0, t1);
    fe25519_sq(t2, t0);
    fe25519_sub(t2, t2, t1);
    if (!fe25519_is_zero(t2)) {
        fe25519_add(t2, t2, t1);
        fe25519_add(t2, t2, t1);
        if (!fe25519_is_zero(t2)) {
            return 0; /* M4 is non-square: off-curve (twist) or not in 2*M(Fp) */
        }
        ed25519_load_rom(t2, ed25519_sqrt_m1);
        fe25519_mul(t0, t0, t2);
    }

    /* 3. Pick sign of s1 so w4 * Dy = (1 + 121665*Dy + s1) * Dy is a square. */
    fe25519_mul121665(t1, Dy);
    uECC_vli_clear(t2, uECC_X25519_WORDS);
    t2[0] = 1u;
    fe25519_add(t1, t1, t2);
    fe25519_add(t1, t1, t0);
    fe25519_mul(t1, t1, Dy);
    if (fe25519_jacobi(t1) != 1) {
        fe25519_neg(t0, t0);
    }

    /* 4. K4 = y + s1 (in t0); compute t = 1 / sqrt(K4 * Dy) via pow22523 #2 (in Dy). */
    fe25519_add(t0, Y, t0);
    fe25519_mul(t1, t0, Dy);
    fe25519_pow22523(Dy, t1);
    fe25519_sq(t2, Dy);
    fe25519_mul(t1, t1, t2);
    uECC_vli_clear(t2, uECC_X25519_WORDS);
    t2[0] = 1u;
    fe25519_sub(t1, t1, t2);
    if (!fe25519_is_zero(t1)) {
        fe25519_add(t1, t1, t2);
        fe25519_add(t1, t1, t2);
        if (!fe25519_is_zero(t1)) {
            return 0; /* K4 * Dy is 0 or non-square: not in 4*M(Fp) */
        }
        ed25519_load_rom(t1, ed25519_sqrt_m1);
        fe25519_mul(Dy, Dy, t1);
    }

    /* Compute r_half = K4 * t (in t1), 1/Dy = r_half * t (in t0), and u = (1 + y)/Dy (in Y). */
    fe25519_add(Y, Y, t2);
    fe25519_mul(t1, t0, Dy);
    fe25519_mul(t0, t1, Dy);
    fe25519_mul(Y, Y, t0);

    /* 5. 4-Tate pairing check: legendre((r_half + sqrt(-1)) * (r_half + sqrt(-121666))) == +1. */
    ed25519_load_rom(t2, ed25519_sqrt_m1);
    fe25519_add(t2, t1, t2);
    ed25519_load_rom(t0, ed25519_sqrt_m121666);
    fe25519_add(t1, t1, t0);
    fe25519_mul(t1, t1, t2);
    if (fe25519_jacobi(t1) != 1) {
        return 0; /* non-trivial order-2 torsion in Q' (P in coset [m]B + T2) */
    }

    /* 6. Output canonical X25519 u-coordinate. */
    fe25519_canonical(Y);
    fe25519_to_bytes(x25519_public_key, Y);
    return 1;
#elif uECC_LOW_RAM_CT
    uECC_word_t Ax[uECC_X25519_WORDS], Ay[uECC_X25519_WORDS], At[uECC_X25519_WORDS];
    uECC_word_t Lx[uECC_X25519_WORDS], Ly[uECC_X25519_WORDS], Lz[uECC_X25519_WORDS];
    uint8_t L_bytes[32];

    /* 1. Strictly decode canonical Ed25519 point A (reuse Lz for Az). */
    if (!ed25519_ge_from_bytes(Ax, Ay, Lz, At, ed25519_public_key)) {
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
#if uECC_ED25519_HALFSIZE_VERIFY
    ed25519_halfsize_scalarmult_vartime(Lx, Ly, Lz, (const uint8_t *)0, (const uint8_t *)0,
                                        L_bytes, 0, 256, Ax, Ay, At, (const uECC_word_t *)0,
                                        (const uECC_word_t *)0, (const uECC_word_t *)0);
#else
    ed25519_double_scalarmult_vartime(Lx, Ly, Lz, (const uint8_t *)0, L_bytes, Ax, Ay, At);
#endif
    fe25519_sub(Ly, Ly, Lz);
    if (!fe25519_is_zero(Lx) || !fe25519_is_zero(Ly)) {
        return 0; /* non-trivial torsion component */
    }

    /* 4. Birational map u = (1 + y) / (1 - y) mod (2^255 - 19), reusing dead Ax/Ly/Lz. */
    uECC_vli_clear(Ax, uECC_X25519_WORDS);
    Ax[0] = 1u;
    fe25519_addsub(Ly, Lz, Ax, Ay); /* Ly = 1 + y, Lz = 1 - y */
    fe25519_inv_pub(Lx, Lz);
    fe25519_mul(Ly, Ly, Lx);
    fe25519_canonical(Ly);
    fe25519_to_bytes(x25519_public_key, Ly);
    return 1;
#else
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
#if uECC_ED25519_HALFSIZE_VERIFY
    ed25519_halfsize_scalarmult_vartime(Lx, Ly, Lz, (const uint8_t *)0, (const uint8_t *)0,
                                        L_bytes, 0, 256, Ax, Ay, At, (const uECC_word_t *)0,
                                        (const uECC_word_t *)0, (const uECC_word_t *)0);
#else
    ed25519_double_scalarmult_vartime(Lx, Ly, Lz, (const uint8_t *)0, L_bytes, Ax, Ay, At);
#endif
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
#endif
}
#endif /* uECC_SUPPORTS_x25519 */

#endif /* _UECC_ED25519_H_ */
