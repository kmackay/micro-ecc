#if uECC_SAFEGCD
    /* Byte k of a VLI (used by both safegcd implementations below). */
    #define VLI_BYTE(vli, k) \
        ((uint8_t)((vli)[(k) / uECC_WORD_SIZE] >> (8 * ((k) % uECC_WORD_SIZE))))
#endif

#if (uECC_SAFEGCD == 1)

/* Constant-time modular inversion using the "safegcd" algorithm of Bernstein and
   Yang ("Fast constant-time gcd computation and modular inversion", 2019), in the
   form used by libsecp256k1 (signed 30-bit limbs, batches of 30 "half-delta"
   divsteps; see libsecp256k1's doc/safegcd_implementation.md). Works for any odd
   modulus of up to 256 bits. */

#define S30_LIMBS_MAX 9                        /* 9 * 30 = 270 >= 256 + 2 bits */
#define S30_MASK ((int32_t)0x3FFFFFFF)
#define S30_BATCHES 20                         /* 20 * 30 = 600 >= 590 divsteps,
                                                  enough for any input < 2^256 */

/* Transition matrix [u v; q r] for a batch of divsteps (scaled by 2^30). */
typedef struct {
    int32_t u, v, q, r;
} s30_trans;

/* Converts a (num_words words) to len unsigned 30-bit limbs in r. Works a byte
   at a time so it is independent of uECC_WORD_SIZE. */
static void vli_to_s30(int32_t *r,
                       const uECC_word_t *a,
                       wordcount_t num_words,
                       wordcount_t len) {
    uint64_t acc = 0;
    int nbits = 0;
    int k = 0;
    const int nbytes = num_words * uECC_WORD_SIZE;
    wordcount_t i;
    for (i = 0; i < len; ++i) {
        while (nbits < 30 && k < nbytes) {
            acc |= (uint64_t)VLI_BYTE(a, k) << nbits;
            nbits += 8;
            ++k;
        }
        r[i] = (int32_t)acc & S30_MASK;
        acc >>= 30;
        nbits = (nbits > 30) ? nbits - 30 : 0;
    }
}

/* Converts len 30-bit limbs in r back to a num_words-word VLI. r must be
   normalized (all limbs in [0, 2^30)). */
static void s30_to_vli(uECC_word_t *result,
                       const int32_t *r,
                       wordcount_t num_words,
                       wordcount_t len) {
    uint64_t acc = 0;
    int nbits = 0;
    wordcount_t i = 0;
    int k;
    const int nbytes = num_words * uECC_WORD_SIZE;
    uECC_vli_clear(result, num_words);
    for (k = 0; k < nbytes; ++k) {
        /* Adding one 30-bit limb always brings nbits >= 30 >= 8. Using 'if' instead of
           'while' also avoids an XC16 dsPIC33E -O2/-Os ivopts miscompilation where
           mov.d [++w], reg is split into two word pre-increments (off by 2 bytes). */
        if (nbits < 8 && i < len) {
            acc |= (uint64_t)(uint32_t)r[i++] << nbits;
            nbits += 30;
        }
        result[k / uECC_WORD_SIZE] |= (uECC_word_t)(uint8_t)acc << (8 * (k % uECC_WORD_SIZE));
        acc >>= 8;
        nbits -= 8;
    }
}

/* Performs 30 half-delta divsteps on the low bits of f and g (f odd), returning
   the updated zeta (= -(delta + 1/2)) and the transition matrix, scaled by 2^30. */
__attribute__((noinline)) static int32_t s30_divsteps(int32_t zeta, uint32_t f, uint32_t g, s30_trans *t) {
    uint32_t u = 1, v = 0, q = 0, r = 1;
    uint32_t c1, c2, x, y, z;
    int i;
    for (i = 0; i < 30; ++i) {
        c1 = (uint32_t)(zeta >> 31);           /* -1 if zeta < 0 (delta > 0) */
        c2 = -(g & 1);                         /* -1 if g is odd */
        /* Conditionally negate f, u, v (if delta > 0) and add them to g, q, r
           (if g is odd). */
        x = (f ^ c1) - c1;
        y = (u ^ c1) - c1;
        z = (v ^ c1) - c1;
        g += x & c2;
        q += y & c2;
        r += z & c2;
        /* If both: swap (f, u, v) with (g, q, r) and negate delta. */
        c1 &= c2;
        zeta = (zeta ^ (int32_t)c1) - 1;
        f += g & c1;
        u += q & c1;
        v += r & c1;
        g >>= 1;
        u <<= 1;
        v <<= 1;
    }
    t->u = (int32_t)u;
    t->v = (int32_t)v;
    t->q = (int32_t)q;
    t->r = (int32_t)r;
    return zeta;
}

#if !asm_s30_update
/* (d, e) = t * (d, e) / 2^30 mod modulus, keeping d and e in (-2 * modulus, modulus). */
__attribute__((noinline)) static void s30_update_de(int32_t *d,
                          int32_t *e,
                          const s30_trans *t,
                          const int32_t *mod,
                          uint32_t mod_inv30,
                          wordcount_t len) {
    const int32_t u = t->u, v = t->v, q = t->q, r = t->r;
    int32_t di, ei, md, me, sd, se;
    int64_t cd, ce;
    wordcount_t i;
    /* Add (u & sd) + (v & se) multiples of the modulus to d (and likewise for e)
       so that the result stays in range when d or e is negative. */
    sd = d[len - 1] >> 31;
    se = e[len - 1] >> 31;
    md = (u & sd) + (v & se);
    me = (q & sd) + (r & se);
    di = d[0];
    ei = e[0];
    cd = (int64_t)u * di + (int64_t)v * ei;
    ce = (int64_t)q * di + (int64_t)r * ei;
    /* Adjust md and me so that the bottom 30 bits of the results are zero. */
    md -= (int32_t)((mod_inv30 * (uint32_t)cd + (uint32_t)md) & S30_MASK);
    me -= (int32_t)((mod_inv30 * (uint32_t)ce + (uint32_t)me) & S30_MASK);
    cd += (int64_t)mod[0] * md;
    ce += (int64_t)mod[0] * me;
    cd >>= 30;
    ce >>= 30;
    for (i = 1; i < len; ++i) {
        di = d[i];
        ei = e[i];
        cd += (int64_t)u * di + (int64_t)v * ei + (int64_t)mod[i] * md;
        ce += (int64_t)q * di + (int64_t)r * ei + (int64_t)mod[i] * me;
        d[i - 1] = (int32_t)cd & S30_MASK;
        e[i - 1] = (int32_t)ce & S30_MASK;
        cd >>= 30;
        ce >>= 30;
    }
    d[len - 1] = (int32_t)cd;
    e[len - 1] = (int32_t)ce;
}

/* (f, g) = t * (f, g) / 2^30 (exact). */
__attribute__((noinline)) static void s30_update_fg(int32_t *f, int32_t *g, const s30_trans *t, wordcount_t len) {
    const int32_t u = t->u, v = t->v, q = t->q, r = t->r;
    int32_t fi, gi;
    int64_t cf, cg;
    wordcount_t i;
    fi = f[0];
    gi = g[0];
    cf = (int64_t)u * fi + (int64_t)v * gi;
    cg = (int64_t)q * fi + (int64_t)r * gi;
    cf >>= 30;
    cg >>= 30;
    for (i = 1; i < len; ++i) {
        fi = f[i];
        gi = g[i];
        cf += (int64_t)u * fi + (int64_t)v * gi;
        cg += (int64_t)q * fi + (int64_t)r * gi;
        f[i - 1] = (int32_t)cf & S30_MASK;
        g[i - 1] = (int32_t)cg & S30_MASK;
        cf >>= 30;
        cg >>= 30;
    }
    f[len - 1] = (int32_t)cf;
    g[len - 1] = (int32_t)cg;
}
#endif /* !asm_s30_update */

/* Brings r from (-2 * modulus, modulus) to [0, modulus), negating it first if
   sign < 0. */
static void s30_normalize(int32_t *r, int32_t sign, const int32_t *mod, wordcount_t len) {
    int32_t cond;
    wordcount_t i;
    int pass;
    cond = r[len - 1] >> 31;
    for (i = 0; i < len; ++i) {
        r[i] += mod[i] & cond;
    }
    cond = sign >> 31;
    for (i = 0; i < len; ++i) {
        r[i] = (r[i] ^ cond) - cond;
    }
    for (pass = 0; pass < 2; ++pass) {
        /* Propagate carries so that all limbs but the top are in [0, 2^30). */
        for (i = 0; i < len - 1; ++i) {
            r[i + 1] += r[i] >> 30;
            r[i] &= S30_MASK;
        }
        if (pass == 0) {
            cond = r[len - 1] >> 31;
            for (i = 0; i < len; ++i) {
                r[i] += mod[i] & cond;
            }
        }
    }
}

/* Computes result = (1 / input) % mod, in constant time. mod must be odd and input
   must be < mod. Returns 0 if input is 0. */
uECC_VLI_API void uECC_vli_modInv(uECC_word_t *result,
                                  const uECC_word_t *input,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
    /* de = { d, e, modulus } and fg = { f, g }, each S30_LIMBS_MAX limbs (the
       assembly updates rely on this layout). */
    int32_t de[3 * S30_LIMBS_MAX], fg[2 * S30_LIMBS_MAX];
    int32_t *d = de, *e = de + S30_LIMBS_MAX, *m = de + 2 * S30_LIMBS_MAX;
    int32_t *f = fg, *g = fg + S30_LIMBS_MAX;
    s30_trans t;
    int32_t zeta = -1;                         /* delta = 1/2 */
    uint32_t inv;
    /* Enough 30-bit limbs for the modulus plus 2 bits of sign / range headroom. */
    const wordcount_t len = (wordcount_t)((num_words * uECC_WORD_BITS + 2 + 29) / 30);
    wordcount_t i;

    vli_to_s30(m, mod, num_words, len);
    /* inv = 1 / mod (mod 2^32), by Newton iteration (valid to 3 bits initially). */
    inv = (uint32_t)m[0] | ((uint32_t)m[1] << 30);
    {
        uint32_t m0 = inv;
        inv *= 2 - m0 * inv;
        inv *= 2 - m0 * inv;
        inv *= 2 - m0 * inv;
        inv *= 2 - m0 * inv;
    }
    for (i = 0; i < len; ++i) {
        d[i] = 0;
        e[i] = 0;
        f[i] = m[i];
    }
    e[0] = 1;
    vli_to_s30(g, input, num_words, len);

    for (i = 0; i < S30_BATCHES; ++i) {
        zeta = s30_divsteps(zeta, (uint32_t)f[0], (uint32_t)g[0], &t);
#if asm_s30_update
        s30_update_de_asm(de, &t.u, inv, (uint32_t)len);
        s30_update_fg_asm(fg, &t.u, (uint32_t)len);
#else
        s30_update_de(d, e, &t, m, inv, len);
        s30_update_fg(f, g, &t, len);
#endif
    }
    /* Now g == 0 and f == +/-1 (or +/-input, if input == 0, in which case d == 0). */
    s30_normalize(d, f[len - 1], m, len);
    s30_to_vli(result, d, num_words, len);
}

#elif (uECC_SAFEGCD == 2)

/* Constant-time modular inversion using safegcd (see above), with signed 14-bit
   limbs and batches of 14 divsteps, so that every product is 16x16->32 bits. For
   platforms without a fast 32x32->64-bit multiply (8-bit AVR, Cortex-M0). */

#define S14_LIMBS_MAX 19                       /* see uECC_vli_modInv */
#define S14_MASK 0x3FFF
#define S14_BATCHES 43                         /* 43 * 14 = 602 >= 590 divsteps,
                                                  enough for any input < 2^256 */
#define S14_SHRINK_FG ((uECC_OPTIMIZATION_LEVEL >= 3) && \
    ((uECC_PLATFORM == uECC_msp430) || (uECC_PLATFORM == uECC_pic24) || \
     (uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18)))

/* acc += a * b, for int32_t acc and int16_t a, b. */
#ifndef S14_MAC
    #define S14_MAC(acc, a, b) ((acc) += (int32_t)(a) * (b))
#endif
/* acc >>= 14 (arithmetic). */
#ifndef S14_MUL_LO
    #define S14_MUL_LO(a, b) ((0u + (a)) * (b))    /* low 16 bits are used */
#endif
#ifndef S14_SHR
    #define S14_SHR(acc) ((acc) >>= 14)
#endif

/* Limbs and matrix entries fit in 16 bits; use native-width integers where that is
   cheaper (on 32-bit platforms 16-bit types need extra sign / zero extensions). */
#if (uECC_WORD_SIZE <= 2)
    typedef int16_t s14_t;
    typedef uint16_t s14_ut;
#else
    typedef int32_t s14_t;
    typedef uint32_t s14_ut;
#endif
#define S14_SIGN_SHIFT (sizeof(s14_t) * 8 - 1)

typedef struct {
    s14_t u, v, q, r;
} s14_trans;

/* Converts a (num_words words) to len unsigned 14-bit limbs in r. */
static void vli_to_s14(s14_t *r,
                       const uECC_word_t *a,
                       wordcount_t num_words,
                       wordcount_t len) {
    uint32_t acc = 0;
    int nbits = 0;
    int k = 0;
    const int nbytes = num_words * uECC_WORD_SIZE;
    wordcount_t i;
    for (i = 0; i < len; ++i) {
        while (nbits < 14 && k < nbytes) {
            acc |= (uint32_t)VLI_BYTE(a, k) << nbits;
            nbits += 8;
            ++k;
        }
        r[i] = (s14_t)(acc & S14_MASK);
        acc >>= 14;
        nbits = (nbits > 14) ? nbits - 14 : 0;
    }
}

/* Converts len 14-bit limbs in r back to a num_words-word VLI. r must be
   normalized (all limbs in [0, 2^14)). */
static void s14_to_vli(uECC_word_t *result,
                       const s14_t *r,
                       wordcount_t num_words,
                       wordcount_t len) {
    uint32_t acc = 0;
    int nbits = 0;
    wordcount_t i = 0;
    int k;
    const int nbytes = num_words * uECC_WORD_SIZE;
    uECC_vli_clear(result, num_words);
    for (k = 0; k < nbytes; ++k) {
        if (nbits < 8 && i < len) {
            acc |= (uint32_t)(uint16_t)r[i++] << nbits;
            nbits += 14;
        }
        result[k / uECC_WORD_SIZE] |= (uECC_word_t)(uint8_t)acc << (8 * (k % uECC_WORD_SIZE));
        acc >>= 8;
        nbits -= 8;
    }
}

/* 14 half-delta divsteps on the low bits of f and g (f odd); see s30_divsteps. */
static s14_t s14_divsteps(s14_t zeta, s14_ut f, s14_ut g, s14_trans *t) {
    s14_ut u = 1, v = 0, q = 0, r = 1;
    s14_ut c1, c2, x, y, z;
    uint8_t i;
    for (i = 0; i < 14; ++i) {
        c1 = (s14_ut)(zeta >> S14_SIGN_SHIFT);
        c2 = (s14_ut)-(g & 1);
        x = (f ^ c1) - c1;
        y = (u ^ c1) - c1;
        z = (v ^ c1) - c1;
        g += x & c2;
        q += y & c2;
        r += z & c2;
        c1 &= c2;
        zeta = (s14_t)((zeta ^ (s14_t)c1) - 1);
        f += g & c1;
        u += q & c1;
        v += r & c1;
        g >>= 1;
        u <<= 1;
        v <<= 1;
    }
    /* Sign-extend from 16 bits (exact: |entries| <= 2^14). */
    t->u = (int16_t)u;
    t->v = (int16_t)v;
    t->q = (int16_t)q;
    t->r = (int16_t)r;
    return zeta;
}

#if !asm_s14_update
/* (d, e) = t * (d, e) / 2^14 mod modulus; see s30_update_de. */
static void s14_update_de(s14_t *d,
                          s14_t *e,
                          const s14_trans *t,
                          const s14_t *mod,
                          uint16_t mod_inv14,
                          wordcount_t len) {
    const s14_t u = t->u, v = t->v, q = t->q, r = t->r;
    s14_t di, ei, md, me, sd, se;
    int32_t cd = 0, ce = 0;
    wordcount_t i;
    sd = d[len - 1] >> S14_SIGN_SHIFT;
    se = e[len - 1] >> S14_SIGN_SHIFT;
    md = (u & sd) + (v & se);
    me = (q & sd) + (r & se);
    di = d[0];
    ei = e[0];
    S14_MAC(cd, u, di);
    S14_MAC(cd, v, ei);
    S14_MAC(ce, q, di);
    S14_MAC(ce, r, ei);
    md -= (s14_t)((uint16_t)(S14_MUL_LO(mod_inv14, (uint16_t)cd) + (uint16_t)md) & S14_MASK);
    me -= (s14_t)((uint16_t)(S14_MUL_LO(mod_inv14, (uint16_t)ce) + (uint16_t)me) & S14_MASK);
    S14_MAC(cd, mod[0], md);
    S14_MAC(ce, mod[0], me);
    S14_SHR(cd);
    S14_SHR(ce);
    for (i = 1; i < len; ++i) {
        di = d[i];
        ei = e[i];
        S14_MAC(cd, u, di);
        S14_MAC(cd, v, ei);
        S14_MAC(cd, mod[i], md);
        S14_MAC(ce, q, di);
        S14_MAC(ce, r, ei);
        S14_MAC(ce, mod[i], me);
        d[i - 1] = (s14_t)cd & S14_MASK;
        e[i - 1] = (s14_t)ce & S14_MASK;
        S14_SHR(cd);
        S14_SHR(ce);
    }
    d[len - 1] = (s14_t)cd;
    e[len - 1] = (s14_t)ce;
}

/* (f, g) = t * (f, g) / 2^14 (exact). */
static void s14_update_fg(s14_t *f, s14_t *g, const s14_trans *t, wordcount_t len) {
    const s14_t u = t->u, v = t->v, q = t->q, r = t->r;
    s14_t fi, gi;
    int32_t cf = 0, cg = 0;
    wordcount_t i;
    fi = f[0];
    gi = g[0];
    S14_MAC(cf, u, fi);
    S14_MAC(cf, v, gi);
    S14_MAC(cg, q, fi);
    S14_MAC(cg, r, gi);
    S14_SHR(cf);
    S14_SHR(cg);
    for (i = 1; i < len; ++i) {
        fi = f[i];
        gi = g[i];
        S14_MAC(cf, u, fi);
        S14_MAC(cf, v, gi);
        S14_MAC(cg, q, fi);
        S14_MAC(cg, r, gi);
        f[i - 1] = (s14_t)cf & S14_MASK;
        g[i - 1] = (s14_t)cg & S14_MASK;
        S14_SHR(cf);
        S14_SHR(cg);
    }
    f[len - 1] = (s14_t)cf;
    g[len - 1] = (s14_t)cg;
}
#endif /* !asm_s14_update */

/* Brings r from (-2 * modulus, modulus) to [0, modulus), negating it first if
   sign < 0. */
static void s14_normalize(s14_t *r, s14_t sign, const s14_t *mod, wordcount_t len) {
    s14_t cond;
    wordcount_t i;
    uint8_t pass;
    cond = r[len - 1] >> S14_SIGN_SHIFT;
    for (i = 0; i < len; ++i) {
        r[i] += mod[i] & cond;
    }
    cond = sign >> S14_SIGN_SHIFT;
    for (i = 0; i < len; ++i) {
        r[i] = (r[i] ^ cond) - cond;
    }
    for (pass = 0; pass < 2; ++pass) {
        for (i = 0; i < len - 1; ++i) {
            r[i + 1] += r[i] >> 14;
            r[i] &= S14_MASK;
        }
        if (pass == 0) {
            cond = r[len - 1] >> S14_SIGN_SHIFT;
            for (i = 0; i < len; ++i) {
                r[i] += mod[i] & cond;
            }
        }
    }
}

/* Computes result = (1 / input) % mod, in constant time. mod must be odd and input
   must be < mod. Returns 0 if input is 0. */
uECC_VLI_API void uECC_vli_modInv(uECC_word_t *result,
                                  const uECC_word_t *input,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
    /* de = { d, e, modulus } and fg = { f, g }, each S14_LIMBS_MAX limbs (the
       assembly updates rely on this layout). */
    s14_t de[3 * S14_LIMBS_MAX], fg[2 * S14_LIMBS_MAX];
    s14_t *d = de, *e = de + S14_LIMBS_MAX, *m = de + 2 * S14_LIMBS_MAX;
    s14_t *f = fg, *g = fg + S14_LIMBS_MAX;
    s14_trans t;
    s14_t zeta = -1;                         /* delta = 1/2 */
    uint16_t inv, m0;
    /* Enough limbs that values in (-2^(bits + 1), 2^(bits + 1)) keep the signed
       top limb within 15 bits. */
    const unsigned bits = (unsigned)num_words * uECC_WORD_BITS;
    const wordcount_t len = (wordcount_t)(bits / 14u + 1u);
#if S14_SHRINK_FG
    /* Worst-case half-delta divstep count for B-bit inputs is floor((45907*B + 26313)/19929)
       (590 for B = 256, 369 for B = 160); (37*B + 21) >> 4 is a tight upper bound for all
       B <= 256 (593 for B = 256). With rem divsteps remaining, |f|,|g| < 2^(14*L) whenever
       rem <= 18*L - 2 (>3 bits margin for all B in [8, 256]), so len_fg shrinks
       deterministically in constant time. */
    int len_fg = len;
    int rem = (int)((37u * bits + 21u) >> 4);
    int thresh = (len - 1) * 18 - 2;
#endif
    wordcount_t i;

    vli_to_s14(m, mod, num_words, len);
    /* inv = 1 / mod (mod 2^16), by Newton iteration (valid to 3 bits initially). */
    m0 = (uint16_t)(VLI_BYTE(mod, 0) | ((uint16_t)VLI_BYTE(mod, 1) << 8));
    inv = m0;
    /* (0u + x): unsigned products, even where uint16_t promotes to int. */
    inv = (uint16_t)((0u + inv) * (uint16_t)(2u - (0u + m0) * inv));
    inv = (uint16_t)((0u + inv) * (uint16_t)(2u - (0u + m0) * inv));
    inv = (uint16_t)((0u + inv) * (uint16_t)(2u - (0u + m0) * inv));
    for (i = 0; i < len; ++i) {
        d[i] = 0;
        e[i] = 0;
        f[i] = m[i];
    }
    e[0] = 1;
    vli_to_s14(g, input, num_words, len);

#if S14_SHRINK_FG
    for (;;) {
        zeta = s14_divsteps(zeta, (s14_ut)f[0], (s14_ut)g[0], &t);
#if asm_s14_update
        s14_update_de_asm(de, &t.u, inv, (uint16_t)len);
        s14_update_fg_asm(fg, &t.u, (uint16_t)len_fg);
#else
        s14_update_de(d, e, &t, m, inv, len);
        s14_update_fg(f, g, &t, (wordcount_t)len_fg);
#endif
        rem -= 14;
        if (rem <= 0) {
            break;
        }
        if (rem <= thresh) {
            --len_fg;
            f[len_fg - 1] |= (s14_t)((s14_ut)(f[len_fg] >> S14_SIGN_SHIFT) << 14);
            g[len_fg - 1] |= (s14_t)((s14_ut)(g[len_fg] >> S14_SIGN_SHIFT) << 14);
            thresh -= 18;
        }
    }
    s14_normalize(d, f[len_fg - 1], m, len);
#else
    for (i = 0; i < S14_BATCHES; ++i) {
        zeta = s14_divsteps(zeta, (s14_ut)f[0], (s14_ut)g[0], &t);
#if asm_s14_update
        s14_update_de_asm(de, &t.u, inv, (uint16_t)len);
        s14_update_fg_asm(fg, &t.u, (uint16_t)len);
#else
        s14_update_de(d, e, &t, m, inv, len);
        s14_update_fg(f, g, &t, len);
#endif
    }
    s14_normalize(d, f[len - 1], m, len);
#endif
    s14_to_vli(result, d, num_words, len);
}

#else /* !uECC_SAFEGCD */

#define EVEN(vli) (!(vli[0] & 1))
static void vli_modInv_update(uECC_word_t *uv,
                              const uECC_word_t *mod,
                              wordcount_t num_words) {
    uECC_word_t carry = 0;
    if (!EVEN(uv)) {
        carry = uECC_vli_add(uv, uv, mod, num_words);
    }
    uECC_vli_rshift1(uv, num_words);
    if (carry) {
        uv[num_words - 1] |= HIGH_BIT_SET;
    }
}

/* Computes result = (1 / input) % mod. All VLIs are the same size.
   See "From Euclid's GCD to Montgomery Multiplication to the Great Divide" */
uECC_VLI_API void uECC_vli_modInv(uECC_word_t *result,
                                  const uECC_word_t *input,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
    uECC_word_t a[uECC_MAX_WORDS], b[uECC_MAX_WORDS], u[uECC_MAX_WORDS], v[uECC_MAX_WORDS];
    cmpresult_t cmpResult;

    if (uECC_vli_isZero(input, num_words)) {
        uECC_vli_clear(result, num_words);
        return;
    }

    uECC_vli_set(a, input, num_words);
    uECC_vli_set(b, mod, num_words);
    uECC_vli_clear(u, num_words);
    u[0] = 1;
    uECC_vli_clear(v, num_words);
    while ((cmpResult = uECC_vli_cmp_unsafe(a, b, num_words)) != 0) {
        if (EVEN(a)) {
            uECC_vli_rshift1(a, num_words);
            vli_modInv_update(u, mod, num_words);
        } else if (EVEN(b)) {
            uECC_vli_rshift1(b, num_words);
            vli_modInv_update(v, mod, num_words);
        } else if (cmpResult > 0) {
            uECC_vli_sub(a, a, b, num_words);
            uECC_vli_rshift1(a, num_words);
            if (uECC_vli_cmp_unsafe(u, v, num_words) < 0) {
                uECC_vli_add(u, u, mod, num_words);
            }
            uECC_vli_sub(u, u, v, num_words);
            vli_modInv_update(u, mod, num_words);
        } else {
            uECC_vli_sub(b, b, a, num_words);
            uECC_vli_rshift1(b, num_words);
            if (uECC_vli_cmp_unsafe(v, u, num_words) < 0) {
                uECC_vli_add(v, v, mod, num_words);
            }
            uECC_vli_sub(v, v, u, num_words);
            vli_modInv_update(v, mod, num_words);
        }
    }
    uECC_vli_set(result, u, num_words);
}
#endif /* uECC_SAFEGCD */
