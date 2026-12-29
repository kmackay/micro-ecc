/* uECC_SAFEGCD_VT: see optimization-levels.inc. */
#if !uECC_SAFEGCD
    #undef uECC_SAFEGCD_VT
    #define uECC_SAFEGCD_VT 0
#endif
/* Constant-time safegcd needed for secret data?
   Unblinded Curve25519/Ed25519 secret inversions always require constant-time safegcd
   even when uECC_CONSTANT_TIME == 0 and uECC_SAFEGCD_VT == 1. */
#define uECC_SAFEGCD_CT \
    (uECC_SAFEGCD && (uECC_CONSTANT_TIME || !uECC_SAFEGCD_VT || \
                      (uECC_SUPPORTS_CURVE25519 && uECC_X25519_USE_SAFEGCD)))
/* Binary extended Euclid needed? */
#define uECC_MODINV_BINARY (!uECC_SAFEGCD)

/* Number of trailing zero bits of a nonzero 32-bit value (for the variable-time divsteps).
   VT_CTZ32_FUNC defines the portable fallback where it is used. */
#if (defined(__GNUC__) || defined(__clang__)) && defined(__SIZEOF_INT__) && (__SIZEOF_INT__ >= 4)
    #define VT_CTZ32(x) __builtin_ctz(x)
    #define VT_CTZ32_FUNC
#else
    #define VT_CTZ32(x) vt_ctz32(x)
    #define VT_CTZ32_FUNC \
        static int vt_ctz32(uint32_t x) { \
            int n = 0; \
            while (!(x & 1)) { \
                x >>= 1; \
                ++n; \
            } \
            return n; \
        }
#endif

#define uECC_SAFEGCD_HAS_SCALED (uECC_SAFEGCD && uECC_SAFEGCD_MONT_DIRECT)

#if uECC_SAFEGCD
    /* Byte k of a VLI (used by both safegcd implementations below). */
    #define VLI_BYTE(vli, k) \
        ((uint8_t)((vli)[(k) / uECC_WORD_SIZE] >> (8 * ((k) % uECC_WORD_SIZE))))
#endif

#if ((uECC_SAFEGCD == 1) && \
     (uECC_X64_SAFEGCD62 || uECC_ARM64_SAFEGCD62 || \
      (uECC_IS_RISCV64_ASM && uECC_RV_SAFEGCD_ASM) || \
      (uECC_SAFEGCD_CT && (uECC_SAFEGCD_OPT || \
        (uECC_USE_EMBEDDED_INV_OPT && \
         (uECC_IS_ARM32_OR_THUMB2 || (uECC_PLATFORM == uECC_mips))))))) || \
    ((uECC_SAFEGCD == 2) && uECC_SAFEGCD_CT && \
     (uECC_SAFEGCD_OPT || \
      (uECC_USE_EMBEDDED_INV_OPT && \
       ((uECC_PLATFORM == uECC_arm_thumb) || (uECC_PLATFORM == uECC_msp430) || \
        (uECC_PLATFORM == uECC_pic18) || (uECC_PLATFORM == uECC_avr)))))
/* Exact bit length B >= 1 of the public odd modulus mod (num_words words).
   Depends ONLY on public mod (never on secret input). Avoids libgcc __clz calls
   in freestanding targets. */
uECC_MAYBE_UNUSED static unsigned safegcd_mod_bits(const uECC_word_t *mod,
                                                   wordcount_t num_words) {
    wordcount_t i = (wordcount_t)(num_words - 1);
    uECC_word_t top;
    unsigned bits;
    while (i > 0 && mod[i] == 0) {
        --i;
    }
    top = mod[i];
    bits = (unsigned)i * uECC_WORD_BITS;
#if uECC_RV_HAS_ZBB && (uECC_WORD_SIZE == 8)
    if (top != 0) { bits += (unsigned)(64 - __builtin_clzll(top)); }
#elif uECC_RV_HAS_ZBB && (uECC_WORD_SIZE == 4)
    if (top != 0) { bits += (unsigned)(32 - __builtin_clz(top)); }
#elif (uECC_WORD_SIZE == 8)
    if (top >= ((uECC_word_t)1u << 32)) { bits += 32u; top >>= 32; }
    if (top >= ((uECC_word_t)1u << 16)) { bits += 16u; top >>= 16; }
    if (top >= ((uECC_word_t)1u << 8))  { bits += 8u;  top >>= 8;  }
    if (top >= ((uECC_word_t)1u << 4))  { bits += 4u;  top >>= 4;  }
    if (top >= ((uECC_word_t)1u << 2))  { bits += 2u;  top >>= 2;  }
    if (top >= ((uECC_word_t)1u << 1))  { bits += 1u;  top >>= 1;  }
    bits += (unsigned)top;
#elif (uECC_WORD_SIZE == 4)
    if (top >= ((uECC_word_t)1u << 16)) { bits += 16u; top >>= 16; }
    if (top >= ((uECC_word_t)1u << 8))  { bits += 8u;  top >>= 8;  }
    if (top >= ((uECC_word_t)1u << 4))  { bits += 4u;  top >>= 4;  }
    if (top >= ((uECC_word_t)1u << 2))  { bits += 2u;  top >>= 2;  }
    if (top >= ((uECC_word_t)1u << 1))  { bits += 1u;  top >>= 1;  }
    bits += (unsigned)top;
#else
    while (top != 0) {
        top >>= 1;
        ++bits;
    }
#endif
    return bits ? bits : 1u;
}
#endif

#if uECC_SAFEGCD
/* Exact division-free Wuille half-delta divstep upper bound:
   equals floor((45907 * B + 26313) / 19929) for all 1 <= B <= 384 and >= for all B <= 1024
   (B=160 -> 369, B=161 -> 372, B=192 -> 443, B=224 -> 517, B=255 -> 588, B=256 -> 591, B=384 -> 885). */
#define SAFEGCD_WUILLE_STEPS(bits) ((int)(((uint32_t)18871ul * (uint32_t)(bits) + 10671ul) >> 13))
/* 16-bit-only division-free Wuille upper bound for 8/16-bit targets (B <= 836; exact s14 batch
   counts for all curves: 160->370, 161->372, 192->443, 224->517, 255->588, 256->591, 384->886). */
#define SAFEGCD_WUILLE_STEPS_16(bits) ((int)((uint16_t)(bits) * 2u + \
    (uint16_t)(((uint16_t)(bits) * 78u + 322u) >> 8)))
#endif /* uECC_SAFEGCD */

#if (uECC_SAFEGCD == 1) && uECC_X64_SAFEGCD62
    #include "asm_x64_safegcd.inc"
#elif (uECC_SAFEGCD == 1) && uECC_ARM64_SAFEGCD62
    #include "asm_arm64_safegcd.inc"
#elif (uECC_SAFEGCD == 1) && uECC_IS_RISCV64_ASM && uECC_RV_SAFEGCD_ASM
    #include "asm_riscv64_safegcd.inc"
#elif (uECC_SAFEGCD == 1)

/* Constant-time modular inversion using the "safegcd" algorithm of Bernstein and
   Yang ("Fast constant-time gcd computation and modular inversion", 2019), in the
   form used by libsecp256k1 (signed 30-bit limbs, batches of 30 "half-delta"
   divsteps; see libsecp256k1's doc/safegcd_implementation.md). Works for any odd
   modulus of up to 256 bits (or up to 384 bits when a 384-bit curve is enabled). */

#if uECC_SUPPORTS_384
    #define S30_LIMBS_MAX 13                   /* 13 * 30 = 390 >= 384 + 2 bits */
    #define S30_BATCHES_FOR(len) (((len) > 9) ? 30 : 20)
                                               /* 30 * 30 = 900 >= 885 divsteps (B <= 384) */
#else
    #define S30_LIMBS_MAX 9                    /* 9 * 30 = 270 >= 256 + 2 bits */
    #define S30_BATCHES_FOR(len) ((void)(len), 20)
                                               /* 20 * 30 = 600 >= 591 divsteps (B <= 256) */
#endif
#define S30_MASK ((int32_t)0x3FFFFFFF)

/* Transition matrix [u v; q r] for a batch of divsteps (scaled by 2^30). */
typedef struct {
    int32_t u, v, q, r;
} s30_trans;

#if uECC_IS_RISCV32_ASM && uECC_RV_SAFEGCD_ASM
    #include "asm_riscv32_safegcd.inc"
#elif (uECC_PLATFORM == uECC_dspic33a) && uECC_MCU_SAFEGCD_ASM && (uECC_OPTIMIZATION_LEVEL >= 1)
    #include "asm_dspic33a_safegcd.inc"
#endif
#ifdef asm_s30_divsteps_asm
    #if uECC_SAFEGCD_CT
        #define s30_divsteps(zeta, f, g, t) s30_divsteps_asm((zeta), (f), (g), &(t)->u)
        #define asm_s30_divsteps 1
    #endif
#endif
#ifndef asm_s30_divsteps
    #define asm_s30_divsteps 0
#endif
#ifndef asm_s30_divsteps_var
    #define asm_s30_divsteps_var 0
#endif

/* Converts a (num_words words) to len unsigned 30-bit limbs in r. Works a byte
   at a time so it is independent of uECC_WORD_SIZE. */
static void vli_to_s30(int32_t *r,
                       const uECC_word_t *a,
                       wordcount_t num_words,
                       wordcount_t len) {
#if uECC_USE_EMBEDDED_INV_OPT && (uECC_WORD_SIZE == 4)
    uint32_t cur = 0;
    unsigned nbits = 0;
    wordcount_t wi = 0, i;
    for (i = 0; i < len; ++i) {
        if (nbits >= 30u) {
            r[i] = (int32_t)(cur & S30_MASK);
            cur >>= 30;
            nbits -= 30u;
        } else {
            uint32_t w = (wi < num_words) ? a[wi++] : 0u;
            r[i] = (int32_t)((cur | (w << nbits)) & S30_MASK);
            cur = w >> (30u - nbits);
            nbits += 2u;
        }
    }
#else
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
#endif
}

/* Converts len 30-bit limbs in r back to a num_words-word VLI. r must be
   normalized (all limbs in [0, 2^30)). */
static void s30_to_vli(uECC_word_t *result,
                       const int32_t *r,
                       wordcount_t num_words,
                       wordcount_t len) {
#if uECC_USE_EMBEDDED_INV_OPT && (uECC_WORD_SIZE == 4)
    uint32_t cur = 0;
    unsigned nbits = 0;
    wordcount_t li = 0, wi;
    for (wi = 0; wi < num_words; ++wi) {
        uint32_t out = cur;
        if (nbits == 0u) {
            uint32_t v0 = (li < len) ? (uint32_t)r[li++] : 0u;
            uint32_t v1 = (li < len) ? (uint32_t)r[li++] : 0u;
            out = v0 | (v1 << 30);
            cur = v1 >> 2;
            nbits = 28u;
        } else {
            uint32_t v = (li < len) ? (uint32_t)r[li++] : 0u;
            out |= v << nbits;
            cur = (nbits > 2u) ? (v >> (32u - nbits)) : 0u;
            nbits -= 2u;
        }
        result[wi] = out;
    }
#else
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
#endif
}

#if uECC_SAFEGCD_CT && !asm_s30_divsteps
/* Performs 30 half-delta divsteps on the low bits of f and g (f odd), returning
   the updated zeta (= -(delta + 1/2)) and the transition matrix, scaled by 2^30. */
uECC_NOINLINE static int32_t s30_divsteps(int32_t zeta, uint32_t f, uint32_t g, s30_trans *t) {
    uint32_t u = 1, v = 0, q = 0, r = 1;
    uint32_t c1, c2, x, y, z;
    int i;
    for (i = 0; i < 30; ++i) {
        c1 = (uint32_t)(zeta >> 31);           /* -1 if zeta < 0 (delta > 0) */
        c2 = -(g & 1);                         /* -1 if g is odd */
        uECC_BARRIER_R(c1);
        uECC_BARRIER_R(c2);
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
#endif /* uECC_SAFEGCD_CT */

#if uECC_SAFEGCD_VT && !asm_s30_divsteps_var
VT_CTZ32_FUNC
#define S30_CTZ(x) VT_CTZ32(x)

/* Variable-time version of s30_divsteps (libsecp256k1's divsteps_30_var): 30 original divsteps
   (eta = -delta, delta = 1 initially), skipping runs of zero bits of g at once and cancelling up
   to 6 low bits of g per step. */
uECC_NOINLINE static int32_t s30_divsteps_var(int32_t eta, uint32_t f, uint32_t g, s30_trans *t) {
    uint32_t u = 1, v = 0, q = 0, r = 1;
    uint32_t m, w, x;
    int i = 30, limit, zeros;
    for (;;) {
        /* Sentinel bit: count zeros only up to i. */
        zeros = S30_CTZ(g | (0xFFFFFFFFu << i));
        g >>= zeros;
        u <<= zeros;
        v <<= zeros;
        eta -= zeros;
        i -= zeros;
        if (i == 0) {
            break;
        }
        /* g is odd. If eta < 0, negate eta and replace (f, g) by (g, -f). */
        if (eta < 0) {
            eta = -eta;
            x = f; f = g; g = (uint32_t)0 - x;
            x = u; u = q; q = (uint32_t)0 - x;
            x = v; v = r; r = (uint32_t)0 - x;
        }
        /* Cancel the low min(eta + 1, i, 6) bits of g by adding a multiple of f. */
        limit = ((int)eta + 1) > i ? i : ((int)eta + 1);
        m = (0xFFFFFFFFu >> (32 - limit)) & 63u;
        w = (f * g * (f * f - 2)) & m;
        g += f * w;
        q += u * w;
        r += v * w;
    }
    t->u = (int32_t)u;
    t->v = (int32_t)v;
    t->q = (int32_t)q;
    t->r = (int32_t)r;
    return eta;
}
#endif /* uECC_SAFEGCD_VT */

#ifndef S30_MAC
    #define S30_MAC(acc, a, b) ((acc) += (int64_t)(a) * (b))
#endif
#ifndef S30_MUL_LO
    #define S30_MUL_LO(a, b) ((uint32_t)((uint32_t)(a) * (uint32_t)(b)))
#endif

#if !asm_s30_update
/* (d, e) = t * (d, e) / 2^30 mod modulus, keeping d and e in (-2 * modulus, modulus). */
uECC_NOINLINE static void s30_update_de(int32_t *d,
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
    uECC_BARRIER_R(sd);
    uECC_BARRIER_R(se);
    md = (u & sd) + (v & se);
    me = (q & sd) + (r & se);
    di = d[0];
    ei = e[0];
    cd = 0;
    ce = 0;
    S30_MAC(cd, u, di);
    S30_MAC(cd, v, ei);
    S30_MAC(ce, q, di);
    S30_MAC(ce, r, ei);
    /* Adjust md and me so that the bottom 30 bits of the results are zero. */
    md -= (int32_t)((S30_MUL_LO(mod_inv30, (uint32_t)cd) + (uint32_t)md) & S30_MASK);
    me -= (int32_t)((S30_MUL_LO(mod_inv30, (uint32_t)ce) + (uint32_t)me) & S30_MASK);
    S30_MAC(cd, mod[0], md);
    S30_MAC(ce, mod[0], me);
    cd >>= 30;
    ce >>= 30;
    for (i = 1; i < len; ++i) {
        di = d[i];
        ei = e[i];
        S30_MAC(cd, u, di);
        S30_MAC(cd, v, ei);
        S30_MAC(cd, mod[i], md);
        S30_MAC(ce, q, di);
        S30_MAC(ce, r, ei);
        S30_MAC(ce, mod[i], me);
        d[i - 1] = (int32_t)cd & S30_MASK;
        e[i - 1] = (int32_t)ce & S30_MASK;
        cd >>= 30;
        ce >>= 30;
    }
    d[len - 1] = (int32_t)cd;
    e[len - 1] = (int32_t)ce;
}

/* (f, g) = t * (f, g) / 2^30 (exact). */
uECC_NOINLINE static void s30_update_fg(int32_t *f, int32_t *g, const s30_trans *t, wordcount_t len) {
    const int32_t u = t->u, v = t->v, q = t->q, r = t->r;
    int32_t fi, gi;
    int64_t cf, cg;
    wordcount_t i;
    fi = f[0];
    gi = g[0];
    cf = 0;
    cg = 0;
    S30_MAC(cf, u, fi);
    S30_MAC(cf, v, gi);
    S30_MAC(cg, q, fi);
    S30_MAC(cg, r, gi);
    cf >>= 30;
    cg >>= 30;
    for (i = 1; i < len; ++i) {
        fi = f[i];
        gi = g[i];
        S30_MAC(cf, u, fi);
        S30_MAC(cf, v, gi);
        S30_MAC(cg, q, fi);
        S30_MAC(cg, r, gi);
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
    uECC_BARRIER_G(cond);
    for (i = 0; i < len; ++i) {
        r[i] += mod[i] & cond;
    }
    cond = sign >> 31;
    uECC_BARRIER_G(cond);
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
            uECC_BARRIER_G(cond);
            for (i = 0; i < len; ++i) {
                r[i] += mod[i] & cond;
            }
        }
    }
}

/* Converts mod and input to 30-bit limbs (m, f = mod, g = input, d = 0, e = 1 or e_init)
   and returns 1 / mod (mod 2^32). */
static uint32_t s30_setup(int32_t *de,
                          int32_t *fg,
                          const uECC_word_t *input,
#if uECC_SAFEGCD_MONT_DIRECT
                          const uECC_word_t *e_init,
#endif
                          const uECC_word_t *mod,
                          wordcount_t num_words,
                          wordcount_t len) {
    int32_t *d = de, *e = de + S30_LIMBS_MAX, *m = de + 2 * S30_LIMBS_MAX;
    int32_t *f = fg, *g = fg + S30_LIMBS_MAX;
    uint32_t inv;
    wordcount_t i;

    vli_to_s30(m, mod, num_words, len);
    /* inv = 1 / mod (mod 2^32), by Newton iteration (valid to 3 bits initially). */
    inv = (uint32_t)m[0] | ((uint32_t)m[1] << 30);
    {
        uint32_t m0 = inv;
        inv = S30_MUL_LO(inv, (uint32_t)2u - S30_MUL_LO(m0, inv));
        inv = S30_MUL_LO(inv, (uint32_t)2u - S30_MUL_LO(m0, inv));
        inv = S30_MUL_LO(inv, (uint32_t)2u - S30_MUL_LO(m0, inv));
        inv = S30_MUL_LO(inv, (uint32_t)2u - S30_MUL_LO(m0, inv));
    }
#if uECC_SAFEGCD_MONT_DIRECT
    for (i = 0; i < len; ++i) {
        d[i] = 0;
        f[i] = m[i];
    }
    if (e_init) {
        vli_to_s30(e, e_init, num_words, len);
    } else {
        for (i = 0; i < len; ++i) {
            e[i] = 0;
        }
        e[0] = 1;
    }
#else
    for (i = 0; i < len; ++i) {
        d[i] = 0;
        e[i] = 0;
        f[i] = m[i];
    }
    e[0] = 1;
#endif
    vli_to_s30(g, input, num_words, len);
    return inv;
}

/* Enough 30-bit limbs for the modulus plus 2 bits of sign / range headroom.
   Clamped to at least 2 so s30_setup's m[1] read and asm updates (which require
   len >= 2) are valid even for tiny public-VLI sizes. */
#define S30_LEN_RAW(num_words) ((wordcount_t)(((num_words) * uECC_WORD_BITS + 2 + 29) / 30))
#define S30_LEN(num_words) ((S30_LEN_RAW(num_words) < 2) ? (wordcount_t)2 : S30_LEN_RAW(num_words))

#if asm_s30_update
#define S30_UPDATE(de, fg, t, inv, len, len_fg) do { \
    s30_update_de_asm((de), &(t).u, (inv), (uint32_t)(len)); \
    s30_update_fg_asm((fg), &(t).u, (uint32_t)(len_fg)); \
} while (0)
#else
#define S30_UPDATE(de, fg, t, inv, len, len_fg) do { \
    s30_update_de((de), (de) + S30_LIMBS_MAX, &(t), (de) + 2 * S30_LIMBS_MAX, (inv), (len)); \
    s30_update_fg((fg), (fg) + S30_LIMBS_MAX, &(t), (len_fg)); \
} while (0)
#endif

#define S30_USE_SHRINK (uECC_SAFEGCD_OPT || \
    (uECC_USE_EMBEDDED_INV_OPT && (uECC_IS_ARM32_OR_THUMB2 || (uECC_PLATFORM == uECC_mips))))
#if uECC_SAFEGCD_CT
#if S30_USE_SHRINK
/* Constant-time s30 loop with exact public-B Wuille bound and deterministic f/g shrinking:
   when rem = Wuille(B) - t <= 39*(L - 1) - 2, proven |f|,|g| < 2^(30*(L-1)) (>2.6 bits margin).
   Returns the sign limb f[len_fg - 1]. */
static int32_t s30_loop_ct(int32_t *de, int32_t *fg, uint32_t inv, unsigned bits, wordcount_t len) {
    int32_t *f = fg, *g = fg + S30_LIMBS_MAX;
    s30_trans t;
    int32_t zeta = -1;                         /* delta = 1/2 */
    wordcount_t len_fg = len;
    int rem = SAFEGCD_WUILLE_STEPS(bits);
    int thresh;
    while (len_fg > 2 && (unsigned)(len_fg - 1) * 30u >= bits + 2u) {
        --len_fg;
    }
    thresh = ((int)len_fg - 1) * 39 - 2;
    for (;;) {
        zeta = s30_divsteps(zeta, (uint32_t)f[0], (uint32_t)g[0], &t);
        S30_UPDATE(de, fg, t, inv, len, len_fg);
        rem -= 30;
        if (rem <= 0) {
            break;
        }
        while (len_fg > 2 && rem <= thresh) {
            uint32_t sfb = (uint32_t)f[len_fg - 1] >> 31;
            uint32_t sgb = (uint32_t)g[len_fg - 1] >> 31;
            uint32_t sf, sg;
            uECC_BARRIER_R(sfb);
            uECC_BARRIER_R(sgb);
            sf = (uint32_t)0 - sfb;
            sg = (uint32_t)0 - sgb;
            --len_fg;
            f[len_fg - 1] = (int32_t)((uint32_t)f[len_fg - 1] | (sf << 30));
            g[len_fg - 1] = (int32_t)((uint32_t)g[len_fg - 1] | (sg << 30));
            thresh -= 39;
        }
    }
    return f[len_fg - 1];
}
#else
/* Constant-time s30 loop (20 batches for <= 256 bits, 30 for <= 384 bits).
   Returns the sign limb f[len - 1]. */
static int32_t s30_loop_ct(int32_t *de, int32_t *fg, uint32_t inv, wordcount_t len) {
    int32_t *f = fg, *g = fg + S30_LIMBS_MAX;
    s30_trans t;
    int32_t zeta = -1;                         /* delta = 1/2 */
    const wordcount_t batches = (wordcount_t)S30_BATCHES_FOR(len);
    wordcount_t i;
    for (i = 0; i < batches; ++i) {
        zeta = s30_divsteps(zeta, (uint32_t)f[0], (uint32_t)g[0], &t);
        S30_UPDATE(de, fg, t, inv, len, len);
    }
    return f[len - 1];
}
#endif
#endif

#if uECC_SAFEGCD_VT
/* Variable-time s30 loop until g == 0, shrinking f and g whenever both top limbs are 0 or -1
   (as libsecp256k1's modinv32_var). Returns the sign limb f[len_fg - 1]. */
static int32_t s30_loop_vt(int32_t *de, int32_t *fg, uint32_t inv, wordcount_t len) {
    int32_t *f = fg, *g = fg + S30_LIMBS_MAX;
    s30_trans t;
    int32_t zeta = -1;                         /* delta = 1 (eta = -delta) */
    wordcount_t len_fg = len;
    for (;;) {
        int32_t fn, gn, c;
        wordcount_t i;
        zeta = s30_divsteps_var(zeta, (uint32_t)f[0], (uint32_t)g[0], &t);
        S30_UPDATE(de, fg, t, inv, len, len_fg);
        if (g[0] == 0) {
            c = 0;
            for (i = 1; i < len_fg; ++i) {
                c |= g[i];
            }
            if (c == 0) {
                break;
            }
        }
        /* Shrink f and g if both top limbs are 0 or -1 (keep at least 2 limbs: the
           assembly updates need len >= 2). */
        fn = f[len_fg - 1];
        gn = g[len_fg - 1];
        if (len_fg > 2 && ((fn ^ (fn >> 31)) | (gn ^ (gn >> 31))) == 0) {
            f[len_fg - 2] |= (int32_t)((uint32_t)fn << 30);
            g[len_fg - 2] |= (int32_t)((uint32_t)gn << 30);
            --len_fg;
        }
    }
    return f[len_fg - 1];
}
#endif

/* Computes result = (1 / input) % mod (sets result to 0 if input is 0). mod must be odd and
   input must be < mod. */
#if uECC_SAFEGCD_MONT_DIRECT
static void s30_modinv_impl(uECC_word_t *result,
                            const uECC_word_t *input,
                            const uECC_word_t *e_init,
                            const uECC_word_t *mod,
                            wordcount_t num_words
#if uECC_SAFEGCD_CT && uECC_SAFEGCD_VT
                            , uint8_t vt
#endif
) {
    int32_t de[3 * S30_LIMBS_MAX], fg[2 * S30_LIMBS_MAX];
    const wordcount_t len = S30_LEN(num_words);
    const uint32_t inv = s30_setup(de, fg, input, e_init, mod, num_words, len);
#if uECC_SAFEGCD_CT && uECC_SAFEGCD_VT
    int32_t sign = vt ? s30_loop_vt(de, fg, inv, len)
#if S30_USE_SHRINK
                      : s30_loop_ct(de, fg, inv, safegcd_mod_bits(mod, num_words), len);
#else
                      : s30_loop_ct(de, fg, inv, len);
#endif
#elif uECC_SAFEGCD_VT
    int32_t sign = s30_loop_vt(de, fg, inv, len);
#elif S30_USE_SHRINK
    int32_t sign = s30_loop_ct(de, fg, inv, safegcd_mod_bits(mod, num_words), len);
#else
    int32_t sign = s30_loop_ct(de, fg, inv, len);
#endif
    s30_normalize(de, sign, de + 2 * S30_LIMBS_MAX, len);
    s30_to_vli(result, de, num_words, len);
}
#if uECC_SAFEGCD_CT && uECC_SAFEGCD_VT
#define vli_modInv_ct(result, input, mod, num_words) \
    s30_modinv_impl((result), (input), 0, (mod), (num_words), 0)
#define vli_modInv_vt(result, input, mod, num_words) \
    s30_modinv_impl((result), (input), 0, (mod), (num_words), 1)
#define vli_modInv_scaled(result, input, e_init, mod, num_words) \
    s30_modinv_impl((result), (input), (e_init), (mod), (num_words), 0)
#define vli_modInv_pub_scaled(result, input, e_init, mod, num_words) \
    s30_modinv_impl((result), (input), (e_init), (mod), (num_words), 1)
#else
#define vli_modInv_scaled(result, input, e_init, mod, num_words) \
    s30_modinv_impl((result), (input), (e_init), (mod), (num_words))
#define vli_modInv_pub_scaled vli_modInv_scaled
uECC_VLI_API void uECC_vli_modInv(uECC_word_t *result,
                                  const uECC_word_t *input,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
    if (!(mod[0] & 1)) {
        uECC_vli_clear(result, num_words);
        return;
    }
#endif
    s30_modinv_impl(result, input, 0, mod, num_words);
}
#endif
#elif uECC_SAFEGCD_CT && uECC_SAFEGCD_VT
static void s30_modinv(uECC_word_t *result,
                       const uECC_word_t *input,
                       const uECC_word_t *mod,
                       wordcount_t num_words,
                       uint8_t vt) {
    /* de = { d, e, modulus } and fg = { f, g }, each S30_LIMBS_MAX limbs (the
       assembly updates rely on this layout). */
    int32_t de[3 * S30_LIMBS_MAX], fg[2 * S30_LIMBS_MAX];
    const wordcount_t len = S30_LEN(num_words);
    const uint32_t inv = s30_setup(de, fg, input, mod, num_words, len);
    int32_t sign = vt ? s30_loop_vt(de, fg, inv, len)
#if S30_USE_SHRINK
                      : s30_loop_ct(de, fg, inv, safegcd_mod_bits(mod, num_words), len);
#else
                      : s30_loop_ct(de, fg, inv, len);
#endif
    /* Now g == 0 and f == +/-1 (or mod, if input == 0, in which case d == 0). */
    s30_normalize(de, sign, de + 2 * S30_LIMBS_MAX, len);
    s30_to_vli(result, de, num_words, len);
}
#define vli_modInv_ct(result, input, mod, num_words) s30_modinv(result, input, mod, num_words, 0)
#define vli_modInv_vt(result, input, mod, num_words) s30_modinv(result, input, mod, num_words, 1)
#else
uECC_VLI_API void uECC_vli_modInv(uECC_word_t *result,
                                  const uECC_word_t *input,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
    int32_t de[3 * S30_LIMBS_MAX], fg[2 * S30_LIMBS_MAX];
    wordcount_t len;
    uint32_t inv;
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
    if (!(mod[0] & 1)) {
        uECC_vli_clear(result, num_words);
        return;
    }
#endif
    len = S30_LEN(num_words);
    inv = s30_setup(de, fg, input, mod, num_words, len);
#if uECC_SAFEGCD_VT
    int32_t sign = s30_loop_vt(de, fg, inv, len);
#elif S30_USE_SHRINK
    int32_t sign = s30_loop_ct(de, fg, inv, safegcd_mod_bits(mod, num_words), len);
#else
    int32_t sign = s30_loop_ct(de, fg, inv, len);
#endif
    s30_normalize(de, sign, de + 2 * S30_LIMBS_MAX, len);
    s30_to_vli(result, de, num_words, len);
}
#endif
#undef S30_USE_SHRINK
#undef S30_UPDATE

#elif (uECC_SAFEGCD == 2)

/* Constant-time modular inversion using safegcd (see above), with signed 14-bit
   limbs and batches of 14 divsteps, so that every product is 16x16->32 bits. For
   platforms without a fast 32x32->64-bit multiply (AVR, MSP430, PIC18, PIC24, Cortex-M0). */

#if uECC_SUPPORTS_384
    #define S14_LIMBS_MAX 28                   /* 28 * 14 = 392 >= 384 + 2 bits */
    #define S14_BATCHES_FOR(bits) ((uint8_t)(((bits) > 256u) ? 64u : 43u))
                                               /* 64 * 14 = 896 >= 885 divsteps (B <= 384) */
#else
    #define S14_LIMBS_MAX 19                   /* 19 * 14 = 266 >= 256 + 2 bits */
    #define S14_BATCHES_FOR(bits) ((void)(bits), (uint8_t)43u)
                                               /* 43 * 14 = 602 >= 591 divsteps (B <= 256) */
#endif
#define S14_MASK 0x3FFF
#define S14_SHRINK_FG (uECC_SAFEGCD_OPT || \
    (uECC_USE_EMBEDDED_INV_OPT && \
     ((uECC_PLATFORM == uECC_arm_thumb) || (uECC_PLATFORM == uECC_msp430) || \
      (uECC_PLATFORM == uECC_pic18) || (uECC_PLATFORM == uECC_avr))) || \
    (uECC_S14_FAST && \
     ((uECC_PLATFORM == uECC_msp430) || (uECC_PLATFORM == uECC_pic24) || \
      (uECC_PLATFORM == uECC_avr) || (uECC_PLATFORM == uECC_pic18))))

/* acc += a * b, for int32_t acc and int16_t a, b. */
#ifndef S14_MAC
    #define S14_MAC(acc, a, b) ((acc) += (int32_t)(a) * (b))
#endif
#ifndef S14_MUL_LO
    #define S14_MUL_LO(a, b) ((0u + (a)) * (b))    /* low 16 bits are used */
#endif
/* acc >>= 14 (arithmetic). */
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

#if (uECC_PLATFORM == uECC_pic24) && uECC_MCU_SAFEGCD_ASM && (uECC_OPTIMIZATION_LEVEL >= 1)
    #include "asm_pic24_safegcd.inc"
#endif
#ifdef asm_s14_divsteps_asm
    #if uECC_SAFEGCD_CT
        #define s14_divsteps(zeta, f, g, t) s14_divsteps_asm((zeta), (f), (g), &(t)->u)
        #define asm_s14_divsteps 1
    #endif
#endif
#ifndef asm_s14_divsteps
    #define asm_s14_divsteps 0
#endif
#ifndef asm_s14_divsteps_var
    #define asm_s14_divsteps_var 0
#endif

/* Converts a (num_words words) to len unsigned 14-bit limbs in r. */
static void vli_to_s14(s14_t *r,
                       const uECC_word_t *a,
                       wordcount_t num_words,
                       wordcount_t len) {
#if uECC_USE_EMBEDDED_INV_OPT && (uECC_WORD_SIZE == 4)
    uint32_t cur = 0;
    unsigned nbits = 0;
    wordcount_t wi = 0, i;
    for (i = 0; i < len; ++i) {
        if (nbits >= 14u) {
            r[i] = (s14_t)(cur & S14_MASK);
            cur >>= 14;
            nbits -= 14u;
        } else {
            uint32_t w = (wi < num_words) ? a[wi++] : 0u;
            r[i] = (s14_t)((cur | (w << nbits)) & S14_MASK);
            cur = w >> (14u - nbits);
            nbits += 18u;
        }
    }
#else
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
#endif
}

#if uECC_SAFEGCD_MONT_DIRECT && (uECC_PLATFORM == uECC_avr)
/* PROGMEM-reading variant of vli_to_s14 for AVR (0 B extra RAM). */
static void vli_to_s14_pgm(s14_t *r,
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
            acc |= (uint32_t)pgm_read_byte((const uint8_t *)a + k) << nbits;
            nbits += 8;
            ++k;
        }
        r[i] = (s14_t)(acc & S14_MASK);
        acc >>= 14;
        nbits = (nbits > 14) ? nbits - 14 : 0;
    }
}
#endif

/* Converts len 14-bit limbs in r back to a num_words-word VLI. r must be
   normalized (all limbs in [0, 2^14)). */
static void s14_to_vli(uECC_word_t *result,
                       const s14_t *r,
                       wordcount_t num_words,
                       wordcount_t len) {
#if uECC_USE_EMBEDDED_INV_OPT && (uECC_WORD_SIZE == 4)
    uint32_t acc = 0;
    unsigned nbits = 0;
    wordcount_t li = 0, wi;
    for (wi = 0; wi < num_words; ++wi) {
        uint32_t out = acc;
        while (nbits < 32u) {
            uint32_t v = (li < len) ? (uint32_t)r[li++] : 0u;
            out |= v << nbits;
            if (nbits + 14u >= 32u) {
                acc = (nbits > 18u) ? (v >> (32u - nbits)) : 0u;
                nbits = nbits + 14u - 32u;
                break;
            }
            nbits += 14u;
        }
        result[wi] = out;
    }
#else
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
#endif
}

#if uECC_SAFEGCD_CT && !asm_s14_divsteps
/* 14 half-delta divsteps on the low bits of f and g (f odd); see s30_divsteps. */
uECC_NOINLINE static s14_t s14_divsteps(s14_t zeta, s14_ut f, s14_ut g, s14_trans *t) {
    s14_ut u = 1, v = 0, q = 0, r = 1;
    s14_ut c1, c2, x, y, z;
    uint8_t i;
    for (i = 0; i < 14; ++i) {
        c1 = (s14_ut)(zeta >> S14_SIGN_SHIFT);
        c2 = (s14_ut)-(g & 1);
        uECC_BARRIER_R(c1);
        uECC_BARRIER_R(c2);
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
#endif /* uECC_SAFEGCD_CT */

#if uECC_SAFEGCD_VT && !asm_s14_divsteps_var
#ifndef S14_VT_HALF
    /* 1: half-delta divsteps (fewer divsteps on average, so fewer matrix updates). */
    #define S14_VT_HALF 1
#endif
#ifndef S14_VT_ELIM
    /* 0: one divstep at a time (branches instead of masks); 1: skip runs of zero bits and
       cancel up to 4 low bits of g per step (needs a fast count-trailing-zeros). */
    #define S14_VT_ELIM 0
#endif
/* Variable-time version of s14_divsteps: 14 half-delta divsteps when S14_VT_HALF is set and
   S14_VT_ELIM is 0 (default), or 14 original divsteps otherwise (eta = -delta, delta = 1). */
#if S14_VT_ELIM
VT_CTZ32_FUNC
static s14_t s14_divsteps_var(s14_t eta, s14_ut f, s14_ut g, s14_trans *t) {
    s14_ut u = 1, v = 0, q = 0, r = 1, x, m, w;
    int i = 14, limit, zeros;
    for (;;) {
        zeros = VT_CTZ32((uint32_t)g | (0xFFFFFFFFu << i));
        g >>= zeros;
        u <<= zeros;
        v <<= zeros;
        eta = (s14_t)(eta - zeros);
        i -= zeros;
        if (i == 0) {
            break;
        }
        if (eta < 0) {
            eta = (s14_t)-eta;
            x = f; f = g; g = (s14_ut)(0u - x);
            x = u; u = q; q = (s14_ut)(0u - x);
            x = v; v = r; r = (s14_ut)(0u - x);
        }
        limit = ((int)eta + 1) > i ? i : ((int)eta + 1);
        m = (s14_ut)((0xFFFFu >> (16 - limit)) & 15u);
        /* -1/f mod 16 = f * (f * f - 2) mod 16; f * f == 1 mod 8. */
        w = (s14_ut)((f * g * (f * f - 2)) & m);
        g = (s14_ut)(g + f * w);
        q = (s14_ut)(q + u * w);
        r = (s14_ut)(r + v * w);
    }
    t->u = (int16_t)u;
    t->v = (int16_t)v;
    t->q = (int16_t)q;
    t->r = (int16_t)r;
    return eta;
}
#else
#if S14_VT_HALF
    #define S14_VT_FLIP_ETA(eta) ((s14_t)~(eta)) /* zeta = -(delta + 1/2): zeta -> -zeta - 2 */
#else
    #define S14_VT_FLIP_ETA(eta) ((s14_t)-(eta))
#endif
static s14_t s14_divsteps_var(s14_t eta, s14_ut f, s14_ut g, s14_trans *t) {
    s14_ut u = 1, v = 0, q = 0, r = 1, x;
    uint8_t i;
    for (i = 14; i != 0; --i) {
        if (g & 1) {
            if (eta < 0) {
                eta = S14_VT_FLIP_ETA(eta);
                x = f; f = g; g = (s14_ut)(0u - x);
                x = u; u = q; q = (s14_ut)(0u - x);
                x = v; v = r; r = (s14_ut)(0u - x);
            }
            g = (s14_ut)(g + f);
            q = (s14_ut)(q + u);
            r = (s14_ut)(r + v);
        }
        g >>= 1;
        u = (s14_ut)(u << 1);
        v = (s14_ut)(v << 1);
        --eta;
    }
    t->u = (int16_t)u;
    t->v = (int16_t)v;
    t->q = (int16_t)q;
    t->r = (int16_t)r;
    return eta;
}
#undef S14_VT_FLIP_ETA
#endif
#endif /* uECC_SAFEGCD_VT */

#if !asm_s14_update
/* With both the constant-time and the variable-time loop (uECC_SAFEGCD_CT &&
   uECC_SAFEGCD_VT), the C matrix updates are inlined into each loop. */
    #define S14_UPDATE_ATTR uECC_NOINLINE static
/* (d, e) = t * (d, e) / 2^14 mod modulus; see s30_update_de. */
S14_UPDATE_ATTR void s14_update_de(s14_t *d,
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
    uECC_BARRIER_R(sd);
    uECC_BARRIER_R(se);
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
S14_UPDATE_ATTR void s14_update_fg(s14_t *f, s14_t *g, const s14_trans *t, wordcount_t len) {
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
    uECC_BARRIER_G(cond);
    for (i = 0; i < len; ++i) {
        r[i] += mod[i] & cond;
    }
    cond = sign >> S14_SIGN_SHIFT;
    uECC_BARRIER_G(cond);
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
            uECC_BARRIER_G(cond);
            for (i = 0; i < len; ++i) {
                r[i] += mod[i] & cond;
            }
        }
    }
}

/* Converts mod and input to 14-bit limbs (m, f = mod, g = input, d = 0, e = 1 or e_init)
   and returns 1 / mod (mod 2^16). */
static uint16_t s14_setup(s14_t *de,
                          s14_t *fg,
                          const uECC_word_t *input,
#if uECC_SAFEGCD_MONT_DIRECT
                          const uECC_word_t *e_init,
#if (uECC_PLATFORM == uECC_avr)
                          uint8_t e_pgm,
#endif
#endif
                          const uECC_word_t *mod,
                          wordcount_t num_words,
                          wordcount_t len) {
    s14_t *d = de, *e = de + S14_LIMBS_MAX, *m = de + 2 * S14_LIMBS_MAX;
    s14_t *f = fg, *g = fg + S14_LIMBS_MAX;
    uint16_t inv, m0;
    wordcount_t i;

    vli_to_s14(m, mod, num_words, len);
    /* inv = 1 / mod (mod 2^16), by Newton iteration (valid to 3 bits initially). */
    m0 = (uint16_t)VLI_BYTE(mod, 0);
    if ((unsigned)num_words * uECC_WORD_SIZE >= 2u) {
        m0 |= (uint16_t)((uint16_t)VLI_BYTE(mod, 1) << 8);
    }
    inv = m0;
    /* Route through S14_MUL_LO so M-less RISC-V / SW-mult targets stay runtime-mul free. */
    inv = (uint16_t)S14_MUL_LO(inv, (uint16_t)(2u - (uint16_t)S14_MUL_LO(m0, inv)));
    inv = (uint16_t)S14_MUL_LO(inv, (uint16_t)(2u - (uint16_t)S14_MUL_LO(m0, inv)));
    inv = (uint16_t)S14_MUL_LO(inv, (uint16_t)(2u - (uint16_t)S14_MUL_LO(m0, inv)));
#if uECC_SAFEGCD_MONT_DIRECT
    for (i = 0; i < len; ++i) {
        d[i] = 0;
        f[i] = m[i];
    }
    if (e_init) {
#if (uECC_PLATFORM == uECC_avr)
        if (e_pgm) {
            vli_to_s14_pgm(e, e_init, num_words, len);
        } else
#endif
        {
            vli_to_s14(e, e_init, num_words, len);
        }
    } else {
        for (i = 0; i < len; ++i) {
            e[i] = 0;
        }
        e[0] = 1;
    }
#else
    for (i = 0; i < len; ++i) {
        d[i] = 0;
        e[i] = 0;
        f[i] = m[i];
    }
    e[0] = 1;
#endif
    vli_to_s14(g, input, num_words, len);
    return inv;
}

#if asm_s14_update
#define S14_UPDATE(de, fg, t, inv, len, len_fg) do { \
    s14_update_de_asm((de), &(t).u, (inv), (uint16_t)(len)); \
    s14_update_fg_asm((fg), &(t).u, (uint16_t)(len_fg)); \
} while (0)
#else
#define S14_UPDATE(de, fg, t, inv, len, len_fg) do { \
    s14_update_de((de), (de) + S14_LIMBS_MAX, &(t), (de) + 2 * S14_LIMBS_MAX, (inv), (len)); \
    s14_update_fg((fg), (fg) + S14_LIMBS_MAX, &(t), (wordcount_t)(len_fg)); \
} while (0)
#endif

#define S14_USE_WUILLE (uECC_SAFEGCD_OPT || (uECC_USE_EMBEDDED_INV_OPT && \
    ((uECC_PLATFORM == uECC_arm_thumb) || (uECC_PLATFORM == uECC_msp430) || \
     (uECC_PLATFORM == uECC_pic18) || (uECC_PLATFORM == uECC_avr))))
#if uECC_USE_EMBEDDED_INV_OPT && (uECC_PLATFORM == uECC_arm_thumb)
    #define S14_LEN_BITS(b) ((wordcount_t)((((uint32_t)(b) * 4682u) >> 16) + 1u))
#else
    #define S14_LEN_BITS(b) ((wordcount_t)((b) / 14u + 1u))
#endif

#if uECC_SAFEGCD_CT
#if S14_SHRINK_FG
/* Constant-time s14 loop with deterministic f/g length schedule.
   Worst-case half-delta divstep count for B-bit inputs is floor((45907*B + 26313)/19929)
   (885 for B = 384, 591 for B = 256, 369 for B = 160); (37*B + 21) >> 4 is a tight upper
   bound for all B <= 384 (889 for B = 384, 593 for B = 256). With rem divsteps remaining,
   |f|,|g| < 2^(14*L) whenever rem <= 18*L - 2 (>2.7 bits margin for all B in [8, 384]).
   Returns the sign limb f[len_fg - 1]. */
static s14_t s14_loop_ct(s14_t *de, s14_t *fg, uint16_t inv, wordcount_t len, unsigned bits) {
    s14_t *f = fg, *g = fg + S14_LIMBS_MAX;
    s14_trans t;
    s14_t zeta = -1;
    int len_fg = len;
#if S14_USE_WUILLE
    int rem = SAFEGCD_WUILLE_STEPS_16(bits);
    int thresh;
    while (len_fg > 1 && (unsigned)(len_fg - 1) * 14u >= bits + 2u) {
        --len_fg;
    }
    thresh = (len_fg - 1) * 18 - 2;
#else
    int rem = (int)((37u * bits + 21u) >> 4);
    int thresh = (len - 1) * 18 - 2;
#endif
    for (;;) {
        zeta = s14_divsteps(zeta, (s14_ut)f[0], (s14_ut)g[0], &t);
        S14_UPDATE(de, fg, t, inv, len, len_fg);
        rem -= 14;
        if (rem <= 0) {
            break;
        }
#if S14_USE_WUILLE
        while (len_fg > 1 && rem <= thresh) {
            --len_fg;
            s14_ut sf = (s14_ut)((s14_ut)f[len_fg] >> S14_SIGN_SHIFT);
            s14_ut sg = (s14_ut)((s14_ut)g[len_fg] >> S14_SIGN_SHIFT);
            uECC_BARRIER_R(sf);
            uECC_BARRIER_R(sg);
            f[len_fg - 1] = (s14_t)((s14_ut)f[len_fg - 1] | (s14_ut)(((s14_ut)0u - sf) << 14));
            g[len_fg - 1] = (s14_t)((s14_ut)g[len_fg - 1] | (s14_ut)(((s14_ut)0u - sg) << 14));
            thresh -= 18;
        }
#else
        if (rem <= thresh) {
            --len_fg;
            f[len_fg - 1] |= (s14_t)((s14_ut)(f[len_fg] >> S14_SIGN_SHIFT) << 14);
            g[len_fg - 1] |= (s14_t)((s14_ut)(g[len_fg] >> S14_SIGN_SHIFT) << 14);
            thresh -= 18;
        }
#endif
    }
    return f[len_fg - 1];
}
#else
/* Constant-time s14 loop (43 batches for <= 256 bits, 64 for <= 384 bits).
   Returns the sign limb f[len - 1]. */
static s14_t s14_loop_ct(s14_t *de, s14_t *fg, uint16_t inv, wordcount_t len, unsigned bits) {
    s14_t *f = fg, *g = fg + S14_LIMBS_MAX;
    s14_trans t;
    s14_t zeta = -1;
    const uint8_t batches = S14_BATCHES_FOR(bits);
    uint8_t nb;
    for (nb = 0; nb < batches; ++nb) {
        zeta = s14_divsteps(zeta, (s14_ut)f[0], (s14_ut)g[0], &t);
        S14_UPDATE(de, fg, t, inv, len, len);
    }
    return f[len - 1];
}
#endif
#endif /* uECC_SAFEGCD_CT */

#if uECC_SAFEGCD_VT
/* Variable-time s14 loop until g == 0, shrinking f and g whenever both top limbs are 0 or -1.
   Returns the sign limb f[len_fg - 1]. */
static s14_t s14_loop_vt(s14_t *de, s14_t *fg, uint16_t inv, wordcount_t len) {
    s14_t *f = fg, *g = fg + S14_LIMBS_MAX;
    s14_trans t;
    s14_t zeta = -1;
    int len_fg = len;
    for (;;) {
        s14_t fn, gn, c;
        int i;
        zeta = s14_divsteps_var(zeta, (s14_ut)f[0], (s14_ut)g[0], &t);
        S14_UPDATE(de, fg, t, inv, len, len_fg);
        if (g[0] == 0) {
            c = 0;
            for (i = 1; i < len_fg; ++i) {
                c |= g[i];
            }
            if (c == 0) {
                break;
            }
        }
        /* Shrink f and g if both top limbs are 0 or -1 (keep at least 2 limbs). */
        fn = f[len_fg - 1];
        gn = g[len_fg - 1];
        if (len_fg > 2 && ((fn ^ (s14_t)(fn >> S14_SIGN_SHIFT)) |
                           (gn ^ (s14_t)(gn >> S14_SIGN_SHIFT))) == 0) {
            f[len_fg - 2] |= (s14_t)((s14_ut)fn << 14);
            g[len_fg - 2] |= (s14_t)((s14_ut)gn << 14);
            --len_fg;
        }
    }
    return f[len_fg - 1];
}
#endif /* uECC_SAFEGCD_VT */

/* Computes result = (1 / input) % mod; see s30_modinv. */
#if uECC_SAFEGCD_MONT_DIRECT
static void s14_modinv_impl(uECC_word_t *result,
                            const uECC_word_t *input,
                            const uECC_word_t *e_init,
#if (uECC_PLATFORM == uECC_avr)
                            uint8_t e_pgm,
#endif
                            const uECC_word_t *mod,
                            wordcount_t num_words
#if uECC_SAFEGCD_CT && uECC_SAFEGCD_VT
                            , uint8_t vt
#endif
) {
    s14_t de[3 * S14_LIMBS_MAX], fg[2 * S14_LIMBS_MAX];
    const wordcount_t len = S14_LEN_BITS((unsigned)num_words * uECC_WORD_BITS);
    const uint16_t inv = s14_setup(de, fg, input, e_init,
#if (uECC_PLATFORM == uECC_avr)
                                   e_pgm,
#endif
                                   mod, num_words, len);
#if uECC_SAFEGCD_CT && uECC_SAFEGCD_VT
#if S14_USE_WUILLE
    s14_t sign = vt ? s14_loop_vt(de, fg, inv, len)
                    : s14_loop_ct(de, fg, inv, len, safegcd_mod_bits(mod, num_words));
#else
    s14_t sign = vt ? s14_loop_vt(de, fg, inv, len)
                    : s14_loop_ct(de, fg, inv, len, (unsigned)num_words * uECC_WORD_BITS);
#endif
#elif uECC_SAFEGCD_VT
    s14_t sign = s14_loop_vt(de, fg, inv, len);
#elif S14_USE_WUILLE
    s14_t sign = s14_loop_ct(de, fg, inv, len, safegcd_mod_bits(mod, num_words));
#else
    s14_t sign = s14_loop_ct(de, fg, inv, len, (unsigned)num_words * uECC_WORD_BITS);
#endif
    s14_normalize(de, sign, de + 2 * S14_LIMBS_MAX, len);
    s14_to_vli(result, de, num_words, len);
}
#if (uECC_PLATFORM == uECC_avr)
#if uECC_SAFEGCD_CT && uECC_SAFEGCD_VT
#define vli_modInv_ct(result, input, mod, num_words) \
    s14_modinv_impl((result), (input), 0, 0, (mod), (num_words), 0)
#define vli_modInv_vt(result, input, mod, num_words) \
    s14_modinv_impl((result), (input), 0, 0, (mod), (num_words), 1)
#define vli_modInv_scaled(result, input, e_init, mod, num_words) \
    s14_modinv_impl((result), (input), (e_init), 0, (mod), (num_words), 0)
#define vli_modInv_scaled_pgm(result, input, e_init, mod, num_words) \
    s14_modinv_impl((result), (input), (e_init), 1, (mod), (num_words), 0)
#define vli_modInv_pub_scaled(result, input, e_init, mod, num_words) \
    s14_modinv_impl((result), (input), (e_init), 0, (mod), (num_words), 1)
#define vli_modInv_pub_scaled_pgm(result, input, e_init, mod, num_words) \
    s14_modinv_impl((result), (input), (e_init), 1, (mod), (num_words), 1)
#else
#define vli_modInv_scaled(result, input, e_init, mod, num_words) \
    s14_modinv_impl((result), (input), (e_init), 0, (mod), (num_words))
#define vli_modInv_scaled_pgm(result, input, e_init, mod, num_words) \
    s14_modinv_impl((result), (input), (e_init), 1, (mod), (num_words))
#define vli_modInv_pub_scaled vli_modInv_scaled
#define vli_modInv_pub_scaled_pgm vli_modInv_scaled_pgm
uECC_VLI_API void uECC_vli_modInv(uECC_word_t *result,
                                  const uECC_word_t *input,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
    if (!(mod[0] & 1)) {
        uECC_vli_clear(result, num_words);
        return;
    }
#endif
    s14_modinv_impl(result, input, 0, 0, mod, num_words);
}
#endif
#else /* uECC_PLATFORM != uECC_avr */
#if uECC_SAFEGCD_CT && uECC_SAFEGCD_VT
#define vli_modInv_ct(result, input, mod, num_words) \
    s14_modinv_impl((result), (input), 0, (mod), (num_words), 0)
#define vli_modInv_vt(result, input, mod, num_words) \
    s14_modinv_impl((result), (input), 0, (mod), (num_words), 1)
#define vli_modInv_scaled(result, input, e_init, mod, num_words) \
    s14_modinv_impl((result), (input), (e_init), (mod), (num_words), 0)
#define vli_modInv_pub_scaled(result, input, e_init, mod, num_words) \
    s14_modinv_impl((result), (input), (e_init), (mod), (num_words), 1)
#else
#define vli_modInv_scaled(result, input, e_init, mod, num_words) \
    s14_modinv_impl((result), (input), (e_init), (mod), (num_words))
#define vli_modInv_pub_scaled vli_modInv_scaled
uECC_VLI_API void uECC_vli_modInv(uECC_word_t *result,
                                  const uECC_word_t *input,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
    if (!(mod[0] & 1)) {
        uECC_vli_clear(result, num_words);
        return;
    }
#endif
    s14_modinv_impl(result, input, 0, mod, num_words);
}
#endif
#endif /* uECC_PLATFORM == uECC_avr */
#elif uECC_SAFEGCD_CT && uECC_SAFEGCD_VT
static void s14_modinv(uECC_word_t *result,
                       const uECC_word_t *input,
                       const uECC_word_t *mod,
                       wordcount_t num_words,
                       uint8_t vt) {
    /* de = { d, e, modulus } and fg = { f, g }, each S14_LIMBS_MAX limbs (the
       assembly updates rely on this layout). */
    s14_t de[3 * S14_LIMBS_MAX], fg[2 * S14_LIMBS_MAX];
    /* Enough limbs that values in (-2^(bits + 1), 2^(bits + 1)) keep the signed
       top limb within 15 bits. */
#if S14_USE_WUILLE
    const wordcount_t len = S14_LEN_BITS((unsigned)num_words * uECC_WORD_BITS);
    const uint16_t inv = s14_setup(de, fg, input, mod, num_words, len);
    s14_t sign = vt ? s14_loop_vt(de, fg, inv, len)
                    : s14_loop_ct(de, fg, inv, len, safegcd_mod_bits(mod, num_words));
#else
    const unsigned bits = (unsigned)num_words * uECC_WORD_BITS;
    const wordcount_t len = S14_LEN_BITS(bits);
    const uint16_t inv = s14_setup(de, fg, input, mod, num_words, len);
    s14_t sign = vt ? s14_loop_vt(de, fg, inv, len) : s14_loop_ct(de, fg, inv, len, bits);
#endif
    s14_normalize(de, sign, de + 2 * S14_LIMBS_MAX, len);
    s14_to_vli(result, de, num_words, len);
}
#define vli_modInv_ct(result, input, mod, num_words) s14_modinv(result, input, mod, num_words, 0)
#define vli_modInv_vt(result, input, mod, num_words) s14_modinv(result, input, mod, num_words, 1)
#else
uECC_VLI_API void uECC_vli_modInv(uECC_word_t *result,
                                  const uECC_word_t *input,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
    s14_t de[3 * S14_LIMBS_MAX], fg[2 * S14_LIMBS_MAX];
    unsigned bits;
    wordcount_t len;
    uint16_t inv;
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
    if (!(mod[0] & 1)) {
        uECC_vli_clear(result, num_words);
        return;
    }
#endif
#if S14_USE_WUILLE
    len = S14_LEN_BITS((unsigned)num_words * uECC_WORD_BITS);
    inv = s14_setup(de, fg, input, mod, num_words, len);
#if uECC_SAFEGCD_VT
    (void)bits;
    s14_t sign = s14_loop_vt(de, fg, inv, len);
#else
    bits = safegcd_mod_bits(mod, num_words);
    s14_t sign = s14_loop_ct(de, fg, inv, len, bits);
#endif
#else
    bits = (unsigned)num_words * uECC_WORD_BITS;
    len = S14_LEN_BITS(bits);
    inv = s14_setup(de, fg, input, mod, num_words, len);
#if uECC_SAFEGCD_VT
    s14_t sign = s14_loop_vt(de, fg, inv, len);
#else
    s14_t sign = s14_loop_ct(de, fg, inv, len, bits);
#endif
#endif
    s14_normalize(de, sign, de + 2 * S14_LIMBS_MAX, len);
    s14_to_vli(result, de, num_words, len);
}
#endif
#undef S14_UPDATE
#undef S14_USE_WUILLE
#undef S14_LEN_BITS

#endif /* uECC_SAFEGCD == 1 / 2 */

#if uECC_MODINV_BINARY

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

#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
    if (!(mod[0] & 1)) {
        uECC_vli_clear(result, num_words);
        return;
    }
#endif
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
#endif /* uECC_MODINV_BINARY */

#if uECC_SAFEGCD_CT && uECC_SAFEGCD_VT
/* uECC_vli_modInv(): constant-time inversion of possibly secret data. */
uECC_VLI_API void uECC_vli_modInv(uECC_word_t *result,
                                  const uECC_word_t *input,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
    if (!(mod[0] & 1)) {
        uECC_vli_clear(result, num_words);
        return;
    }
#endif
    vli_modInv_ct(result, input, mod, num_words);
}
#endif

/* vli_modInv_pub(): inversion of public data (always allowed to be variable time).
   uECC_PUB_INV_DISTINCT is 1 if it is a different algorithm than uECC_vli_modInv(). */
#define uECC_PUB_INV_DISTINCT (uECC_SAFEGCD_VT && uECC_SAFEGCD_CT)
#if !uECC_PUB_INV_DISTINCT
    #define vli_modInv_pub uECC_vli_modInv
#else
    #define vli_modInv_pub vli_modInv_vt
#endif

#if uECC_SAFEGCD_HAS_SCALED && (uECC_PLATFORM != uECC_avr)
    #define vli_modInv_scaled_pgm vli_modInv_scaled
    #define vli_modInv_pub_scaled_pgm vli_modInv_pub_scaled
#endif
