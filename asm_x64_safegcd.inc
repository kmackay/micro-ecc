/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

/* 62-bit signed-limb SafeGCD modular inversion for x86-64 (uECC_WORD_SIZE == 8).
   Implements Bernstein-Yang divsteps in 62-bit limbs (5 limbs / 10 batches for <=256 bits,
   7 limbs / 15 batches for <=384 bits), replacing the 30-bit s30 implementation on x86-64
   for ~2-3x faster constant-time and variable-time modular inversion.
   Included from modinv.inc when uECC_SAFEGCD == 1 and uECC_X64_SAFEGCD62 != 0. */

#ifndef _UECC_ASM_X64_SAFEGCD_H_
#define _UECC_ASM_X64_SAFEGCD_H_

__extension__ typedef __int128 s62_int128_t;

#if uECC_SUPPORTS_384
    #define S62_LIMBS_MAX 7                     /* 7 * 62 = 434 >= 384 + 2 bits */
#else
    #define S62_LIMBS_MAX 5                     /* 5 * 62 = 310 >= 256 + 2 bits */
#endif
#define S62_MASK ((uint64_t)0x3FFFFFFFFFFFFFFFull)

/* Transition matrix [u v; q r] for a batch of 62 divsteps (scaled by 2^62). */
typedef struct {
    int64_t u, v, q, r;
} s62_trans;

/* Number of 62-bit limbs for num_words 64-bit words + 2 bits sign/range headroom.
   Clamped to >= 2 so m[1] read in s62_setup is always valid even for num_words == 1. */
#define S62_LEN_RAW(num_words) ((wordcount_t)(((num_words) * 64 + 2 + 61) / 62))
#define S62_LEN(num_words) ((wordcount_t)((S62_LEN_RAW(num_words) < 2) ? 2 : S62_LEN_RAW(num_words)))

/* Exact batch count of 62 half-delta divsteps guaranteeing g == 0 for <= 64*num_words bits:
   ceil(floor((45907 * B + 26313) / 19929) / 62).
   num_words=1 -> 3, 2 -> 5, 3 -> 8, 4 -> 10 (620 >= 590), 5 -> 12 (744 >= 738), 6 -> 15 (930 >= 885). */
#if uECC_SAFEGCD_CT
static wordcount_t s62_batches_for(wordcount_t num_words) {
    if (num_words == 4) {
        return 10;
    }
#if uECC_SUPPORTS_384
    if (num_words == 6) {
        return 15;
    }
#endif
    if (num_words == 3) {
        return 8;
    }
    {
        uint32_t bits = (uint32_t)num_words * 64u;
        uint32_t steps = (45907u * bits + 26313u) / 19929u;
        return (wordcount_t)((steps + 61u) / 62u);
    }
}
#endif /* uECC_SAFEGCD_CT */

/* Convert num_words 64-bit words to len unsigned 62-bit limbs in r. */
static void vli_to_s62(int64_t *r,
                       const uECC_word_t *a,
                       wordcount_t num_words,
                       wordcount_t len) {
    if (num_words == 4 && len == 5) {
        uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
        r[0] = (int64_t)(a0 & S62_MASK);
        r[1] = (int64_t)(((a0 >> 62) | (a1 << 2)) & S62_MASK);
        r[2] = (int64_t)(((a1 >> 60) | (a2 << 4)) & S62_MASK);
        r[3] = (int64_t)(((a2 >> 58) | (a3 << 6)) & S62_MASK);
        r[4] = (int64_t)(a3 >> 56);
        return;
    }
#if uECC_SUPPORTS_384
    if (num_words == 6 && len == 7) {
        uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], a4 = a[4], a5 = a[5];
        r[0] = (int64_t)(a0 & S62_MASK);
        r[1] = (int64_t)(((a0 >> 62) | (a1 << 2)) & S62_MASK);
        r[2] = (int64_t)(((a1 >> 60) | (a2 << 4)) & S62_MASK);
        r[3] = (int64_t)(((a2 >> 58) | (a3 << 6)) & S62_MASK);
        r[4] = (int64_t)(((a3 >> 56) | (a4 << 8)) & S62_MASK);
        r[5] = (int64_t)(((a4 >> 54) | (a5 << 10)) & S62_MASK);
        r[6] = (int64_t)(a5 >> 52);
        return;
    }
#endif
    {
        uECC_dword_t acc = 0;
        unsigned nbits = 0;
        wordcount_t wi = 0, i;
        for (i = 0; i < len; ++i) {
            if (nbits < 62u && wi < num_words) {
                acc |= (uECC_dword_t)a[wi++] << nbits;
                nbits += 64u;
            }
            r[i] = (int64_t)((uint64_t)acc & S62_MASK);
            acc >>= 62;
            nbits = (nbits > 62u) ? (nbits - 62u) : 0u;
        }
    }
}

/* Convert normalized 62-bit limbs (all in [0, 2^62)) back to num_words 64-bit words. */
static void s62_to_vli(uECC_word_t *result,
                       const int64_t *r,
                       wordcount_t num_words,
                       wordcount_t len) {
    if (num_words == 4 && len == 5) {
        uint64_t r0 = (uint64_t)r[0], r1 = (uint64_t)r[1], r2 = (uint64_t)r[2];
        uint64_t r3 = (uint64_t)r[3], r4 = (uint64_t)r[4];
        result[0] = r0 | (r1 << 62);
        result[1] = (r1 >> 2) | (r2 << 60);
        result[2] = (r2 >> 4) | (r3 << 58);
        result[3] = (r3 >> 6) | (r4 << 56);
        return;
    }
#if uECC_SUPPORTS_384
    if (num_words == 6 && len == 7) {
        uint64_t r0 = (uint64_t)r[0], r1 = (uint64_t)r[1], r2 = (uint64_t)r[2];
        uint64_t r3 = (uint64_t)r[3], r4 = (uint64_t)r[4], r5 = (uint64_t)r[5];
        uint64_t r6 = (uint64_t)r[6];
        result[0] = r0 | (r1 << 62);
        result[1] = (r1 >> 2) | (r2 << 60);
        result[2] = (r2 >> 4) | (r3 << 58);
        result[3] = (r3 >> 6) | (r4 << 56);
        result[4] = (r4 >> 8) | (r5 << 54);
        result[5] = (r5 >> 10) | (r6 << 52);
        return;
    }
#endif
    {
        uECC_dword_t acc = 0;
        unsigned nbits = 0;
        wordcount_t li = 0, wi;
        for (wi = 0; wi < num_words; ++wi) {
            while (nbits < 64u && li < len) {
                acc |= (uECC_dword_t)(uint64_t)r[li++] << nbits;
                nbits += 62u;
            }
            result[wi] = (uint64_t)acc;
            acc >>= 64;
            nbits = (nbits > 64u) ? (nbits - 64u) : 0u;
        }
    }
}

#if uECC_SAFEGCD_CT
/* Constant-time 62 half-delta divsteps on the low 62 bits of f (odd) and g.
   Uses 12 GPRs with branchless cmovnzq; since f is always odd, (g & 1) is invariant
   under swapping (f, g) -> (g, -f) when g is odd. */
static int64_t s62_divsteps(int64_t zeta, uint64_t f, uint64_t g, s62_trans *t) {
    uint64_t u = 1u, v = 0u, q = 0u, r = 1u;
    uint64_t cnt = 62u;
    uint64_t t0, nf, nu, nv;
    __asm__ volatile (
        "1:\n\t"
        "movq    %[zeta], %[t0]\n\t"
        "sarq    $63, %[t0]\n\t"
        "andq    %[g], %[t0]\n\t"
        "movq    %[f], %[nf]\n\t"
        "negq    %[nf]\n\t"
        "movq    %[u], %[nu]\n\t"
        "negq    %[nu]\n\t"
        "movq    %[v], %[nv]\n\t"
        "negq    %[nv]\n\t"
        "testq   $1, %[t0]\n\t"
        "cmovnzq %[g], %[f]\n\t"
        "cmovnzq %[nf], %[g]\n\t"
        "cmovnzq %[q], %[u]\n\t"
        "cmovnzq %[nu], %[q]\n\t"
        "cmovnzq %[r], %[v]\n\t"
        "cmovnzq %[nv], %[r]\n\t"
        "movq    %[zeta], %[nf]\n\t"
        "notq    %[nf]\n\t"
        "cmovnzq %[nf], %[zeta]\n\t"
        "leaq    (%[g], %[f]), %[nf]\n\t"
        "leaq    (%[q], %[u]), %[nu]\n\t"
        "leaq    (%[r], %[v]), %[nv]\n\t"
        "testq   $1, %[g]\n\t"
        "cmovnzq %[nf], %[g]\n\t"
        "cmovnzq %[nu], %[q]\n\t"
        "cmovnzq %[nv], %[r]\n\t"
        "decq    %[zeta]\n\t"
        "shrq    $1, %[g]\n\t"
        "addq    %[u], %[u]\n\t"
        "addq    %[v], %[v]\n\t"
        "decl    %k[cnt]\n\t"
        "jnz     1b\n\t"
        : [zeta] "+&r"(zeta), [f] "+&r"(f), [g] "+&r"(g),
          [u] "+&r"(u), [v] "+&r"(v), [q] "+&r"(q), [r] "+&r"(r),
          [cnt] "+&r"(cnt),
          [t0] "=&r"(t0), [nf] "=&r"(nf), [nu] "=&r"(nu), [nv] "=&r"(nv)
        :
        : "cc"
    );
    t->u = (int64_t)u;
    t->v = (int64_t)v;
    t->q = (int64_t)q;
    t->r = (int64_t)r;
    return zeta;
}
#endif /* uECC_SAFEGCD_CT */

#if uECC_SAFEGCD_VT
/* Variable-time 62 divsteps (libsecp256k1 modinv64_divsteps_62_var):
   skips runs of zero bits of g via bsfq/tzcntq and cancels up to 6 low bits per step. */
static int64_t s62_divsteps_var(int64_t eta, uint64_t f, uint64_t g, s62_trans *t) {
    uint64_t u = 1u, v = 0u, q = 0u, r = 1u;
    int i = 62;
    for (;;) {
        int zeros = __builtin_ctzll(g | ((~(uint64_t)0) << i));
        uint64_t m, w, x;
        int limit;
        g >>= zeros;
        u <<= zeros;
        v <<= zeros;
        eta -= zeros;
        i -= zeros;
        if (i == 0) {
            break;
        }
        if (eta < 0) {
            eta = -eta;
            x = f; f = g; g = (uint64_t)0 - x;
            x = u; u = q; q = (uint64_t)0 - x;
            x = v; v = r; r = (uint64_t)0 - x;
        }
        limit = ((int)eta + 1) > i ? i : ((int)eta + 1);
        m = ((~(uint64_t)0) >> (64 - limit)) & 63u;
        w = (f * g * (f * f - 2u)) & m;
        g += f * w;
        q += u * w;
        r += v * w;
    }
    t->u = (int64_t)u;
    t->v = (int64_t)v;
    t->q = (int64_t)q;
    t->r = (int64_t)r;
    return eta;
}
#endif /* uECC_SAFEGCD_VT */

/* (d, e) = t * (d, e) / 2^62 mod modulus, keeping d and e in (-2 * modulus, modulus). */
static void s62_update_de(int64_t *d,
                          int64_t *e,
                          const s62_trans *t,
                          const int64_t *mod,
                          uint64_t mod_inv62,
                          wordcount_t len) {
    const int64_t u = t->u, v = t->v, q = t->q, r = t->r;
    int64_t sd = (int64_t)((uint64_t)0 - ((uint64_t)d[len - 1] >> 63));
    int64_t se = (int64_t)((uint64_t)0 - ((uint64_t)e[len - 1] >> 63));
    int64_t md, me;
    s62_int128_t cd, ce;

    uECC_BARRIER_R(sd);
    uECC_BARRIER_R(se);
    md = (u & sd) + (v & se);
    me = (q & sd) + (r & se);

    {
        int64_t d0 = d[0], e0 = e[0];
        cd = (s62_int128_t)u * d0 + (s62_int128_t)v * e0;
        ce = (s62_int128_t)q * d0 + (s62_int128_t)r * e0;
    }
    md -= (int64_t)((mod_inv62 * (uint64_t)cd + (uint64_t)md) & S62_MASK);
    me -= (int64_t)((mod_inv62 * (uint64_t)ce + (uint64_t)me) & S62_MASK);
    cd += (s62_int128_t)mod[0] * md;
    ce += (s62_int128_t)mod[0] * me;
    cd >>= 62;
    ce >>= 62;

    if (len == 5) {
#define S62_DE_STEP(K) do { \
            int64_t dk = d[(K)], ek = e[(K)], mk = mod[(K)]; \
            cd += (s62_int128_t)u * dk + (s62_int128_t)v * ek + (s62_int128_t)mk * md; \
            ce += (s62_int128_t)q * dk + (s62_int128_t)r * ek + (s62_int128_t)mk * me; \
            d[(K) - 1] = (int64_t)((uint64_t)cd & S62_MASK); \
            e[(K) - 1] = (int64_t)((uint64_t)ce & S62_MASK); \
            cd >>= 62; \
            ce >>= 62; \
        } while (0)
        S62_DE_STEP(1);
        S62_DE_STEP(2);
        S62_DE_STEP(3);
        S62_DE_STEP(4);
#undef S62_DE_STEP
        d[4] = (int64_t)cd;
        e[4] = (int64_t)ce;
        return;
    }
    {
        wordcount_t i;
        for (i = 1; i < len; ++i) {
            int64_t di = d[i], ei = e[i], mi = mod[i];
            cd += (s62_int128_t)u * di + (s62_int128_t)v * ei + (s62_int128_t)mi * md;
            ce += (s62_int128_t)q * di + (s62_int128_t)r * ei + (s62_int128_t)mi * me;
            d[i - 1] = (int64_t)((uint64_t)cd & S62_MASK);
            e[i - 1] = (int64_t)((uint64_t)ce & S62_MASK);
            cd >>= 62;
            ce >>= 62;
        }
        d[len - 1] = (int64_t)cd;
        e[len - 1] = (int64_t)ce;
    }
}

/* (f, g) = t * (f, g) / 2^62 (exact). */
static void s62_update_fg(int64_t *f, int64_t *g, const s62_trans *t, wordcount_t len) {
    const int64_t u = t->u, v = t->v, q = t->q, r = t->r;
    s62_int128_t cf, cg;
    {
        int64_t f0 = f[0], g0 = g[0];
        cf = (s62_int128_t)u * f0 + (s62_int128_t)v * g0;
        cg = (s62_int128_t)q * f0 + (s62_int128_t)r * g0;
    }
    cf >>= 62;
    cg >>= 62;

    if (len == 5) {
#define S62_FG_STEP(K) do { \
            int64_t fk = f[(K)], gk = g[(K)]; \
            cf += (s62_int128_t)u * fk + (s62_int128_t)v * gk; \
            cg += (s62_int128_t)q * fk + (s62_int128_t)r * gk; \
            f[(K) - 1] = (int64_t)((uint64_t)cf & S62_MASK); \
            g[(K) - 1] = (int64_t)((uint64_t)cg & S62_MASK); \
            cf >>= 62; \
            cg >>= 62; \
        } while (0)
        S62_FG_STEP(1);
        S62_FG_STEP(2);
        S62_FG_STEP(3);
        S62_FG_STEP(4);
#undef S62_FG_STEP
        f[4] = (int64_t)cf;
        g[4] = (int64_t)cg;
        return;
    }
    {
        wordcount_t i;
        for (i = 1; i < len; ++i) {
            int64_t fi = f[i], gi = g[i];
            cf += (s62_int128_t)u * fi + (s62_int128_t)v * gi;
            cg += (s62_int128_t)q * fi + (s62_int128_t)r * gi;
            f[i - 1] = (int64_t)((uint64_t)cf & S62_MASK);
            g[i - 1] = (int64_t)((uint64_t)cg & S62_MASK);
            cf >>= 62;
            cg >>= 62;
        }
        f[len - 1] = (int64_t)cf;
        g[len - 1] = (int64_t)cg;
    }
}

/* Brings r from (-2 * modulus, modulus) to [0, modulus), negating first if sign < 0. */
static void s62_normalize(int64_t *r, int64_t sign, const int64_t *mod, wordcount_t len) {
    int64_t cond;
    wordcount_t i;
    int pass;
    cond = (int64_t)((uint64_t)0 - ((uint64_t)r[len - 1] >> 63));
    uECC_BARRIER_G(cond);
    for (i = 0; i < len; ++i) {
        r[i] += mod[i] & cond;
    }
    cond = (int64_t)((uint64_t)0 - ((uint64_t)sign >> 63));
    uECC_BARRIER_G(cond);
    for (i = 0; i < len; ++i) {
        r[i] = (int64_t)(((uint64_t)r[i] ^ (uint64_t)cond) - (uint64_t)cond);
    }
    for (pass = 0; pass < 2; ++pass) {
        for (i = 0; i < len - 1; ++i) {
            r[i + 1] += r[i] >> 62;
            r[i] = (int64_t)((uint64_t)r[i] & S62_MASK);
        }
        if (pass == 0) {
            cond = (int64_t)((uint64_t)0 - ((uint64_t)r[len - 1] >> 63));
            uECC_BARRIER_G(cond);
            for (i = 0; i < len; ++i) {
                r[i] += mod[i] & cond;
            }
        }
    }
}

/* Converts mod and input to 62-bit limbs and returns 1 / mod (mod 2^64). */
static uint64_t s62_setup(int64_t *de,
                          int64_t *fg,
                          const uECC_word_t *input,
                          const uECC_word_t *mod,
                          wordcount_t num_words,
                          wordcount_t len) {
    int64_t *d = de, *e = de + S62_LIMBS_MAX, *m = de + 2 * S62_LIMBS_MAX;
    int64_t *f = fg, *g = fg + S62_LIMBS_MAX;
    uint64_t m0 = mod[0];
    uint64_t inv = m0;
    wordcount_t i;

    vli_to_s62(m, mod, num_words, len);
    /* Newton iteration for 1 / mod (mod 2^64): 5 steps from 3-bit initial accuracy. */
    inv *= 2u - m0 * inv;
    inv *= 2u - m0 * inv;
    inv *= 2u - m0 * inv;
    inv *= 2u - m0 * inv;
    inv *= 2u - m0 * inv;
    for (i = 0; i < len; ++i) {
        d[i] = 0;
        e[i] = 0;
        f[i] = m[i];
    }
    e[0] = 1;
    vli_to_s62(g, input, num_words, len);
    return inv;
}

#if uECC_SAFEGCD_CT
static int64_t s62_loop_ct(int64_t *de,
                           int64_t *fg,
                           uint64_t inv,
                           wordcount_t num_words,
                           wordcount_t len) {
    int64_t *d = de, *e = de + S62_LIMBS_MAX, *m = de + 2 * S62_LIMBS_MAX;
    int64_t *f = fg, *g = fg + S62_LIMBS_MAX;
    s62_trans t;
    int64_t zeta = -1;
    const wordcount_t batches = s62_batches_for(num_words);
    wordcount_t i;
    for (i = 0; i < batches; ++i) {
        zeta = s62_divsteps(zeta, (uint64_t)f[0], (uint64_t)g[0], &t);
        s62_update_de(d, e, &t, m, inv, len);
        s62_update_fg(f, g, &t, len);
    }
    return f[len - 1];
}
#endif /* uECC_SAFEGCD_CT */

#if uECC_SAFEGCD_VT
static int64_t s62_loop_vt(int64_t *de, int64_t *fg, uint64_t inv, wordcount_t len) {
    int64_t *d = de, *e = de + S62_LIMBS_MAX, *m = de + 2 * S62_LIMBS_MAX;
    int64_t *f = fg, *g = fg + S62_LIMBS_MAX;
    s62_trans t;
    int64_t eta = -1;
    wordcount_t len_fg = len;
    for (;;) {
        int64_t fn, gn, c;
        wordcount_t i;
        eta = s62_divsteps_var(eta, (uint64_t)f[0], (uint64_t)g[0], &t);
        s62_update_de(d, e, &t, m, inv, len);
        s62_update_fg(f, g, &t, len_fg);
        if (g[0] == 0) {
            c = 0;
            for (i = 1; i < len_fg; ++i) {
                c |= g[i];
            }
            if (c == 0) {
                break;
            }
        }
        fn = f[len_fg - 1];
        gn = g[len_fg - 1];
        if (len_fg > 2 && ((fn ^ (fn >> 63)) | (gn ^ (gn >> 63))) == 0) {
            f[len_fg - 2] |= (int64_t)((uint64_t)fn << 62);
            g[len_fg - 2] |= (int64_t)((uint64_t)gn << 62);
            --len_fg;
        }
    }
    return f[len_fg - 1];
}
#endif /* uECC_SAFEGCD_VT */

#if uECC_SAFEGCD_CT && uECC_SAFEGCD_VT
static void s62_modinv(uECC_word_t *result,
                       const uECC_word_t *input,
                       const uECC_word_t *mod,
                       wordcount_t num_words,
                       uint8_t vt) {
    int64_t de[3 * S62_LIMBS_MAX], fg[2 * S62_LIMBS_MAX];
    const wordcount_t len = S62_LEN(num_words);
    const uint64_t inv = s62_setup(de, fg, input, mod, num_words, len);
    int64_t sign = vt ? s62_loop_vt(de, fg, inv, len)
                      : s62_loop_ct(de, fg, inv, num_words, len);
    s62_normalize(de, sign, de + 2 * S62_LIMBS_MAX, len);
    s62_to_vli(result, de, num_words, len);
    if (!vt) {
        X64_WIPE(de);
        X64_WIPE(fg);
    }
}
#define vli_modInv_ct(result, input, mod, num_words) s62_modinv(result, input, mod, num_words, 0)
#define vli_modInv_vt(result, input, mod, num_words) s62_modinv(result, input, mod, num_words, 1)
#else
uECC_VLI_API void uECC_vli_modInv(uECC_word_t *result,
                                  const uECC_word_t *input,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
    int64_t de[3 * S62_LIMBS_MAX], fg[2 * S62_LIMBS_MAX];
    wordcount_t len;
    uint64_t inv;
    int64_t sign;
#if uECC_ENABLE_VLI_API
    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {
        return;
    }
    if (!(mod[0] & 1)) {
        uECC_vli_clear(result, num_words);
        return;
    }
#endif
    len = S62_LEN(num_words);
    inv = s62_setup(de, fg, input, mod, num_words, len);
#if uECC_SAFEGCD_VT
    sign = s62_loop_vt(de, fg, inv, len);
#else
    sign = s62_loop_ct(de, fg, inv, num_words, len);
#endif
    s62_normalize(de, sign, de + 2 * S62_LIMBS_MAX, len);
    s62_to_vli(result, de, num_words, len);
#if !uECC_SAFEGCD_VT
    X64_WIPE(de);
    X64_WIPE(fg);
#endif
}
#endif

#endif /* _UECC_ASM_X64_SAFEGCD_H_ */
