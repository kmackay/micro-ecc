/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

/* 32-bit MIPS (uECC_mips) matrix updates for the safegcd modular inversion with 30-bit limbs
   (uECC_SAFEGCD == 1; see uECC_vli_modInv in modinv.inc), for MIPS32 and microMIPS.

   Layout: de = { d[N], e[N], mod[N] } and fg = { f[N], g[N] } (signed 30-bit limbs,
   N = S30_LIMBS_MAX = 9 or 13 with 384-bit curves); t = { u, v, q, r }.

   Constant time: the loops run len - 1 times (len depends only on the curve size) and there are
   no other branches. The products are accumulated in HI:LO with MULT / MADD; the multiply unit
   of some cores finishes sooner when the rt operand fits in 16 bits, so every MULT / MADD / MUL
   is followed by at least two other instructions before the next access to the multiply unit
   (MFLO / MFHI / MTLO / MTHI or another multiplication), which hides that difference. The one
   MUL (the low word of mod_inv30 * c) has the public mod_inv30 as its rt operand. The two
   accumulators (cd and ce, or cf and cg) take turns in HI:LO. */

#ifndef _UECC_ASM_MIPS_SAFEGCD_H_
#define _UECC_ASM_MIPS_SAFEGCD_H_

#if uECC_SUPPORTS_384
    #define MIPS_S30_EM2 "44"    /* 4 * (13 - 2) */
    #define MIPS_S30_EM1 "48"    /* 4 * (13 - 1) */
    #define MIPS_S30_E0  "52"    /* 4 * 13 */
    #define MIPS_S30_M0  "104"   /* 8 * 13 */
#else
    #define MIPS_S30_EM2 "28"    /* 4 * (9 - 2) */
    #define MIPS_S30_EM1 "32"    /* 4 * (9 - 1) */
    #define MIPS_S30_E0  "36"    /* 4 * 9 */
    #define MIPS_S30_M0  "72"    /* 8 * 9 */
#endif

/* lo:hi = signed 64-bit value hi:lo >> 30 (t is a temporary). */
#define uECC_MIPS_S30_SHR30(lo, hi, t) \
    "srl " lo ", " lo ", 30 \n\t" \
    "sll " t ", " hi ", 2 \n\t" \
    "or " lo ", " lo ", " t " \n\t" \
    "sra " hi ", " hi ", 30 \n\t"

/* (d, e) = t * (d, e) / 2^30 mod modulus (see s30_update_de in uECC.c). */
__attribute__((noinline))
static void s30_update_de_asm(int32_t *de, const int32_t *t, uint32_t mod_inv30, uint32_t len) {
    uint32_t p, u, v, q, r, md, me, msk, cdl, cdh, cel, ceh, di, ei, mi, x;
    uint32_t end = len;                           /* becomes &d[len] */
    uintptr_t y = (uintptr_t)t;                   /* t, then a temporary */
    __asm__ volatile (
        ".set push \n\t"
        ".set noreorder \n\t"
        "lw %[u], 0(%[y]) \n\t"
        "lw %[v], 4(%[y]) \n\t"
        "lw %[q], 8(%[y]) \n\t"
        "lw %[r], 12(%[y]) \n\t"
        "li %[msk], 0x3FFFFFFF \n\t"
        "sll %[end], %[end], 2 \n\t"
        "addu %[end], %[end], %[de] \n\t"         /* end = &d[len] */
        /* md = (u & sd) + (v & se), me = (q & sd) + (r & se) (sd, se: signs of d, e). */
        "lw %[x], -4(%[end]) \n\t"                /* d[len - 1] */
        "lw %[y], " MIPS_S30_EM1 "(%[end]) \n\t"                /* e[len - 1] */
        "sra %[x], %[x], 31 \n\t"
        "sra %[y], %[y], 31 \n\t"
        "and %[md], %[u], %[x] \n\t"
        "and %[me], %[q], %[x] \n\t"
        "and %[x], %[v], %[y] \n\t"
        "and %[y], %[r], %[y] \n\t"
        "addu %[md], %[md], %[x] \n\t"
        "addu %[me], %[me], %[y] \n\t"
        /* Limb 0: cd = u * d0 + v * e0, ce = q * d0 + r * e0. */
        "lw %[di], 0(%[de]) \n\t"
        "lw %[ei], " MIPS_S30_E0 "(%[de]) \n\t"
        "lw %[mi], " MIPS_S30_M0 "(%[de]) \n\t"
        "mult %[u], %[di] \n\t"
        "nop \n\t"
        "nop \n\t"
        "madd %[v], %[ei] \n\t"
        "nop \n\t"
        "nop \n\t"
        "mflo %[cdl] \n\t"
        "mfhi %[cdh] \n\t"
        "mult %[q], %[di] \n\t"
        "nop \n\t"
        "nop \n\t"
        "madd %[r], %[ei] \n\t"
        "nop \n\t"
        "nop \n\t"
        "mflo %[cel] \n\t"
        "mfhi %[ceh] \n\t"
        /* md -= (inv * cd + md) & M30; me -= (inv * ce + me) & M30 (rt = inv, public). */
        "mul %[x], %[cdl], %[inv] \n\t"
        "nop \n\t"
        "nop \n\t"
        "mul %[y], %[cel], %[inv] \n\t"
        "addu %[x], %[x], %[md] \n\t"
        "and %[x], %[x], %[msk] \n\t"
        "subu %[md], %[md], %[x] \n\t"
        "addu %[y], %[y], %[me] \n\t"
        "and %[y], %[y], %[msk] \n\t"
        "subu %[me], %[me], %[y] \n\t"
        /* cd += md * mod0, ce += me * mod0 (rt = mod0, public); the low 30 bits are zero. */
        "mtlo %[cdl] \n\t"
        "mthi %[cdh] \n\t"
        "madd %[md], %[mi] \n\t"
        "addiu %[p], %[de], 4 \n\t"               /* p = &d[1] */
        "nop \n\t"
        "mflo %[cdl] \n\t"
        "mfhi %[cdh] \n\t"
        "mtlo %[cel] \n\t"
        "mthi %[ceh] \n\t"
        "madd %[me], %[mi] \n\t"
        uECC_MIPS_S30_SHR30("%[cdl]", "%[cdh]", "%[x]")
        "mflo %[cel] \n\t"
        "mfhi %[ceh] \n\t"
        uECC_MIPS_S30_SHR30("%[cel]", "%[ceh]", "%[x]")
        /* Limbs 1..len-1: accumulate, store the low 30 bits one limb down, shift. */
        "1: \n\t"
        "lw %[di], 0(%[p]) \n\t"
        "mtlo %[cdl] \n\t"
        "mthi %[cdh] \n\t"
        "madd %[u], %[di] \n\t"
        "lw %[ei], " MIPS_S30_E0 "(%[p]) \n\t"
        "lw %[mi], " MIPS_S30_M0 "(%[p]) \n\t"
        "madd %[v], %[ei] \n\t"
        "addiu %[p], %[p], 4 \n\t"
        "nop \n\t"
        "madd %[md], %[mi] \n\t"
        "nop \n\t"
        "nop \n\t"
        "mflo %[cdl] \n\t"
        "mfhi %[cdh] \n\t"
        "mtlo %[cel] \n\t"
        "mthi %[ceh] \n\t"
        "madd %[q], %[di] \n\t"
        "and %[x], %[cdl], %[msk] \n\t"
        "sw %[x], -8(%[p]) \n\t"                  /* d[i - 1] */
        "madd %[r], %[ei] \n\t"
        "srl %[cdl], %[cdl], 30 \n\t"
        "sll %[x], %[cdh], 2 \n\t"
        "madd %[me], %[mi] \n\t"
        "or %[cdl], %[cdl], %[x] \n\t"
        "sra %[cdh], %[cdh], 30 \n\t"
        "mflo %[cel] \n\t"
        "mfhi %[ceh] \n\t"
        "and %[x], %[cel], %[msk] \n\t"
        "sw %[x], " MIPS_S30_EM2 "(%[p]) \n\t"                  /* e[i - 1] */
        "srl %[cel], %[cel], 30 \n\t"
        "sll %[x], %[ceh], 2 \n\t"
        "or %[cel], %[cel], %[x] \n\t"
        "bne %[p], %[end], 1b \n\t"
        "sra %[ceh], %[ceh], 30 \n\t"
        /* Top limbs get the remaining signed carries. */
        "sw %[cdl], -4(%[p]) \n\t"                /* d[len - 1] */
        "sw %[cel], " MIPS_S30_EM1 "(%[p]) \n\t"                /* e[len - 1] */
        ".set pop \n\t"
        : [p] "=&r" (p), [end] "+&r" (end), [u] "=&r" (u), [v] "=&r" (v), [q] "=&r" (q),
          [r] "=&r" (r), [md] "=&r" (md), [me] "=&r" (me), [msk] "=&r" (msk), [cdl] "=&r" (cdl),
          [cdh] "=&r" (cdh), [cel] "=&r" (cel), [ceh] "=&r" (ceh), [di] "=&r" (di),
          [ei] "=&r" (ei), [mi] "=&r" (mi), [x] "=&r" (x), [y] "+&r" (y)
        : [de] "r" (de), [inv] "r" (mod_inv30)
        : "hi", "lo", "memory"
    );
}

/* (f, g) = t * (f, g) / 2^30, exact (see s30_update_fg in uECC.c). */
__attribute__((noinline))
static void s30_update_fg_asm(int32_t *fg, const int32_t *t, uint32_t len) {
    uint32_t p, u, v, q, r, msk, cfl, cfh, cgl, cgh, fi, gi, x;
    uint32_t end = len;                           /* becomes &f[len] */
    __asm__ volatile (
        ".set push \n\t"
        ".set noreorder \n\t"
        "lw %[u], 0(%[t]) \n\t"
        "lw %[v], 4(%[t]) \n\t"
        "lw %[q], 8(%[t]) \n\t"
        "lw %[r], 12(%[t]) \n\t"
        "li %[msk], 0x3FFFFFFF \n\t"
        "sll %[end], %[end], 2 \n\t"
        "addu %[end], %[end], %[fg] \n\t"         /* end = &f[len] */
        /* Limb 0: cf = u * f0 + v * g0, cg = q * f0 + r * g0 (low 30 bits are zero). */
        "lw %[fi], 0(%[fg]) \n\t"
        "lw %[gi], " MIPS_S30_E0 "(%[fg]) \n\t"
        "mult %[u], %[fi] \n\t"
        "addiu %[p], %[fg], 4 \n\t"               /* p = &f[1] */
        "nop \n\t"
        "madd %[v], %[gi] \n\t"
        "nop \n\t"
        "nop \n\t"
        "mflo %[cfl] \n\t"
        "mfhi %[cfh] \n\t"
        "mult %[q], %[fi] \n\t"
        uECC_MIPS_S30_SHR30("%[cfl]", "%[cfh]", "%[x]")
        "madd %[r], %[gi] \n\t"
        "nop \n\t"
        "nop \n\t"
        "mflo %[cgl] \n\t"
        "mfhi %[cgh] \n\t"
        uECC_MIPS_S30_SHR30("%[cgl]", "%[cgh]", "%[x]")
        /* Limbs 1..len-1. */
        "1: \n\t"
        "lw %[fi], 0(%[p]) \n\t"
        "mtlo %[cfl] \n\t"
        "mthi %[cfh] \n\t"
        "madd %[u], %[fi] \n\t"
        "lw %[gi], " MIPS_S30_E0 "(%[p]) \n\t"
        "addiu %[p], %[p], 4 \n\t"
        "madd %[v], %[gi] \n\t"
        "nop \n\t"
        "nop \n\t"
        "mflo %[cfl] \n\t"
        "mfhi %[cfh] \n\t"
        "mtlo %[cgl] \n\t"
        "mthi %[cgh] \n\t"
        "madd %[q], %[fi] \n\t"
        "and %[x], %[cfl], %[msk] \n\t"
        "sw %[x], -8(%[p]) \n\t"                  /* f[i - 1] */
        "madd %[r], %[gi] \n\t"
        "srl %[cfl], %[cfl], 30 \n\t"
        "sll %[x], %[cfh], 2 \n\t"
        "or %[cfl], %[cfl], %[x] \n\t"
        "sra %[cfh], %[cfh], 30 \n\t"
        "mflo %[cgl] \n\t"
        "mfhi %[cgh] \n\t"
        "and %[x], %[cgl], %[msk] \n\t"
        "sw %[x], " MIPS_S30_EM2 "(%[p]) \n\t"                  /* g[i - 1] */
        "srl %[cgl], %[cgl], 30 \n\t"
        "sll %[x], %[cgh], 2 \n\t"
        "or %[cgl], %[cgl], %[x] \n\t"
        "bne %[p], %[end], 1b \n\t"
        "sra %[cgh], %[cgh], 30 \n\t"
        "sw %[cfl], -4(%[p]) \n\t"                /* f[len - 1] */
        "sw %[cgl], " MIPS_S30_EM1 "(%[p]) \n\t"                /* g[len - 1] */
        ".set pop \n\t"
        : [p] "=&r" (p), [end] "+&r" (end), [u] "=&r" (u), [v] "=&r" (v), [q] "=&r" (q),
          [r] "=&r" (r), [msk] "=&r" (msk), [cfl] "=&r" (cfl), [cfh] "=&r" (cfh),
          [cgl] "=&r" (cgl), [cgh] "=&r" (cgh), [fi] "=&r" (fi), [gi] "=&r" (gi), [x] "=&r" (x)
        : [fg] "r" (fg), [t] "r" (t)
        : "hi", "lo", "memory"
    );
}

#undef uECC_MIPS_S30_SHR30
#undef MIPS_S30_EM2
#undef MIPS_S30_EM1
#undef MIPS_S30_E0
#undef MIPS_S30_M0

#define asm_s30_update 1

#endif /* _UECC_ASM_MIPS_SAFEGCD_H_ */
