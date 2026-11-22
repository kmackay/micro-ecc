#!/usr/bin/env python3
"""Generates asm_arm_thumb1_square.inc: Thumb-1 (Cortex-M0/M0+/M23) Level 4
unrolled Karatsuba E/O squaring for 5..8 words.

Each 32-bit word is split into 16-bit halves: A = A_E + (A_O << 16).
Then A^2 = (A_E^2 + 2^32 * A_O^2) + ((A_E * A_O) << 17).
Shared leaf subroutines:
  - uECC_vli_sqr3_thumb1: 3-word -> 6-word E/O square (21 muls, 44 B stack)
  - uECC_vli_sqr4_thumb1: 4-word -> 8-word E/O square (36 muls, 60 B stack)
Each half-square (A_E^2 and A_O^2) computes all off-diagonal products in
registers, doubles them in a single adds/adcs chain, and folds the diagonal
squares in one pass (23/38 insns for A_E^2 on 3/4 words).
Sizes 5..8 use one level of subtractive Karatsuba:
  A = A_L + 2^(32*m) * A_H,  A^2 = L + H * 2^(64*m) + (L + H - M) * 2^(32*m)
  where M = |A_L - A_H|^2 >= 0 is always subtracted (no sign tracking needed).
"""
import os


def emit_half_square_3(add_existing):
    """3-limb 16-bit half-square: inputs r1=a0, r2=a1, r3=a2.
    Phase 1 (add_existing=False): writes E[0..4] to sp[0..16].
    Phase 2 (add_existing=True):  adds A_O^2 into E[1..5] at sp[4..20].
    Clobbers r0-r7.
    """
    lines = []
    def ins(s):
        lines.append(s)

    ins("movs  r5, r1")
    ins("muls  r5, r1, r5")           # S0 = a0^2
    if not add_existing:
        ins("str   r5, [sp, #0]")
    else:
        ins("ldr   r0, [sp, #4]")
        ins("adds  r5, r5, r0")
        ins("str   r5, [sp, #4]")
        ins("movs  r0, #0")
        ins("adcs  r0, r0, r0")
        ins("str   r0, [sp, #20]")    # save carry c0 into unused E[5] slot
    ins("movs  r5, r1")
    ins("muls  r5, r2, r5")           # U1 = a0*a1
    ins("muls  r1, r3, r1")           # U2 = a0*a2
    ins("movs  r6, r2")
    ins("muls  r6, r3, r6")           # U3 = a1*a2
    ins("muls  r2, r2, r2")           # a1^2
    ins("muls  r3, r3, r3")           # a2^2
    ins("movs  r7, #0")
    # Double U1..U3 and fold top carry into a2^2 (never overflows)
    ins("adds  r5, r5, r5")
    ins("adcs  r1, r1, r1")
    ins("adcs  r6, r6, r6")
    ins("adcs  r3, r3, r7")
    # Add diagonal a1^2 into S2 and propagate through S3, S4
    ins("adds  r1, r1, r2")
    ins("adcs  r6, r6, r7")
    ins("adcs  r3, r3, r7")
    if not add_existing:
        ins("str   r5, [sp, #4]")
        ins("str   r1, [sp, #8]")
        ins("str   r6, [sp, #12]")
        ins("str   r3, [sp, #16]")
    else:
        ins("ldr   r2, [sp, #20]")
        ins("lsrs  r2, r2, #1")       # C = c0
        ins("ldr   r2, [sp, #8]")
        ins("adcs  r5, r5, r2")
        ins("str   r5, [sp, #8]")
        ins("ldr   r2, [sp, #12]")
        ins("adcs  r1, r1, r2")
        ins("str   r1, [sp, #12]")
        ins("ldr   r2, [sp, #16]")
        ins("adcs  r6, r6, r2")
        ins("str   r6, [sp, #16]")
        ins("adcs  r3, r3, r7")
        ins("str   r3, [sp, #20]")
    return lines


def emit_half_square_4(add_existing):
    """4-limb 16-bit half-square: inputs r1=a0, r2=a1, r3=a2, r4=a3.
    Phase 1 (add_existing=False): writes E[0..6] to sp[0..24].
    Phase 2 (add_existing=True):  adds A_O^2 into E[1..7] at sp[4..28]
                                  (uses sp[56] as 1-word temp before Phase 3).
    Clobbers r0-r7.
    """
    lines = []
    def ins(s):
        lines.append(s)

    ins("movs  r5, r1")
    ins("muls  r5, r1, r5")           # S0 = a0^2
    if not add_existing:
        ins("str   r5, [sp, #0]")
    else:
        ins("ldr   r0, [sp, #4]")
        ins("adds  r5, r5, r0")
        ins("str   r5, [sp, #4]")
        ins("movs  r0, #0")
        ins("adcs  r0, r0, r0")
        ins("str   r0, [sp, #28]")    # save carry c0 into unused E[7] slot
    ins("movs  r5, r1")
    ins("muls  r5, r2, r5")           # U1 = a0*a1
    ins("movs  r6, r1")
    ins("muls  r6, r3, r6")           # U2 = a0*a2
    ins("muls  r1, r4, r1")           # a0*a3
    ins("movs  r7, r2")
    ins("muls  r7, r3, r7")           # a1*a2
    ins("adds  r7, r7, r1")           # U3 = a0*a3 + a1*a2 (carry in C)
    ins("movs  r1, r2")
    ins("muls  r1, r4, r1")           # a1*a3 (preserves C!)
    ins("movs  r0, #0")               # preserves C!
    ins("adcs  r1, r1, r0")           # U4 = a1*a3 + C (never overflows!)
    ins("muls  r2, r2, r2")           # a1^2
    ins("movs  r0, r3")
    ins("muls  r0, r4, r0")           # U5 = a2*a3
    ins("muls  r3, r3, r3")           # a2^2
    ins("muls  r4, r4, r4")           # a3^2
    # Double U1..U5 in one chain (top carry left in C)
    ins("adds  r5, r5, r5")           # S1 = 2*U1
    ins("adcs  r6, r6, r6")           # 2*U2 + C
    ins("adcs  r7, r7, r7")           # 2*U3 + C
    ins("adcs  r1, r1, r1")           # 2*U4 + C
    ins("adcs  r0, r0, r0")           # 2*U5 + C
    if not add_existing:
        ins("str   r5, [sp, #4]")     # E[1] (preserves C!)
        ins("movs  r5, #0")           # preserves C!
        ins("adcs  r4, r4, r5")       # a3^2 + top_carry_of_2U
        ins("adds  r6, r6, r2")       # E[2] = 2*U2 + a1^2
        ins("adcs  r7, r7, r5")       # E[3]
        ins("adcs  r1, r1, r3")       # E[4] = 2*U4 + a2^2 + C
        ins("adcs  r0, r0, r5")       # E[5]
        ins("adcs  r4, r4, r5")       # E[6]
        ins("str   r6, [sp, #8]")
        ins("str   r7, [sp, #12]")
        ins("str   r1, [sp, #16]")
        ins("str   r0, [sp, #20]")
        ins("str   r4, [sp, #24]")
    else:
        ins("str   r5, [sp, #56]")    # park S1 (preserves C!)
        ins("movs  r5, #0")           # preserves C!
        ins("adcs  r4, r4, r5")       # a3^2 + top_carry_of_2U
        ins("adds  r6, r6, r2")       # S2 = 2*U2 + a1^2
        ins("adcs  r7, r7, r5")       # S3
        ins("adcs  r1, r1, r3")       # S4 = 2*U4 + a2^2 + C
        ins("adcs  r0, r0, r5")       # S5
        ins("adcs  r4, r4, r5")       # S6
        ins("ldr   r5, [sp, #56]")    # reload S1
        ins("ldr   r2, [sp, #28]")
        ins("lsrs  r2, r2, #1")       # C = c0
        ins("ldr   r2, [sp, #8]")
        ins("adcs  r5, r5, r2")
        ins("str   r5, [sp, #8]")     # E[2]
        ins("ldr   r2, [sp, #12]")
        ins("adcs  r6, r6, r2")
        ins("str   r6, [sp, #12]")    # E[3]
        ins("ldr   r2, [sp, #16]")
        ins("adcs  r7, r7, r2")
        ins("str   r7, [sp, #16]")    # E[4]
        ins("ldr   r2, [sp, #20]")
        ins("adcs  r1, r1, r2")
        ins("str   r1, [sp, #20]")    # E[5]
        ins("ldr   r2, [sp, #24]")
        ins("adcs  r0, r0, r2")
        ins("str   r0, [sp, #24]")    # E[6]
        ins("movs  r2, #0")
        ins("adcs  r4, r4, r2")
        ins("str   r4, [sp, #28]")    # E[7]
    return lines


def emit_eo_square_leaf(n):
    """Generate naked E/O squaring leaf for n in {3, 4}.
    ABI: r0 = result (2n words), r1 = left (n words). Aliasing r0 == r1 is safe.
    Clobbers: r0-r10, r12 (n=3) or r0-r12 (n=4). Preserves lr; returns with bx lr.
    """
    lines = []
    def ins(s):
        lines.append(s)

    e_bytes = 8 * n                   # 24 for n=3, 32 for n=4
    o_off   = e_bytes
    o_bytes = 4 * (2 * n - 1)         # 20 for n=3, 28 for n=4
    frame   = e_bytes + o_bytes       # 44 for n=3, 60 for n=4
    ae_regs = [f"r{i}" for i in range(1, n + 1)]
    ae_hi   = [f"r{8 + i}" for i in range(n)]

    ins(f"sub   sp, #{frame}")
    ins("mov   r12, r0")
    ins(f"ldm   r1, {{{', '.join(ae_regs)}}}")

    # Split left: A_O -> sp[o_off..], A_E -> r1..r_n AND r8..r(8+n-1)
    for i in range(n):
        r = ae_regs[i]
        ins(f"lsrs  r5, {r}, #16")
        ins(f"str   r5, [sp, #{o_off + 4 * i}]")
        ins(f"uxth  {r}, {r}")
        ins(f"mov   {ae_hi[i]}, {r}")

    # Phase 1: E[0..2n-2] = A_E^2
    lines.extend(emit_half_square_3(False) if n == 3 else emit_half_square_4(False))

    # Load A_O[0..n-1] for Phase 2
    ins(f"add   r5, sp, #{o_off}")
    ins(f"ldmia r5!, {{{', '.join(ae_regs)}}}")

    # Phase 2: E[1..2n-1] += A_O^2
    lines.extend(emit_half_square_3(True) if n == 3 else emit_half_square_4(True))

    # Reload A_O[0..n-1] for Phase 3 (Phase 2 consumed r1..r_n)
    ins(f"add   r5, sp, #{o_off}")
    ins(f"ldmia r5!, {{{', '.join(ae_regs)}}}")

    # Phase 3: O[0..2n-2] = A_E * A_O -> sp[o_off..]
    # Note: a_i * b_j <= 0xFFFE0001 and carry_in <= 3, so first_prod + carry_in
    # NEVER overflows 32 bits!
    ins("movs  r7, #0")
    for k in range(2 * n - 1):
        terms = [(i, k - i) for i in range(n) if 0 <= k - i < n]
        first_e, first_o = terms[0]
        ins(f"mov   r5, {ae_hi[first_e]}")
        ins(f"muls  r5, {ae_regs[first_o]}, r5")
        if k == 0:
            ins(f"str   r5, [sp, #{o_off}]")
            continue
        if k > 1:
            ins("adds  r5, r5, r6")   # first_prod + carry_in <= 0xFFFE0004 < 2^32
        if len(terms) == 1:
            ins(f"str   r5, [sp, #{o_off + 4 * k}]")
            continue
        ins("movs  r6, #0")
        for idx_e, idx_o in terms[1:]:
            ins(f"mov   r0, {ae_hi[idx_e]}")
            ins(f"muls  r0, {ae_regs[idx_o]}, r0")
            ins("adds  r5, r5, r0")
            ins("adcs  r6, r6, r7")
        ins(f"str   r5, [sp, #{o_off + 4 * k}]")

    # Phase 4: result[0..2n-1] = E[0..2n-1] + (O[0..2n-2] << 17)
    if n == 3:
        ins(f"add   r0, sp, #{o_off}")
        ins("ldmia r0!, {r1, r2, r3}")
        ins("lsrs  r4, r3, #15")
        ins("mov   r8, r4")
        ins("lsls  r3, r3, #17")
        ins("lsrs  r4, r2, #15")
        ins("orrs  r3, r4")
        ins("lsls  r2, r2, #17")
        ins("lsrs  r4, r1, #15")
        ins("orrs  r2, r4")
        ins("lsls  r1, r1, #17")
        ins("mov   r0, sp")
        ins("ldmia r0!, {r4, r5, r6}")
        ins("adds  r1, r1, r4")
        ins("adcs  r2, r2, r5")
        ins("adcs  r3, r3, r6")
        ins("mov   r4, r12")
        ins("stmia r4!, {r1, r2, r3}")
        ins("mov   r12, r4")
        ins("movs  r6, #0")
        ins("adcs  r6, r6, r6")
        ins("mov   r9, r6")
        ins(f"add   r0, sp, #{o_off + 12}")
        ins("ldmia r0!, {r1, r2}")
        ins("lsrs  r3, r2, #15")
        ins("lsls  r2, r2, #17")
        ins("lsrs  r4, r1, #15")
        ins("orrs  r2, r4")
        ins("lsls  r1, r1, #17")
        ins("mov   r4, r8")
        ins("orrs  r1, r4")
        ins("add   r0, sp, #12")
        ins("ldmia r0!, {r4, r5, r6}")
        ins("mov   r7, r9")
        ins("lsrs  r7, r7, #1")
        ins("adcs  r1, r1, r4")
        ins("adcs  r2, r2, r5")
        ins("adcs  r3, r3, r6")
        ins("mov   r4, r12")
        ins("stmia r4!, {r1, r2, r3}")
    else:
        ins(f"add   r0, sp, #{o_off}")
        ins("ldmia r0!, {r1, r2, r3, r4}")
        ins("lsrs  r5, r4, #15")
        ins("mov   r8, r5")
        ins("lsls  r4, r4, #17")
        ins("lsrs  r5, r3, #15")
        ins("orrs  r4, r5")
        ins("lsls  r3, r3, #17")
        ins("lsrs  r5, r2, #15")
        ins("orrs  r3, r5")
        ins("lsls  r2, r2, #17")
        ins("lsrs  r5, r1, #15")
        ins("orrs  r2, r5")
        ins("lsls  r1, r1, #17")
        ins("mov   r0, sp")
        ins("ldmia r0!, {r5, r6}")
        ins("adds  r1, r1, r5")
        ins("adcs  r2, r2, r6")
        ins("ldmia r0!, {r5, r6}")
        ins("adcs  r3, r3, r5")
        ins("adcs  r4, r4, r6")
        ins("mov   r5, r12")
        ins("stmia r5!, {r1, r2, r3, r4}")
        ins("mov   r12, r5")
        ins("movs  r6, #0")
        ins("adcs  r6, r6, r6")
        ins("mov   r9, r6")
        ins(f"add   r0, sp, #{o_off + 16}")
        ins("ldmia r0!, {r1, r2, r3}")
        ins("lsrs  r4, r3, #15")
        ins("lsls  r3, r3, #17")
        ins("lsrs  r5, r2, #15")
        ins("orrs  r3, r5")
        ins("lsls  r2, r2, #17")
        ins("lsrs  r5, r1, #15")
        ins("orrs  r2, r5")
        ins("lsls  r1, r1, #17")
        ins("mov   r5, r8")
        ins("orrs  r1, r5")
        ins("add   r0, sp, #16")
        ins("ldmia r0!, {r5, r6}")
        ins("mov   r7, r9")
        ins("lsrs  r7, r7, #1")
        ins("adcs  r1, r1, r5")
        ins("adcs  r2, r2, r6")
        ins("ldmia r0!, {r5, r6}")
        ins("adcs  r3, r3, r5")
        ins("adcs  r4, r4, r6")
        ins("mov   r5, r12")
        ins("stmia r5!, {r1, r2, r3, r4}")

    ins(f"add   sp, #{frame}")
    ins("bx    lr")
    return lines


def emit_inline_sqr2():
    """Inline 2-word E/O square: result[6..9] = left[3..4]^2.
    Expects r0 = &result[6], r1 = &left[3]. Clobbers r0-r10, r12. Zero stack.
    """
    lines = []
    def ins(s):
        lines.append(s)
    ins("mov   r12, r0")
    ins("ldm   r1, {r1, r2}")
    ins("lsrs  r3, r1, #16")          # o0
    ins("lsrs  r4, r2, #16")          # o1
    ins("uxth  r1, r1")               # e0
    ins("uxth  r2, r2")               # e1
    # O = A_E * A_O in r8, r9, r10
    ins("movs  r5, r1")
    ins("muls  r5, r3, r5")
    ins("mov   r8, r5")
    ins("movs  r5, r1")
    ins("muls  r5, r4, r5")
    ins("movs  r6, r2")
    ins("muls  r6, r3, r6")
    ins("adds  r5, r5, r6")
    ins("mov   r9, r5")
    ins("movs  r5, r2")
    ins("muls  r5, r4, r5")
    ins("movs  r6, #0")
    ins("adcs  r5, r5, r6")
    ins("mov   r10, r5")
    # E[0..3] in r0, r5, r6, r7
    ins("movs  r0, r1")
    ins("muls  r0, r1, r0")
    ins("movs  r5, r1")
    ins("muls  r5, r2, r5")
    ins("movs  r7, #0")
    ins("adds  r5, r5, r5")
    ins("adcs  r7, r7, r7")
    ins("movs  r1, r3")
    ins("muls  r1, r3, r1")
    ins("adds  r5, r5, r1")
    ins("movs  r1, #0")
    ins("adcs  r7, r1")
    ins("muls  r2, r2, r2")
    ins("adds  r7, r7, r2")
    ins("movs  r6, r3")
    ins("muls  r6, r4, r6")
    ins("movs  r1, #0")
    ins("adds  r6, r6, r6")
    ins("adcs  r1, r1, r1")
    ins("adds  r6, r6, r7")
    ins("movs  r7, #0")
    ins("adcs  r1, r7")
    ins("movs  r7, r4")
    ins("muls  r7, r4, r7")
    ins("adds  r7, r7, r1")
    # Merge E[0..3] += O[0..2] << 17
    ins("mov   r1, r8")
    ins("mov   r2, r9")
    ins("mov   r3, r10")
    ins("lsrs  r4, r3, #15")
    ins("mov   r8, r4")
    ins("lsls  r3, r3, #17")
    ins("lsrs  r4, r2, #15")
    ins("orrs  r3, r4")
    ins("lsls  r2, r2, #17")
    ins("lsrs  r4, r1, #15")
    ins("orrs  r2, r4")
    ins("lsls  r1, r1, #17")
    ins("mov   r4, r8")
    ins("adds  r0, r0, r1")
    ins("adcs  r5, r5, r2")
    ins("adcs  r6, r6, r3")
    ins("adcs  r7, r7, r4")
    ins("mov   r1, r12")
    ins("stmia r1!, {r0, r5, r6, r7}")
    return lines


def emit_karatsuba_square(n):
    """Generate Karatsuba squaring body for n in {5, 6, 7, 8}.
    Input: r0 = result (2n words), r1 = left (n words).
    Clobbers: r0-r3, r8-r12, r14, cc, memory (saves/restores r4-r7).
    """
    lines = []
    def ins(s):
        lines.append(s)

    m = 3 if n <= 6 else 4
    k = n - m
    leaf = f"uECC_vli_sqr{m}_thumb1"
    off_res  = 8 * m
    off_left = 8 * m + 4
    frame    = 8 * m + 8

    ins("push  {r4-r7}")
    ins(f"sub   sp, #{frame}")
    ins(f"str   r0, [sp, #{off_res}]")
    ins(f"str   r1, [sp, #{off_left}]")

    # 1. sp[0..m-1] = |a_lo - a_hi|
    if m == 3:
        ins("ldmia r1!, {r4, r5, r6}")
        if k == 2:
            ins("ldm   r1, {r0, r1}")
            ins("movs  r2, #0")
        else:
            ins("ldm   r1, {r0, r1, r2}")
        ins("subs  r4, r4, r0")
        ins("sbcs  r5, r5, r1")
        ins("sbcs  r6, r6, r2")
        ins("sbcs  r0, r0, r0")
        ins("eors  r4, r0")
        ins("eors  r5, r0")
        ins("eors  r6, r0")
        ins("subs  r4, r4, r0")
        ins("sbcs  r5, r5, r0")
        ins("sbcs  r6, r6, r0")
        ins("mov   r1, sp")
        ins("stmia r1!, {r4, r5, r6}")
    else:
        ins("ldmia r1!, {r4, r5, r6, r7}")
        if k == 3:
            ins("ldm   r1, {r0, r1, r2}")
            ins("movs  r3, #0")
        else:
            ins("ldm   r1, {r0, r1, r2, r3}")
        ins("subs  r4, r4, r0")
        ins("sbcs  r5, r5, r1")
        ins("sbcs  r6, r6, r2")
        ins("sbcs  r7, r7, r3")
        ins("sbcs  r0, r0, r0")
        ins("eors  r4, r0")
        ins("eors  r5, r0")
        ins("eors  r6, r0")
        ins("eors  r7, r0")
        ins("subs  r4, r4, r0")
        ins("sbcs  r5, r5, r0")
        ins("sbcs  r6, r6, r0")
        ins("sbcs  r7, r7, r0")
        ins("mov   r1, sp")
        ins("stmia r1!, {r4, r5, r6, r7}")

    # 2. M = |a_lo - a_hi|^2 -> sp[0..2m-1]
    ins("mov   r0, sp")
    ins("mov   r1, sp")
    ins(f"bl    {leaf}")

    # 3. L = a_lo^2 -> result[0..2m-1]
    ins(f"ldr   r0, [sp, #{off_res}]")
    ins(f"ldr   r1, [sp, #{off_left}]")
    ins(f"bl    {leaf}")

    # 4. H = a_hi^2 -> result[2m..2n-1]
    ins(f"ldr   r0, [sp, #{off_res}]")
    ins(f"adds  r0, #{8 * m}")
    ins(f"ldr   r1, [sp, #{off_left}]")
    ins(f"adds  r1, #{4 * m}")
    if k == 2:
        lines.extend(emit_inline_sqr2())
    elif k == 3:
        ins("bl    uECC_vli_sqr3_thumb1")
    else:
        ins("bl    uECC_vli_sqr4_thumb1")

    # 5. Combine
    h_hi_words = 2 * k - m
    if m == 3:
        ins(f"ldr   r0, [sp, #{off_res}]")
        ins("movs  r7, r0")
        ins("adds  r7, #12")
        ins("ldmia r7!, {r1, r2, r3}")
        ins("ldmia r7!, {r4, r5, r6}")
        ins("adds  r1, r1, r4")
        ins("adcs  r2, r2, r5")
        ins("adcs  r3, r3, r6")
        ins("movs  r4, #0")
        ins("adcs  r4, r4, r4")
        ins("mov   r9, r4")
        ins("ldmia r0!, {r4, r5, r6}")
        ins("adds  r4, r4, r1")
        ins("adcs  r5, r5, r2")
        ins("adcs  r6, r6, r3")
        ins("stmia r0!, {r4, r5, r6}")
        if h_hi_words == 1:
            ins("ldr   r4, [r7, #0]")
            ins("movs  r5, #0")
            ins("movs  r6, #0")
        else:
            ins("ldmia r7!, {r4, r5, r6}")
        ins("adcs  r1, r1, r4")
        ins("adcs  r2, r2, r5")
        ins("adcs  r3, r3, r6")
        ins("movs  r6, #0")
        ins("adcs  r6, r6, r6")
        ins("mov   r5, r9")
        ins("adds  r6, r6, r5")
        ins("movs  r7, #0")
        ins("adds  r1, r1, r5")
        ins("adcs  r2, r2, r7")
        ins("adcs  r3, r3, r7")
        ins("adcs  r6, r6, r7")
        ins("mov   r9, r6")
        ins("stmia r0!, {r1, r2, r3}")

        ins("subs  r0, #24")
        ins("mov   r8, r0")
        ins("mov   r5, sp")
        ins("ldmia r0!, {r1, r2, r3}")
        ins("ldmia r5!, {r4, r6, r7}")
        ins("subs  r1, r1, r4")
        ins("sbcs  r2, r2, r6")
        ins("sbcs  r3, r3, r7")
        ins("mov   r6, r8")
        ins("stmia r6!, {r1, r2, r3}")
        ins("mov   r8, r6")
        ins("ldmia r6!, {r1, r2, r3}")
        ins("ldmia r5!, {r4, r6, r7}")
        ins("sbcs  r1, r1, r4")
        ins("sbcs  r2, r2, r6")
        ins("sbcs  r3, r3, r7")
        ins("mov   r6, r8")
        ins("stmia r6!, {r1, r2, r3}")

        ins("movs  r7, #0")
        ins("mov   r5, r9")
        ins("sbcs  r5, r5, r7")
        if h_hi_words == 1:
            ins("ldr   r1, [r6, #0]")
            ins("adds  r1, r1, r5")
            ins("str   r1, [r6, #0]")
        else:
            ins("sbcs  r7, r7, r7")
            ins("mov   r0, r6")
            ins("ldmia r0!, {r1, r2, r3}")
            ins("adds  r1, r1, r5")
            ins("adcs  r2, r2, r7")
            ins("adcs  r3, r3, r7")
            ins("stmia r6!, {r1, r2, r3}")
    else:
        ins(f"ldr   r0, [sp, #{off_res}]")
        ins("movs  r5, r0")
        ins("adds  r5, #16")
        ins("ldmia r5!, {r1, r2, r3, r4}")
        ins("ldmia r5!, {r6, r7}")
        ins("adds  r1, r1, r6")
        ins("adcs  r2, r2, r7")
        ins("ldmia r5!, {r6, r7}")
        ins("adcs  r3, r3, r6")
        ins("adcs  r4, r4, r7")
        ins("movs  r6, #0")
        ins("adcs  r6, r6, r6")
        ins("mov   r9, r6")
        ins("movs  r6, #0")
        ins("movs  r7, r0")
        ins("adds  r7, #32")
        ins("stmia r7!, {r1, r2, r3, r4}")
        ins("ldmia r0!, {r5, r7}")
        ins("adds  r1, r1, r5")
        ins("adcs  r2, r2, r7")
        ins("ldmia r0!, {r5, r7}")
        ins("adcs  r3, r3, r5")
        ins("adcs  r4, r4, r7")
        ins("stmia r0!, {r1, r2, r3, r4}")
        ins("ldmia r0!, {r1, r2, r3, r4}")
        ins("ldmia r0!, {r5, r7}")
        ins("adcs  r1, r1, r5")
        ins("adcs  r2, r2, r7")
        if h_hi_words == 2:
            ins("movs  r5, #0")
            ins("adcs  r3, r3, r5")
            ins("adcs  r4, r4, r5")
            ins("adcs  r6, r6, r6")
            ins("subs  r0, #24")
        else:
            ins("ldmia r0!, {r5, r7}")
            ins("adcs  r3, r3, r5")
            ins("adcs  r4, r4, r7")
            ins("adcs  r6, r6, r6")
            ins("subs  r0, #32")
        ins("mov   r5, r9")
        ins("adds  r6, r6, r5")
        ins("movs  r7, #0")
        ins("adds  r1, r1, r5")
        ins("adcs  r2, r2, r7")
        ins("adcs  r3, r3, r7")
        ins("adcs  r4, r4, r7")
        ins("adcs  r6, r6, r7")
        ins("mov   r9, r6")
        ins("stmia r0!, {r1, r2, r3, r4}")

        ins("subs  r0, #32")
        ins("mov   r8, r0")
        ins("mov   r5, sp")
        ins("ldmia r0!, {r1, r2, r3, r4}")
        ins("ldmia r5!, {r6, r7}")
        ins("subs  r1, r1, r6")
        ins("sbcs  r2, r2, r7")
        ins("ldmia r5!, {r6, r7}")
        ins("sbcs  r3, r3, r6")
        ins("sbcs  r4, r4, r7")
        ins("mov   r6, r8")
        ins("stmia r6!, {r1, r2, r3, r4}")
        ins("mov   r8, r6")
        ins("ldmia r6!, {r1, r2, r3, r4}")
        ins("ldmia r5!, {r6, r7}")
        ins("sbcs  r1, r1, r6")
        ins("sbcs  r2, r2, r7")
        ins("ldmia r5!, {r6, r7}")
        ins("sbcs  r3, r3, r6")
        ins("sbcs  r4, r4, r7")
        ins("mov   r6, r8")
        ins("stmia r6!, {r1, r2, r3, r4}")

        ins("movs  r7, #0")
        ins("mov   r5, r9")
        ins("sbcs  r5, r5, r7")
        ins("sbcs  r7, r7, r7")
        ins("mov   r0, r6")
        if h_hi_words == 2:
            ins("ldmia r0!, {r1, r2}")
            ins("adds  r1, r1, r5")
            ins("adcs  r2, r2, r7")
            ins("stmia r6!, {r1, r2}")
        else:
            ins("ldmia r0!, {r1, r2, r3, r4}")
            ins("adds  r1, r1, r5")
            ins("adcs  r2, r2, r7")
            ins("adcs  r3, r3, r7")
            ins("adcs  r4, r4, r7")
            ins("stmia r6!, {r1, r2, r3, r4}")

    ins(f"add   sp, #{frame}")
    ins("pop   {r4-r7}")
    return lines


def format_macro(name, lines):
    out = [f"#define {name} \\"]
    for i, l in enumerate(lines):
        cont = " \\" if i + 1 < len(lines) else ""
        out.append(f'    "{l} \\n\\t"{cont}')
    return "\n".join(out)


def generate():
    parts = []
    parts.append("""/* Copyright 2015, Kenneth MacKay. Licensed under the BSD 2-clause license. */
/* Generated by scripts/square_thumb1.py -- do not edit by hand. */

#ifndef _UECC_ASM_ARM_THUMB1_SQUARE_H_
#define _UECC_ASM_ARM_THUMB1_SQUARE_H_

/* ============================================================================
 * Thumb-1 (ARMv6-M / Cortex-M0/M0+/M23) Level 4 unrolled Karatsuba E/O squaring.
 *
 * Each 32-bit word is split into 16-bit halves: A = A_E + (A_O << 16).
 *   A^2 = (A_E^2 + 2^32 * A_O^2) + ((A_E * A_O) << 17).
 * Shared leaf subroutines:
 *   - uECC_vli_sqr3_thumb1 (21 muls, 44 B stack)
 *   - uECC_vli_sqr4_thumb1 (36 muls, 60 B stack)
 * Sizes 5..8 use subtractive Karatsuba: A^2 = L + H*2^(64m) + (L + H - M)*2^(32m),
 * where M = |A_L - A_H|^2 >= 0 is always subtracted.
 * ============================================================================ */
""")

    parts.append("#if (uECC_SUPPORTS_secp160r1 || uECC_SUPPORTS_secp192r1 || uECC_SUPPORTS_secp224r1)")
    parts.append(format_macro("FAST_SQUARE_THUMB1_SQR3_BODY", emit_eo_square_leaf(3)))
    parts.append("#endif\n")

    parts.append("#if (uECC_SUPPORTS_secp224r1 || uECC_SUPPORTS_secp256r1 || uECC_SUPPORTS_secp256k1)")
    parts.append(format_macro("FAST_SQUARE_THUMB1_SQR4_BODY", emit_eo_square_leaf(4)))
    parts.append("#endif\n")

    guards = [
        (5, "uECC_SUPPORTS_secp160r1"),
        (6, "(uECC_SUPPORTS_secp160r1 || uECC_SUPPORTS_secp192r1)"),
        (7, "uECC_SUPPORTS_secp224r1"),
        (8, "(uECC_SUPPORTS_secp256r1 || uECC_SUPPORTS_secp256k1)"),
    ]
    for n, cond in guards:
        parts.append(f"#if {cond}")
        parts.append(format_macro(f"FAST_SQUARE_THUMB1_ASM_{n}", emit_karatsuba_square(n)))
        parts.append("#endif\n")

    parts.append("#endif /* _UECC_ASM_ARM_THUMB1_SQUARE_H_ */\n")
    return "\n".join(parts)


if __name__ == "__main__":
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    dst = os.path.join(root, "asm_arm_thumb1_square.inc")
    text = generate()
    with open(dst, "w") as f:
        f.write(text)
    print(f"Wrote {dst} ({len(text.splitlines())} lines)")
