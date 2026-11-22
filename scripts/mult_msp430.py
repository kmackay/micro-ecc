#!/usr/bin/env python3
"""Generates asm_msp430_mult_square.inc: unrolled MSP430 (classic CPU) multiplication and
squaring for uECC_OPTIMIZATION_LEVEL >= 3.

usage: mult_msp430.py <output file>

Hardware multiplier (MPY16) code, product scanning. Each column k accumulates its products
in RESHI:RESLO: the first with MPY (which overwrites RES), the rest with MAC, adding the
carries out of RES (SUMEXT) to the column's carry word. At the end of the column RES is
added to a 3-word window of registers (w0, w1, w2), w0 is stored and the window shifts.
SLAU049 needs one instruction between an OP2 write and an indirect (@Rn) read of SUMEXT,
so each SUMEXT read is placed after the MAC write of the next product, or after the first
RES read at the end of the column.
"""
import sys

# Multiplier operands: C string macros from asm_msp430.inc (uECC_MSP430_MPY_BASE).
MPY, MAC, OP2 = '" uECC_MSP430_MPY "', '" uECC_MSP430_MAC "', '" uECC_MSP430_OP2 "'
RESLO, RESHI = '" uECC_MSP430_RESLO "', '" uECC_MSP430_RESHI "'
SUMEXT, SUMEXT_IMM = '" uECC_MSP430_SUMEXT "', '" uECC_MSP430_SUMEXT_IMM "'
# Pointer instructions and sizes for the small/large memory models (asm_msp430.inc).
MOVA, ADDA, SUBA = '" uECC_MSP430_MOVA "', '" uECC_MSP430_ADDA "', '" uECC_MSP430_SUBA "'
CALL, RET, BR = '" uECC_MSP430_CALL "', '" uECC_MSP430_RET "', '" uECC_MSP430_BR "'
PS = '" uECC_MSP430_PS "'  # bytes per pointer on the stack
# Before an operand write that directly follows an OP2 write: a nop when the 16-bit code
# runs on MPY32 hardware (a 16x16 operation completes 4 cycles after OP2 there).
GAP16 = '" uECC_MSP430_MPY16_GAP "'


def push(r):
    return '" uECC_MSP430_PUSH("%s") "' % r


class Window:
    """3-word accumulator window (w0, w1, w2) with known-zero tracking."""

    def __init__(self, regs):
        self.r = list(regs)
        self.zero = [True, True, True]

    def rotate(self):
        self.r = self.r[1:] + self.r[:1]
        self.zero = self.zero[1:] + [True]


def adjust(e, reg, cur, want):
    """Moves a word pointer from word cur to word want."""
    d = 2 * (want - cur)
    if d > 0:
        e("%s #%d, %s" % (ADDA, d, reg))
    elif d < 0:
        e("%s #%d, %s" % (SUBA, -d, reg))


def ps_mult(e, m, xop, ry, out, wregs, se, before=None):
    """Product scanning m x m multiply: X words from xop(i), Y streamed with @ry+ (ry
    points at y[0]; it is left pointing somewhere in Y), result word k stored to out(k).
    se is the SUMEXT operand ('@rN' with rN = &SUMEXT, or the absolute address).
    before(k), if given, is called at the start of column k."""
    win = Window(wregs)
    ypos = 0
    for k in range(2 * m - 1):
        if before:
            before(k)
        ihi, ilo = min(k, m - 1), max(0, k - m + 1)
        pairs = [(i, k - i) for i in range(ihi, ilo - 1, -1)]  # y ascending
        adjust(e, ry, ypos, pairs[0][1])
        w0, w1, w2 = win.r
        for idx, (i, j) in enumerate(pairs):
            if idx >= 1:
                e(GAP16)
            e("mov %s, %s" % (xop(i), MPY if idx == 0 else MAC))
            if idx >= 2:  # carry of the previous MAC
                e("%s %s, %s" % ("mov" if win.zero[2] else "add", se, w2))
                win.zero[2] = False
            e("mov @%s+, %s" % (ry, OP2))
        ypos = pairs[-1][1] + 1
        last_se = len(pairs) >= 2
        if win.zero[0]:  # column 0
            e("mov %s, %s" % (RESLO, out(k)))
            e("mov %s, %s" % (RESHI, w1))
            win.zero[1] = False
            win.rotate()
            continue
        # (w2:w1:w0) += RES, + the carry of the last MAC
        e("add %s, %s" % (RESLO, w0))
        if last_se and win.zero[2]:  # mov keeps C
            e("mov %s, %s" % (se, w2))
            win.zero[2] = False
            last_se = False
        if win.zero[1]:
            e("mov %s, %s" % (RESHI, w1))
            e("adc %s" % w1)
            win.zero[1] = False
            carry = len(pairs) >= 2  # a single product has RESHI <= 0xFFFE
        else:
            e("addc %s, %s" % (RESHI, w1))
            carry = True
        if carry:
            if win.zero[2]:
                e("clr %s" % w2)
                win.zero[2] = False
            e("adc %s" % w2)
        if last_se:
            e("add %s, %s" % (se, w2))
        e("mov %s, %s" % (w0, out(k)))
        win.rotate()
    e("mov %s, %s" % (win.r[0], out(2 * m - 1)))


def ps_square(e, n, xop, ry, out, wregs, tc, se, before=None):
    """Product scanning squaring: per column, the cross products x_i * x_j (i < j) are
    summed in RES (their carries in tc), RES is added twice to the window and tc twice,
    then x_{k/2}^2 is added. X words from xop(i), also streamed with @ry+. before(k), if
    given, is called at the start of column k."""
    win = Window(wregs)

    def add_res(carry=True):
        w0, w1, w2 = win.r
        e("add %s, %s" % (RESLO, w0))
        if win.zero[1]:
            e("mov %s, %s" % (RESHI, w1))
            e("adc %s" % w1)
            win.zero[1] = False
        else:
            e("addc %s, %s" % (RESHI, w1))
        if carry:
            if win.zero[2]:
                e("clr %s" % w2)
                win.zero[2] = False
            e("adc %s" % w2)

    ypos = 0
    for k in range(2 * n - 1):
        if before:
            before(k)
        ilo = max(0, k - n + 1)
        pairs = [(i, k - i) for i in range(ilo, n) if i < k - i]
        pairs.reverse()  # y ascending
        tc_live = False
        if pairs:
            adjust(e, ry, ypos, pairs[0][1])
            for idx, (i, j) in enumerate(pairs):
                if idx >= 1:
                    e(GAP16)
                e("mov %s, %s" % (xop(i), MPY if idx == 0 else MAC))
                if idx >= 2:
                    e("%s %s, %s" % ("add" if tc_live else "mov", se, tc))
                    tc_live = True
                e("mov @%s+, %s" % (ry, OP2))
            ypos = pairs[-1][1] + 1
            add_res()
            if len(pairs) >= 2:  # not right after the OP2 write
                e("%s %s, %s" % ("add" if tc_live else "mov", se, tc))
                tc_live = True
            add_res()
            if tc_live:
                e("rla %s" % tc)
                e("add %s, %s" % (tc, win.r[2]))
        if k % 2 == 0:
            x = xop(k // 2)
            e("mov %s, %s" % (x, MPY))
            e("mov %s, %s" % (x, OP2))
            if win.zero[0]:  # column 0
                e("mov %s, %s" % (RESLO, out(0)))
                e("mov %s, %s" % (RESHI, win.r[1]))
                win.zero[1] = False
                win.rotate()
                continue
            add_res(carry=not (win.zero[1] and win.zero[2]))
        e("mov %s, %s" % (win.r[0], out(k)))
        win.rotate()
    e("mov %s, %s" % (win.r[0], out(2 * n - 1)))


# ---- Level 3: direct product scanning ----
# On entry r12 = result, r13 = left, r14 = right; r4..r11 and r15 are free.

class XCache:
    """Keeps some left words in registers: before each column, a register is reloaded
    when another word is used enough more often in this column and the next one (an
    indexed operand costs 2 cycles more than a register, a reload 3)."""

    def __init__(self, e, regs, uses):
        self.e, self.uses = e, uses
        self.reg = {}
        for i, r in enumerate(regs):
            e("mov %d(r13), %s" % (2 * i, r))
            self.reg[i] = r

    def before(self, k):
        u = {}
        for kk in (k, k + 1):
            for i in self.uses(kk):
                u[i] = u.get(i, 0) + 1
        want = sorted(u, key=lambda i: (-u[i], i))[:len(self.reg)]
        for old in sorted([i for i in self.reg if i not in want], key=lambda i: u.get(i, 0)):
            cand = [i for i in want if i not in self.reg]
            if not cand:
                break
            new = max(cand, key=lambda i: u[i])
            if 2 * (u[new] - u.get(old, 0)) > 3:
                r = self.reg.pop(old)
                self.e("mov %d(r13), %s" % (2 * new, r))
                self.reg[new] = r

    def op(self, i):
        return self.reg[i] if i in self.reg else "%d(r13)" % (2 * i)


def direct_mult(n):
    """r15 = SUMEXT, window r9..r11, up to 5 left words in r4..r8."""
    L = []
    e = L.append
    e("mov %s, r15" % SUMEXT_IMM)

    def uses(k):
        return range(max(0, k - n + 1), min(k, n - 1) + 1) if k < 2 * n - 1 else []

    c = XCache(e, ["r4", "r5", "r6", "r7", "r8"], uses)
    ps_mult(e, n, c.op, "r14", lambda k: "%d(r12)" % (2 * k), ["r9", "r10", "r11"], "@r15",
            c.before)
    return L


def direct_square(n):
    """r15 = SUMEXT, window r9..r11, tc = r8, up to 4 left words in r4..r7, r14 streams."""
    L = []
    e = L.append
    e("%s r13, r14" % MOVA)
    e("mov %s, r15" % SUMEXT_IMM)

    def uses(k):
        if k >= 2 * n - 1:
            return []
        u = [i for i in range(max(0, k - n + 1), n) if i < k - i]
        return u + ([k // 2, k // 2] if k % 2 == 0 else [])

    c = XCache(e, ["r4", "r5", "r6", "r7"], uses)
    ps_square(e, n, c.op, "r14", lambda k: "%d(r12)" % (2 * k), ["r9", "r10", "r11"], "r8",
              "@r15", c.before)
    return L


# ---- Software multiplication (no hardware multiplier) ----
# Subroutines inside one asm statement, called with r12 = out, r13 = a, r14 = b; they
# clobber r4..r15. Labels: 100 + n for the n-word Karatsuba step, 200 + w for leaves.
SWA = ["r4", "r5", "r6", "r7"]
SWH = ["r8", "r9", "r10", "r11"]


def sw_leaf(e, w, unroll):
    """w x w schoolbook multiply by rows: (H:L) = A * b[j] + H for the w-word multiplicand A
    (registers), with a constant-time shift-and-add over the bits of b[j] in L. Each step
    adds A to H if the low bit of L is set (bic with the inverted mask keeps C), then
    shifts (C:H:L) right; after 16 steps L = out[j] and H is the running sum."""
    A, H = SWA[:w], SWH[:w]
    e("%d:" % (200 + w))
    e(push("r12"))  # out at PS(r1)
    e(push("r14"))  # b at 0(r1)
    for i in range(w):
        e("mov %d(r13), %s" % (2 * i, A[i]))
        e("clr %s" % H[i])

    def step():
        e("bit #1, r12")    # C = low bit of L
        e("subc r13, r13")  # r13 = C - 1: 0 if the bit is set
        for i in range(w):
            e("mov %s, r14" % A[i])
            e("bic r13, r14")
            e("%s r14, %s" % ("add" if i == 0 else "addc", H[i]))
        for i in reversed(range(w)):
            e("rrc %s" % H[i])
        e("rrc r12")

    for j in range(w):
        e("%s @r1, r14" % MOVA)
        e("mov %d(r14), r12" % (2 * j))
        if unroll:
            e("%s #%df" % (CALL, 300 + w))
        else:
            e("mov #4, r15")
            e("1:")
            for _ in range(4):
                step()
            e("dec r15")
            e("jnz 1b")
        e("%s %s(r1), r14" % (MOVA, PS))
        e("mov r12, %d(r14)" % (2 * j))
    for i in range(w):
        e("mov %s, %d(r14)" % (H[i], 2 * (w + i)))
    e("%s #(2*%s), r1" % (ADDA, PS))
    e(RET)
    if unroll:  # one row: the 16 steps unrolled, shared by the rows
        e("%d:" % (300 + w))
        for _ in range(16):
            step()
        e(RET)


def sw_absdiff(e, src, m, h, mreg, treg):
    """r4.. = |src[0..m-1] - src[m..m+h-1]|, mreg = 0xFFFF if negative (else 0)."""
    R = (SWA + SWH)[:m]
    for i in range(m):
        e("mov %d(%s), %s" % (2 * i, src, R[i]))
        if i < h:
            e("%s %d(%s), %s" % ("sub" if i == 0 else "subc", 2 * m + 2 * i, src, R[i]))
        else:
            e("sbc %s" % R[i])
    e("subc %s, %s" % (mreg, mreg))  # C - 1: 0xFFFF on borrow
    for i in range(m):
        e("xor %s, %s" % (mreg, R[i]))
    e("mov %s, %s" % (mreg, treg))
    e("rra %s" % treg)
    for i in range(m):
        e("adc %s" % R[i])
    return R


def sw_karatsuba(e, n, sub):
    """One subtractive Karatsuba step on n words (m = ceil(n/2), h = n - m), calling
    sub(k) for the k-word products. Frame: |A_l - A_h|, |B_l - B_h| (m words each), Z1
    (2m words), N, and the saved out, a and b pointers."""
    m, h = (n + 1) // 2, n // 2
    DA, DB, Z1 = 0, 2 * m, 4 * m
    NS = 8 * m
    # pointer slots (PS bytes each) after N
    SO, SA, SB = "(%d)" % (NS + 2), "(%d+%s)" % (NS + 2, PS), "(%d+2*%s)" % (NS + 2, PS)
    frame = "(%d+3*%s)" % (NS + 2, PS)
    e("%d:" % (100 + n))
    e("%s #%s, r1" % (SUBA, frame))
    e("%s r12, %s(r1)" % (MOVA, SO))
    e("%s r13, %s(r1)" % (MOVA, SA))
    e("%s r14, %s(r1)" % (MOVA, SB))
    # L = A_l * B_l -> out[0 .. 2m-1]
    e("%s #%s" % (CALL, sub(m)))
    # H = A_h * B_h -> out[2m .. 2n-1]
    e("%s %s(r1), r12" % (MOVA, SO))
    e("%s #%d, r12" % (ADDA, 4 * m))
    e("%s %s(r1), r13" % (MOVA, SA))
    e("%s #%d, r13" % (ADDA, 2 * m))
    e("%s %s(r1), r14" % (MOVA, SB))
    e("%s #%d, r14" % (ADDA, 2 * m))
    e("%s #%s" % (CALL, sub(h)))
    # |B_l - B_h| (mask Mb in r12), |A_l - A_h| (mask Ma in r13)
    e("%s %s(r1), r14" % (MOVA, SB))
    R = sw_absdiff(e, "r14", m, h, "r12", "r13")
    for i in range(m):
        e("mov %s, %d(r1)" % (R[i], DB + 2 * i))
    e("%s %s(r1), r14" % (MOVA, SA))
    R = sw_absdiff(e, "r14", m, h, "r13", "r15")
    for i in range(m):
        e("mov %s, %d(r1)" % (R[i], DA + 2 * i))
    e("xor r12, r13")
    e("inv r13")
    e("mov r13, %d(r1)" % NS)  # N = 0xFFFF if the signs are equal (subtract)
    # Z1 = |A_l - A_h| * |B_l - B_h|
    e("%s r1, r12" % MOVA)
    e("%s #%d, r12" % (ADDA, Z1))
    e("%s r1, r13" % MOVA)
    e("%s #%d, r13" % (ADDA, DA))
    e("%s r1, r14" % MOVA)
    e("%s #%d, r14" % (ADDA, DB))
    e("%s #%s" % (CALL, sub(m)))
    sw_combine(e, n, m, h, Z1, NS, SO)
    e("%s #%s, r1" % (ADDA, frame))
    e(RET)


def sw_combine(e, n, m, h, Z1, NS, SO):
    """out[m..] += L + H - (-1)^s Z1: Z1 = (Z1 ^ N) + N_bit0 + L (carry kept in r12, as
    xor changes C), Z1 += H, then out[m..] += Z1 and the top word."""
    e("%s %s(r1), r15" % (MOVA, SO))
    e("mov %d(r1), r14" % NS)
    e("mov r14, r12")
    e("and #1, r12")
    for i in range(2 * m):
        e("mov %d(r1), r13" % (Z1 + 2 * i))
        e("xor r14, r13")
        e("rra r12")
        e("addc %d(r15), r13" % (2 * i))
        e("adc r12")
        e("mov r13, %d(r1)" % (Z1 + 2 * i))
    e("add r12, r14")  # top word of the middle term: N + carries
    for i in range(2 * h):
        e("%s %d(r15), %d(r1)" % ("add" if i == 0 else "addc", 4 * m + 2 * i, Z1 + 2 * i))
    for i in range(2 * h, 2 * m):
        e("adc %d(r1)" % (Z1 + 2 * i))
    e("adc r14")
    for i in range(2 * m):
        e("%s %d(r1), %d(r15)" % ("add" if i == 0 else "addc", Z1 + 2 * i, 2 * (m + i)))
    if 3 * m < 2 * n:
        e("addc r14, %d(r15)" % (2 * 3 * m))
        for i in range(3 * m + 1, 2 * n):
            e("adc %d(r15)" % (2 * i))


def sw_mult(n, unroll):
    """n-word multiply: Karatsuba steps down to leaves of at most 4 words, each a
    subroutine (the larger first, so that every call is a forward reference)."""
    need = []

    def sub(k):
        if k not in need:
            need.append(k)
        return "%df" % ((200 + k) if k <= 4 else (100 + k))

    L = []
    e = L.append
    e("%s #%s" % (CALL, sub(n)))
    e("%s #99f" % BR)
    done = 0
    while done < len(need):  # need grows while the steps are emitted
        k = need[done]
        done += 1
        if k > 4:
            sw_karatsuba(e, k, sub)
    for k in sorted([k for k in need if k <= 4], reverse=True):
        sw_leaf(e, k, unroll)
    e("99:")
    return L




def sw_sqr_row_helper(e, w, unroll):
    """Shared shift-and-add row helper for sw_sqr_leaf (label 300 + w):
      w == 3: (r8, r9, r10 : r12) = (r5, r6, r7) * r12 + (r8, r9, r10)
      w == 2: (r8, r9 : r12)      = (r6, r7) * r12 + (r8, r9)
      w == 1: (r8 : r12)          = (r15 if unroll else r4) * r12 + r8
    When unroll=True, C carries the next multiplier bit across all 16 steps (saving
    bit #1, r12 per bit); w == 1 also uses inv/and for 5 cyc/bit (6 cyc/bit looped).
    Clobbers r13, r14 (and r15 when not unroll)."""
    if w == 3:
        mregs, hregs = ["r5", "r6", "r7"], ["r8", "r9", "r10"]
    elif w == 2:
        mregs, hregs = ["r6", "r7"], ["r8", "r9"]
    else:
        mregs, hregs = (["r15"] if unroll else ["r4"]), ["r8"]

    def step():
        if not unroll:
            e("bit #1, r12")
        e("subc r13, r13")
        if w == 1:
            e("and %s, r13" % mregs[0])
            e("add r13, r8")
            e("rrc r8")
            e("rrc r12")
        else:
            for i, (mr, hr) in enumerate(zip(mregs, hregs)):
                e("mov %s, r14" % mr)
                e("bic r13, r14")
                e("%s r14, %s" % ("add" if i == 0 else "addc", hr))
            for hr in reversed(hregs):
                e("rrc %s" % hr)
            e("rrc r12")

    e("%d:" % (300 + w))
    if w == 1:
        e("inv r12")
    if unroll:
        e("rra r12")
        for _ in range(16):
            step()
    else:
        e("mov #4, r15")
        e("1:")
        for _ in range(4):
            step()
        e("dec r15")
        e("jnz 1b")
    e(RET)


def sw_sqr_leaf(e, w, unroll, helpers):
    """Symmetric w-word software square (w in {2, 3, 4}): r12 = out (2w words),
    r13 = a (w words). Clobbers r4..r15; uses zero stack frames (r11 holds out).
    Phase 1 computes the upper triangle U[1..2w-2] with w-1 shrinking rows
    (1 + ... + (w-1) = w(w-1)/2 word-rows). Phase 2 doubles U and adds a[i]^2."""
    A = SWA[4 - w:]  # top-aligned: w=4 -> r4..r7, w=3 -> r5..r7, w=2 -> r6..r7
    e("%d:" % (200 + w))
    e("%s r12, r11" % MOVA)
    for i in range(w):
        e("mov %d(r13), %s" % (2 * i, A[i]))

    # Phase 1: upper triangle rows i = 0 .. w-2, row width k = w - 1 - i
    for i in range(w - 1):
        k = w - 1 - i
        helpers.add(k)
        if i == 0:
            for j in range(k):
                e("clr %s" % SWH[j])
        else:
            # Carry-in from previous row (width k+1) sits in SWH[1..k]
            for j in range(k):
                e("mov %s, %s" % (SWH[j + 1], SWH[j]))
        e("mov %s, r12" % A[i])
        if k == 1:
            if unroll:
                e("mov r7, r15")
                e("%s #301f" % CALL)
            elif w == 4:
                # r4 holds a[0] (needed in Phase 2); park it in unused out[0]
                e("mov r4, 0(r11)")
                e("mov r7, r4")
                e("%s #301f" % CALL)
                e("mov 0(r11), r4")
            else:
                e("mov r7, r4")
                e("%s #301f" % CALL)
        else:
            e("%s #%df" % (CALL, 300 + k))
        e("mov r12, %d(r11)" % (2 * (2 * i + 1)))
        e("mov r8, %d(r11)" % (2 * (2 * i + 2)))

    # Phase 2: double U[1..2w-2] and add diagonal squares a[0..w-1]^2
    # r9 = doubling carry (0/1), r10 = addition carry (0/1).
    helpers.add(1)
    e("clr r9")
    e("clr r10")
    for i in range(w):
        e("clr r8")
        e("mov %s, r12" % A[i])
        if unroll:
            e("mov %s, r15" % A[i])
        elif A[i] != "r4":
            e("mov %s, r4" % A[i])
        e("%s #301f" % CALL)
        if i == 0:
            e("mov r12, 0(r11)")
            e("mov 2(r11), r13")
            e("rla r13")
            e("adc r9")
            e("add r8, r13")
            e("adc r10")
            e("mov r13, 2(r11)")
        elif i < w - 1:
            e("mov %d(r11), r13" % (4 * i))
            e("mov %d(r11), r14" % (4 * i + 2))
            e("rra r9")
            e("rlc r13")
            e("rlc r14")
            e("adc r9")
            e("rra r10")
            e("addc r12, r13")
            e("addc r8, r14")
            e("adc r10")
            e("mov r13, %d(r11)" % (4 * i))
            e("mov r14, %d(r11)" % (4 * i + 2))
        else:
            e("mov %d(r11), r13" % (4 * i))
            e("rra r9")
            e("rlc r13")
            e("adc r9")
            e("rra r10")
            e("addc r12, r13")
            e("addc r9, r8")
            e("mov r13, %d(r11)" % (4 * i))
            e("mov r8, %d(r11)" % (4 * i + 2))
    e(RET)


def sw_combine_sqr(e, n, m, h, Z1, SO):
    """out[m..] += L + H - Z1 (Z1 = |A_l - A_h|^2 >= 0 is always subtracted):
    Z1 = L - Z1 (r14 = -borrow in {0, -1}), (r14:Z1) += H (now r14 in {0, 1}),
    then out[m..] += (r14:Z1)."""
    e("%s %s(r1), r15" % (MOVA, SO))
    for i in range(2 * m):
        e("mov %d(r15), r13" % (2 * i))
        e("%s %d(r1), r13" % ("sub" if i == 0 else "subc", Z1 + 2 * i))
        e("mov r13, %d(r1)" % (Z1 + 2 * i))
    e("subc r14, r14")
    for i in range(2 * h):
        e("%s %d(r15), %d(r1)" % ("add" if i == 0 else "addc", 4 * m + 2 * i, Z1 + 2 * i))
    for i in range(2 * h, 2 * m):
        e("adc %d(r1)" % (Z1 + 2 * i))
    e("adc r14")
    for i in range(2 * m):
        e("%s %d(r1), %d(r15)" % ("add" if i == 0 else "addc", Z1 + 2 * i, 2 * (m + i)))
    if 3 * m < 2 * n:
        e("addc r14, %d(r15)" % (2 * 3 * m))
        for i in range(3 * m + 1, 2 * n):
            e("adc %d(r15)" % (2 * i))


def sw_karatsuba_sqr(e, n, sub):
    """One subtractive Karatsuba squaring step on n words (m = ceil(n/2), h = n - m).
    Frame: |A_l - A_h| (m words), Z1 (2m words), saved out and a pointers."""
    m, h = (n + 1) // 2, n // 2
    DA, Z1 = 0, 2 * m
    SO, SA = "(%d)" % (6 * m), "(%d+%s)" % (6 * m, PS)
    frame = "(%d+2*%s)" % (6 * m, PS)
    e("%d:" % (100 + n))
    e("%s #%s, r1" % (SUBA, frame))
    e("%s r12, %s(r1)" % (MOVA, SO))
    e("%s r13, %s(r1)" % (MOVA, SA))
    # L = A_l^2 -> out[0 .. 2m-1]
    e("%s #%s" % (CALL, sub(m)))
    # H = A_h^2 -> out[2m .. 2n-1]
    e("%s %s(r1), r12" % (MOVA, SO))
    e("%s #%d, r12" % (ADDA, 4 * m))
    e("%s %s(r1), r13" % (MOVA, SA))
    e("%s #%d, r13" % (ADDA, 2 * m))
    e("%s #%s" % (CALL, sub(h)))
    # DA = |A_l - A_h|
    e("%s %s(r1), r14" % (MOVA, SA))
    R = sw_absdiff(e, "r14", m, h, "r12", "r13")
    for i in range(m):
        e("mov %s, %d(r1)" % (R[i], DA + 2 * i))
    # Z1 = |A_l - A_h|^2
    e("%s r1, r12" % MOVA)
    e("%s #%d, r12" % (ADDA, Z1))
    e("%s r1, r13" % MOVA)
    e("%s #%s" % (CALL, sub(m)))
    sw_combine_sqr(e, n, m, h, Z1, SO)
    e("%s #%s, r1" % (ADDA, frame))
    e(RET)


def sw_square(n, unroll):
    """n-word software square: Karatsuba down to symmetric leaves of at most 4 words."""
    need = []

    def sub(k):
        if k not in need:
            need.append(k)
        return "%df" % ((200 + k) if k <= 4 else (100 + k))

    L = []
    e = L.append
    e("%s #%s" % (CALL, sub(n)))
    e("%s #99f" % BR)
    done = 0
    while done < len(need):
        k = need[done]
        done += 1
        if k > 4:
            sw_karatsuba_sqr(e, k, sub)
    helpers = set()
    for k in sorted([k for k in need if k <= 4], reverse=True):
        sw_sqr_leaf(e, k, unroll, helpers)
    for w in sorted(helpers, reverse=True):
        sw_sqr_row_helper(e, w, unroll)
    e("99:")
    return L


# ---- MPY32 (uECC_MSP430_HWMULT == 32): product scanning on 32-bit digits ----
MPY32L, MPY32H = '" uECC_MSP430_MPY32L "', '" uECC_MSP430_MPY32H "'
MAC32L, MAC32H = '" uECC_MSP430_MAC32L "', '" uECC_MSP430_MAC32H "'
OP2L, OP2H = '" uECC_MSP430_OP2L "', '" uECC_MSP430_OP2H "'
RES = ['" uECC_MSP430_RES%d "' % i for i in range(4)]


def _mpy32_recache(e, cache, pairs_regs, uses, k, n_cols):
    """Belady-style register-pair cache update for MPY32 left dwords.
    A cached hit saves ~5 cycles over an uncached miss, while reloading a pair
    costs 6 cycles, so reload when another dword has at least 2 more remaining
    uses (counting from column k through n_cols - 1)."""
    rem = {}
    for kk in range(k, n_cols):
        for i in uses(kk):
            rem[i] = rem.get(i, 0) + 1
    # Prefer dwords used in column k itself, then highest remaining uses.
    cur = set(uses(k))
    want = sorted(rem, key=lambda i: (-(rem[i]), 0 if i in cur else 1, i))[:len(pairs_regs)]
    for old in sorted([i for i in cache if i not in want], key=lambda i: rem.get(i, 0)):
        cand = [i for i in want if i not in cache]
        if not cand:
            break
        new = max(cand, key=lambda i: (rem[i], 1 if i in cur else 0))
        if rem[new] - rem.get(old, 0) >= 2:
            rp = cache.pop(old)
            e("mov %d(r13), %s" % (4 * new, rp[0]))
            e("mov %d(r13), %s" % (4 * new + 2, rp[1]))
            cache[new] = rp


def _mpy32_end_column(e, k):
    """End-of-column drain for MPY32.
    RES0 is ready 3 cycles after OP2L (already ready after OP2H); reading RES0
    into out[2k] takes 6 cycles and RES1 into out[2k+1] takes 6 cycles, so
    SUMEXT, RES2, and RES3 are all ready before they are read/overwritten --
    zero nops needed even when OP2L/OP2H were written from registers."""
    e("mov %s, %d(r12)" % (RES[0], 4 * k))
    e("mov %s, %d(r12)" % (RES[1], 4 * k + 2))
    if k > 0:
        e("add %s, r15" % SUMEXT)
    e("mov %s, %s" % (RES[2], RES[0]))
    e("mov %s, %s" % (RES[3], RES[1]))
    if k > 0:
        e("mov r15, %s" % RES[2])
        e("clr r15")
    else:
        e("mov #0, %s" % RES[2])
    e("mov #0, %s" % RES[3])


def mult32(n):
    """n x n words (n even) with 32x32 MAC operations: RES3:RES0 holds the column sum and
    the carried-in window, the carries out of RES (SUMEXT) are counted in r15; at the end of
    a column RES1:RES0 is stored and RES shifts down 32 bits.
    Latency scheduling (SLAU208 Table 25-6, CPUXv2 timing):
    - 32x32 completes at max(t_OP2L + 11, t_OP2H + 6): rem = 6 after @r14+ -> OP2H (5 cyc),
      or rem = 8 after reg -> OP2H (3 cyc).
    - Writing MAC32L takes 3 cycles (write occurs at cycle 3) and does not alter SUMEXT, so
      placing MAC32L before 'add SUMEXT, r15' absorbs 3 cycles of rem.
    - For cached left dwords with a pending MAC, @r14+ is preloaded into r10:r11 (4 cycles)
      inside the wait slot, eliminating all nops when rem == 6 (1 nop when rem == 8) and
      cutting OP2L/OP2H writes from 10 cycles to 6.
    - At column end, storing RES0 and RES1 first (6 + 6 cycles) eliminates all end-of-column
      nops. r12 = result, r13 = left, r14 = right (streamed)."""
    d = n // 2
    n_cols = 2 * d - 1
    L = []
    e = L.append
    pairs_regs = [("r4", "r5"), ("r6", "r7"), ("r8", "r9")]
    cache = {}  # dword index -> register pair

    def uses(k):
        return range(max(0, k - d + 1), min(k, d - 1) + 1) if k < n_cols else []

    e("clr r15")
    for i, rp in enumerate(pairs_regs):
        e("mov %d(r13), %s" % (4 * i, rp[0]))
        e("mov %d(r13), %s" % (4 * i + 2, rp[1]))
        cache[i] = rp

    pending = False  # a MAC result whose SUMEXT is still to be added
    rem = 6          # cycles after previous OP2H until MPY32 result/SUMEXT complete
    first = True
    ypos = 0
    for k in range(n_cols):
        _mpy32_recache(e, cache, pairs_regs, uses, k, n_cols)
        ihi, ilo = min(k, d - 1), max(0, k - d + 1)
        prs = [(i, k - i) for i in range(ihi, ilo - 1, -1)]
        jl = prs[0][1]
        dd = 4 * (jl - ypos)
        if dd > 0:
            e("%s #%d, r14" % (ADDA, dd))
        elif dd < 0:
            e("%s #%d, r14" % (SUBA, -dd))
        for (i, j) in prs:
            if i in cache:
                al, ah = cache[i]
                if pending:
                    # Preload OP2L:OP2H into r10:r11 (4 cycles) during the MPY32 wait slot;
                    # MAC32L takes 3 cycles (writes at cycle 3), so 4 + 3 >= 6 (0 nops) and
                    # 5 + 3 >= 8 (1 nop).
                    e("mov @r14+, r10")
                    e("mov @r14+, r11")
                    for _ in range(max(0, rem - 7)):
                        e("nop")
                    e("mov %s, %s" % (al, MAC32L))
                    e("add %s, r15" % SUMEXT)
                    e("mov %s, %s" % (ah, MAC32H))
                    e("mov r10, %s" % OP2L)
                    e("mov r11, %s" % OP2H)
                    rem = 8
                else:
                    if first:
                        e("mov %s, %s" % (al, MPY32L))
                        e("mov %s, %s" % (ah, MPY32H))
                        first = False
                    else:
                        e("mov %s, %s" % (al, MAC32L))
                        e("mov %s, %s" % (ah, MAC32H))
                    e("mov @r14+, %s" % OP2L)
                    e("mov @r14+, %s" % OP2H)
                    rem = 6
            else:
                # Uncached left dword: loading r10:r11 takes 6 cycles, so MAC32L finishes
                # at cycle 9 >= max(6, 8) -> zero nops needed.
                e("mov %d(r13), r10" % (4 * i))
                e("mov %d(r13), r11" % (4 * i + 2))
                if first:
                    e("mov r10, %s" % MPY32L)
                    e("mov r11, %s" % MPY32H)
                    first = False
                else:
                    e("mov r10, %s" % MAC32L)
                    if pending:
                        e("add %s, r15" % SUMEXT)
                    e("mov r11, %s" % MAC32H)
                e("mov @r14+, %s" % OP2L)
                e("mov @r14+, %s" % OP2H)
                rem = 6
            pending = k > 0
        ypos = prs[-1][1] + 1
        _mpy32_end_column(e, k)
        pending = False
    e("mov %s, %d(r12)" % (RES[0], 4 * n_cols))
    e("mov %s, %d(r12)" % (RES[1], 4 * n_cols + 2))
    return L


def square32(n):
    """n-word squaring (n even) with 32x32 MAC operations, without a doubling pass: with
    W = 2^32, digits x_i and D = 2 * x (digits D[1..d] kept on the stack, skipping unused
    D[0] and leaving D[1] bit 0 clear so E_1 = D_1),
      x^2 = sum_i (x_i^2 W^2i + x_i E_{i+1} W^(2i+1) + sum_{j >= i+2} x_i D_j W^(i+j)),
    where E_{i+1} = D_{i+1} with bit 0 cleared. Uses the same MPY32 latency scheduling as
    mult32, with 3 cached left dwords in r4..r9 and r10:r11 as scratch."""
    d = n // 2
    n_cols = 2 * d - 1
    L = []
    e = L.append
    pairs_regs = [("r4", "r5"), ("r6", "r7"), ("r8", "r9")]
    cache = {}
    frame = 4 * d  # D[1..d] at offsets 0 .. 4*(d-1) on the stack (D[0] is never read)

    def raw_items(k):
        it = []
        if k % 2 == 0:
            it.append((k // 2, "x", None))
        elif (k - 1) // 2 <= d - 2:
            j = (k + 1) // 2
            # D[1] already has bit 0 cleared (rla started at x[1]), so j == 1 is plain "d".
            it.append(((k - 1) // 2, "d" if j == 1 else "e", j))
        for i in range((k - 2) // 2, max(0, k - d) - 1, -1):
            it.append((i, "d", k - i))
        return it

    def uses(k):
        return [i for (i, _, _) in raw_items(k)] if k < n_cols else []

    # Build D[1..d] = (2 * x) >> 32 (with bit 0 of D[1] = 0) on the stack, streaming x
    # with @r14+ (2 cyc/word instead of 3) and preloading x[0..2] into r4..r9.
    e("%s #%d, r1" % (SUBA, frame))
    e("%s r13, r14" % MOVA)
    e("mov @r14+, r4")
    e("mov @r14+, r5")
    for t in range(2, 2 * d):
        # Also populate r6..r9 with x[1..2] as we stream past them.
        if t == 2:
            e("mov @r14+, r6")
            e("mov r6, r11")
        elif t == 3:
            e("mov @r14+, r7")
            e("mov r7, r11")
        elif t == 4:
            e("mov @r14+, r8")
            e("mov r8, r11")
        elif t == 5:
            e("mov @r14+, r9")
            e("mov r9, r11")
        else:
            e("mov @r14+, r11")
        e("%s r11" % ("rla" if t == 2 else "rlc"))
        e("mov r11, %d(r1)" % (2 * (t - 2)))
    e("clr r11")
    e("rlc r11")
    e("mov r11, %d(r1)" % (4 * (d - 1)))
    e("mov #0, %d(r1)" % (4 * (d - 1) + 2))
    e("%s r1, r14" % MOVA)
    e("clr r15")
    cache[0], cache[1], cache[2] = ("r4", "r5"), ("r6", "r7"), ("r8", "r9")

    pending = False
    rem = 6
    first = True
    ypos = 1  # D digit index r14 points at (offset 0 = D[1])
    for k in range(n_cols):
        _mpy32_recache(e, cache, pairs_regs, uses, k, n_cols)
        its = raw_items(k)
        # In even columns with >= 2 items, place an uncached "x" item LAST (its 6-cycle load
        # absorbs the previous wait, and column-end RES0/RES1 stores absorb its rem = 8);
        # keep a cached "x" item FIRST (0 nops for "x" itself, <= 1 nop on the next item).
        if len(its) >= 2 and its[0][1] == "x" and its[0][0] not in cache:
            its = its[1:] + [its[0]]
        js = [j for (_, kind, j) in its if kind != "x"]
        if js:
            dd = 4 * (js[0] - ypos)
            if dd > 0:
                e("%s #%d, r14" % (ADDA, dd))
            elif dd < 0:
                e("%s #%d, r14" % (SUBA, -dd))
            ypos = js[-1] + 1
        for (i, kind, j) in its:
            if kind == "x":
                if i in cache:
                    al, ah = cache[i]
                    if pending:
                        for _ in range(max(0, rem - 3)):
                            e("nop")
                        e("mov %s, %s" % (al, MAC32L))
                        e("add %s, r15" % SUMEXT)
                        e("mov %s, %s" % (ah, MAC32H))
                    else:
                        if first:
                            e("mov %s, %s" % (al, MPY32L))
                            e("mov %s, %s" % (ah, MPY32H))
                            first = False
                        else:
                            e("mov %s, %s" % (al, MAC32L))
                            e("mov %s, %s" % (ah, MAC32H))
                    e("mov %s, %s" % (al, OP2L))
                    e("mov %s, %s" % (ah, OP2H))
                else:
                    e("mov %d(r13), r10" % (4 * i))
                    e("mov %d(r13), r11" % (4 * i + 2))
                    if first:
                        e("mov r10, %s" % MPY32L)
                        e("mov r11, %s" % MPY32H)
                        first = False
                    else:
                        e("mov r10, %s" % MAC32L)
                        if pending:
                            e("add %s, r15" % SUMEXT)
                        e("mov r11, %s" % MAC32H)
                    e("mov r10, %s" % OP2L)
                    e("mov r11, %s" % OP2H)
                rem = 8
            elif kind == "e":
                # "e" is always item 0 of an odd column >= 3, so pending is always False.
                assert not pending
                e("mov @r14+, r10")
                e("bic #1, r10")
                if i in cache:
                    al, ah = cache[i]
                    e("mov %s, %s" % (al, MAC32L))
                    e("mov %s, %s" % (ah, MAC32H))
                else:
                    e("mov %d(r13), %s" % (4 * i, MAC32L))
                    e("mov %d(r13), %s" % (4 * i + 2, MAC32H))
                e("mov r10, %s" % OP2L)
                e("mov @r14+, %s" % OP2H)
                rem = 6
            else:  # kind == "d"
                if i in cache:
                    al, ah = cache[i]
                    if pending:
                        e("mov @r14+, r10")
                        e("mov @r14+, r11")
                        for _ in range(max(0, rem - 7)):
                            e("nop")
                        e("mov %s, %s" % (al, MAC32L))
                        e("add %s, r15" % SUMEXT)
                        e("mov %s, %s" % (ah, MAC32H))
                        e("mov r10, %s" % OP2L)
                        e("mov r11, %s" % OP2H)
                        rem = 8
                    else:
                        e("mov %s, %s" % (al, MAC32L))
                        e("mov %s, %s" % (ah, MAC32H))
                        e("mov @r14+, %s" % OP2L)
                        e("mov @r14+, %s" % OP2H)
                        rem = 6
                else:
                    e("mov %d(r13), r10" % (4 * i))
                    e("mov %d(r13), r11" % (4 * i + 2))
                    e("mov r10, %s" % MAC32L)
                    if pending:
                        e("add %s, r15" % SUMEXT)
                    e("mov r11, %s" % MAC32H)
                    e("mov @r14+, %s" % OP2L)
                    e("mov @r14+, %s" % OP2H)
                    rem = 6
            pending = k > 0
        _mpy32_end_column(e, k)
        pending = False
    e("mov %s, %d(r12)" % (RES[0], 4 * n_cols))
    e("mov %s, %d(r12)" % (RES[1], 4 * n_cols + 2))
    e("%s #%d, r1" % (ADDA, frame))
    return L


def macro(name, lines):
    out = ["#define %s \\" % name]
    for l in lines:
        out.append('    "%s \\n\\t" \\' % l)
    out.append("")
    return "\n".join(out) + "\n"


HEADER = """/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

/* Generated by scripts/mult_msp430.py - do not edit. */

/* Unrolled MSP430 multiply/square bodies for uECC_OPTIMIZATION_LEVEL >= 3. On entry
 * r12 = result, r13 = left (r14 = right for multiply); they use r4..r15.
 * Hardware multiplier (MPY16), product scanning with RES as the column accumulator:
 *   uECC_MSP430_MULT_N: up to 5 left words in registers (reloaded as the columns move
 *     on), right streamed with @r14+.
 *   uECC_MSP430_SQUARE_N: each column sums its cross products once and adds them twice.
 * MPY32 (32-bit digits, RES3..RES0 as the column accumulator):
 *   uECC_MSP430_MULT32_N: product scanning, a few left digits in registers.
 *   uECC_MSP430_SQUARE32_N: the products of x^2 written with D = 2 * x (see
 *     square32 in the generator), about half of those of a multiplication.
 * Software multiplication (constant-time shift and add):
 *   uECC_MSP430_SWMULT_N: subtractive Karatsuba,
 *     A * B = L + W^m (L + H - (-1)^s |A_l - A_h| |B_l - B_h|) + W^2m H,
 *     down to 2..4-word schoolbook leaves that multiply the whole left operand (in
 *     registers) by one bit of right[j] per step. Uses a stack frame per level.
 *   uECC_MSP430_SWMULT_UNROLLED_N: the same with the 16 bit steps of a leaf row unrolled
 *     (in a subroutine shared by the rows of the leaf).
 */

"""

if __name__ == "__main__":
    s = HEADER
    for n in (10, 12, 14, 16):
        s += macro("uECC_MSP430_MULT_%d" % n, direct_mult(n))
        s += macro("uECC_MSP430_SQUARE_%d" % n, direct_square(n))
        s += macro("uECC_MSP430_MULT32_%d" % n, mult32(n))
        s += macro("uECC_MSP430_SQUARE32_%d" % n, square32(n))
        s += macro("uECC_MSP430_SWMULT_%d" % n, sw_mult(n, False))
        s += macro("uECC_MSP430_SWMULT_UNROLLED_%d" % n, sw_mult(n, True))
        s += macro("uECC_MSP430_SWSQUARE_%d" % n, sw_square(n, False))
        s += macro("uECC_MSP430_SWSQUARE_UNROLLED_%d" % n, sw_square(n, True))
    with open(sys.argv[1], "w") as f:
        f.write(s)
