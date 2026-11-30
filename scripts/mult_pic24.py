#!/usr/bin/env python3
"""Generates asm_pic24_mult_square.inc: unrolled multiplication and squaring for the 16-bit PICs
(PIC24, dsPIC30, dsPIC33; uECC_WORD_SIZE == 2) for 10, 12, 14 and 16 words, as XC16/XC-DSC inline
assembly (used with uECC_ASM_MULT_UNROLL: default L4+ single-curve / L5+ multi-curve, see asm_pic24.inc).
Usage: mult_pic24.py <output file>"""
import sys

out = []
def emit(s=""):
    out.append(s)

SIZES = [10, 12, 14, 16]
CACHE = ["w7", "w8", "w9", "w10", "w11", "w12", "w13"]   # cached left words
ACC = ["w4", "w5", "w6"]                                  # 48-bit column accumulator
# w0: result pointer, w1: the walking pointer of the second operand, w2:w3: product,
# left pointer saved on the stack ([w15-2]). W14 is not used.

def adjust(lines, reg, delta):
    """reg += delta (bytes, even), using single-cycle ADD/SUB #lit10, Wn."""
    if delta == 0:
        return
    op = "add" if delta > 0 else "sub"
    d = abs(delta)
    assert d <= 1023
    lines.append(f"{op} #{d}, {reg}")

def blocks(rows, nb_max=len(CACHE)):
    """Splits rows (a count) into balanced blocks of at most nb_max."""
    nb = -(-rows // nb_max)
    base, rem = divmod(rows, nb)
    res, i0 = [], 0
    for b in range(nb):
        size = base + (1 if b < rem else 0)
        res.append((i0, size))
        i0 += size
    return res

class Gen:
    """Hybrid product scanning: for each block of up to 7 left words (held in W7-W13), the
    columns k of the block's partial product are summed in the accumulator (products via
    MUL.UU cached, [w1--]) and added into the result words, which w0 walks in order."""
    def __init__(self):
        self.lines = []
        self.rptr = 0      # w1 - operand base, in bytes
        self.wptr = 0      # w0 - result, in bytes
        self.top = -1      # highest result word written so far
        self.acc = list(ACC)

    def set_w0(self, word):
        adjust(self.lines, "w0", 2 * word - self.wptr)
        self.wptr = 2 * word

    def set_w1(self, word):
        adjust(self.lines, "w1", 2 * word - self.rptr)
        self.rptr = 2 * word

    def block(self, i0, size, cols):
        """cols: list of (k, ilo, ihi) for the block's columns, in order."""
        L = self.lines
        # Point w1 at the first column's operand before the loads (no RAW stall).
        first = next(((ilo, k) for k, ilo, ihi in cols if ilo <= ihi), None)
        if first:
            self.set_w1(first[1] - first[0])
        self.set_w0(cols[0][0])
        L.append(f"/* Block: left words {i0}..{i0 + size - 1}. */")
        L.append("mov [w15-2], w2")
        for t in range(size):
            off = 2 * (i0 + t)
            L.append(f"mov [w2+{off}], {CACHE[t]}" if off else f"mov [w2], {CACHE[t]}")
        for a in self.acc:
            L.append(f"mov #0, {a}")
        for idx, (k, ilo, ihi) in enumerate(cols):
            c0, c1, c2 = self.acc
            for i in range(ilo, ihi + 1):
                L += [f"mul.uu {CACHE[i - i0]}, [w1--], w2", f"add {c0}, w2, {c0}",
                      f"addc {c1}, w3, {c1}", f"addc {c2}, #0, {c2}"]
            if ilo <= ihi:
                self.rptr -= 2 * (ihi - ilo + 1)
            # Next column's operand pointer (before the store, so no RAW stall at the next MUL).
            for k2, ilo2, ihi2 in cols[idx + 1:]:
                if ilo2 <= ihi2:
                    self.set_w1(k2 - ilo2)
                    break
            assert self.wptr == 2 * k
            if k <= self.top:
                L += [f"add {c0}, [w0], [w0++]", f"addc {c1}, #0, {c1}", f"addc {c2}, #0, {c2}"]
            else:
                L.append(f"mov {c0}, [w0++]")
            self.wptr += 2
            self.acc = [c1, c2, c0]
            L.append(f"mov #0, {c0}")
        # Final carry word (the next accumulator word is 0).
        k = cols[-1][0] + 1
        assert k > self.top
        L.append(f"mov {self.acc[0]}, [w0++]")
        self.wptr += 2
        self.top = k

def func(kind, n, comment, body, args):
    emit(comment)
    emit("__attribute__((noinline))")
    if kind == "mult":
        emit(f"static void vli_mult_{n}(uECC_word_t *result, const uECC_word_t *left,")
        emit("                         const uECC_word_t *right) {")
    else:
        emit(f"static void vli_square_{n}(uECC_word_t *result, const uECC_word_t *left) {{")
    emit('    register uECC_word_t *w0 __asm__("w0") = result;')
    emit('    register const uECC_word_t *w1 __asm__("w1") = left;')
    if kind == "mult":
        emit('    register const uECC_word_t *w2 __asm__("w2") = right;')
    emit("    __asm__ volatile (")
    for item in body:
        if item.startswith("/*"):
            emit("        " + item)
        else:
            emit(f'        "{item} \\n\\t"')
    if kind == "mult":
        emit('        : "+r" (w0), "+r" (w1), "+r" (w2)')
        clob = ["w3"]
    else:
        emit('        : "+r" (w0), "+r" (w1)')
        clob = ["w2", "w3"]
    clob += ["w4", "w5", "w6"] + CACHE
    emit("        :")
    emit("        : " + "".join(f'"{c}", ' for c in clob) + '"cc", "memory"')
    emit("    );")
    emit("}")

def mult(n):
    g = Gen()
    g.lines += ["/* Save left; w1 walks right. */", "push w1", "mov w2, w1"]
    for i0, size in blocks(n):
        cols = []
        for k in range(i0, i0 + size - 1 + n):
            cols.append((k, max(i0, k - n + 1), min(i0 + size - 1, k)))
        g.block(i0, size, cols)
    assert g.top == 2 * n - 1
    g.lines += ["pop w2"]
    nprod = sum(1 for l in g.lines if l.startswith("mul.uu"))
    assert nprod == n * n
    func("mult", n,
         f"/* Computes result = left * right for {n} words (result must not overlap left or right):\n"
         f"   hybrid product scanning over blocks of up to 7 left words held in registers. */",
         g.lines, None)

def square(n):
    g = Gen()
    g.lines += ["/* Save left; w1 walks left (the second operand). result[0] = 0. */",
                "push w1", "clr [w0++]"]
    g.wptr = 2
    g.top = 0
    # Cross products left[i] * left[j], i < j: rows 0..n-2.
    for i0, size in blocks(n - 1):
        cols = []
        kmax = min(i0 + size - 1 + n - 1, 2 * n - 3)
        for k in range(2 * i0 + 1, kmax + 1):
            cols.append((k, max(i0, k - n + 1), min(i0 + size - 1, (k - 1) // 2)))
        g.block(i0, size, cols)
    assert g.top == 2 * n - 2
    nprod = sum(1 for l in g.lines if l.startswith("mul.uu"))
    assert nprod == n * (n - 1) // 2
    L = g.lines
    L.append("/* result[2n - 1] = 0; result *= 2 (result[0] is 0, so start at word 1). */")
    g.set_w0(2 * n - 1)
    L.append("clr [w0]")
    g.set_w0(1)
    L.append("mov [w15-2], w1")  # fills w0 RAW stall slot before [w0]
    L.append("sl [w0], [w0++]")
    L.append(f"repeat #{2 * n - 3}")
    L.append("rlc [w0], [w0++]")
    g.wptr = 4 * n
    L.append("/* result += left[i]^2 at word 2i (one carry chain). */")
    g.set_w0(0)
    T = ["w4", "w5"]
    L += ["mov [w1], w4", "mul.uu w4, w4, w2"]
    for i in range(n):
        L.append(f"{'add' if i == 0 else 'addc'} w2, [w0], [w0++]")
        if i + 1 < n:
            L.append(f"mov [w1+{2 * (i + 1)}], {T[(i + 1) % 2]}")
        L.append("addc w3, [w0], [w0++]")
        if i + 1 < n:
            t = T[(i + 1) % 2]
            L.append(f"mul.uu {t}, {t}, w2")
    L.append("pop w2")
    func("square", n,
         f"/* Computes result = left^2 for {n} words (result must not overlap left): the cross\n"
         f"   products (hybrid product scanning over blocks of up to 7 left words held in\n"
         f"   registers), doubled, plus the squares. */",
         L, None)

emit("/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */")
emit("")
emit("/* Unrolled multiplication and squaring for the 16-bit PICs (PIC24, dsPIC30, dsPIC33).")
emit("   Generated by scripts/mult_pic24.py. Product scanning in blocks of up to 7 words of left,")
emit("   which are held in W7-W13 while the other operand is read with [w1--] (MUL.UU Wb,[Ws--]),")
emit("   so every product costs 4 instructions (MUL.UU, ADD, ADDC, ADDC) and there are no loops or")
emit("   branches. Each block adds its partial product into the result words in column order.")
emit("   uECC_PIC24_UNROLL(n) (asm_pic24.inc) selects the sizes that are generated. */")
emit("")
emit("#ifndef _UECC_ASM_PIC24_MULT_SQUARE_H_")
emit("#define _UECC_ASM_PIC24_MULT_SQUARE_H_")
for n in SIZES:
    emit("")
    emit(f"#if uECC_PIC24_UNROLL({n})")
    mult(n)
    emit(f"#define uECC_PIC24_MULT_{n} 1")
    emit("")
    emit("#if uECC_SQUARE_FUNC")
    square(n)
    emit(f"#define uECC_PIC24_SQUARE_{n} 1")
    emit("#endif /* uECC_SQUARE_FUNC */")
    emit(f"#endif /* uECC_PIC24_UNROLL({n}) */")
emit("")
emit("#endif /* _UECC_ASM_PIC24_MULT_SQUARE_H_ */")
open(sys.argv[1], "w").write("\n".join(out) + "\n")
