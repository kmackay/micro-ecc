#!/usr/bin/env python3
"""Generates asm_dspic33a_mult_square.inc: fully unrolled multiplication, squaring, and
constant-time modAdd/modSub for the dsPIC33A (uECC_dspic33a, XC-DSC) for 5, 6, 7 and 8 words,
as GCC inline assembly with fixed registers. Usage: mult_dspic33a.py <output file>"""
import sys

out = []
def emit(s=""):
    out.append(s)

SIZES = (5, 6, 7, 8)
COND = {5: "uECC_SUPPORTS_160", 6: "uECC_SUPPORTS_192", 7: "uECC_SUPPORTS_224",
        8: "uECC_SUPPORTS_256"}


def func(kind, n, args, regs, comment, body, max_reg=13):
    emit(comment)
    emit("__attribute__((noinline))")
    emit(f"static void vli_{kind}_{n}({args}) {{")
    for r in regs:
        emit(f"    {r}")
    emit("    __asm__ volatile (")
    for item in body:
        if item.startswith("/*"):
            emit("        " + item)
        else:
            emit(f'        "{item} \\n\\t"')
    names = [r.split("__asm__(")[1][1:3].rstrip('"') for r in regs]
    emit("        : " + ", ".join(f'"+r" ({nm})' for nm in names))
    emit("        :")
    clob = [f'"w{i}"' for i in range(3, max_reg + 1) if f"w{i}" not in names]
    emit("        : " + ", ".join(clob) + ', "cc", "memory"')
    emit("    );")
    emit("}")

class Acc:
    """96-bit column accumulator in three rotating registers (r0 = low word)."""
    def __init__(self, regs):
        self.r = list(regs)
    def add(self, p0, p1):
        r0, r1, r2 = self.r
        return [f"add.l {p0}, {r0}, {r0}", f"addc.l {p1}, {r1}, {r1}", f"addc.l {r2}, #0, {r2}"]
    def next_column(self, store_word):
        r0, r1, r2 = self.r
        self.r = [r1, r2, r0]
        return [f"mov.l {r0}, [w0+{4 * store_word}]", f"clr.l {r0}"]

def order_columns(cols):
    """cols: per column, the (contiguous) word indices of the operand read through W2. Returns them
    in the order that starts next to where the previous column ended (boustrophedon), so that W2
    only moves by one word between accesses."""
    q, seqs = 0, []
    for js in cols:
        if not js:
            seqs.append([])
            continue
        lo, hi = min(js), max(js)
        seq = sorted(js) if abs(lo - q) <= abs(hi - q) else sorted(js, reverse=True)
        seqs.append(seq)
        q = seq[-1]
    return seqs

def walk(seqs):
    """Addressing of each access of W2: post-increment/decrement ([W2++] / [W2--], or [W2]) towards
    the next access (MPLAB's simulator mishandles pre-modified operands of MULUU.d, so only
    post-modified forms are used). Returns (initial seek lines, per column: list of (j, operand,
    seek lines after the access)); seeks are only needed when the next word isn't adjacent."""
    flat = [(c, j) for c, seq in enumerate(seqs) for j in seq]
    def seek(d):
        return [f"add.l w2, #{4 * d}, w2" if d > 0 else f"sub.l w2, #{-4 * d}, w2"] if d else []
    init = seek(flat[0][1]) if flat else []
    out = [[] for _ in seqs]
    for idx, (c, j) in enumerate(flat):
        nxt = flat[idx + 1][1] if idx + 1 < len(flat) else j
        d = nxt - j
        if d == 1:
            out[c].append((j, "[w2++]", []))
        elif d == -1:
            out[c].append((j, "[w2--]", []))
        else:
            out[c].append((j, "[w2]", seek(d)))
    return init, out

# Mult: left words cached in W3-W8 (the rest loaded into W12 just before use), right words read
# through W2 (which walks over right, see walk()),
# product in W13:W12, accumulator W9-W11.
CACHE = ["w3", "w4", "w5", "w6", "w7", "w8"]
P0, P1 = "w12", "w13"

def mult(n):
    acc = Acc(["w9", "w10", "w11"])
    cached = min(n, len(CACHE))
    body = [f"/* Cache left[0..{cached - 1}]. */"]
    for i in range(cached):
        body.append(f"mov.l [w1+{4 * i}], {CACHE[i]}")
    body += [f"clr.l {r}" for r in acc.r]
    seqs = order_columns([[k - i for i in range(max(0, k - n + 1), min(k, n - 1) + 1)]
                          for k in range(2 * n - 1)])
    init, acc_plan = walk(seqs)
    body = body[:1] + init + body[1:]
    pending = []
    for k in range(2 * n - 1):
        body.append(f"/* Column {k}. */")
        body += pending
        for j, src, post in acc_plan[k]:
            i = k - j
            if i < cached:
                body.append(f"muluu.d {CACHE[i]}, {src}, {P0}")
            else:
                body += [f"mov.l [w1+{4 * i}], {P0}", f"muluu.d {P0}, {src}, {P0}"]
            body += acc.add(P0, P1) + post
        pending = acc.next_column(k)
    # Store the last column and the top word (the new low accumulator register).
    body += [pending[0], f"mov.l {acc.r[0]}, [w0+{4 * (2 * n - 1)}]"]
    func("mult", n, "uint32_t *result, const uint32_t *left, const uint32_t *right",
         ['register uint32_t *w0 __asm__("w0") = result;',
          'register const uint32_t *w1 __asm__("w1") = left;',
          'register const uint32_t *w2 __asm__("w2") = right;'],
         f"/* result = left * right, {n} words (result must not overlap left or right). */", body)

# Square: left words cached in W10-W13 (the rest loaded into W8 just before use), the other
# operand read through W2 (which walks over left). Column k: X = sum of the cross products
# left[i] * left[k - i] (i < k - i; product in W9:W8), then T = 2 X + left[k/2]^2 (k even) + A,
# where A (two words) is the carry from the previous column; X and A rotate over W3-W7.
SQ_CACHE = ["w10", "w11", "w12", "w13"]
SP0, SP1 = "w8", "w9"

def square(n):
    cached = min(n, len(SQ_CACHE))
    def opnd(i):
        if i < cached:
            return [], SQ_CACHE[i]
        return [f"mov.l [w1+{4 * i}], {SP0}"], SP0
    body = [f"/* Cache left[0..{cached - 1}]. */"]
    for i in range(cached):
        body.append(f"mov.l [w1+{4 * i}], {SQ_CACHE[i]}")
    pool = ["w3", "w4", "w5", "w6", "w7"]
    A = None                                   # carry registers (low, high) or None (zero)
    cols = []
    for k in range(2 * n - 1):
        i0 = max(0, k - n + 1)
        ilast = (k - 1) // 2
        cross = list(range(i0, ilast + 1)) if ilast >= i0 else []
        cols.append((k, i0, cross))
    seqs = order_columns([[k - i for i in cross] for k, i0, cross in cols])
    init, acc_plan = walk(seqs)
    body += init
    for idx, (k, i0, cross) in enumerate(cols):
        body.append(f"/* Column {k}. */")
        free = [r for r in pool if A is None or r not in A]
        x0, x1, x2 = free[:3]
        haveX = False
        for m, (j, src, post) in enumerate(acc_plan[idx]):
            i = k - j
            ld, a = opnd(i)
            body += ld
            if m == 0:
                body += [f"muluu.d {a}, {src}, {SP0}", f"mov.l {SP0}, {x0}", f"mov.l {SP1}, {x1}",
                         f"clr.l {x2}"] + post
                haveX = True
            else:
                body += [f"muluu.d {a}, {src}, {SP0}", f"add.l {SP0}, {x0}, {x0}",
                         f"addc.l {SP1}, {x1}, {x1}", f"addc.l {x2}, #0, {x2}"] + post
        if haveX:
            body += [f"add.l {x0}, {x0}, {x0}", f"addc.l {x1}, {x1}, {x1}", f"addc.l {x2}, {x2}, {x2}"]
        sq = []
        if k % 2 == 0:
            ld, a = opnd(k // 2)
            sq = ld + [f"muluu.d {a}, {a}, {SP0}"]
        if not haveX:
            # T = square (k even) + A.
            if sq:
                body += sq + [f"mov.l {SP0}, {x0}", f"mov.l {SP1}, {x1}", f"clr.l {x2}"]
            else:
                body += [f"clr.l {x0}", f"clr.l {x1}", f"clr.l {x2}"]
            sq = []
        if A is not None:
            body += [f"add.l {A[0]}, {x0}, {x0}", f"addc.l {A[1]}, {x1}, {x1}", f"addc.l {x2}, #0, {x2}"]
        if sq:
            body += sq + [f"add.l {SP0}, {x0}, {x0}", f"addc.l {SP1}, {x1}, {x1}", f"addc.l {x2}, #0, {x2}"]
        body.append(f"mov.l {x0}, [w0+{4 * k}]")
        A = (x1, x2)
    body.append(f"mov.l {A[0]}, [w0+{4 * (2 * n - 1)}]")
    func("square", n, "uint32_t *result, const uint32_t *left",
         ['register uint32_t *w0 __asm__("w0") = result;',
          'register const uint32_t *w1 __asm__("w1") = left;',
          'register const uint32_t *w2 __asm__("w2") = left;'],
         f"/* result = left^2, {n} words (result must not overlap left). */", body)

# Modular addition / subtraction (constant time; left, right < mod; result may alias left and/or
# right but not mod), with the intermediate value in W4-W11.
def modaddsub_ct(n, add):
    S = [f"w{4 + i}" for i in range(n)]
    T, M = "w12", "w13"
    body = [f"clr.l {M}"]
    op1 = ("add", "addc") if add else ("sub", "subb")
    body.append("/* S = left + right (carry c). */" if add else "/* S = left - right (borrow b). */")
    for i in range(n):
        body += [f"mov.l [w1+{4 * i}], {S[i]}", f"{op1[0] if i == 0 else op1[1]}.l {S[i]}, [w2++], {S[i]}"]
    if add:
        body += [f"addc.l {M}, #0, {M}", "/* Borrow b of S - mod (read-only). */"]
        for i in range(n):
            body.append(f"{'sub' if i == 0 else 'subb'}.l {S[i]}, [w3++], {T}")
        body += ["/* mask = -(c | !b): v = c + !b, mask = -((v + 1) >> 1). */",
                 f"addc.l {M}, #0, {T}", f"add.l {T}, #1, {T}", f"lsr.l {T}, #1, {T}",
                 f"subr.l {T}, #0, {M}", "/* result = S - (mod & mask). */"]
        for i in range(n):
            body += [f"mov.l [w3-{4 * (n - i)}], {T}", f"and.l {T}, {M}, {T}",
                     f"{'sub' if i == 0 else 'subb'}.l {S[i]}, {T}, [w0++]"]
    else:
        body += [f"subb.l {M}, {M}, {M}", "/* mask = -b; result = S + (mod & mask). */"]
        for i in range(n):
            body += [f"mov.l [w3+{4 * i}], {T}", f"and.l {T}, {M}, {T}",
                     f"{'add' if i == 0 else 'addc'}.l {S[i]}, {T}, [w0++]"]
    name = "modAdd" if add else "modSub"
    func(name, n, "uint32_t *result, const uint32_t *left, const uint32_t *right, const uint32_t *mod",
         ['register uint32_t *w0 __asm__("w0") = result;',
          'register const uint32_t *w1 __asm__("w1") = left;',
          'register const uint32_t *w2 __asm__("w2") = right;',
          'register const uint32_t *w3 __asm__("w3") = mod;'],
         f"/* result = (left {'+' if add else '-'} right) % mod, {n} words, constant time. */", body)

def modaddsub_vt(n, add):
    S = [f"w{4 + i}" for i in range(n)]
    op1 = ("add", "addc") if add else ("sub", "subb")
    body = ["/* S = left + right (carry c). */" if add else "/* S = left - right (borrow b). */"]
    for i in range(n):
        body += [f"mov.l [w1+{4 * i}], {S[i]}", f"{op1[0] if i == 0 else op1[1]}.l {S[i]}, [w2++], {S[i]}"]
    if add:
        body += ["bra c, 1f", "/* Compare S vs mod from MSB down (w1 is dead). */"]
        for i in range(n - 1, -1, -1):
            off = f"+{4 * i}" if i > 0 else ""
            body += [f"mov.l [w3{off}], w1", f"cp.l {S[i]}, w1", "bra nc, 2f"]
            if i > 0:
                body.append("bra nz, 1f")
        body.append("1:")
        for i in range(n):
            body.append(f"{'sub' if i == 0 else 'subb'}.l {S[i]}, [w3++], [w0++]")
        body += ["bra 3f", "2:"]
        for i in range(n):
            body.append(f"mov.l {S[i]}, [w0++]")
        body.append("3:")
    else:
        body.append("bra c, 1f")
        for i in range(n):
            body.append(f"{'add' if i == 0 else 'addc'}.l {S[i]}, [w3++], [w0++]")
        body += ["bra 2f", "1:"]
        for i in range(n):
            body.append(f"mov.l {S[i]}, [w0++]")
        body.append("2:")
    name = "modAdd" if add else "modSub"
    func(name, n, "uint32_t *result, const uint32_t *left, const uint32_t *right, const uint32_t *mod",
         ['register uint32_t *w0 __asm__("w0") = result;',
          'register const uint32_t *w1 __asm__("w1") = left;',
          'register const uint32_t *w2 __asm__("w2") = right;',
          'register const uint32_t *w3 __asm__("w3") = mod;'],
         f"/* result = (left {'+' if add else '-'} right) % mod, {n} words, early-branching VT. */", body, max_reg=3 + n)

def main():
    emit("/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */")
    emit("")
    emit("/* Fully unrolled multiplication, squaring, and constant-time modular addition/subtraction for")
    emit("   the dsPIC33A (uECC_dspic33a), one routine per enabled curve size. Generated by")
    emit("   scripts/mult_dspic33a.py. Multiplication/squaring use product scanning (Comba): each column")
    emit("   is summed in a 96-bit accumulator (three rotating registers) with MULUU.d (32x32->64 bits in")
    emit("   a register pair, one cycle for any operands) and ADD/ADDC/ADDC. No branches. */")
    emit("")
    emit("#ifndef _UECC_ASM_DSPIC33A_MULT_SQUARE_H_")
    emit("#define _UECC_ASM_DSPIC33A_MULT_SQUARE_H_")
    emit("")
    for n in SIZES:
        emit(f"#if {COND[n]}")
        emit("#if !uECC_DSPIC33A_DSP")
        mult(n)
        emit("#if uECC_SQUARE_FUNC")
        square(n)
        emit("#endif")
        emit("#endif /* !uECC_DSPIC33A_DSP */")
        emit("#if uECC_CONSTANT_TIME")
        modaddsub_ct(n, True)
        modaddsub_ct(n, False)
        emit("#else")
        modaddsub_vt(n, True)
        modaddsub_vt(n, False)
        emit("#endif")
        emit(f"#endif")
        emit("")
    emit("#endif /* _UECC_ASM_DSPIC33A_MULT_SQUARE_H_ */")
    with open(sys.argv[1], "w") as f:
        f.write("\n".join(out) + "\n")

main()
