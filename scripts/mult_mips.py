#!/usr/bin/env python3
"""Generates asm_mips_mult_square.inc: unrolled multiplication (and squaring through the same
kernel) for 32-bit MIPS with HI/LO (uECC_mips) for 5, 6, 7 and 8 words, as GCC inline assembly
that assembles both as MIPS32 and as microMIPS (used at uECC_OPTIMIZATION_LEVEL >= 3).
Usage: mult_mips.py <output file>"""
import re
import sys

out = []
def emit(s=""):
    out.append(s)

SIZES = [5, 6, 7, 8]

def kernel(n, square):
    """Product scanning with both operands in registers. Per product: MADDU, then the overflow
    check of the previous product (SLTU, ADDU), then MFHI (two instructions after the MADDU, so
    the MDU latency never stalls, whatever the operand sizes)."""
    A = [f"a{i}" for i in range(n)]
    B = A if square else [f"b{i}" for i in range(n)]
    # The last operand word goes into the pointer register itself.
    regA = {A[i]: (f"%[{A[i]}]" if i < n - 1 else "%[l]") for i in range(n)}
    regB = regA if square else {B[i]: (f"%[{B[i]}]" if i < n - 1 else "%[r]") for i in range(n)}
    H = ["%[h0]", "%[h1]"]
    X, C2 = "%[x]", "%[c2]"
    lines = []
    for i in range(n):
        lines.append(f"lw {regA[A[i]]}, {4 * i}(%[l])")
    if not square:
        for i in range(n):
            lines.append(f"lw {regB[B[i]]}, {4 * i}(%[r])")
    lines += ["mtlo $0", "mthi $0"]
    hp, hn = 0, 1          # H[hp] = HI before the last product, H[hn] = after (when pending)
    pending = False
    first_filler = [f"move {H[hp]}, $0", f"move {C2}, $0"]
    for k in range(2 * n - 1):
        prods = [(i, k - i) for i in range(max(0, k - n + 1), min(k, n - 1) + 1)]
        lines.append(f"/* Column {k}. */")
        for idx, (i, j) in enumerate(prods):
            lines.append(f"maddu {regA[A[i]]}, {regB[B[j]]}")
            if pending:
                lines += [f"sltu {X}, {H[hn]}, {H[hp]}", f"addu {C2}, {C2}, {X}"]
                hp, hn = hn, hp
            else:
                lines += first_filler       # (column start: HI before = c2 of the last column)
            lines.append(f"mfhi {H[hn]}")
            pending = True
        # Column end: last check, store LO, shift the window (LO = HI, HI = c2, c2 = 0).
        lines += [f"sltu {X}, {H[hn]}, {H[hp]}", f"addu {C2}, {C2}, {X}",
                  f"mflo {X}", f"sw {X}, {4 * k}(%[res])"]
        pending = False
        if k < 2 * n - 2:
            lines += [f"mtlo {H[hn]}", f"mthi {C2}"]
            # Done in the slots after the next column's first MADDU:
            hp, hn = hn, hp
            first_filler = [f"move {H[hp]}, {C2}", f"move {C2}, $0"]
        else:
            lines.append(f"sw {H[hn]}, {4 * (k + 1)}(%[res])")
    return lines, A, B

def func(n, square):
    lines, A, B = kernel(n, square)
    name = f"vli_square_{n}" if square else f"vli_mult_{n}"
    nprod = sum(1 for l in lines if l.startswith("maddu"))
    assert nprod == n * n
    regs = [a for a in A[:-1]] + ([] if square else [b for b in B[:-1]])
    if square:
        emit(f"/* Computes result = left^2 for {n} words (result must not overlap left), with the\n"
             f"   multiplication kernel (on MIPS32 with one HI/LO accumulator a separate squaring\n"
             f"   algorithm saves no instructions: each doubled cross product needs its own overflow\n"
             f"   check). */")
        emit("__attribute__((noinline))")
        emit(f"static void {name}(uECC_word_t *result, const uECC_word_t *left) {{")
    else:
        emit(f"/* Computes result = left * right for {n} words (result must not overlap left or\n"
             f"   right): product scanning with both operands in registers; HI:LO accumulates each\n"
             f"   column, c2 counts the HI overflows (HI after a product < HI before it). */")
        emit("__attribute__((noinline))")
        emit(f"static void {name}(uECC_word_t *result, const uECC_word_t *left,")
        emit(f"{' ' * (len(name) + 13)}const uECC_word_t *right) {{")
    emit("    uECC_word_t " + ", ".join(regs + ["h0", "h1", "x", "c2"]) + ";")
    emit("    __asm__ volatile (")
    emit('        ".set push \\n\\t"')
    emit('        ".set noreorder \\n\\t"')
    for l in lines:
        if l.startswith("/*"):
            emit("        " + l)
        else:
            emit(f'        "{l} \\n\\t"')
    emit('        ".set pop \\n\\t"')
    outs = [f'[{r}] "=&r" ({r})' for r in regs + ["h0", "h1", "x", "c2"]]
    outs.append('[l] "+r" (left)')
    if not square:
        outs.append('[r] "+r" (right)')
    emit("        : " + ", ".join(outs[:6]) + ("," if len(outs) > 6 else ""))
    rest = outs[6:]
    while rest:
        chunk, rest = rest[:6], rest[6:]
        emit("          " + ", ".join(chunk) + ("," if rest else ""))
    emit('        : [res] "r" (result)')
    emit('        : "hi", "lo", "memory"')
    emit("    );")
    emit("}")

emit("/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */")
emit("")
emit("/* Unrolled multiplication for 32-bit MIPS with HI/LO (uECC_mips), 5 to 8 words.")
emit("   Generated by scripts/mult_mips.py. Both operands are held in registers; each product is")
emit("   MADDU + an overflow check of HI (SLTU, ADDU) + MFHI, scheduled so that no MDU result is")
emit("   read within two instructions of a MADDU (the M4K/microAptiv multiply latency depends on")
emit("   the operand size). No loops or branches. uECC_MIPS_UNROLL(n) (asm_mips.inc) selects the")
emit("   sizes. MIPS32 and microMIPS. */")
emit("")
emit("#ifndef _UECC_ASM_MIPS_MULT_SQUARE_H_")
emit("#define _UECC_ASM_MIPS_MULT_SQUARE_H_")
for n in SIZES:
    emit("")
    emit(f"#if uECC_MIPS_UNROLL({n})")
    func(n, False)
    emit(f"#define uECC_MIPS_MULT_{n} 1")
    emit("")
    emit("#if uECC_SQUARE_FUNC")
    func(n, True)
    emit(f"#define uECC_MIPS_SQUARE_{n} 1")
    emit("#endif /* uECC_SQUARE_FUNC */")
    emit(f"#endif /* uECC_MIPS_UNROLL({n}) */")
emit("")
emit("#endif /* _UECC_ASM_MIPS_MULT_SQUARE_H_ */")
open(sys.argv[1], "w").write("\n".join(out) + "\n")
