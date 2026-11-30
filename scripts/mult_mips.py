#!/usr/bin/env python3
"""Generates asm_mips_mult_square.inc: unrolled multiplication and symmetric D=2*x squaring
for 32-bit MIPS with HI/LO (uECC_mips) for 5, 6, 7 and 8 words, as GCC inline assembly that
assembles both as MIPS32 and as microMIPS (used with uECC_ASM_MULT_UNROLL, default L2+).
Usage: mult_mips.py <output file>"""
import sys

out = []
def emit(s=""):
    out.append(s)

SIZES = [5, 6, 7, 8]

def mult_kernel(n):
    """Product scanning with both operands in registers. Per product: MADDU, then the overflow
    check of the previous product (SLTU, ADDU), then MFHI (two instructions after the MADDU, so
    the MDU latency never stalls, whatever the operand sizes)."""
    A = [f"a{i}" for i in range(n)]
    B = [f"b{i}" for i in range(n)]
    # The last operand word goes into the pointer register itself.
    regA = {A[i]: (f"%[{A[i]}]" if i < n - 1 else "%[l]") for i in range(n)}
    regB = {B[i]: (f"%[{B[i]}]" if i < n - 1 else "%[r]") for i in range(n)}
    H = ["%[h0]", "%[h1]"]
    X, C2 = "%[x]", "%[c2]"
    lines = []
    for i in range(n):
        lines.append(f"lw {regA[A[i]]}, {4 * i}(%[l])")
    for i in range(n):
        lines.append(f"lw {regB[B[i]]}, {4 * i}(%[r])")
    lines += ["mtlo $0", "mthi $0"]
    hp, hn = 0, 1          # H[hp] = HI before the last product, H[hn] = after (when pending)
    pending = False
    first_filler = [f"move {H[hp]}, $0", f"move {C2}, $0"]
    for k in range(2 * n - 1):
        prods = [(i, k - i) for i in range(max(0, k - n + 1), min(k, n - 1) + 1)]
        lines.append(f"/* Column {k}. */")
        for (i, j) in prods:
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
    return lines, A[:-1] + B[:-1]

def square_kernel(n):
    """Symmetric D = 2*x squaring in registers:
       D[j] = (x[j] << 1) | (x[j-1] >> 31) for 2 <= j <= n-1, D[n] = x[n-1] >> 31,
       E[j] = x[j] << 1 (with D[1] holding E[1] directly).
       x^2 = sum_{i=0..n-1} x_i^2 W^{2i}
           + sum_{i=0..n-2} x_i * E_{i+1} W^{2i+1}
           + sum_{i=0..n-2} sum_{j=i+2..n} x_i * D_j W^{i+j}.
       Uses (n^2 + 3n - 2)/2 MADDU instructions instead of n^2 (43 vs 64 for n=8),
       with the exact same 2-instruction MDU spacing (100% constant time on M4K/microAptiv)."""
    A = [f"a{i}" for i in range(n)]
    D = [f"d{j}" for j in range(1, n + 1)]
    regA = {i: (f"%[{A[i]}]" if i < n - 1 else "%[l]") for i in range(n)}
    regD = {j: f"%[d{j}]" for j in range(1, n + 1)}
    H = ["%[h0]", "%[h1]"]
    X, C2 = "%[x]", "%[c2]"
    lines = []
    for i in range(n):
        lines.append(f"lw {regA[i]}, {4 * i}(%[l])")
    # Compute D[n], D[n-1]..D[2], and D[1] = E[1] = x[1] << 1.
    lines.append(f"srl {regD[n]}, {regA[n - 1]}, 31")
    for j in range(n - 1, 1, -1):
        lines.append(f"sll {regD[j]}, {regA[j]}, 1")
        lines.append(f"srl {X}, {regA[j - 1]}, 31")
        lines.append(f"or {regD[j]}, {regD[j]}, {X}")
    lines.append(f"sll {regD[1]}, {regA[1]}, 1")
    lines += ["mtlo $0", "mthi $0"]
    hp, hn = 0, 1
    pending = False
    first_filler = [f"move {H[hp]}, $0", f"move {C2}, $0"]
    for k in range(2 * n - 1):
        # Each term: (a_reg, b_reg, e_src_reg_or_None)
        prods = []
        if k % 2 == 0:
            i = k // 2
            prods.append((regA[i], regA[i], None))
        else:
            i = (k - 1) // 2
            if i <= n - 2:
                if i == 0:
                    prods.append((regA[0], regD[1], None))
                else:
                    prods.append((regA[i], X, regA[i + 1]))
        # j >= i + 2 => i <= (k - 2) // 2, and j = k - i <= n => i >= k - n
        for i in range(max(0, k - n), min(n - 2, (k - 2) // 2) + 1):
            j = k - i
            prods.append((regA[i], regD[j], None))
        lines.append(f"/* Column {k}. */")
        for (areg, breg, e_src) in prods:
            if e_src is not None:
                # Always first product in odd columns k >= 3 (pending is False, X is dead).
                assert not pending
                lines.append(f"sll {X}, {e_src}, 1")
            lines.append(f"maddu {areg}, {breg}")
            if pending:
                lines += [f"sltu {X}, {H[hn]}, {H[hp]}", f"addu {C2}, {C2}, {X}"]
                hp, hn = hn, hp
            else:
                lines += first_filler
            lines.append(f"mfhi {H[hn]}")
            pending = True
        lines += [f"sltu {X}, {H[hn]}, {H[hp]}", f"addu {C2}, {C2}, {X}",
                  f"mflo {X}", f"sw {X}, {4 * k}(%[res])"]
        pending = False
        if k < 2 * n - 2:
            lines += [f"mtlo {H[hn]}", f"mthi {C2}"]
            hp, hn = hn, hp
            first_filler = [f"move {H[hp]}, {C2}", f"move {C2}, $0"]
        else:
            lines.append(f"sw {H[hn]}, {4 * (k + 1)}(%[res])")
    return lines, A[:-1] + D

def func(n, square):
    if square:
        lines, regs = square_kernel(n)
        name = f"vli_square_{n}"
        nprod = sum(1 for l in lines if l.startswith("maddu"))
        assert nprod == (n * n + 3 * n - 2) // 2
        emit(f"/* Computes result = left^2 for {n} words (result must not overlap left) using\n"
             f"   symmetric D = 2*x product scanning in registers ({nprod} MADDU vs {n*n} for mult). */")
        emit("__attribute__((noinline))")
        emit(f"static void {name}(uECC_word_t *result, const uECC_word_t *left) {{")
    else:
        lines, regs = mult_kernel(n)
        name = f"vli_mult_{n}"
        nprod = sum(1 for l in lines if l.startswith("maddu"))
        assert nprod == n * n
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
    outs.append('[l] "+&r" (left)')
    if not square:
        outs.append('[r] "+&r" (right)')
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
emit("/* Unrolled multiplication and symmetric D=2*x squaring for 32-bit MIPS with HI/LO")
emit("   (uECC_mips), 5 to 8 words. Generated by scripts/mult_mips.py. Both operands (or x and")
emit("   2*x for squaring) are held in registers; each product is MADDU + an overflow check of")
emit("   HI (SLTU, ADDU) + MFHI, scheduled so that no MDU result is read within two instructions")
emit("   of a MADDU (the M4K/microAptiv multiply latency depends on the operand size). No loops")
emit("   or branches. uECC_MIPS_UNROLL(n) (asm_mips.inc) selects the sizes. MIPS32 and microMIPS. */")
emit("")
emit("#ifndef _UECC_ASM_MIPS_MULT_SQUARE_H_")
emit("#define _UECC_ASM_MIPS_MULT_SQUARE_H_")
for n in SIZES:
    emit("")
    emit(f"#if uECC_MIPS_UNROLL({n})")
    if n == 6:
        emit("#if uECC_SUPPORTS_192")
    func(n, False)
    emit(f"#define uECC_MIPS_MULT_{n} 1")
    if n == 6:
        emit("#endif /* uECC_SUPPORTS_192 */")
    emit("")
    emit("#if uECC_SQUARE_FUNC")
    func(n, True)
    emit(f"#define uECC_MIPS_SQUARE_{n} 1")
    emit("#endif /* uECC_SQUARE_FUNC */")
    emit(f"#endif /* uECC_MIPS_UNROLL({n}) */")
emit("")
emit("#endif /* _UECC_ASM_MIPS_MULT_SQUARE_H_ */")
open(sys.argv[1], "w").write("\n".join(out) + "\n")
