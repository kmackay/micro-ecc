#!/usr/bin/env python3
"""WP7 prototype v2: generates asm_pic24_dsp.inc -- unrolled multiplication and squaring for the
16-bit dsPICs with a DSP engine (dsPIC30F/33F/33E/33C; uECC_WORD_SIZE == 2) using the 40-bit
accumulator A, unsigned integer MAC (CORCON.US = unsigned, IF = 1) and dual X/Y operand prefetch.

Product scanning; the columns are walked in zig-zag order (alternate directions), so that the
operand addresses of consecutive products differ by at most one word in X and in Y: every MAC
prefetches the operands of the next product with [W8]+=2/-=2/(none) and [W10]+=2/-=2/(none),
and there is no pointer arithmetic at all between columns. Each column costs its MACs plus two
instructions (store ACCAL, SFTAC A, #16).

Squaring: the cross products are doubled by the multiplier (fractional mode, IF = 0: product
<< 1); the square term of an even column is the first product of the column and runs with IF = 1
(BSET/BCLR CORCON.IF around it; an optional NOP after the BCLR, see FILLER).

The X prefetch path (W8/W9) only reads X data space or PSV, the Y path (W10/W11) only Y data space
(MPLAB X simulator: address error trap otherwise), so the second operand is copied into a static
buffer placed with space(ymemory), and the first operand into a space(xmemory) buffer (with
--cond-copy: only if it lies at or above __YDATA_BASE, linker symbol; experimental).

Usage: gen_dsp2.py <output file> [--filler] [--cond-copy]
"""
import sys

SIZES = [10, 12, 14, 16]
FILLER = "--filler" in sys.argv
ALWAYS_COPY = "--cond-copy" not in sys.argv
out = []


def emit(s=""):
    out.append(s)


XP, YP = "w8", "w10"        # X / Y prefetch pointers
XB, YB = "w6", "w7"         # x buffer / y buffer base
ACC = "w3"                   # &ACCAL


def modstr(reg, d):
    if d == 0:
        return f"[{reg}]"
    assert -3 <= d <= 3
    return f"[{reg}]+={2 * d}" if d > 0 else f"[{reg}]-={-2 * d}"


def prefetch_str(seq, p):
    """Prefetch p reads seq[p] (pointers already there) and moves the pointers to seq[p + 1]."""
    x, y = seq[p][0], seq[p][1]
    if p + 1 < len(seq):
        dx, dy = seq[p + 1][0] - x, seq[p + 1][1] - y
    else:
        dx = dy = 0
    return f"{modstr(XP, dx)}, w4, {modstr(YP, dy)}, w5"


def prologue(L, n, rsrc):
    """rsrc: register holding the operand copied into the Y buffer."""
    L.append("/* Y buffer = copy of the second operand. */")
    L.append(f"mov {YB}, {YP}")
    L.append(f"repeat #{n - 1}")
    L.append(f"mov [{rsrc}++], [{YP}++]")
    if ALWAYS_COPY:
        L.append(f"mov {XB}, {XP}")
        L.append(f"repeat #{n - 1}")
        L.append(f"mov [w1++], [{XP}++]")
        L.append(f"mov {XB}, {XP}")
    else:
        L.append("/* X pointer = left, or a copy of it in the X buffer if left is in Y space. */")
        L.append(f"mov #__YDATA_BASE, {XP}")
        L.append(f"cp w1, {XP}")
        L.append(f"mov w1, {XP}")
        L.append("bra geu, 8f")
        L.append("9:")
    L.append("/* Unsigned integer multiplies, no accumulator saturation. */")
    L.append("push CORCON")
    L.append("bset CORCON, #12")    # US<0> = 1
    L.append("bclr CORCON, #13")    # US<1> = 0 (dsPIC33E/C; unimplemented on 30F/33F)
    L.append("bset CORCON, #0")     # IF = 1 (integer)
    L.append("bclr CORCON, #7")     # SATA = 0
    # EDS parts: Y RAM may lie above 0x8000 (e.g. 0x9000 on dsPIC33EP512MU810); make sure Y
    # prefetches from there read RAM page 1 even if DSRPAG holds the const PSV page. Set after the
    # operand copies (operands may be const data read through the PSV window).
    L.append("#if defined(__HAS_EDS__)")
    L.append("push DSRPAG")
    L.append("movpag #1, DSRPAG")
    L.append("#endif")
    L.append(f"mov #ACCAL, {ACC}")
    L.append(f"mov {YB}, {YP}")


def epilogue(L, n):
    L.append(f"mov [{ACC}], [w0]")
    L.append("#if defined(__HAS_EDS__)")
    L.append("pop DSRPAG")
    L.append("#endif")
    L.append("pop CORCON")
    if not ALWAYS_COPY:
        L.append("bra 7f")
        L.append("8:")
        L.append(f"mov {XB}, {XP}")
        L.append(f"repeat #{n - 1}")
        L.append(f"mov [w1++], [{XP}++]")
        L.append(f"mov {XB}, {XP}")
        L.append("bra 9b")
        L.append("7:")


def extract(L):
    L.append(f"mov [{ACC}], [w0++]")   # result word = ACCAL
    L.append("sftac A, #16")           # carry = acc >> 16


def mult(n):
    cols = []
    for k in range(2 * n - 1):
        lo, hi = max(0, k - n + 1), min(k, n - 1)
        pairs = [(i, k - i, "m") for i in range(lo, hi + 1)]
        if k % 2:
            pairs.reverse()
        cols.append(pairs)
    seq = [p for c in cols for p in c]
    L = []
    prologue(L, n, "w2")
    L.append("/* Product scanning in zig-zag column order: column k = sum left[i] * right[k - i]. */")
    p = 0
    L.append(f"clr A, {prefetch_str(seq, p)}")
    p += 1
    for k, pairs in enumerate(cols):
        if k:
            extract(L)
        for _ in pairs:
            if p < len(seq):
                L.append(f"mac w4*w5, A, {prefetch_str(seq, p)}")
            else:
                L.append("mac w4*w5, A")
            p += 1
    extract(L)
    epilogue(L, n)
    assert sum(1 for l in L if l.startswith("mac")) == n * n
    return L


def square(n):
    """Cross products of a column summed in B (first one with MPY), doubled with SFTAC B, #-1 and
    added to A; the square term of an even column is a MAC into A. IF = 1 throughout (the
    multiplier's fractional-mode doubling is not usable: MPLAB's simulator sign-extends unsigned
    fractional products from bit 32)."""
    cols = []
    for k in range(2 * n - 1):
        lo = max(0, k - n + 1)
        if k % 2 == 0:
            pairs = [(i, k - i, "c") for i in range(lo, k // 2)] + [(k // 2, k // 2, "s")]
        else:
            pairs = [(i, k - i, "c") for i in range((k - 1) // 2, lo - 1, -1)]
        cols.append(pairs)
    seq = [p for c in cols for p in c]
    L = []
    prologue(L, n, "w2")
    L.append("/* Product scanning in zig-zag column order: column k = 2 * sum left[i] * left[k - i]")
    L.append("   (i < k - i, summed in B and doubled) + left[k/2]^2 (k even, MAC into A). */")
    p = 0
    L.append(f"clr A, {prefetch_str(seq, p)}")
    p += 1

    def mac(op, acc):
        nonlocal p
        if p < len(seq):
            L.append(f"{op} w4*w5, {acc}, {prefetch_str(seq, p)}")
        else:
            L.append(f"{op} w4*w5, {acc}")
        p += 1

    for k, pairs in enumerate(cols):
        cross = [q for q in pairs if q[2] == "c"]
        for j, _ in enumerate(cross):
            mac("mpy" if j == 0 else "mac", "B")
        if k:
            extract(L)
        if k % 2 == 0:
            mac("mac", "A")
        if cross:
            L.append("sftac B, #-1")
            L.append("add A")
    extract(L)
    epilogue(L, n)
    nm = sum(1 for l in L if l.startswith("mac") or l.startswith("mpy"))
    assert nm == n * (n - 1) // 2 + n, nm
    return L


def func(kind, n, body):
    if kind == "mult":
        emit(f"/* Computes result = left * right for {n} words with the DSP engine (result must not")
        emit("   overlap left or right). */")
        emit("__attribute__((noinline))")
        emit(f"static void vli_mult_dsp_{n}(uECC_word_t *result, const uECC_word_t *left,")
        emit("                             const uECC_word_t *right) {")
    else:
        emit(f"/* Computes result = left^2 for {n} words with the DSP engine (result must not overlap")
        emit("   left). */")
        emit("__attribute__((noinline))")
        emit(f"static void vli_square_dsp_{n}(uECC_word_t *result, const uECC_word_t *left) {{")
    emit('    register uECC_word_t *w0 __asm__("w0") = result;')
    emit('    register const uECC_word_t *w1 __asm__("w1") = left;')
    if kind == "mult":
        emit('    register const uECC_word_t *w2 __asm__("w2") = right;')
    else:
        emit('    register const uECC_word_t *w2 __asm__("w2") = left;')
    emit('    register uECC_word_t *w6 __asm__("w6") = uECC_dsp_xbuf;')
    emit('    register uECC_word_t *w7 __asm__("w7") = uECC_dsp_ybuf;')
    emit("    __asm__ volatile (")
    for item in body:
        if item.startswith("#"):
            emit(item)
        elif item.startswith("/*") or item.startswith("   "):
            emit("        " + item)
        else:
            emit(f'        "{item} \\n\\t"')
    emit('        : "+r" (w0), "+r" (w1), "+r" (w2)')
    emit('        : "r" (w6), "r" (w7)')
    clob = ["w3", "w4", "w5", "w8", "w10"]
    emit("        : " + "".join(f'"{c}", ' for c in clob) + '"cc", "memory"')
    emit("    );")
    emit("}")


emit("/* Generated by scripts/mult_pic24_dsp.py: DSP-engine multiplication and squaring for the")
emit("   dsPIC30F/33F/33E/33C (uECC_PIC24_DSP). Product scanning with unsigned integer MAC into the")
emit("   40-bit accumulator A; each product is one MAC with dual X/Y operand prefetch; the columns")
emit("   are walked in zig-zag order so the prefetch pointers never need to be reloaded. */")
emit("")
emit("#ifndef _UECC_ASM_PIC24_DSP_H_")
emit("#define _UECC_ASM_PIC24_DSP_H_")
emit("")
emit("/* Operand copies for the X and Y prefetch paths (not reentrant). */")
emit("/* On EDS parts Y RAM can start above 0x8000 (dsPIC33EP512MU810: 0x9000), which needs eds. */")
emit("#if defined(__HAS_EDS__)")
emit("#define uECC_DSP_YSPACE space(ymemory), eds")
emit("#else")
emit("#define uECC_DSP_YSPACE space(ymemory), far")
emit("#endif")
emit("static uECC_word_t uECC_dsp_xbuf[uECC_MAX_WORDS] __attribute__((space(xmemory), far));")
emit("static uECC_word_t uECC_dsp_ybuf[uECC_MAX_WORDS] __attribute__((uECC_DSP_YSPACE));")
for n in SIZES:
    emit("")
    emit(f"#if uECC_PIC24_UNROLL({n})")
    func("mult", n, mult(n))
    emit(f"#define uECC_PIC24_DSP_MULT_{n} 1")
    emit("#if uECC_SQUARE_FUNC")
    func("square", n, square(n))
    emit(f"#define uECC_PIC24_DSP_SQUARE_{n} 1")
    emit("#endif /* uECC_SQUARE_FUNC */")
    emit(f"#endif /* uECC_PIC24_UNROLL({n}) */")
emit("")
emit("#endif /* _UECC_ASM_PIC24_DSP_H_ */")
open(sys.argv[1], "w").write("\n".join(out) + "\n")
