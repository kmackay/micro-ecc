#!/usr/bin/env python3
"""Generates asm_dspic33a_mmod.inc: constant-time fast reductions (vli_mmod_fast) for the dsPIC33A
(uECC_dspic33a, XC-DSC), as GCC inline assembly with fixed registers (W0 = result, W1 = product,
W2-W13 clobbered). Usage: mmod_dspic33a.py <output file>"""
import sys

out = []
def emit(s=""):
    out.append(s)

PV = {
    "secp160r1": (1 << 160) - (1 << 31) - 1,
    "secp192r1": (1 << 192) - (1 << 64) - 1,
    "secp224r1": (1 << 224) - (1 << 96) + 1,
    "secp256r1": (1 << 256) - (1 << 224) + (1 << 192) + (1 << 96) - 1,
    "secp256k1": (1 << 256) - (1 << 32) - 977,
}
NW = {"secp160r1": 5, "secp192r1": 6, "secp224r1": 7, "secp256r1": 8, "secp256k1": 8}

RES, PROD = "w0", "w1"
A0, A1, ZERO, X = "w10", "w11", "w12", "w13"   # accumulator (signed or unsigned 64-bit)

def ld(reg, base, word):
    return f"mov.l [{base}+{4 * word}], {reg}"

def st(reg, word):
    return f"mov.l {reg}, [{RES}+{4 * word}]"

# Accumulator A1:A0 operations. The add/sub of a word x propagates the carry/borrow into A1 with
# the sign word xs (ZERO for an unsigned or non-negative word). SUBB is only used with a register
# operand (MPLAB's simulator computes SUBB #lit16 with the opposite carry).
def acc_add(x, xs=ZERO):
    return [f"add.l {A0}, {x}, {A0}", f"addc.l {A1}, {xs}, {A1}"]

def acc_sub(x, xs=ZERO):
    return [f"sub.l {A0}, {x}, {A0}", f"subb.l {A1}, {xs}, {A1}"]

def acc_shift(signed):
    """A1:A0 = A1:A0 >> 32 (arithmetic if signed). The two registers swap roles (A0 becomes the old
    A1 register), so that the shift is a single instruction."""
    global A0, A1
    old0, old1 = A0, A1
    A0, A1 = old1, old0
    if signed:
        return [f"asr.l {old1}, #31, {old0}"]
    return [f"clr.l {old0}"]

def acc_reset():
    global A0, A1
    A0, A1 = "w10", "w11"

FINAL_COMMENT = ("/* Final reduction of value = result + c * 2^N (c signed): with\n"
                 "           k = c + (c >= 0), e = (result + k * d) >> N (read-only pass; d = 2^N - p) is 1 if\n"
                 "           the value is >= p, -1 if it is < 0, else 0; then result += (c + e) * d (mod 2^N). */")

def word_pass(n, terms, signed, store, comment):
    """One pass over the result words with the accumulator starting at 0: A += result[w] + terms[w]
    (list of (sign, reg, sign reg)); result[w] = A0 if store; A >>= 32."""
    lines = [comment, f"clr.l {A0}", f"clr.l {A1}"]
    for w in range(n):
        lines.append(ld(X, RES, w))
        lines += acc_add(X)
        for sgn, r, rs in terms.get(w, []):
            lines += acc_add(r, rs) if sgn > 0 else acc_sub(r, rs)
        if store:
            lines.append(st(A0, w))
        if w < n - 1 or not store:
            lines += acc_shift(signed)
    return lines

def final(n, signed, kterms):
    """kterms(K, KS, temps) -> (setup lines, terms dict): the words of K * d."""
    C, K, KS, T0, T1 = "w2", "w3", "w4", "w5", "w6"
    lines = [FINAL_COMMENT, f"mov.l {A0}, {C}"]
    if signed:
        lines += [f"asr.l {C}, #31, {K}", f"add.l {K}, {C}, {K}", f"add.l {K}, #1, {K}",
                  f"asr.l {K}, #31, {KS}"]
    else:
        lines += [f"add.l {C}, #1, {K}"]
        KS = ZERO
    setup, terms = kterms(K, KS, (T0, T1))
    lines += setup
    lines += word_pass(n, terms, signed, False, "/* e = (result + k * d) >> N. */")
    lines += ["/* result += (c + e) * d (mod 2^N). */", f"add.l {C}, {A0}, {K}"]
    if signed:
        lines.append(f"asr.l {K}, #31, {KS}")
    setup, terms = kterms(K, KS, (T0, T1))
    lines += setup
    lines += word_pass(n, terms, signed, True, "/* result += k * d. */")
    return lines

FINAL_U_COMMENT = ("/* Final reduction of value = result + c * 2^N (c >= 0): with k = c + 1,\n"
                   "           e = (result + k * d) >> N (carry chain, read-only; d = 2^N - p) is 1 if the value is\n"
                   "           >= p, else 0; then result += (c + e) * d (mod 2^N). */")

def final_unsigned(n, kinit, ywords, E="w9"):
    """kinit(e) -> lines computing k = c + e (e = 1 or the E register); ywords() -> (lines, list of
    registers holding the words of k * d, low first). Carry chains over the result words."""
    lines = [FINAL_U_COMMENT] + kinit("#1")
    setup, ys = ywords()
    lines += setup + ["/* e = carry out of result + k * d. */"]
    for w in range(n):
        lines.append(ld(X, RES, w))
        y = ys[w] if w < len(ys) else "#0"
        lines.append(f"{'add' if w == 0 else 'addc'}.l {X}, {y}, {X}")
    lines += [f"addc.l {ZERO}, #0, {E}", "/* result += (c + e) * d (mod 2^N). */"] + kinit(E)
    setup, ys = ywords()
    lines += setup
    for w in range(n):
        lines.append(ld(X, RES, w))
        y = ys[w] if w < len(ys) else "#0"
        lines.append(f"{'add' if w == 0 else 'addc'}.l {X}, {y}, {X}")
        lines.append(st(X, w))
    return lines

def func(name, comment, body):
    emit(comment)
    emit("__attribute__((noinline))")
    emit(f"static void vli_mmod_fast_{name}(uint32_t *result, uint32_t *product) {{")
    emit('    register uint32_t *w0 __asm__("w0") = result;')
    emit('    register uint32_t *w1 __asm__("w1") = product;')
    emit("    __asm__ volatile (")
    for item in body:
        if item.startswith("/*"):
            emit("        " + item)
        else:
            emit(f'        "{item} \\n\\t"')
    emit("        :")
    emit('        : "r" (w0), "r" (w1)')
    emit('        : "w2", "w3", "w4", "w5", "w6", "w7", "w8", "w9", "w10", "w11", "w12", "w13",')
    emit('          "cc", "memory"')
    emit("    );")
    emit("}")
    emit(f"#define asm_mmod_fast_{name} 1")

# ---------------------------------------------------------------------------
# NIST curves (Solinas): per 32-bit result word w, the (coef, i) terms of the high word a[i].
P192_COLS = [
    [(1, 0), (1, 4)],
    [(1, 1), (1, 5)],
    [(1, 2), (1, 0), (1, 4)],
    [(1, 3), (1, 1), (1, 5)],
    [(1, 4), (1, 2)],
    [(1, 5), (1, 3)],
]
P224_COLS = [
    [(-1, 0), (-1, 4)],
    [(-1, 1), (-1, 5)],
    [(-1, 2), (-1, 6)],
    [(1, 0), (1, 4), (-1, 3)],
    [(1, 1), (1, 5), (-1, 4)],
    [(1, 2), (1, 6), (-1, 5)],
    [(1, 3), (-1, 6)],
]
P256_COLS = [
    [(1, 0), (1, 1), (-1, 3), (-1, 4), (-1, 5), (-1, 6)],
    [(1, 1), (1, 2), (-1, 4), (-1, 5), (-1, 6), (-1, 7)],
    [(1, 2), (1, 3), (-1, 5), (-1, 6), (-1, 7)],
    [(2, 3), (2, 4), (1, 5), (-1, 7), (-1, 0), (-1, 1)],
    [(2, 4), (2, 5), (1, 6), (-1, 1), (-1, 2)],
    [(2, 5), (2, 6), (1, 7), (-1, 2), (-1, 3)],
    [(3, 6), (2, 7), (1, 5), (-1, 0), (-1, 1)],
    [(3, 7), (1, 0), (-1, 2), (-1, 3), (-1, 4), (-1, 5)],
]
DIGITS = {
    "secp192r1": {0: 1, 2: 1},                # 2^192 = 2^64 + 1
    "secp224r1": {0: -1, 3: 1},               # 2^224 = 2^96 - 1
    "secp256r1": {0: 1, 3: -1, 6: -1, 7: 1},  # 2^256 = 2^224 - 2^192 - 2^96 + 1
}

def check_nist(curve, cols):
    n = NW[curve]
    p = PV[curve]
    for i in range(n):
        if not any(j == i for col in cols for c, j in col):
            continue
        want = (1 << (32 * (n + i))) % p
        got = sum(c << (32 * w) for w, col in enumerate(cols) for c, j in col if j == i)
        assert got % p == want, (curve, i)
    d = sum(e << (32 * k) for k, e in DIGITS[curve].items())
    assert d == (1 << (32 * n)) - p, curve

def merged(col):
    coefs, order = {}, []
    for coef, i in col:
        if i not in coefs:
            order.append(i)
        coefs[i] = coefs.get(i, 0) + coef
    return [(coefs[i], i) for i in order if coefs[i]]

def nist(curve, cols32, comment):
    n = NW[curve]
    check_nist(curve, cols32)
    cols = [merged(col) for col in cols32]
    used = sorted({i for col in cols for c, i in col})
    H = {i: f"w{2 + i}" for i in used}              # high words in W2..W9
    acc_reset()
    body = ["/* Signed column sums in a 64-bit accumulator (W10/W11). */", f"clr.l {ZERO}"]
    for i in used:
        body.append(ld(H[i], PROD, n + i))
    body += [f"clr.l {A0}", f"clr.l {A1}"]
    for w, col in enumerate(cols):
        desc = "".join(f" {'+' if c > 0 else '-'} {str(abs(c)) + ' ' if abs(c) > 1 else ''}a[{i}]"
                       for c, i in col)
        body.append(f"/* Column {w}: l[{w}]{desc}{' + carry' if w else ''}. */")
        body.append(ld(X, PROD, w))
        body += acc_add(X)
        for c, i in col:
            for _ in range(abs(c)):
                body += acc_add(H[i]) if c > 0 else acc_sub(H[i])
        body.append(st(A0, w))
        body += acc_shift(True)
    digits = DIGITS[curve]
    def kterms(K, KS, temps):
        return [], {w: [(e, K, KS)] for w, e in digits.items()}
    body += final(n, True, kterms)
    func(curve, comment, body)

def p160():
    n = 5
    curve = "secp160r1"
    H = [f"w{2 + i}" for i in range(n)]
    S, S2 = "w7", "w8"
    acc_reset()
    body = ["/* Column sums in a 64-bit accumulator (W10/W11): word i of lo + hi + hi * 2^31 (2^160 = 2^31 + 1\n"
            "           (mod p)) is l[i] + h[i] + ((h[i] << 31) | (h[i-1] >> 1)). */", f"clr.l {ZERO}"]
    for i in range(n):
        body.append(ld(H[i], PROD, n + i))
    body += [f"clr.l {A0}", f"clr.l {A1}"]
    for i in range(n):
        body.append(f"/* Column {i}. */")
        body.append(ld(X, PROD, i))
        body += acc_add(X) + acc_add(H[i])
        body.append(f"sl.l {H[i]}, #31, {S}")
        if i > 0:
            body += [f"lsr.l {H[i - 1]}, #1, {S2}", f"ior.l {S}, {S2}, {S}"]
        body += acc_add(S)
        body.append(st(A0, i))
        body += acc_shift(False)
    body += ["/* c = carry + (h[4] >> 1), the part above 2^160 (< 2^31 + 3). */",
             f"lsr.l {H[4]}, #1, {S}"] + acc_add(S)
    C, K, Y0, Y1 = "w2", "w3", "w4", "w5"
    body.append(f"mov.l {A0}, {C}")
    def kinit(e):
        return [f"add.l {C}, {e}, {K}"]
    def ywords():
        # k * d = k + (k << 31) = Y1:Y0 (k < 2^31 + 5).
        return [f"sl.l {K}, #31, {Y0}", f"lsr.l {K}, #1, {Y1}", f"add.l {Y0}, {K}, {Y0}",
                f"addc.l {Y1}, #0, {Y1}"], [Y0, Y1]
    body += final_unsigned(n, kinit, ywords)
    func(curve, "/* Computes result = product % p (secp160r1), constant time.\n"
                "   Column sums of lo + hi + hi * 2^31 (2^160 = 2^31 + 1 (mod p)); the carry is folded\n"
                "   back, then p is subtracted once if needed. */", body)

def p256k1():
    n = 8
    curve = "secp256k1"
    HC, HP, P0, P1, PH, R977 = "w2", "w3", "w4", "w5", "w6", "w7"
    acc_reset()
    body = ["/* Column sums in a 64-bit accumulator (W10/W11): word i of lo + hi * (2^32 + 977) is\n"
            "           l[i] + lo(977 h[i]) + hi(977 h[i-1]) + h[i-1] (MULUU.d: one cycle for any operands). */",
            f"clr.l {ZERO}", f"movs.l #977, {R977}", f"clr.l {A0}", f"clr.l {A1}"]
    for i in range(n):
        body.append(f"/* Column {i}. */")
        body.append(ld(HC, PROD, n + i))
        body.append(ld(X, PROD, i))
        if i > 0:
            body.append(f"mov.l {P1}, {PH}")
        body.append(f"muluu.d {HC}, {R977}, {P0}")
        body += acc_add(X) + acc_add(P0)
        if i > 0:
            body += acc_add(PH) + acc_add(HP)
        body.append(st(A0, i))
        body += acc_shift(False)
        body.append(f"mov.l {HC}, {HP}")
    body += ["/* c = carry + hi(977 h[7]) + h[7] (< 2^33) in A1:A0. */"] + acc_add(P1) + acc_add(HP)
    C0, C1, K0, K1, Y2, Y0, Y1, T, E = "w2", "w3", "w4", "w5", "w6", "w8", "w9", "w10", "w11"
    body += [f"mov.l {A0}, {C0}", f"mov.l {A1}, {C1}"]
    def kinit(e):
        return [f"add.l {C0}, {e}, {K0}", f"addc.l {C1}, #0, {K1}"]
    def ywords():
        # k * d = 977 k + k * 2^32 = Y2:Y1:Y0, k = K1:K0 (K1 <= 1): Y0 = lo(977 K0),
        # Y1 = hi(977 K0) + 977 K1 + K0, Y2 = K1 + carries.
        return [f"muluu.d {K0}, {R977}, {Y0}", f"muluu.l {K1}, {R977}, {T}",
                f"mov.l {K1}, {Y2}", f"add.l {Y1}, {T}, {Y1}", f"addc.l {Y2}, #0, {Y2}",
                f"add.l {Y1}, {K0}, {Y1}", f"addc.l {Y2}, #0, {Y2}"], [Y0, Y1, Y2]
    body += final_unsigned(n, kinit, ywords, E)
    func(curve, "/* Computes result = product % p (secp256k1), constant time.\n"
                "   Column sums of lo + hi * (2^32 + 977) (2^256 = 2^32 + 977 (mod p)); the carry (< 2^33)\n"
                "   is folded back by the final reduction. */", body)

def main():
    emit("/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */")
    emit("")
    emit("/* Constant-time fast reductions (vli_mmod_fast) for the dsPIC33A (uECC_dspic33a).")
    emit("   Generated by scripts/mmod_dspic33a.py. Each routine reduces a 2 * num_words product to the")
    emit("   fully reduced result in [0, p); result may alias product (result word w is written after")
    emit("   low word w was read, and the high words are never written). The column sums are")
    emit("   accumulated in a 64-bit (signed for the NIST primes) accumulator (W10/W11) with ADD/ADDC and")
    emit("   SUB/SUBB; the carry above 2^N is folded back with a read-only pass that finds the final")
    emit("   correction e in {-1, 0, 1} and one pass that adds (c + e) * (2^N - p) (see FINAL_COMMENT")
    emit("   in the script). There are no branches; W0 and W1 are only used as base registers with")
    emit("   offsets. */")
    emit("")
    emit("#ifndef _UECC_ASM_DSPIC33A_MMOD_H_")
    emit("#define _UECC_ASM_DSPIC33A_MMOD_H_")
    emit("")
    emit("#if uECC_SUPPORTS_secp160r1")
    p160()
    emit("#endif /* uECC_SUPPORTS_secp160r1 */")
    emit("")
    for curve, cols, desc in (("secp192r1", P192_COLS, "2^192 = 2^64 + 1"),
                              ("secp224r1", P224_COLS, "2^224 = 2^96 - 1"),
                              ("secp256r1", P256_COLS,
                               "2^256 = 2^224 - 2^192 - 2^96 + 1")):
        emit(f"#if uECC_SUPPORTS_{curve}")
        nist(curve, cols, f"/* Computes result = product % p ({curve}), constant time.\n"
                          f"   Solinas column sums ({desc} (mod p)); the signed carry is folded back,\n"
                          f"   then p is added or subtracted once if needed. */")
        emit(f"#endif /* uECC_SUPPORTS_{curve} */")
        emit("")
    emit("#if uECC_SUPPORTS_secp256k1")
    p256k1()
    emit("#endif /* uECC_SUPPORTS_secp256k1 */")
    emit("")
    emit("#endif /* _UECC_ASM_DSPIC33A_MMOD_H_ */")
    with open(sys.argv[1], "w") as f:
        f.write("\n".join(out) + "\n")

main()
