#!/usr/bin/env python3
"""Generates asm_pic24_mmod.inc: constant-time fast reductions (vli_mmod_fast) for the 16-bit
PICs (PIC24, dsPIC30, dsPIC33; uECC_WORD_SIZE == 2), as XC16/XC-DSC inline assembly.
Usage: mmod_pic24.py <output file>"""
import re
import sys

out = []
def emit(s=""):
    out.append(s)

# ---------------------------------------------------------------------------
# Curve constants (little-endian 16-bit words).
def words16(v, n):
    return [(v >> (16 * k)) & 0xFFFF for k in range(n)]

PV = {
    "secp160r1": (1 << 160) - (1 << 31) - 1,
    "secp192r1": (1 << 192) - (1 << 64) - 1,
    "secp224r1": (1 << 224) - (1 << 96) + 1,
    "secp256r1": (1 << 256) - (1 << 224) + (1 << 192) + (1 << 96) - 1,
    "secp256k1": (1 << 256) - (1 << 32) - 977,
}
NW = {"secp160r1": 10, "secp192r1": 12, "secp224r1": 14, "secp256r1": 16, "secp256k1": 16}

def lit(v):
    return f"#{v & 0xFFFF:#06x}"

# ---------------------------------------------------------------------------
# Register conventions: w0 = result, w1 = product. W2-W7 are caller-saved, W8-W13 callee-saved
# (listed as clobbers, so the compiler saves the ones used); W14/W15 are never touched.
def mem(base, off):
    return f"[{base}+{off}]" if off else f"[{base}]"

# Read-only and read-modify-write carry chains over the result words in memory, walking a
# pointer register. xs[k] is a register, or None for a zero word (a zero register is used once
# the chain has started). Leading zero words are skipped.
def first_nonzero(xs):
    for k, x in enumerate(xs):
        if x is not None:
            return k
    return len(xs)

def set_ptr(reg, base, off):
    if off == 0:
        return [f"mov {base}, {reg}"]
    if off < 32:
        return [f"add {base}, #{off}, {reg}"]
    return [f"mov #{off}, {reg}", f"add {base}, {reg}, {reg}"]

def ro_top(xs, ext, t, ptr, zero):
    """t = ext (or 0) + carry out of result + xs, without writing result."""
    f = first_nonzero(xs)
    lines = set_ptr(ptr, "w0", 2 * f)
    for k in range(f, len(xs)):
        x = xs[k] if xs[k] is not None else zero
        lines.append(f"{'add' if k == f else 'addc'} {x}, [{ptr}++], {t}")
    lines.append(f"addc {ext if ext else zero}, #0, {t}")
    return lines

def add_chain(xs, ptr, zero):
    """result += xs (one carry chain)."""
    f = first_nonzero(xs)
    lines = set_ptr(ptr, "w0", 2 * f)
    for k in range(f, len(xs)):
        x = xs[k] if xs[k] is not None else zero
        lines.append(f"{'add' if k == f else 'addc'} {x}, [{ptr}], [{ptr}++]")
    return lines

# The final reduction. After the column sums, the value is W = r + c * d with d = 2^N - p, r
# the N-bit low part (the result words) and W in (-p, 2p). Since -p = d (mod 2^N), the reduced
# result is (r + (c + e) * d) mod 2^N, where e = 1 if W >= p, e = -1 if W < 0 and e = 0
# otherwise. W >= p is only possible if c >= 0 and W < 0 only if c < 0, so e is the top word
# of r + (c + (c >= 0)) * d, which a read-only pass computes. One more pass adds (c + e) * d.
FINAL_COMMENT = ("/* e = top word of result + (c + (c >= 0)) * d (read-only pass): 1 if the\n"
                 "           value is >= p, -1 if it is < 0, else 0. */")

# ---------------------------------------------------------------------------
# Function wrapper.
REG = re.compile(r"\bw(1[0-5]|[0-9])\b")

def used(lines):
    regs = set()
    for l in lines:
        if not l.startswith("/*"):
            regs |= {int(m) for m in REG.findall(l)}
    return regs

def func(name, comment, body):
    u = used(body)
    assert 14 not in u and 15 not in u, name
    clob = [f"w{r}" for r in sorted(u) if r >= 2]
    emit(comment)
    emit("__attribute__((noinline))")
    emit(f"static void vli_mmod_fast_{name}(uint16_t *result, uint16_t *product) {{")
    emit('    register uint16_t *w0 __asm__("w0") = result;')
    emit('    register uint16_t *w1 __asm__("w1") = product;')
    emit("    __asm__ volatile (")
    for item in body:
        if item.startswith("/*"):
            emit("        " + item)
        else:
            emit(f'        "{item} \\n\\t"')
    emit('        : "+r" (w0), "+r" (w1)')
    emit("        :")
    emit("        : " + "".join(f'"{c}", ' for c in clob) + '"cc", "memory"')
    emit("    );")
    emit("}")
    emit(f"#define asm_mmod_fast_{name} 1")

# ---------------------------------------------------------------------------
# NIST curves (Solinas). cols32 lists, per 32-bit result word w, the (coef, i) terms of the high
# 32-bit word a[i] added to the low half. digits: d = 2^N - p = sum(digits[k] * 2^(16 k)).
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
    "secp192r1": {0: 1, 4: 1},                  # 2^192 = 2^64 + 1
    "secp224r1": {0: -1, 6: 1},                 # 2^224 = 2^96 - 1
    "secp256r1": {0: 1, 6: -1, 12: -1, 14: 1},  # 2^256 = 2^224 - 2^192 - 2^96 + 1
}
CACHE_REGS = ["w7", "w8", "w9", "w10", "w11", "w12", "w13"]

def check_nist(curve, cols32):
    """The columns must compute lo + hi (mod p) exactly: sum over 32-bit words of the terms."""
    n = NW[curve]
    p = PV[curve]
    # For each high 32-bit word a[i] (value 2^(32 (n/2 + i)) mod p), its total coefficient per
    # result word must give the same value mod p.
    for i in range(n // 2):
        want = (1 << (32 * (n // 2 + i))) % p
        got = sum(c << (32 * w) for w, col in enumerate(cols32) for c, j in col if j == i)
        assert got % p == want, (curve, i)
    d = sum(e << (16 * k) for k, e in DIGITS[curve].items())
    assert d == (1 << (16 * n)) - p, curve

def merged(col):
    coefs, order = {}, []
    for coef, i in col:
        if i not in coefs:
            order.append(i)
        coefs[i] = coefs.get(i, 0) + coef
    return [(coefs[i], i) for i in order if coefs[i]]

def nist(curve, cols32, signed, comment):
    check_nist(curve, cols32)
    n = NW[curve]
    cols = [merged(col) for col in cols32]
    # 32-bit columns with a 48-bit accumulator (A1:A0 and the signed carry word B). The most
    # used high words are kept in registers (16-bit halves); the others are loaded into T0/T1.
    uses = {}
    for col in cols:
        for c, i in col:
            uses[i] = uses.get(i, 0) + abs(c)
    cregs = list(CACHE_REGS)
    cache = {}
    for i in sorted(uses, key=lambda i: (-uses[i], i)):
        for h in (0, 1):
            if cregs and uses[i] >= 2:
                cache[2 * i + h] = cregs.pop(0)
    loaded = set()
    A0, A1, B = "w2", "w3", "w4"
    T = ["w5", "w6"]
    body = []
    ptr = 0   # w1 - product, in bytes (w1 walks the low half with [w1++])
    def src(k, h):
        """High 16-bit word k (a register: cached, or loaded into T[h])."""
        off = 2 * (n + k) - ptr
        if k in cache:
            if k not in loaded:
                body.append(f"mov {mem('w1', off)}, {cache[k]}")
                loaded.add(k)
            return cache[k]
        body.append(f"mov {mem('w1', off)}, {T[h]}")
        return T[h]
    for w, col in enumerate(cols):
        desc = "".join(f" {'+' if c > 0 else '-'} {str(abs(c)) + ' ' if abs(c) > 1 else ''}a[{i}]"
                       for c, i in col)
        body.append(f"/* Column {w}: l[{w}]{desc}{' + carry' if w else ''} (32-bit words). */")
        if w == 0:
            body += [f"mov [w1++], {A0}", f"mov [w1++], {A1}", f"mov #0, {B}"]
        else:
            # The previous carry B (small, signed if the terms are) is the new low word; the
            # higher words start at its sign extension.
            nA0, nA1, nB = B, A0, A1
            if signed:
                body += [f"asr {nA0}, #15, {nA1}", f"mov {nA1}, {nB}"]
            else:
                body += [f"mov #0, {nA1}", f"mov #0, {nB}"]
            A0, A1, B = nA0, nA1, nB
            body += [f"add {A0}, [w1++], {A0}", f"addc {A1}, [w1++], {A1}", f"addc {B}, #0, {B}"]
        ptr += 4
        for coef, i in col:
            op, op2 = ("add", "addc") if coef > 0 else ("sub", "subb")
            for _ in range(abs(coef)):
                h0 = src(2 * i, 0)
                h1 = src(2 * i + 1, 1)
                body += [f"{op} {A0}, {h0}, {A0}", f"{op2} {A1}, {h1}, {A1}", f"{op2} {B}, #0, {B}"]
        body += [f"mov {A0}, {mem('w0', 4 * w)}", f"mov {A1}, {mem('w0', 4 * w + 2)}"]
    c = B
    pool0 = [r for r in ["w1", "w5", "w6"] + CACHE_REGS + ["w2", "w3", "w4"] if r != c]
    digits = DIGITS[curve]

    def addend(c, pool):
        """c * d as an N-bit two's complement addend: word k is digits[k] * c plus the sign
        extension of the lower digits' sum (0, s = sign(c) or m = sign(-c)); the part above
        2^N is the extension of the top digit. Returns (setup lines, words, extension)."""
        pool = list(pool)
        regs, setup = {}, []
        def get(name):
            if name in regs:
                return regs[name]
            r = pool.pop(0)
            regs[name] = r
            if name == "s":
                setup.append(f"asr {c}, #15, {r}")
            elif name == "nc":
                setup.append(f"neg {c}, {r}")
            elif name == "m":
                setup.append(f"asr {get('nc')}, #15, {r}")
            else:   # "c+s", "c+m", "s-c", "m-c"
                x, y = name.split("+") if "+" in name else name.split("-")
                if "+" in name:
                    setup.append(f"add {c}, {get(y)}, {r}")
                else:
                    setup.append(f"sub {get(x)}, {c}, {r}")
            return r
        xs, ext = [], None
        for k in range(n):
            e = digits.get(k, 0)
            if e == 0:
                xs.append(None if ext is None else get(ext))
            else:
                if ext is None:
                    name = "c" if e > 0 else "nc"
                else:
                    name = f"c+{ext}" if e > 0 else f"{ext}-c"
                xs.append(c if name == "c" else get(name))
                if signed:
                    ext = "s" if e > 0 else "m"
        return setup, xs, (get(ext) if ext else None)

    zero, rp, cc, t = pool0[0], pool0[1], pool0[2], pool0[3]
    body.append(FINAL_COMMENT)
    body.append(f"mov #0, {zero}")
    if signed:
        # cc = c + (c >= 0) = c + 1 + sign(c).
        body += [f"asr {c}, #15, {cc}", f"add {cc}, {c}, {cc}", f"inc {cc}, {cc}"]
    else:
        body += [f"inc {c}, {cc}"]
    setup, xs, ext = addend(cc, pool0[4:])
    body += setup + ro_top(xs, ext, t, rp, zero)
    body += ["/* result += (c + e) * d (mod 2^N). */", f"add {t}, {c}, {c}"]
    setup, xs, ext = addend(c, pool0[4:])
    body += setup + add_chain(xs, rp, zero)
    func(curve, comment, body)

def final_small(n, xs, dw, t, temps, rp, zero):
    """Final reduction for c >= 0 when X = c * d is already in registers xs (low words first;
    d = dw, both short): adds d (X + d = (c + 1) * d), reads e, subtracts d again unless e = 1,
    then adds X to the n result words."""
    full = xs + [None] * (n - len(xs))
    lines = [FINAL_COMMENT, f"mov #0, {zero}"]
    for k, x in enumerate(xs):
        dk = dw[k] if k < len(dw) else 0
        op = "addc" if k else "add"
        if dk == 0:
            lines.append(f"{op} {x}, {zero}, {x}")
        elif dk < 32:
            lines.append(f"{op} {x}, #{dk}, {x}")
        else:
            lines.append(f"mov {lit(dk)}, {temps[0]}")   # (mov #lit16 keeps C)
            lines.append(f"{op} {x}, {temps[0]}, {x}")
    lines += ro_top(full, None, t, rp, zero)
    # X -= d & (e - 1) (e in {0, 1}); result += X.
    lines += ["/* X -= d & (e - 1); result += X (mod 2^N). */", f"dec {t}, {t}"]
    us, tmp = [], list(temps)
    for k in range(len(xs)):
        dk = dw[k] if k < len(dw) else 0
        if dk == 0:
            us.append(None)
            continue
        u = tmp.pop(0)
        lines += [f"mov {lit(dk)}, {u}", f"and {u}, {t}, {u}"]
        us.append(u)
    for k, x in enumerate(xs):
        lines.append(f"{'subb' if k else 'sub'} {x}, {us[k] if us[k] else zero}, {x}")
    lines += add_chain(full, rp, zero)
    return lines

# ---------------------------------------------------------------------------
def p160():
    n = 10
    A, B = "w2", "w3"
    H = ["w4", "w5", "w6"]   # h[i] in H[i % 3]
    body = []
    ptr = 0
    def hi(i):
        return mem("w1", 2 * (n + i) - ptr)
    for i in range(n):
        if i == 0:
            body += ["/* Column 0: l[0] + h[0]. */", f"mov [w1++], {A}", f"mov #0, {B}"]
        else:
            body += [f"/* Column {i}: l[{i}] + h[{i}] + ((h[{i-1}] << 15) | (h[{i-2}] >> 1)) + carry. */",
                     f"mov #0, {A}", f"add {B}, [w1++], {B}", f"addc {A}, #0, {A}"]
            A, B = B, A
        ptr += 2
        h = H[i % 3]
        body += [f"mov {hi(i)}, {h}", f"add {A}, {h}, {A}", f"addc {B}, #0, {B}"]
        if i >= 1:
            # (h[i-1] << 15) | (h[i-2] >> 1): shift bit 0 of h[i-1] into h[i-2].
            if i == 1:
                z = H[2]
                body.append(f"mov #0, {z}")
            else:
                z = H[(i - 2) % 3]
            body += [f"btst.c {H[(i - 1) % 3]}, #0", f"rrc {z}, {z}", f"add {A}, {z}, {A}",
                     f"addc {B}, #0, {B}"]
        body.append(f"mov {A}, {mem('w0', 2 * i)}")
    h8, h9 = H[8 % 3], H[9 % 3]
    c0, c1 = B, h9
    body += ["/* c = carry + (h >> 1) * 2^16 + (h[9] << 15 | h[8] >> 1), the part above 2^160. */",
             f"btst.c {h9}, #0", f"rrc {h8}, {h8}", f"lsr {h9}, {h9}",
             f"add {c0}, {h8}, {c0}", f"addc {c1}, #0, {c1}"]
    # c * 2^31 = Y1 * 2^16 + Y2 * 2^32 + Y3 * 2^48.
    Y1, Y2, Y3 = "w1", h8, H[7 % 3]
    body += ["/* X = c + c * 2^31 = c * d. */",
             f"lsr {c1}, {Y3}", f"rrc {c0}, {Y2}", f"mov #0, {Y1}", f"rrc {Y1}, {Y1}",
             f"add {c1}, {Y1}, {c1}", f"addc {Y2}, #0, {Y2}", f"addc {Y3}, #0, {Y3}"]
    body += final_small(n, [c0, c1, Y2, Y3], [1, 0x8000], "w1", ["w7", "w10"], "w8", "w9")
    func("secp160r1",
         "/* Computes result = product % p (secp160r1), constant time.\n"
         "   Column sums of lo + hi + hi * 2^31 (2^160 = 2^31 + 1 (mod p)); the carry\n"
         "   is folded back the same way, then p is subtracted once if needed. */", body)

# ---------------------------------------------------------------------------
def k1():
    n = 16
    A, B = "w2", "w3"
    H = ["w4", "w5", "w6"]   # h[j] in H[j % 3]
    K = "w7"                 # 977
    P = "w12"                # product pair w12:w13
    body = [f"mov #977, {K}"]
    ptr = 0
    def hi(i):
        return mem("w1", 2 * (n + i) - ptr)
    for j in range(n):
        h = H[j % 3]
        body.append(f"/* Column {j}: l[{j}] + h[{j}] * 977{f' + h[{j-2}]' if j >= 2 else ''}"
                    f"{' + carry' if j else ''}. */")
        body.append(f"mov {hi(j)}, {h}")
        body.append(f"mul.uu {K}, {h}, {P}")
        if j == 0:
            body += [f"mov [w1++], {A}", f"mov #0, {B}"]
        else:
            body += [f"mov #0, {A}", f"add {B}, [w1++], {B}", f"addc {A}, #0, {A}"]
            A, B = B, A
        ptr += 2
        if j >= 2:
            body += [f"add {A}, {H[(j - 2) % 3]}, {A}", f"addc {B}, #0, {B}"]
        body += [f"add {A}, w12, {A}", f"addc {B}, w13, {B}"]
        body.append(f"mov {A}, {mem('w0', 2 * j)}")
    # Columns 16..18: c = carry + h[14] + h[15] * 2^16 (< 2^32 + 978).
    c0, c1, c2 = B, A, H[1]   # H[1] = h[13] is free
    body += ["/* c = carry + h[14] + h[15] * 2^16, the part above 2^256 (c2 <= 1). */",
             f"add {c0}, {H[14 % 3]}, {c0}", f"mov #0, {c1}", f"addc {c1}, #0, {c1}",
             f"add {c1}, {H[15 % 3]}, {c1}", f"mov #0, {c2}", f"addc {c2}, #0, {c2}"]
    # X = c * (2^32 + 977) in X0..X4 (X3 = c1, X4 = c2 in place).
    X0, X1, X2 = "w8", "w9", "w10"
    body += ["/* X = c * 977 + c * 2^32. */",
             f"mul.uu {K}, {c0}, w12", f"mov w12, {X0}", f"mov w13, {X1}",
             f"mul.uu {K}, {c1}, w12", f"add {X1}, w12, {X1}", f"addc w13, #0, {X2}",
             f"add {X2}, {c0}, {X2}", f"addc {c1}, #0, {c1}", f"addc {c2}, #0, {c2}",
             f"neg {c2}, w11", f"and w11, {K}, w11",   # c2 * 977
             f"add {X2}, w11, {X2}", f"addc {c1}, #0, {c1}", f"addc {c2}, #0, {c2}"]
    body += final_small(n, [X0, X1, X2, c1, c2], [977, 0, 1], "w11", ["w12", "w4"], "w1", "w13")
    func("secp256k1",
         "/* Computes result = product % p (secp256k1), constant time.\n"
         "   Column sums of lo + hi * 977 + hi * 2^32 (2^256 = 2^32 + 977 (mod p)), with MUL.UU\n"
         "   for hi * 977; the top carry is folded back the same way, then p is subtracted once\n"
         "   if needed. */",
         body)

# ---------------------------------------------------------------------------
emit("/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */")
emit("")
emit("/* Constant-time fast reductions (vli_mmod_fast) for the 16-bit PICs (PIC24, dsPIC30,")
emit("   dsPIC33). Generated by scripts/mmod_pic24.py. Each routine reduces a 2 * num_words")
emit("   product to the fully reduced result in [0, p); the column-sum routines below allow")
emit("   result to alias product, while the Montgomery secp256r1 routine requires disjoint")
emit("   result and product buffers. The high half")
emit("   is folded into the low half with column sums (the result words are written as they are")
emit("   completed), giving r + c * 2^N = r + c * (2^N - p) (mod p); a read-only pass finds the")
emit("   final correction e in {-1, 0, 1} and one pass adds (c + e) * (2^N - p) (see FINAL_COMMENT")
emit("   in the script). There are no branches; all memory accesses are at fixed offsets. */")
emit("")
emit("#ifndef _UECC_ASM_PIC24_MMOD_H_")
emit("#define _UECC_ASM_PIC24_MMOD_H_")
CURVES = [
    ("uECC_SUPPORTS_secp160r1", p160),
    ("uECC_SUPPORTS_secp192r1", lambda: nist(
        "secp192r1", P192_COLS, False,
        "/* Computes result = product % p (secp192r1), constant time.\n"
        "   Column sums of t + s1 + s2 + s3, then the carry c is folded back using\n"
        "   2^192 = 2^64 + 1 (mod p), and p is subtracted once if needed. */")),
    ("uECC_SUPPORTS_secp224r1", lambda: nist(
        "secp224r1", P224_COLS, True,
        "/* Computes result = product % p (secp224r1), constant time.\n"
        "   Column sums of t + s1 + s2 - d1 - d2, then the carry c is folded back\n"
        "   using 2^224 = 2^96 - 1 (mod p), and p is added or subtracted once. */")),
    ("uECC_SUPPORTS_secp256r1", lambda: nist(
        "secp256r1", P256_COLS, True,
        "/* Computes result = product % p (secp256r1), constant time.\n"
        "   Column sums of t + 2 s1 + 2 s2 + s3 + s4 - d1 - d2 - d3 - d4, then the\n"
        "   carry c is folded back using 2^256 = 2^224 - 2^192 - 2^96 + 1 (mod p), and\n"
        "   p is added or subtracted once. */")),
    ("uECC_SUPPORTS_secp256k1", k1),
]
for cond, fn in CURVES:
    emit("")
    emit(f"#if {cond}")
    fn()
    emit(f"#endif /* {cond} */")
emit("")
emit("#endif /* _UECC_ASM_PIC24_MMOD_H_ */")
open(sys.argv[1], "w").write("\n".join(out) + "\n")
