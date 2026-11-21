#!/usr/bin/env python3
"""Generates asm_mips_mmod.inc: constant-time fast reductions (vli_mmod_fast) for 32-bit MIPS
with HI/LO (uECC_mips: PIC32MX/MZ/MK/MM), as GCC inline assembly that assembles both as MIPS32
and as microMIPS. Usage: mmod_mips.py <output file>"""
import re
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
M32 = 0xFFFFFFFF

# Registers are symbolic names T0..T19 (compiler-allocated operands); RES / PROD are the pointers.
def T(i):
    return f"T{i}"
RES, PROD = "RES", "PROD"

# ---------------------------------------------------------------------------
# Unsigned carry chains (MIPS has no carry flag: carry = (sum < addend)).
def chain_add(lines, dst_src, x, c, t, first, last):
    """dst_src += x + c (c = carry in, 0/1, unless first); c = carry out (unless last).
    x None: add only the carry. t is a temporary."""
    if first:
        if x is None:
            return
        lines.append(f"addu {dst_src}, {dst_src}, {x}")
        if not last:
            lines.append(f"sltu {c}, {dst_src}, {x}")
        return
    if x is None:
        lines.append(f"addu {dst_src}, {dst_src}, {c}")
        if not last:
            lines.append(f"sltu {c}, {dst_src}, {c}")
        return
    lines.append(f"addu {dst_src}, {dst_src}, {x}")
    if last:
        lines.append(f"addu {dst_src}, {dst_src}, {c}")
        return
    lines.append(f"sltu {t}, {dst_src}, {x}")
    lines.append(f"addu {dst_src}, {dst_src}, {c}")
    lines.append(f"sltu {c}, {dst_src}, {c}")
    lines.append(f"or {c}, {c}, {t}")

def first_nonzero(xs):
    for k, x in enumerate(xs):
        if x is not None:
            return k
    return len(xs)

def ro_top(xs, ext, e, w, c, t):
    """e = ext (or 0) + carry out of result + xs (read-only pass over the result words)."""
    lines = []
    f = first_nonzero(xs)
    for k in range(f, len(xs)):
        lines.append(f"lw {w}, {4 * k}({RES})")
        chain_add(lines, w, xs[k], c, t, k == f, False)
    if ext is None:
        lines.append(f"move {e}, {c}")
    else:
        lines.append(f"addu {e}, {ext}, {c}")
    return lines

def add_chain(xs, w, c, t):
    """result += xs (mod 2^N)."""
    lines = []
    f = first_nonzero(xs)
    n = len(xs)
    for k in range(f, n):
        lines.append(f"lw {w}, {4 * k}({RES})")
        chain_add(lines, w, xs[k], c, t, k == f, k == n - 1)
        lines.append(f"sw {w}, {4 * k}({RES})")
    return lines

FINAL_COMMENT = ("/* e = top word of result + (c + (c >= 0)) * d (read-only pass): 1 if the\n"
                 "           value is >= p, -1 if it is < 0, else 0. */")

# ---------------------------------------------------------------------------
def func(name, comment, body):
    names = sorted({int(m) for l in body if not l.startswith("/*") for m in re.findall(r"\bT(\d+)\b", l)})
    emit(comment)
    emit("__attribute__((noinline))")
    emit(f"static void vli_mmod_fast_{name}(uint32_t *result, uint32_t *product) {{")
    emit("    uint32_t " + ", ".join(f"t{i}" for i in names) + ";")
    emit("    __asm__ volatile (")
    emit('        ".set push \\n\\t"')
    emit('        ".set noreorder \\n\\t"')
    for item in body:
        if item.startswith("/*"):
            emit("        " + item)
            continue
        s = re.sub(r"\bT(\d+)\b", lambda m: f"%[t{m.group(1)}]", item)
        s = s.replace("RES", "%[res]").replace("PROD", "%[prod]")
        emit(f'        "{s} \\n\\t"')
    emit('        ".set pop \\n\\t"')
    outs = ", ".join(f'[t{i}] "=&r" (t{i})' for i in names)
    emit(f"        : {outs}")
    emit('        : [res] "r" (result), [prod] "r" (product)')
    emit('        : "hi", "lo", "memory"')
    emit("    );")
    emit("}")
    emit(f"#define asm_mmod_fast_{name} 1")

def shift_acc(body, t, signed):
    """HI:LO = HI:LO >> 32 (arithmetic if signed)."""
    body += [f"mfhi {t}", f"mtlo {t}"]
    if signed:
        body += [f"sra {t}, {t}, 31", f"mthi {t}"]
    else:
        body.append("mthi $0")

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
    # Each high word a[i] = product[n + i] (value 2^(32 (n + i)) mod p) must be added with the
    # same value by the column terms.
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

def nist(curve, cols32, signed, comment):
    n = NW[curve]
    check_nist(curve, cols32)
    cols = [merged(col) for col in cols32]
    used = sorted({i for col in cols for c, i in col})
    H = {i: T(i) for i in used}                      # high words in T0..T7
    K = {1: T(8), 2: T(9), 3: T(10)}                 # multipliers (rt: small constants)
    L, X = T(11), T(12)
    body = ["/* Column sums in HI:LO with MADDU / MSUBU by small constants (rt = 1, 2 or 3,\n"
            "           so the MDU timing doesn't depend on the data). */"]
    coefs = sorted({abs(c) for col in cols for c, i in col} | {1})
    for c in coefs:
        body.append(f"li {K[c]}, {c}")
    for i in used:
        body.append(f"lw {H[i]}, {4 * (n + i)}({PROD})")
    body += ["mtlo $0", "mthi $0"]
    for w, col in enumerate(cols):
        desc = "".join(f" {'+' if c > 0 else '-'} {str(abs(c)) + ' ' if abs(c) > 1 else ''}a[{i}]"
                       for c, i in col)
        body.append(f"/* Column {w}: l[{w}]{desc}{' + carry' if w else ''}. */")
        body += [f"lw {L}, {4 * w}({PROD})", f"maddu {L}, {K[1]}"]
        for coef, i in col:
            body.append(f"{'maddu' if coef > 0 else 'msubu'} {H[i]}, {K[abs(coef)]}")
        body += [f"mflo {X}", f"sw {X}, {4 * w}({RES})"]
        if w < n - 1:
            shift_acc(body, X, signed)
    C = T(13)
    body.append(f"mfhi {C}")                         # c = the carry above 2^N (signed if signed)
    digits = DIGITS[curve]

    def addend(c, pool):
        pool = list(pool)
        regs, setup = {}, []
        def get(name):
            if name in regs:
                return regs[name]
            r = pool.pop(0)
            regs[name] = r
            if name == "s":
                setup.append(f"sra {r}, {c}, 31")
            elif name == "nc":
                setup.append(f"subu {r}, $0, {c}")
            elif name == "m":
                setup.append(f"sra {r}, {get('nc')}, 31")
            else:
                x, y = name.split("+") if "+" in name else name.split("-")
                if "+" in name:
                    setup.append(f"addu {r}, {c}, {get(y)}")
                else:
                    setup.append(f"subu {r}, {get(x)}, {c}")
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

    CC, E, W, CY, TT = T(14), T(15), T(16), T(17), T(18)
    pool = [T(i) for i in range(0, 8)]               # the high-word registers are free now
    body.append(FINAL_COMMENT)
    if signed:
        body += [f"sra {CC}, {C}, 31", f"addu {CC}, {CC}, {C}", f"addiu {CC}, {CC}, 1"]
    else:
        body.append(f"addiu {CC}, {C}, 1")
    setup, xs, ext = addend(CC, pool)
    body += setup + ro_top(xs, ext, E, W, CY, TT)
    body += ["/* result += (c + e) * d (mod 2^N). */", f"addu {C}, {C}, {E}"]
    setup, xs, ext = addend(C, pool)
    body += setup + add_chain(xs, W, CY, TT)
    func(curve, comment, body)

# ---------------------------------------------------------------------------
def final_small(n, xs, dw, e, temps, w, c, t):
    """Final reduction for c >= 0 when X = c * d is in registers xs (low words first; d = dw,
    both short): X += d (= (c + 1) * d), e = top word of result + X, X -= d & (e - 1),
    result += X."""
    lines = [FINAL_COMMENT]
    dregs = []
    for k, dk in enumerate(dw):
        if dk:
            r = temps[len(dregs)]
            dregs.append(r)
            lines.append(f"li {r}, {dk:#x}")
        else:
            dregs.append(None)
    # X += d (carry chain over the X words).
    for k, x in enumerate(xs):
        chain_add(lines, x, dregs[k] if k < len(dregs) else None, c, t, k == 0, k == len(xs) - 1)
    full = xs + [None] * (n - len(xs))
    lines += ro_top(full, None, e, w, c, t)
    lines += ["/* X -= d & (e - 1); result += X (mod 2^N). */", f"addiu {e}, {e}, -1"]
    for r in dregs:
        if r:
            lines.append(f"and {r}, {r}, {e}")
    # X -= masked d (borrow chain).
    for k, x in enumerate(xs):
        dk = dregs[k] if k < len(dregs) else None
        first, last = k == 0, k == len(xs) - 1
        if first:
            if dk is None:
                lines.append(f"move {c}, $0")
                continue
            lines += [f"sltu {c}, {x}, {dk}", f"subu {x}, {x}, {dk}"]
            continue
        if dk is None:
            if last:
                lines.append(f"subu {x}, {x}, {c}")
            else:
                lines += [f"sltu {t}, {x}, {c}", f"subu {x}, {x}, {c}", f"move {c}, {t}"]
            continue
        lines += [f"sltu {t}, {x}, {dk}", f"subu {x}, {x}, {dk}"]
        if last:
            lines.append(f"subu {x}, {x}, {c}")
        else:
            lines += [f"sltu {dk}, {x}, {c}", f"subu {x}, {x}, {c}", f"or {c}, {t}, {dk}"]
    lines += add_chain(full, w, c, t)
    return lines

def p160():
    n = 5
    curve = "secp160r1"
    H = [T(i) for i in range(5)]
    ONE, L, X, S = T(5), T(6), T(7), T(8)
    body = ["/* Column sums in HI:LO: word i of lo + hi + hi * 2^31 (2^160 = 2^31 + 1 (mod p))\n"
            "           is l[i] + h[i] + ((h[i] << 31) | (h[i-1] >> 1)), added with MADDU by 1. */",
            f"li {ONE}, 1"]
    for i in range(n):
        body.append(f"lw {H[i]}, {4 * (n + i)}({PROD})")
    body += ["mtlo $0", "mthi $0"]
    for i in range(n):
        body.append(f"/* Column {i}. */")
        body += [f"lw {L}, {4 * i}({PROD})", f"maddu {L}, {ONE}", f"maddu {H[i]}, {ONE}",
                 f"sll {S}, {H[i]}, 31"]
        if i > 0:
            body += [f"srl {X}, {H[i - 1]}, 1", f"or {S}, {S}, {X}"]
        body += [f"maddu {S}, {ONE}", f"mflo {X}", f"sw {X}, {4 * i}({RES})"]
        shift_acc(body, X, False)
    # c = carry + (h[4] >> 1): the part of the sum above 2^160 (< 2^31 + 3).
    C = T(9)
    body += ["/* c = carry + (h[4] >> 1), the part above 2^160. */",
             f"srl {X}, {H[4]}, 1", f"maddu {X}, {ONE}", f"mflo {C}"]
    # X = c * d = c + c * 2^31 = X0 + X1 * 2^32 (c < 2^32, so X < 2^64).
    X0, X1 = T(10), T(11)
    body += ["/* X = c + c * 2^31. */",
             f"sll {X0}, {C}, 31", f"srl {X1}, {C}, 1",
             f"addu {X0}, {X0}, {C}", f"sltu {X}, {X0}, {C}", f"addu {X1}, {X1}, {X}"]
    body += final_small(n, [X0, X1], [0x80000001], T(12), [T(13), T(14)], T(15), T(16), T(17))
    func(curve,
         "/* Computes result = product % p (secp160r1), constant time.\n"
         "   Column sums of lo + hi + hi * 2^31 (2^160 = 2^31 + 1 (mod p)); the carry is folded\n"
         "   back, then p is subtracted once if needed. */", body)

def k1():
    n = 8
    curve = "secp256k1"
    H = [T(i) for i in range(8)]
    ONE, K, L, X = T(8), T(9), T(10), T(11)
    body = ["/* Column sums in HI:LO: word j of lo + hi * 977 + hi * 2^32 (2^256 = 2^32 + 977\n"
            "           (mod p)) is l[j] + h[j] * 977 + h[j-1] (MADDU by the constants 1 and 977). */",
            f"li {ONE}, 1", f"li {K}, 977"]
    for i in range(n):
        body.append(f"lw {H[i]}, {4 * (n + i)}({PROD})")
    body += ["mtlo $0", "mthi $0"]
    for j in range(n):
        body.append(f"/* Column {j}. */")
        body += [f"lw {L}, {4 * j}({PROD})", f"maddu {L}, {ONE}", f"maddu {H[j]}, {K}"]
        if j > 0:
            body.append(f"maddu {H[j - 1]}, {ONE}")
        body += [f"mflo {X}", f"sw {X}, {4 * j}({RES})"]
        shift_acc(body, X, False)
    # c = carry + h[7] (< 2^32 + 978): c0 + c1 * 2^32, c1 <= 1.
    C0, C1 = T(12), T(13)
    body += ["/* c = carry + h[7], the part above 2^256 (c1 <= 1). */",
             f"maddu {H[7]}, {ONE}", f"mflo {C0}", f"mfhi {C1}"]
    # X = c * 977 + c * 2^32 = X0 + X1 * 2^32 + X2 * 2^64.
    X0, X1, X2 = T(0), T(1), T(2)
    body += ["/* X = c * 977 + c * 2^32 (c1 * 977 with a mask). */",
             f"multu {C0}, {K}", f"subu {X}, $0, {C1}", f"and {X}, {X}, {K}",
             f"mflo {X0}", f"mfhi {X1}",
             f"addu {X1}, {X1}, {X}",                 # + c1 * 977 * 2^32 (no carry: small)
             f"addu {X1}, {X1}, {C0}", f"sltu {X2}, {X1}, {C0}", f"addu {X2}, {X2}, {C1}"]
    body += final_small(n, [X0, X1, X2], [977, 1], T(3), [T(4), T(5)], T(6), T(7), T(10))
    func(curve,
         "/* Computes result = product % p (secp256k1), constant time.\n"
         "   Column sums of lo + hi * 977 + hi * 2^32 (2^256 = 2^32 + 977 (mod p)); the carry is\n"
         "   folded back, then p is subtracted once if needed. */", body)

# ---------------------------------------------------------------------------
emit("/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */")
emit("")
emit("/* Constant-time fast reductions (vli_mmod_fast) for 32-bit MIPS with HI/LO (uECC_mips).")
emit("   Generated by scripts/mmod_mips.py. Each routine reduces a 2 * num_words product to the")
emit("   fully reduced result in [0, p); result may alias product (the high words are loaded")
emit("   first, and result word w is written after low word w was read). The column sums are")
emit("   accumulated in HI:LO with MADDU / MSUBU by small constants (1, 2, 3, 977), so the")
emit("   multiply unit's timing (which depends on the rt operand) is the same for all data; the")
emit("   carry above 2^N is folded back with a read-only pass that finds the final correction e")
emit("   in {-1, 0, 1} and one pass that adds (c + e) * (2^N - p) (see FINAL_COMMENT in the")
emit("   script). There are no branches. MIPS32 and microMIPS. */")
emit("")
emit("#ifndef _UECC_ASM_MIPS_MMOD_H_")
emit("#define _UECC_ASM_MIPS_MMOD_H_")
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
emit("#endif /* _UECC_ASM_MIPS_MMOD_H_ */")
open(sys.argv[1], "w").write("\n".join(out) + "\n")
