#!/usr/bin/env python3
"""Generates asm_mips_mmod.inc: fast reductions (vli_mmod_fast) for 32-bit MIPS with HI/LO
(uECC_mips: PIC32MX/MZ/MK/MM), as GCC inline assembly that assembles both as MIPS32 and as
microMIPS. All curves keep intermediate result words in registers (zero intermediate RAM spills
or reloads; only one final store pass to result). Usage: mmod_mips.py <output file>"""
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

# Registers are symbolic names T0..T19 (compiler-allocated operands); RES / PROD are the pointers.
def T(i):
    return f"T{i}"
RES, PROD = "RES", "PROD"

# ---------------------------------------------------------------------------
# Unsigned carry chains (MIPS has no carry flag: carry = (sum < addend)).
def chain_add(lines, dst, src, x, c, t, first, last):
    """dst = src + x + c (c = carry in, 0/1, unless first); c = carry out (unless last).
    x None: add only the carry. t is a temporary. dst may equal src."""
    if first:
        if x is None:
            if dst != src:
                lines.append(f"move {dst}, {src}")
            return
        lines.append(f"addu {dst}, {src}, {x}")
        if not last:
            lines.append(f"sltu {c}, {dst}, {x}")
        return
    if x is None:
        lines.append(f"addu {dst}, {src}, {c}")
        if not last:
            lines.append(f"sltu {c}, {dst}, {c}")
        return
    lines.append(f"addu {dst}, {src}, {x}")
    if last:
        lines.append(f"addu {dst}, {dst}, {c}")
        return
    lines.append(f"sltu {t}, {dst}, {x}")
    lines.append(f"addu {dst}, {dst}, {c}")
    lines.append(f"sltu {c}, {dst}, {c}")
    lines.append(f"or {c}, {c}, {t}")

def first_nonzero(xs):
    for k, x in enumerate(xs):
        if x is not None:
            return k
    return len(xs)

def ro_top_reg(R, xs, ext, e, w, c, t):
    """e = ext (or 0) + carry out of R + xs (read-only pass over register array R)."""
    lines = []
    f = first_nonzero(xs)
    for k in range(f, len(xs)):
        chain_add(lines, w, R[k], xs[k], c, t, k == f, False)
    if ext is None:
        if e != c:
            lines.append(f"move {e}, {c}")
    else:
        lines.append(f"addu {e}, {ext}, {c}")
    return lines

def add_chain_reg(R, xs, c, t):
    """R += xs (mod 2^N) in registers, then store R[0..n-1] to RES once."""
    lines = []
    f = first_nonzero(xs)
    n = len(xs)
    for k in range(0, f):
        lines.append(f"sw {R[k]}, {4 * k}({RES})")
    for k in range(f, n):
        chain_add(lines, R[k], R[k], xs[k], c, t, k == f, k == n - 1)
        lines.append(f"sw {R[k]}, {4 * k}({RES})")
    return lines

FINAL_COMMENT = ("/* e = top word of R + (c + (c >= 0)) * d (read-only pass in registers): 1 if\n"
                 "           the value is >= p, -1 if it is < 0, else 0. */")

# ---------------------------------------------------------------------------
def func(name, comment, body):
    names = sorted({int(m) for l in body
                    if not l.startswith("/*") and not l.startswith("#")
                    for m in re.findall(r"\bT(\d+)\b", l)})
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
        if item.startswith("#"):
            emit(item)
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
    coefs = sorted({abs(c) for col in cols for c, i in col} | {1})
    # H[0..n-1] in T0..T(n-1), R[0..n-1] in T(n)..T(2n-1), K in T(2n)..
    # Keeps total register count <= 19 (same as before) with zero intermediate RAM ops.
    H = {i: T(i) for i in used}
    R = [T(n + w) for w in range(n)]
    K = {c: T(2 * n + idx) for idx, c in enumerate(coefs)}
    body = ["/* Column sums in HI:LO with MADDU / MSUBU by small constants (rt = 1, 2 or 3,\n"
            "           so the MDU timing doesn't depend on the data); R[0..n-1] stay in registers. */"]
    for c in coefs:
        body.append(f"li {K[c]}, {c}")
    for i in used:
        body.append(f"lw {H[i]}, {4 * (n + i)}({PROD})")
    body += ["mtlo $0", "mthi $0"]
    for w, col in enumerate(cols):
        desc = "".join(f" {'+' if c > 0 else '-'} {str(abs(c)) + ' ' if abs(c) > 1 else ''}a[{i}]"
                       for c, i in col)
        body.append(f"/* Column {w}: l[{w}]{desc}{' + carry' if w else ''}. */")
        body += [f"lw {R[w]}, {4 * w}({PROD})", f"maddu {R[w]}, {K[1]}"]
        for coef, i in col:
            body.append(f"{'maddu' if coef > 0 else 'msubu'} {H[i]}, {K[abs(coef)]}")
        body.append(f"mflo {R[w]}")
        if w < n - 1:
            shift_acc(body, R[w + 1], signed)
    # After Pass 1, H[0..n-1] and K[*] are all free (n + len(coefs) regs >= 7; 11 for p256).
    free = [T(i) for i in range(n)] + [K[c] for c in coefs]
    if len(free) < 11:
        extra_start = 2 * n + len(coefs)
        while len(free) < 11:
            free.append(T(extra_start))
            extra_start += 1
    C, CC, W, CY, TT = free[0], free[1], free[2], free[3], free[4]
    pool = free[5:]
    body.append(f"mfhi {C}")                         # c = the carry above 2^N (signed if signed)
    digits = DIGITS[curve]

    def addend(c, reg_pool):
        reg_pool = list(reg_pool)
        regs, setup = {}, []
        def get(name):
            if name in regs:
                return regs[name]
            r = reg_pool.pop(0)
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

    body.append(FINAL_COMMENT)
    if signed:
        body += [f"sra {CC}, {C}, 31", f"addu {CC}, {CC}, {C}", f"addiu {CC}, {CC}, 1"]
    else:
        body.append(f"addiu {CC}, {C}, 1")
    setup, xs, ext = addend(CC, pool)
    # Reuse CC as E (CC is dead once ro_top_reg finishes).
    E = CC
    body += setup + ro_top_reg(R, xs, ext, E, W, CY, TT)
    body += ["/* R += (c + e) * d (mod 2^N) and store result once. */", f"addu {C}, {C}, {E}"]
    setup, xs, ext = addend(C, pool)
    body += setup + add_chain_reg(R, xs, CY, TT)
    func(curve, comment, body)

# ---------------------------------------------------------------------------
def p256_mont():
    """96-bit block Montgomery reduction for secp256r1 (uECC_USE_P256_MONT).
    M[0..7] in T0..T7, ONE=1 in T8, R[0..7] in T9..T16, temps T17..T18."""
    M = [T(i) for i in range(8)]
    ONE = T(8)
    R = [T(9 + i) for i in range(8)]
    A, B = T(17), T(18)
    body = [
        f"li {ONE}, 1",
        "/* Load m0..m2 = product[0..2]. */",
        f"lw {M[0]}, 0({PROD})",
        f"lw {M[1]}, 4({PROD})",
        f"lw {M[2]}, 8({PROD})",
        "/* Step 1: (m3, m4, m5) + c1*2^96 = (t3, t4, t5) + (m0, m1, m2) using addu/sltu. */",
        f"lw {M[3]}, 12({PROD})",
        f"addu {M[3]}, {M[3]}, {M[0]}",
        f"sltu {B}, {M[3]}, {M[0]}",
        f"lw {M[4]}, 16({PROD})",
        f"addu {M[4]}, {M[4]}, {M[1]}",
        f"sltu {A}, {M[4]}, {M[1]}",
        f"addu {M[4]}, {M[4]}, {B}",
        f"sltu {B}, {M[4]}, {B}",
        f"or {B}, {B}, {A}",
        f"lw {M[5]}, 20({PROD})",
        f"addu {M[5]}, {M[5]}, {M[2]}",
        f"sltu {A}, {M[5]}, {M[2]}",
        f"addu {M[5]}, {M[5]}, {B}",
        f"sltu {B}, {M[5]}, {B}",
        f"or {B}, {B}, {A}",
        f"mtlo {B}",
        "mthi $0",
        "/* Step 2: (m6, m7) + c2*2^64 = (t6, t7) + c1 + (m0, m1) + (m3, m4) - (0, m0). */",
        f"lw {A}, 24({PROD})",
        f"maddu {A}, {ONE}",
        f"maddu {M[0]}, {ONE}",
        f"maddu {M[3]}, {ONE}",
        f"mflo {M[6]}",
        f"mfhi {B}",
        f"mtlo {B}",
        "mthi $0",
        f"lw {A}, 28({PROD})",
        f"maddu {A}, {ONE}",
        f"maddu {M[1]}, {ONE}",
        f"maddu {M[4]}, {ONE}",
        f"msubu {M[0]}, {ONE}",
        f"mflo {M[7]}",
    ]
    shift_acc(body, B, True)
    # Columns 0..7 -> R[0..7], top in {0, 1} -> M[0].
    mont_cols = [
        (0, [0, 2, 5], [1]),
        (1, [1, 3, 6], [2]),
        (2, [2, 4, 7], [3]),
        (3, [3, 5],    [4]),
        (4, [4, 6],    [5]),
        (5, [5, 7],    [6]),
        (6, [6],       [7]),
        (7, [7],       []),
    ]
    for col, adds, subs in mont_cols:
        desc = f"t{8 + col}" + "".join(f" + m{i}" for i in adds) + "".join(f" - m{i}" for i in subs)
        body.append(f"/* Column {col}: {desc} -> {R[col]}. */")
        body += [f"lw {A}, {4 * (8 + col)}({PROD})", f"maddu {A}, {ONE}"]
        for i in adds:
            body.append(f"maddu {M[i]}, {ONE}")
        for i in subs:
            body.append(f"msubu {M[i]}, {ONE}")
        body.append(f"mflo {R[col]}")
        if col < 7:
            shift_acc(body, B, True)
        else:
            body.append(f"mfhi {M[0]}")              # top in {0, 1}
    # Final subtraction of p = {~0, ~0, ~0, 0, 0, 0, 1, ~0}.
    body += [
        "#if !uECC_CONSTANT_TIME",
        "/* Fast path: when top == 0 && r7 != ~0, R < p so skip R - p completely. */",
        f"addiu {A}, {R[7]}, 1",
        f"sltiu {A}, {A}, 1",
        f"or {A}, {M[0]}, {A}",
        f"beq {A}, $0, 1f",
        f"addiu {M[1]}, {R[0]}, 1",                  # delay slot: d0 = r0 + 1
        "#else",
        "/* Compute d = R - p into (T1..T7, T17) with p = {~0, ~0, ~0, 0, 0, 0, 1, ~0}. */",
        f"addiu {M[1]}, {R[0]}, 1",
        "#endif",
        f"sltu {A}, {M[1]}, {ONE}",                  # nb = !borrow (1 iff r0 == ~0)
        f"addu {M[2]}, {R[1]}, {A}",
        f"sltu {A}, {M[2]}, {A}",
        f"addu {M[3]}, {R[2]}, {A}",
        f"sltu {A}, {M[3]}, {A}",
        f"xori {A}, {A}, 1",                         # b = borrow
        f"sltu {B}, {R[3]}, {A}",
        f"subu {M[4]}, {R[3]}, {A}",
        f"sltu {A}, {R[4]}, {B}",
        f"subu {M[5]}, {R[4]}, {B}",
        f"sltu {B}, {R[5]}, {A}",
        f"subu {M[6]}, {R[5]}, {A}",
        f"addu {A}, {B}, {ONE}",                     # 1 + b in {1, 2}
        f"sltu {B}, {R[6]}, {A}",
        f"subu {M[7]}, {R[6]}, {A}",
        f"xori {B}, {B}, 1",                         # nb = !b
        f"addu {A}, {R[7]}, {B}",                    # d7
        f"sltu {B}, {A}, {B}",                       # nb_final = (R_lo >= p)
        f"or {M[0]}, {M[0]}, {B}",                   # 1 iff R >= p, else 0
        "#if uECC_CONSTANT_TIME",
        "/* Constant-time select via MOVN and store. */",
        f"movn {R[0]}, {M[1]}, {M[0]}",
        f"sw {R[0]}, 0({RES})",
        f"movn {R[1]}, {M[2]}, {M[0]}",
        f"sw {R[1]}, 4({RES})",
        f"movn {R[2]}, {M[3]}, {M[0]}",
        f"sw {R[2]}, 8({RES})",
        f"movn {R[3]}, {M[4]}, {M[0]}",
        f"sw {R[3]}, 12({RES})",
        f"movn {R[4]}, {M[5]}, {M[0]}",
        f"sw {R[4]}, 16({RES})",
        f"movn {R[5]}, {M[6]}, {M[0]}",
        f"sw {R[5]}, 20({RES})",
        f"movn {R[6]}, {M[7]}, {M[0]}",
        f"sw {R[6]}, 24({RES})",
        f"movn {R[7]}, {A}, {M[0]}",
        f"sw {R[7]}, 28({RES})",
        "#else",
        "/* Variable-time store of d (if R >= p) or R (if R < p). */",
        f"beq {M[0]}, $0, 1f",
        f"sw {M[1]}, 0({RES})",                      # delay slot (overwritten at 1: if taken)
        f"sw {M[2]}, 4({RES})",
        f"sw {M[3]}, 8({RES})",
        f"sw {M[4]}, 12({RES})",
        f"sw {M[5]}, 16({RES})",
        f"sw {M[6]}, 20({RES})",
        f"sw {M[7]}, 24({RES})",
        "b 2f",
        f"sw {A}, 28({RES})",                        # delay slot
        "1:",
        f"sw {R[0]}, 0({RES})",
        f"sw {R[1]}, 4({RES})",
        f"sw {R[2]}, 8({RES})",
        f"sw {R[3]}, 12({RES})",
        f"sw {R[4]}, 16({RES})",
        f"sw {R[5]}, 20({RES})",
        f"sw {R[6]}, 24({RES})",
        f"sw {R[7]}, 28({RES})",
        "2:",
        "#endif",
    ]
    func("secp256r1",
         "/* Computes result = product * 2^-256 % p (secp256r1).\n"
         "   96-bit block Montgomery reduction using HI:LO with MADDU/MSUBU by 1;\n"
         "   keeps M[0..7] in t0..t7 and R[0..7] in t9..t16 with zero scratch writes. */",
         body)

# ---------------------------------------------------------------------------
def final_small_reg(R, xs, dw, e, temps, w, c, t):
    """Final reduction in registers for c >= 0 when X = c * d is in registers xs (low words first;
    d = dw, both short). Constant-time path: X += d, e = top(R + X), X -= d & (e - 1), R += X.
    Variable-time path: R += X; if carry == 0 && R[n-1] != ~0 skip final subtraction of p."""
    n = len(R)
    full = xs + [None] * (n - len(xs))
    lines = ["#if uECC_CONSTANT_TIME", FINAL_COMMENT]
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
        chain_add(lines, x, x, dregs[k] if k < len(dregs) else None, c, t, k == 0, k == len(xs) - 1)
    lines += ro_top_reg(R, full, None, e, w, c, t)
    lines += ["/* X -= d & (e - 1); R += X (mod 2^N) and store result once. */", f"addiu {e}, {e}, -1"]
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
    lines += add_chain_reg(R, full, c, t)
    lines.append("#else")
    # Variable-time path: add X to R once (keeping carry out in e); if e == 0 && R[n-1] != ~0, done!
    lines.append("/* Variable-time: R += X; if no carry out and R[n-1] != ~0, R < p already. */")
    for k in range(n):
        chain_add(lines, R[k], R[k], full[k], c, t, k == 0, False)
    lines += [
        f"addiu {w}, {R[n - 1]}, 1",
        f"sltiu {w}, {w}, 1",
        f"or {w}, {c}, {w}",
        f"beq {w}, $0, 1f",
        f"nop",
    ]
    # Rare slow path: either carry out (c == 1) or R[n-1] == ~0 (so R >= p iff R + d overflows).
    dregs_vt = []
    for k, dk in enumerate(dw):
        if dk:
            r = temps[len(dregs_vt)]
            dregs_vt.append(r)
            lines.append(f"li {r}, {dk:#x}")
        else:
            dregs_vt.append(None)
    full_d = dregs_vt + [None] * (n - len(dregs_vt))
    lines.append(f"move {e}, {c}")
    # Check if R + d carries out (only needed if e == 0; harmless if e == 1).
    lines += ro_top_reg(R, full_d, e, e, w, c, t)
    lines += [f"beq {e}, $0, 1f", "nop"]
    for k in range(n):
        chain_add(lines, R[k], R[k], full_d[k], c, t, k == 0, k == n - 1)
    lines.append("1:")
    for k in range(n):
        lines.append(f"sw {R[k]}, {4 * k}({RES})")
    lines.append("#endif")
    return lines

def p160():
    n = 5
    curve = "secp160r1"
    R = [T(i) for i in range(5)]
    H = [T(5 + i) for i in range(5)]
    ONE, X, S = T(10), T(11), T(12)
    body = ["/* Column sums in HI:LO: word i of lo + hi + hi * 2^31 (2^160 = 2^31 + 1 (mod p))\n"
            "           is l[i] + h[i] + ((h[i] << 31) | (h[i-1] >> 1)), added with MADDU by 1. */",
            f"li {ONE}, 1"]
    for i in range(n):
        body.append(f"lw {H[i]}, {4 * (n + i)}({PROD})")
    body += ["mtlo $0", "mthi $0"]
    for i in range(n):
        body.append(f"/* Column {i}. */")
        body += [f"lw {R[i]}, {4 * i}({PROD})", f"maddu {R[i]}, {ONE}", f"maddu {H[i]}, {ONE}",
                 f"sll {S}, {H[i]}, 31"]
        if i > 0:
            body += [f"srl {X}, {H[i - 1]}, 1", f"or {S}, {S}, {X}"]
        body += [f"maddu {S}, {ONE}", f"mflo {R[i]}"]
        shift_acc(body, X, False)
    # c = carry + (h[4] >> 1): the part of the sum above 2^160 (< 2^31 + 3).
    C = T(5)                                         # H[0..3] are free now
    body += ["/* c = carry + (h[4] >> 1), the part above 2^160. */",
             f"srl {X}, {H[4]}, 1", f"maddu {X}, {ONE}", f"mflo {C}"]
    # X = c * d = c + c * 2^31 = X0 + X1 * 2^32 (c < 2^32, so X < 2^64).
    X0, X1 = T(6), T(7)
    body += ["/* X = c + c * 2^31. */",
             f"sll {X0}, {C}, 31", f"srl {X1}, {C}, 1",
             f"addu {X0}, {X0}, {C}", f"sltu {X}, {X0}, {C}", f"addu {X1}, {X1}, {X}"]
    body += final_small_reg(R, [X0, X1], [0x80000001], T(8), [T(9), T(10)], T(11), T(12), T(5))
    func(curve,
         "/* Computes result = product % p (secp160r1).\n"
         "   Column sums of lo + hi + hi * 2^31 (2^160 = 2^31 + 1 (mod p)) in registers;\n"
         "   the carry is folded back, then p is subtracted once if needed. */", body)

def k1():
    n = 8
    curve = "secp256k1"
    R = [T(i) for i in range(8)]
    H0, H1 = T(8), T(9)                              # rolling h[j] and h[j-1]
    ONE, K, X = T(10), T(11), T(12)
    body = ["/* Column sums in HI:LO: word j of lo + hi * 977 + hi * 2^32 (2^256 = 2^32 + 977\n"
            "           (mod p)) is l[j] + h[j] * 977 + h[j-1]; R[0..7] stay in registers. */",
            f"li {ONE}, 1", f"li {K}, 977", "mtlo $0", "mthi $0"]
    for j in range(n):
        h_cur = H0 if (j % 2 == 0) else H1
        h_prv = H1 if (j % 2 == 0) else H0
        body.append(f"/* Column {j}. */")
        body += [f"lw {R[j]}, {4 * j}({PROD})", f"lw {h_cur}, {4 * (n + j)}({PROD})",
                 f"maddu {R[j]}, {ONE}", f"maddu {h_cur}, {K}"]
        if j > 0:
            body.append(f"maddu {h_prv}, {ONE}")
        body.append(f"mflo {R[j]}")
        shift_acc(body, X, False)
    # h[7] is in H1. c = carry + h[7] (< 2^32 + 978): c0 + c1 * 2^32, c1 <= 1.
    C0, C1 = T(8), T(13)
    body += ["/* c = carry + h[7], the part above 2^256 (c1 <= 1). */",
             f"maddu {H1}, {ONE}", f"mflo {C0}", f"mfhi {C1}"]
    # X = c * 977 + c * 2^32 = X0 + X1 * 2^32 + X2 * 2^64.
    X0, X1, X2 = T(9), T(10), T(12)
    body += ["/* X = c * 977 + c * 2^32 (c1 * 977 with a mask). */",
             f"multu {C0}, {K}", f"subu {X}, $0, {C1}", f"and {X}, {X}, {K}",
             f"mflo {X0}", f"mfhi {X1}",
             f"addu {X1}, {X1}, {X}",                 # + c1 * 977 * 2^32 (no carry: small)
             f"addu {X1}, {X1}, {C0}", f"sltu {X2}, {X1}, {C0}", f"addu {X2}, {X2}, {C1}"]
    body += final_small_reg(R, [X0, X1, X2], [977, 1], T(13), [T(14), T(15)], T(16), T(17), T(8))
    func(curve,
         "/* Computes result = product % p (secp256k1).\n"
         "   Column sums of lo + hi * 977 + hi * 2^32 (2^256 = 2^32 + 977 (mod p)) in registers;\n"
         "   the carry is folded back, then p is subtracted once if needed. */", body)

# ---------------------------------------------------------------------------
emit("/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */")
emit("")
emit("/* Fast reductions (vli_mmod_fast) for 32-bit MIPS with HI/LO (uECC_mips).")
emit("   Generated by scripts/mmod_mips.py. Each routine reduces a 2 * num_words product to the")
emit("   fully reduced result in [0, p); result may alias product (all product words are read")
emit("   before result is stored). Intermediate result words stay in registers across the column")
emit("   sums and final fold, eliminating intermediate RAM spills and reloads. When")
emit("   uECC_CONSTANT_TIME is nonzero, there are no data-dependent branches. MIPS32 and microMIPS. */")
emit("")
emit("#ifndef _UECC_ASM_MIPS_MMOD_H_")
emit("#define _UECC_ASM_MIPS_MMOD_H_")
CURVES = [
    ("uECC_SUPPORTS_secp160r1", p160),
    ("uECC_SUPPORTS_secp192r1", lambda: nist(
        "secp192r1", P192_COLS, False,
        "/* Computes result = product % p (secp192r1), constant time.\n"
        "   Column sums of t + s1 + s2 + s3 in registers, then the carry c is folded back using\n"
        "   2^192 = 2^64 + 1 (mod p), and p is subtracted once if needed. */")),
    ("uECC_SUPPORTS_secp224r1", lambda: nist(
        "secp224r1", P224_COLS, True,
        "/* Computes result = product % p (secp224r1), constant time.\n"
        "   Column sums of t + s1 + s2 - d1 - d2 in registers, then the carry c is folded back\n"
        "   using 2^224 = 2^96 - 1 (mod p), and p is added or subtracted once. */")),
    ("uECC_SUPPORTS_secp256r1 && !uECC_USE_P256_MONT", lambda: nist(
        "secp256r1", P256_COLS, True,
        "/* Computes result = product % p (secp256r1), constant time.\n"
        "   Column sums of t + 2 s1 + 2 s2 + s3 + s4 - d1 - d2 - d3 - d4 in registers, then the\n"
        "   carry c is folded back using 2^256 = 2^224 - 2^192 - 2^96 + 1 (mod p), and p is added\n"
        "   or subtracted once. */")),
    ("uECC_SUPPORTS_secp256r1 && uECC_USE_P256_MONT", p256_mont),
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
