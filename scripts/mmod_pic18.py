#!/usr/bin/env python3
"""Generates asm_pic18_mmod.inc: constant-time fast reductions (vli_mmod_fast) for PIC18
(uECC_WORD_SIZE == 1), as XC8 in-line assembly. See the comment at the top of the generated
file. Usage: mmod_pic18.py <output file>"""
import sys

out = []
def emit(s=""):
    out.append(s)

# ---------------------------------------------------------------------------
# Curve constants.
PV = {
    "secp160r1": (1 << 160) - (1 << 31) - 1,
    "secp192r1": (1 << 192) - (1 << 64) - 1,
    "secp224r1": (1 << 224) - (1 << 96) + 1,
    "secp256r1": (1 << 256) - (1 << 224) + (1 << 192) + (1 << 96) - 1,
    "secp256k1": (1 << 256) - (1 << 32) - 977,
}
NB = {"secp160r1": 20, "secp192r1": 24, "secp224r1": 28, "secp256r1": 32, "secp256k1": 32}

def p_bytes(curve):
    return [(PV[curve] >> (8 * k)) & 0xFF for k in range(NB[curve])]

# ---------------------------------------------------------------------------
# Byte offsets in uECC_pic18_g (see asm_pic18.inc). The scalars reuse the multiplication's
# scratch bytes (14..23, 25, 26); R and H are the reduction buffers.
RES, LEFT, CNT = 0, 2, 7
T, CC, SS, GE, NEG, POS, S, M, MX, A0, A1, X = 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 25, 26
R0 = 27      # R: the result being built (uECC_PIC18_MM_R, 37 bytes)
H0 = R0 + 37 # H: copy of the high half of the product (uECC_PIC18_MM_H)

def g(off):
    """Banked operand for byte off of uECC_pic18_g (plain number: see asm_pic18.inc)."""
    return f'" uECC_PIC18_G({off}) "'

def R(i):
    return g(R0 + i)

def H(i):
    return g(H0 + i)

def ins(s):
    emit(f'        "{s} \\n"')

def comment(s):
    emit(f"        /* {s} */")

# ---------------------------------------------------------------------------
def prologue(curve):
    n = NB[curve]
    emit(f"static void vli_mmod_fast_{curve}(uECC_word_t *result, uECC_word_t *product) {{")
    emit("    __asm(uECC_PIC18_ENTER);")
    emit("    uECC_pic18_g.result = (uint16_t)result;")
    emit("    uECC_pic18_g.left = (uint16_t)product;")
    emit("    uECC_PIC18_USES_REGS();")
    emit("    __asm(")
    emit("        uECC_PIC18_BANKSEL")
    emit("        uECC_PIC18_SAVE_FSR(0)")
    emit("        uECC_PIC18_SAVE_FSR(1)")
    emit("        uECC_PIC18_SAVE_FSR(2)")
    comment(f"H = high half of the product (FSR0 = product + {n}, FSR1 = H).")
    emit("        uECC_PIC18_LOAD_FSR(0, uECC_PIC18_LEFT, uECC_PIC18_LEFT1)")
    ins(f"movlw {n}")
    ins("addwf fsr0l,f,c")
    ins("movlw 0")
    ins("addwfc fsr0h,f,c")
    ins(f"movlw low(_uECC_pic18_g+{H0})")
    ins("movwf fsr1l,c")
    ins(f"movlw high(_uECC_pic18_g+{H0})")
    ins("movwf fsr1h,c")
    ins(f"movlw {n}")
    ins(f"movwf {g(CNT)},b")
    ins(f"uecc_pic18_mmod_{curve}_copy:")
    ins("movf postinc0,w,c")
    ins("movwf postinc1,c")
    ins(f"decfsz {g(CNT)},f,b")
    ins(f"bra uecc_pic18_mmod_{curve}_copy")
    comment("FSR0 = low half of the product, FSR2 = result.")
    emit("        uECC_PIC18_LOAD_FSR(0, uECC_PIC18_LEFT, uECC_PIC18_LEFT1)")
    emit("        uECC_PIC18_LOAD_FSR(2, uECC_PIC18_RES, uECC_PIC18_RES1)")

def epilogue(curve):
    emit("        uECC_PIC18_RESTORE_FSR(0)")
    emit("        uECC_PIC18_RESTORE_FSR(1)")
    emit("        uECC_PIC18_RESTORE_FSR(2)")
    emit("        uECC_PIC18_LEAVE")
    emit("    );")
    emit("}")
    emit(f"#define asm_mmod_fast_{curve} 1")

def mask_from_carry(off):
    """Byte off = 0xFF if C is set, else 0."""
    ins(f"clrf {g(off)},b")
    ins(f"rlcf {g(off)},f,b")
    ins(f"negf {g(off)},b")

def finish(curve, looped=False):
    """R (n bytes) + T * 2^N, T in {-1, 0, 1}, value in (-p, 2p): computes the result in [0, p)
    and writes it to *FSR2++ (see vli_mmod_select8 in curve-specific.inc). If looped, the bytes
    from the first one after which p is all 0xFF are handled by loops (FSR0 = R, CNT)."""
    n = NB[curve]
    p = p_bytes(curve)
    k = n
    if looped:
        while k > 0 and p[k - 1] == 0xFF:
            k -= 1
    lbl = f"uecc_pic18_mmod_{curve}"

    def load_fsr0_r(i):
        # movlw / movwf don't change C.
        ins(f"movlw low(_uECC_pic18_g+{R0 + i})")
        ins("movwf fsr0l,c")
        ins(f"movlw high(_uECC_pic18_g+{R0 + i})")
        ins("movwf fsr0h,c")
        ins(f"movlw {n - k}")
        ins(f"movwf {g(CNT)},b")

    comment("C = (R >= p): the borrow of R - p.")
    for b in range(k):
        ins(f"movlw {p[b]:#04x}")
        ins(f"{'subwf' if b == 0 else 'subwfb'} {R(b)},w,b")
    if k < n:
        load_fsr0_r(k)
        ins(f"{lbl}_cmp:")
        ins("movlw 0xff")
        ins("subwfb postinc0,w,c")
        ins(f"decfsz {g(CNT)},f,b")  # decfsz and bra don't change C
        ins(f"bra {lbl}_cmp")
    mask_from_carry(GE)
    comment("NEG = 0xFF if T < 0, POS = 0xFF if T > 0.")
    ins(f"rlcf {g(T)},w,b")
    mask_from_carry(NEG)
    ins(f"movf {g(T)},w,b")
    ins("sublw 0")
    ins("rlcf wreg,w,c")
    mask_from_carry(POS)
    comment("S = subtract p, M = add or subtract p, MX = M ^ S.")
    ins(f"movf {g(NEG)},w,b")
    ins(f"iorwf {g(POS)},w,b")
    ins("xorlw 0xff")
    ins(f"andwf {g(GE)},w,b")
    ins(f"iorwf {g(POS)},w,b")
    ins(f"movwf {g(S)},b")
    ins(f"iorwf {g(NEG)},w,b")
    ins(f"movwf {g(M)},b")
    ins(f"xorwf {g(S)},w,b")
    ins(f"movwf {g(MX)},b")
    comment("result = R + ((p & M) ^ S) + (S & 1).")
    if k < n:
        load_fsr0_r(k)
    ins(f"rrcf {g(S)},w,b")
    for b in range(k):
        if p[b] == 0x00:
            ins(f"movf {g(S)},w,b")
        elif p[b] == 0xFF:
            ins(f"movf {g(MX)},w,b")
        else:
            ins(f"movlw {p[b]:#04x}")
            ins(f"andwf {g(M)},w,b")
            ins(f"xorwf {g(S)},w,b")
        ins(f"addwfc {R(b)},w,b")
        ins("movwf postinc2,c")
    if k < n:
        ins(f"{lbl}_out:")
        ins(f"movf {g(MX)},w,b")
        ins("addwfc postinc0,w,c")
        ins("movwf postinc2,c")
        ins(f"decfsz {g(CNT)},f,b")
        ins(f"bra {lbl}_out")

# ---------------------------------------------------------------------------
# NIST curves: R = lo + sum of +/- terms, each term a list of high-half 32-bit words (or None)
# per result word, added or subtracted with one carry chain into R and T. The first term is
# combined with reading the low half.
def term_pass(n, words, sub, first):
    srcs = [None if words[b // 4] is None else H(4 * words[b // 4] + b % 4) for b in range(n)]
    add, addc = ("subwf", "subwfb") if sub else ("addwf", "addwfc")
    w0 = False  # W known to be 0
    started = False
    for b in range(n):
        s = srcs[b]
        if first:
            # R[b] = lo[b] +/- s (+/- carry); lo is read through FSR0.
            if sub:
                if s is None:
                    if not w0:
                        ins("movlw 0")
                        w0 = True
                else:
                    ins(f"movf {s},w,b")
                    w0 = False
                ins(f"{add if b == 0 else addc} postinc0,w,c")
                w0 = False
            else:
                ins("movf postinc0,w,c")
                if s is None:
                    ins(f"{add if b == 0 else addc} {g(X)},w,b")  # X = 0
                else:
                    ins(f"{add if b == 0 else addc} {s},w,b")
                w0 = False
            ins(f"movwf {R(b)},b")
            continue
        if s is None and not started:
            continue
        if s is None:
            if not w0:
                ins("movlw 0")
                w0 = True
        else:
            ins(f"movf {s},w,b")
            w0 = False
        ins(f"{addc if started else add} {R(b)},f,b")
        started = True
    if not w0:
        ins("movlw 0")
    ins(f"{addc} {g(T)},f,b")

def nist(curve, terms, digits, cols, text):
    n = NB[curve]
    nw = n // 4
    # Check the terms against the column table used by the C version (curve-specific.inc).
    for w in range(nw):
        want = sorted(cols[w])
        got = sorted((t[1][w] | (0x80 if t[0] else 0)) for t in terms if t[1][w] is not None)
        assert got == want, (curve, w, got, want)
    # Check the digits: 2^N = sum(digits[w] * 2^(32 w)) (mod p).
    assert sum(d << (32 * w) for w, d in enumerate(digits)) % PV[curve] == (1 << (8 * n)) % PV[curve]
    emit(text)
    prologue(curve)
    ins(f"clrf {g(T)},b")
    ins(f"clrf {g(X)},b")
    for i, (sub, words) in enumerate(terms):
        desc = " ".join("." if x is None else str(x) for x in words)
        comment(f"R {'-' if sub else '+'}= ({desc}){' (with R = low half)' if i == 0 else ''}.")
        term_pass(n, words, sub, i == 0)
    comment("Fold the carry c = T: R += c * (2^N mod p).")
    ins(f"movf {g(T)},w,b")
    ins(f"movwf {g(CC)},b")
    ins(f"rlcf {g(T)},w,b")
    mask_from_carry(SS)
    ins(f"clrf {g(T)},b")
    for w, d in enumerate(digits):
        if d == 0:
            continue
        add, addc = ("addwf", "addwfc") if d > 0 else ("subwf", "subwfb")
        ins(f"movf {g(CC)},w,b")
        ins(f"{add} {R(4 * w)},f,b")
        ins(f"movf {g(SS)},w,b")
        for b in range(4 * w + 1, n):
            ins(f"{addc} {R(b)},f,b")
        ins(f"{addc} {g(T)},f,b")
    finish(curve)
    epilogue(curve)

# Terms (sub, words) with high-half 32-bit word indices, and the column tables of the C version.
P192_TERMS = [
    (False, [4, 5, 4, 5, 4, 5]),
    (False, [0, 1, 0, 1, None, None]),
    (False, [None, None, 2, 3, 2, 3]),
]
P192_COLS = [[0, 4], [1, 5], [2, 0, 4], [3, 1, 5], [4, 2], [5, 3]]
P192_DIGITS = [1, 0, 1, 0, 0, 0]

P224_TERMS = [
    (True, [0, 1, 2, 3, 4, 5, 6]),
    (False, [None, None, None, 0, 1, 2, 3]),
    (False, [None, None, None, 4, 5, 6, None]),
    (True, [4, 5, 6, None, None, None, None]),
]
P224_COLS = [[0x80, 0x84], [0x81, 0x85], [0x82, 0x86], [0, 4, 0x83], [1, 5, 0x84], [2, 6, 0x85],
             [3, 0x86]]
P224_DIGITS = [-1, 0, 0, 1, 0, 0, 0]

P256_TERMS = [
    (False, [1, 2, 3, 5, 6, 7, 5, 0]),                 # s4
    (False, [None, None, None, 3, 4, 5, 6, 7]),        # s1
    (False, [None, None, None, 3, 4, 5, 6, 7]),        # s1
    (False, [None, None, None, 4, 5, 6, 7, None]),     # s2
    (False, [None, None, None, 4, 5, 6, 7, None]),     # s2
    (False, [0, 1, 2, None, None, None, 6, 7]),        # s3
    (True, [3, 4, 5, None, None, None, 0, 2]),         # d1
    (True, [4, 5, 6, 7, None, None, 1, 3]),            # d2
    (True, [5, 6, 7, 0, 1, 2, None, 4]),               # d3
    (True, [6, 7, None, 1, 2, 3, None, 5]),            # d4
]
P256_COLS = [[0, 1, 0x83, 0x84, 0x85, 0x86], [1, 2, 0x84, 0x85, 0x86, 0x87],
             [2, 3, 0x85, 0x86, 0x87], [3, 3, 4, 4, 5, 0x87, 0x80, 0x81],
             [4, 4, 5, 5, 6, 0x81, 0x82], [5, 5, 6, 6, 7, 0x82, 0x83],
             [6, 6, 6, 7, 7, 5, 0x80, 0x81], [7, 7, 7, 0, 0x82, 0x83, 0x84, 0x85]]
P256_DIGITS = [1, 0, 0, -1, 0, 0, -1, 1]

# ---------------------------------------------------------------------------
def secp160r1():
    curve = "secp160r1"
    n = 20
    emit("/* Computes result = product % p (secp160r1), constant time.\n"
         "   R = lo + hi + hi * 2^31 (2^160 = 2^31 + 1 (mod p)) in 24 bytes, where hi * 2^31 is\n"
         "   (hi >> 1) * 2^32 + (hi & 1) * 2^31; then the top 4 bytes c are folded back the same\n"
         "   way, and p is subtracted once if needed. */")
    prologue(curve)
    ins(f"clrf {g(T)},b")
    comment("R = lo + hi.")
    for b in range(n):
        ins("movf postinc0,w,c")
        ins(f"{'addwf' if b == 0 else 'addwfc'} {H(b)},w,b")
        ins(f"movwf {R(b)},b")
    ins(f"clrf {R(20)},b")
    ins(f"rlcf {R(20)},f,b")
    for b in range(21, 24):
        ins(f"clrf {R(b)},b")
    comment("H = hi >> 1, X = (hi & 1) << 7.")
    ins("bcf status,0,c")
    for b in range(n - 1, -1, -1):
        ins(f"rrcf {H(b)},f,b")
    ins(f"clrf {g(X)},b")
    ins(f"rrcf {g(X)},f,b")
    comment("R += hi * 2^31 (bytes 3..23; the sum is below 2^192).")
    ins(f"movf {g(X)},w,b")
    ins(f"addwf {R(3)},f,b")
    for b in range(n):
        ins(f"movf {H(b)},w,b")
        ins(f"addwfc {R(b + 4)},f,b")
    comment("Fold c = R[20..23]: R[0..19] += c, then c * 2^31.")
    for b in range(4):
        ins(f"movf {R(20 + b)},w,b")
        ins(f"{'addwf' if b == 0 else 'addwfc'} {R(b)},f,b")
    ins("movlw 0")
    for b in range(4, n):
        ins(f"addwfc {R(b)},f,b")
    ins(f"addwfc {g(T)},f,b")
    ins("bcf status,0,c")
    for b in range(23, 19, -1):
        ins(f"rrcf {R(b)},f,b")
    ins(f"clrf {g(X)},b")
    ins(f"rrcf {g(X)},f,b")
    ins(f"movf {g(X)},w,b")
    ins(f"addwf {R(3)},f,b")
    for b in range(4):
        ins(f"movf {R(20 + b)},w,b")
        ins(f"addwfc {R(4 + b)},f,b")
    ins("movlw 0")
    for b in range(8, n):
        ins(f"addwfc {R(b)},f,b")
    ins(f"addwfc {g(T)},f,b")
    finish(curve)
    epilogue(curve)

# ---------------------------------------------------------------------------
def acc_add(src):
    """(A1:A0) += byte src (an operand, or 'postinc0')."""
    ins(f"movf {src},w,{'c' if src == 'postinc0' else 'b'}")
    ins(f"addwf {g(A0)},f,b")
    ins("movlw 0")
    ins(f"addwfc {g(A1)},f,b")

def acc_mul(src, k):
    """(A1:A0) += byte src * k."""
    ins(f"movf {src},w,b")
    ins(f"mullw {k:#04x}")
    ins("movf prodl,w,c")
    ins(f"addwf {g(A0)},f,b")
    ins("movf prodh,w,c")
    ins(f"addwfc {g(A1)},f,b")

def acc_store(dst):
    ins(f"movf {g(A0)},w,b")
    ins(f"movwf {dst},b")
    ins(f"movf {g(A1)},w,b")
    ins(f"movwf {g(A0)},b")
    ins(f"clrf {g(A1)},b")

def load_fsr(n, off):
    ins(f"movlw low(_uECC_pic18_g+{off})")
    ins(f"movwf fsr{n}l,c")
    ins(f"movlw high(_uECC_pic18_g+{off})")
    ins(f"movwf fsr{n}h,c")

def secp256k1_looped():
    """Compact version (level 2): the column sums are computed by one loop, run first for the
    32 columns of the product (FSR0 = lo, FSR1 = H) and then for the 9 columns of the fold
    (FSR0 = R, FSR1 = a zero-padded copy of c in H)."""
    curve = "secp256k1"
    n = 32
    lbl = f"uecc_pic18_mmod_{curve}"
    emit("/* Computes result = product % p (secp256k1), constant time; compact version.\n"
         "   Column sums of lo + hi * 977 + hi * 2^32 (2^256 = 2^32 + 977 (mod p)) with a 16-bit\n"
         "   accumulator: column b gets lo[b] + hi[b] * 0xD1 + hi[b - 1] * 0x03 + hi[b - 4]. One\n"
         "   loop computes columns 0..31, reading hi[b - 4], hi[b - 1] and hi[b] relative to FSR1\n"
         "   (hi[-4..-1] are R[33..36], cleared first); columns 32..36 follow. The 5-byte carry c\n"
         "   is folded back by the same loop (9 columns of R + c * 977 + c * 2^32, with c copied\n"
         "   into H[4..8] between zeros), and p is subtracted once if needed. The loop counts are\n"
         "   fixed. */")
    prologue(curve)
    ins(f"clrf {g(A0)},b")
    ins(f"clrf {g(A1)},b")
    ins(f"clrf {g(X)},b")
    for b in range(33, 37):
        ins(f"clrf {R(b)},b")
    assert R0 + 33 == H0 - 4
    comment("Columns 0..31: FSR0 = lo, FSR1 = H - 4 (= R + 33), FSR2 = R.")
    load_fsr(1, H0 - 4)
    load_fsr(2, R0)
    ins(f"movlw {n}")
    ins(f"movwf {g(CNT)},b")
    comment("Column loop: A += *FSR1++ + *FSR0++ + FSR1[2] * 0x03 + FSR1[3] * 0xD1;"
            " *FSR2++ = low(A), A >>= 8.")
    ins(f"{lbl}_col:")
    for src in ("postinc1", "postinc0"):
        ins(f"movf {src},w,c")
        ins(f"addwf {g(A0)},f,b")
        ins("movlw 0")
        ins(f"addwfc {g(A1)},f,b")
    for off, k in ((2, 0x03), (3, 0xD1)):
        ins(f"movlw {off}")
        ins("movf plusw1,w,c")
        ins(f"mullw {k:#04x}")
        ins("movf prodl,w,c")
        ins(f"addwf {g(A0)},f,b")
        ins("movf prodh,w,c")
        ins(f"addwfc {g(A1)},f,b")
    ins(f"movf {g(A0)},w,b")
    ins("movwf postinc2,c")
    ins(f"movf {g(A1)},w,b")
    ins(f"movwf {g(A0)},b")
    ins(f"clrf {g(A1)},b")
    ins(f"decfsz {g(CNT)},f,b")
    ins(f"bra {lbl}_col")
    comment("X = 0 after the columns of the product, 1 after the fold (fixed control flow).")
    ins(f"btfsc {g(X)},0,b")
    ins(f"bra {lbl}_folded")
    comment("Columns 32..36.")
    acc_mul(H(31), 0x03)
    acc_add(H(28))
    acc_store(R(32))
    for b in range(33, 37):
        if b < n + 4:
            acc_add(H(b - 4))
        acc_store(R(b))
    comment("Fold c = R[32..36]: H[0..12] = 0, 0, 0, 0, c, 0, 0, 0, 0; 9 columns of R.")
    for i in range(13):
        if 4 <= i < 9:
            ins(f"movf {R(32 + i - 4)},w,b")
            ins(f"movwf {H(i)},b")
        else:
            ins(f"clrf {H(i)},b")
    load_fsr(0, R0)
    load_fsr(1, H0)
    load_fsr(2, R0)
    ins("movlw 9")
    ins(f"movwf {g(CNT)},b")
    ins(f"incf {g(X)},f,b")
    ins(f"bra {lbl}_col")
    ins(f"{lbl}_folded:")
    comment("R[9..31] += A, T = carry (FSR2 = R + 9).")
    ins(f"clrf {g(T)},b")
    ins(f"movf {g(A0)},w,b")
    ins("addwf postinc2,f,c")
    ins(f"movlw {n - 10}")
    ins(f"movwf {g(CNT)},b")
    ins(f"{lbl}_carry:")
    ins("movlw 0")  # movlw, decfsz and bra don't change C
    ins("addwfc postinc2,f,c")
    ins(f"decfsz {g(CNT)},f,b")
    ins(f"bra {lbl}_carry")
    ins("movlw 0")
    ins(f"addwfc {g(T)},f,b")
    emit("        uECC_PIC18_LOAD_FSR(2, uECC_PIC18_RES, uECC_PIC18_RES1)")
    finish(curve, looped=True)
    epilogue(curve)

def secp256k1():
    emit("#if (uECC_OPTIMIZATION_LEVEL == 2)")
    secp256k1_looped()
    emit("#else")
    secp256k1_unrolled()
    emit("#endif")

def secp256k1_unrolled():
    curve = "secp256k1"
    n = 32
    emit("/* Computes result = product % p (secp256k1), constant time.\n"
         "   Column sums of lo + hi * 977 + hi * 2^32 (2^256 = 2^32 + 977 (mod p)) with a 16-bit\n"
         "   accumulator: column b gets lo[b] + hi[b] * 0xD1 + hi[b - 1] * 0x03 + hi[b - 4]; the\n"
         "   5-byte carry c is folded back the same way, and p is subtracted once if needed. */")
    prologue(curve)
    ins(f"clrf {g(A0)},b")
    ins(f"clrf {g(A1)},b")
    comment("R[0..31] and c = R[32..36].")
    for b in range(37):
        if b < n:
            acc_add("postinc0")
            acc_mul(H(b), 0xD1)
        if 1 <= b <= n:
            acc_mul(H(b - 1), 0x03)
        if 4 <= b < n + 4:
            acc_add(H(b - 4))
        acc_store(R(b))
    comment("Fold c: R += c * 977 + c * 2^32.")
    for b in range(9):
        acc_add(R(b))
        if b < 5:
            acc_mul(R(32 + b), 0xD1)
        if 1 <= b <= 5:
            acc_mul(R(32 + b - 1), 0x03)
        if 4 <= b < 9:
            acc_add(R(32 + b - 4))
        acc_store(R(b))
    ins(f"clrf {g(T)},b")
    ins(f"movf {g(A0)},w,b")
    ins(f"addwf {R(9)},f,b")
    ins("movlw 0")
    for b in range(10, n):
        ins(f"addwfc {R(b)},f,b")
    ins(f"addwfc {g(T)},f,b")
    finish(curve)
    epilogue(curve)

# ---------------------------------------------------------------------------
emit("/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */")
emit("")
emit("/* Constant-time fast reductions (vli_mmod_fast) for PIC18, used at uECC_OPTIMIZATION_LEVEL")
emit("   >= 2. Generated by scripts/mmod_pic18.py. Each routine reduces a 2 * num_words product to")
emit("   the fully reduced result in [0, p); result may alias product. The calling convention and")
emit("   register use are those of asm_pic18.inc: the C code stores the pointers into")
emit("   uECC_pic18_g, whose bytes R and H (uECC_PIC18_MM_R, uECC_PIC18_MM_H) hold the result being")
emit("   built and a copy of the high half of the product, so that every operand is reached with")
emit("   banked addressing. The high half is folded into the low half with one carry chain per")
emit("   term (or column sums for secp256k1), leaving R + T * 2^N; T is folded back the same way,")
emit("   leaving T in {-1, 0, 1} and a value in (-p, 2p). Then a read-only pass compares R with p")
emit("   and a final pass adds p, subtracts p or adds 0, selected with masks, as it writes the")
emit("   result. There are no branches or memory accesses that depend on the data. */")
emit("")
emit("#ifndef _UECC_ASM_PIC18_MMOD_H_")
emit("#define _UECC_ASM_PIC18_MMOD_H_")
CURVES = [
    ("uECC_SUPPORTS_secp160r1", secp160r1),
    ("uECC_SUPPORTS_secp192r1", lambda: nist(
        "secp192r1", P192_TERMS, P192_DIGITS, P192_COLS,
        "/* Computes result = product % p (secp192r1), constant time.\n"
        "   R = t + s1 + s2 + s3, then the carry is folded back using 2^192 = 2^64 + 1 (mod p),\n"
        "   and p is added or subtracted once if needed. */")),
    ("uECC_SUPPORTS_secp224r1", lambda: nist(
        "secp224r1", P224_TERMS, P224_DIGITS, P224_COLS,
        "/* Computes result = product % p (secp224r1), constant time.\n"
        "   R = t - d1 + s1 + s2 - d2, then the carry is folded back using 2^224 = 2^96 - 1\n"
        "   (mod p), and p is added or subtracted once if needed. */")),
    ("uECC_SUPPORTS_secp256r1", lambda: nist(
        "secp256r1", P256_TERMS, P256_DIGITS, P256_COLS,
        "/* Computes result = product % p (secp256r1), constant time.\n"
        "   R = t + s4 + 2 s1 + 2 s2 + s3 - d1 - d2 - d3 - d4, then the carry is folded back\n"
        "   using 2^256 = 2^224 - 2^192 - 2^96 + 1 (mod p), and p is added or subtracted once if\n"
        "   needed. */")),
    ("uECC_SUPPORTS_secp256k1", secp256k1),
]
for cond, fn in CURVES:
    emit("")
    emit(f"#if {cond}")
    fn()
    emit(f"#endif /* {cond} */")
emit("")
emit("#endif /* _UECC_ASM_PIC18_MMOD_H_ */")
open(sys.argv[1], "w").write("\n".join(out) + "\n")
