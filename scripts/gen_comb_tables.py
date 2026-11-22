#!/usr/bin/env python3
"""Generates comb_tables.inc: precomputed affine points for the signed fixed-base
comb for G (uECC_FIXED_BASE_COMB = 1: 8 points; uECC_FIXED_BASE_COMB = 2: 16 points)
for all 5 curves (secp160r1, secp192r1, secp224r1, secp256r1, secp256k1).

Usage: gen_comb_tables.py <output_file>

Math (4-chunk signed comb):
  Choose d = comb chunk height (4*d >= num_n_bits):
    - 1-table (uECC_FIXED_BASE_COMB == 1):
        secp160r1: d = 41 (4*41 = 164 >= 161)
        secp192r1: d = 48 (4*48 = 192)
        secp224r1: d = 56 (4*56 = 224)
        secp256r1: d = 64 (4*64 = 256)
        secp256k1: d = 64 (4*64 = 256)
    - 2-table (uECC_FIXED_BASE_COMB == 2):
        Same d except secp160r1 uses d = 42 (even, half = 21) so Table 0 holds C[m]
        and Table 1 holds 2^(d/2) * C[m] with zero odd-column special cases!
        (Wait: if we use d = 42 for BOTH 1-table and 2-table on secp160r1, Table 0
         is IDENTICAL between mode 1 and mode 2, saving script/code complexity and
         adding only 1 doubling+madd on secp160r1! Let's check: 41 vs 42 is 2.4%.)
        Even cleaner: keep d = 42 for secp160r1 (42 = 2 * 21) so Table 0 is ALWAYS
        shared identically between mode 1 (8 points) and mode 2 (8 + 8 = 16 points)!

  For P_b = 2^(b*d) * G (b = 0, 1, 2, 3), Table 0 stores the 8 affine points:
      C[m] = P_0 + (-1)^m0 * P_1 + (-1)^m1 * P_2 + (-1)^m2 * P_3   (m = 0..7)
  where m_r = (m >> r) & 1.
  Table 1 (only when uECC_FIXED_BASE_COMB == 2) stores the 8 affine points:
      C1[m] = 2^(d/2) * C[m]   (m = 0..7).
"""
import random, sys

CURVES = [
    ("secp160r1", 20, 42,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7FFFFFFF,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7FFFFFFC,
     0x1C97BEFC54BD7A8B65ACF89F81D4D4ADC565FA45,
     0x0100000000000000000001F4C8F927AED3CA752257,
     0x4A96B5688EF573284664698968C38BB913CBFC82,
     0x23A628553168947D59DCC912042351377AC5FB32),
    ("secp192r1", 24, 48,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFF,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFC,
     0x64210519E59C80E70FA7E9AB72243049FEB8DEECC146B9B1,
     0xFFFFFFFFFFFFFFFFFFFFFFFF99DEF836146BC9B1B4D22831,
     0x188DA80EB03090F67CBF20EB43A18800F4FF0AFD82FF1012,
     0x07192B95FFC8DA78631011ED6B24CDD573F977A11E794811),
    ("secp224r1", 28, 56,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF000000000000000000000001,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFE,
     0xB4050A850C04B3ABF54132565044B0B7D7BFD8BA270B39432355FFB4,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFF16A2E0B8F03E13DD29455C5C2A3D,
     0xB70E0CBD6BB4BF7F321390B94A03C1D356C21122343280D6115C1D21,
     0xBD376388B5F723FB4C22DFE6CD4375A05A07476444D5819985007E34),
    ("secp256r1", 32, 64,
     0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
     0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
     0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
     0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
     0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5),
    ("secp256k1", 32, 64,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
     0,
     7,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
     0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8),
]

def ec_add(P, Q, p, a):
    if P is None: return Q
    if Q is None: return P
    x1, y1 = P; x2, y2 = Q
    if x1 == x2:
        if (y1 + y2) % p == 0: return None
        lam = ((3 * x1 * x1 + a) * pow(2 * y1, -1, p)) % p
    else:
        lam = ((y2 - y1) * pow(x2 - x1, -1, p)) % p
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)

def ec_mul(k, P, p, a):
    R = None; Q = P
    while k > 0:
        if k & 1: R = ec_add(R, Q, p, a)
        Q = ec_add(Q, Q, p, a)
        k >>= 1
    return R

def ec_neg(P, p):
    return None if P is None else (P[0], (-P[1]) % p)

def fmt_coord(val, nbytes):
    # Little-endian bytes grouped in BYTES_TO_WORDS_8 / BYTES_TO_WORDS_4 (same as curve-specific.inc!)
    bs = [(val >> (8 * i)) & 0xFF for i in range(nbytes)]
    parts = []
    i = 0
    while i + 8 <= nbytes:
        parts.append("BYTES_TO_WORDS_8(" + ", ".join(f"{bs[i+j]:02X}" for j in range(8)) + ")")
        i += 8
    if i + 4 == nbytes:
        parts.append("BYTES_TO_WORDS_4(" + ", ".join(f"{bs[i+j]:02X}" for j in range(4)) + ")")
        i += 4
    assert i == nbytes
    return ",\n        ".join(parts)

def verify_comb(name, d, p, a, b, n, G, tbl0, tbl1):
    # Verify every point is on curve and matches exact scalar multiple
    for m, pt in enumerate(tbl0):
        x, y = pt
        assert (y * y - (x * x * x + a * x + b)) % p == 0, f"{name} tbl0[{m}] off curve"
    for m, pt in enumerate(tbl1):
        x, y = pt
        assert (y * y - (x * x * x + a * x + b)) % p == 0, f"{name} tbl1[{m}] off curve"
    # Verify both 1-table and 2-table reconstruction on 50 random + edge scalars (1, 2, n-1, n-2)
    rng = random.Random(42)
    scalars = [1, 2, 3, n - 1, n - 2] + [rng.randrange(1, n) for _ in range(50)]
    half = d // 2
    def gbit(k, pos):
        if pos == 4 * d: return 1
        return (k >> pos) & 1
    for k_orig in scalars:
        even = (k_orig & 1) == 0
        k = (n - k_orig) if even else k_orig
        # 1-table
        R1 = None
        for i in range(d - 1, -1, -1):
            if R1 is not None: R1 = ec_add(R1, R1, p, a)
            b0 = gbit(k, i + 1); b1 = gbit(k, d + i + 1)
            b2 = gbit(k, 2 * d + i + 1); b3 = gbit(k, 3 * d + i + 1)
            idx = (b0 ^ b1) | ((b0 ^ b2) << 1) | ((b0 ^ b3) << 2)
            Q = tbl0[idx]
            if b0 == 0: Q = ec_neg(Q, p)
            R1 = ec_add(R1, Q, p, a)
        if even: R1 = ec_neg(R1, p)
        # 2-table
        R2 = None
        for i in range(half - 1, -1, -1):
            if R2 is not None: R2 = ec_add(R2, R2, p, a)
            # High half (col i + half) -> tbl1
            j = i + half
            b0 = gbit(k, j + 1); b1 = gbit(k, d + j + 1)
            b2 = gbit(k, 2 * d + j + 1); b3 = gbit(k, 3 * d + j + 1)
            idx = (b0 ^ b1) | ((b0 ^ b2) << 1) | ((b0 ^ b3) << 2)
            Q = tbl1[idx]
            if b0 == 0: Q = ec_neg(Q, p)
            R2 = ec_add(R2, Q, p, a)
            # Low half (col i) -> tbl0
            b0 = gbit(k, i + 1); b1 = gbit(k, d + i + 1)
            b2 = gbit(k, 2 * d + i + 1); b3 = gbit(k, 3 * d + i + 1)
            idx = (b0 ^ b1) | ((b0 ^ b2) << 1) | ((b0 ^ b3) << 2)
            Q = tbl0[idx]
            if b0 == 0: Q = ec_neg(Q, p)
            R2 = ec_add(R2, Q, p, a)
        if even: R2 = ec_neg(R2, p)
        ref = ec_mul(k_orig, G, p, a)
        assert R1 == ref, f"{name} 1-table mismatch k={k_orig}"
        assert R2 == ref, f"{name} 2-table mismatch k={k_orig}"

def main():
    out_path = sys.argv[1]
    lines = [
        "/* Precomputed affine tables for the 4-chunk signed fixed-base comb for G.",
        "   Generated by scripts/gen_comb_tables.py — do not edit by hand. */",
        "",
        "#if uECC_FIXED_BASE_COMB",
        "",
    ]
    for name, nbytes, d, p, a, b, n, gx, gy in CURVES:
        G = (gx, gy)
        assert (gy * gy - (gx * gx * gx + a * gx + b)) % p == 0
        P = [ec_mul(1 << (r * d), G, p, a) for r in range(4)]
        tbl0 = []
        for m in range(8):
            acc = P[0]
            for r in range(1, 4):
                term = ec_neg(P[r], p) if ((m >> (r - 1)) & 1) else P[r]
                acc = ec_add(acc, term, p, a)
            tbl0.append(acc)
        half = d // 2
        tbl1 = [ec_mul(1 << half, pt, p, a) for pt in tbl0]
        verify_comb(name, d, p, a, b, n, G, tbl0, tbl1)
        print(f"Verified {name}: d={d}, half={half}, 55 scalars PASS (1-table & 2-table)")

        def emit_tbl(t0, t1):
            lines.append(f"static const uECC_word_t comb_G_{name}[] uECC_COMB_PROGMEM = {{")
            for m, (x, y) in enumerate(t0):
                lines.append(f"    /* Table 0, entry {m} */")
                lines.append("    " + fmt_coord(x, nbytes) + ",")
                sep = "," if (m < 7) else ""
                lines.append("    " + fmt_coord(y, nbytes) + sep)
            lines.append("#if (uECC_FIXED_BASE_COMB >= 2)")
            lines.append("    ,")
            for m, (x, y) in enumerate(t1):
                lines.append(f"    /* Table 1 (2^{half} * C[{m}]) */")
                lines.append("    " + fmt_coord(x, nbytes) + ",")
                sep = "," if (m < 7) else ""
                lines.append("    " + fmt_coord(y, nbytes) + sep)
            lines.append("#endif /* uECC_FIXED_BASE_COMB >= 2 */")
            lines.append("};")

        lines.append(f"#if uECC_SUPPORTS_{name}")
        if name == "secp256r1":
            R = 1 << 256
            mt0 = [((x * R) % p, (y * R) % p) for (x, y) in tbl0]
            mt1 = [((x * R) % p, (y * R) % p) for (x, y) in tbl1]
            lines.append("#if uECC_USE_P256_MONT")
            emit_tbl(mt0, mt1)
            lines.append("#else")
            emit_tbl(tbl0, tbl1)
            lines.append("#endif /* uECC_USE_P256_MONT */")
        else:
            emit_tbl(tbl0, tbl1)
        lines.append(f"#endif /* uECC_SUPPORTS_{name} */")
        lines.append("")
    lines.append("#endif /* uECC_FIXED_BASE_COMB */")
    open(out_path, "w").write("\n".join(lines) + "\n")
    print("Wrote", out_path)

if __name__ == "__main__":
    main()
