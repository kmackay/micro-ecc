#!/usr/bin/env python3
"""Generates comb_tables.inc: precomputed affine points for the signed fixed-base
comb for G (uECC_FIXED_BASE_COMB = 1: 8 points; uECC_FIXED_BASE_COMB = 2: 16 points)
for all 6 curves (secp160r1, secp192r1, secp224r1, secp256r1, secp256k1, secp384r1).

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
    ("secp384r1", 48, 96,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC,
     0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
     0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
     0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F),
    ("brainpoolP256r1", 32, 64,
     0xA9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377,
     0x7D5A0975FC2C3057EEF67530417AFFE7FB8055C126DC5C6CE94A4B44F330B5D9,
     0x26DC5C6CE94A4B44F330B5D9BBD77CBF958416295CF7E1CE6BCCDC18FF8C07B6,
     0xA9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7,
     0x8BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262,
     0x547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997),
    ("brainpoolP384r1", 48, 96,
     0x8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B412B1DA197FB71123ACD3A729901D1A71874700133107EC53,
     0x7BC382C63D8C150C3C72080ACE05AFA0C2BEA28E4FB22787139165EFBA91F90F8AA5814A503AD4EB04A8C7DD22CE2826,
     0x04A8C7DD22CE28268B39B55416F0447C2FB77DE107DCD2A62E880EA53EEB62D57CB4390295DBC9943AB78696FA504C11,
     0x8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B31F166E6CAC0425A7CF3AB6AF6B7FC3103B883202E9046565,
     0x1D1C64F068CF45FFA2A63A81B7C13F6B8847A3E77EF14FE3DB7FCAFE0CBD10E8E826E03436D646AAEF87B2E247D4AF1E,
     0x8ABE1D7520F9C2A45CB1EB8E95CFD55262B70B29FEEC5864E19C054FF99129280E4646217791811142820341263C5315),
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

def comb_d(nbits, teeth, tables):
    d = -(-nbits // teeth)
    return -(-d // tables) * tables

def build_tables(G, p, a, d, teeth, tables):
    P = [ec_mul(1 << (r * d), G, p, a) for r in range(teeth)]
    pts = 1 << (teeth - 1)
    tbl0 = []
    for m in range(pts):
        acc = P[0]
        for r in range(1, teeth):
            term = ec_neg(P[r], p) if ((m >> (r - 1)) & 1) else P[r]
            acc = ec_add(acc, term, p, a)
        tbl0.append(acc)
    cols = d // tables
    return [[ec_mul(1 << (t * cols), pt, p, a) for pt in tbl0] if t else tbl0 for t in range(tables)]

def simulate(k_orig, n, p, a, d, teeth, tbls):
    # Mirrors EccPoint_mult_comb_G().
    even = (k_orig & 1) == 0
    k = (n - k_orig) if even else k_orig
    total = teeth * d
    def gbit(pos):
        if pos == total: return 1
        return (k >> pos) & 1
    T = len(tbls)
    cols = d // T
    R = None
    for i in range(cols - 1, -1, -1):
        if R is not None: R = ec_add(R, R, p, a)
        for t in range(T - 1, -1, -1):
            col = t * cols + i
            b0 = gbit(col + 1)
            idx = 0
            for r in range(1, teeth):
                idx |= (b0 ^ gbit(r * d + col + 1)) << (r - 1)
            Q = tbls[t][idx]
            if b0 == 0: Q = ec_neg(Q, p)
            R = ec_add(R, Q, p, a)
    return ec_neg(R, p) if even else R

CONFIGS = [(4, 1), (4, 2), (4, 4), (5, 1), (5, 2), (5, 4)]

def main():
    out_path = sys.argv[1]
    configs = CONFIGS
    if len(sys.argv) > 2:
        configs = [tuple(int(x) for x in c.split("x")) for c in sys.argv[2].split(",")]
    lines = [
        "/* Precomputed affine tables for the signed fixed-base comb for G",
        "   (uECC_COMB_TEETH teeth, uECC_COMB_TABLES tables of 2^(teeth-1) points).",
        "   Generated by scripts/gen_comb_tables.py - do not edit by hand. */",
        "",
        "#if uECC_FIXED_BASE_COMB",
        "",
    ]
    rng = random.Random(42)
    for name, nbytes, _d_unused, p, a, b, n, gx, gy in CURVES:
        G = (gx, gy)
        assert (gy * gy - (gx * gx * gx + a * gx + b)) % p == 0
        nbits = n.bit_length()
        lines.append(f"#if uECC_SUPPORTS_{name}")
        for teeth, tables in configs:
            d = comb_d(nbits, teeth, tables)
            tbls = build_tables(G, p, a, d, teeth, tables)
            for tb in tbls:
                for (x, y) in tb:
                    assert (y * y - (x * x * x + a * x + b)) % p == 0
            scalars = [1, 2, 3, n - 1, n - 2] + [rng.randrange(1, n) for _ in range(20)]
            for k in scalars:
                assert simulate(k, n, p, a, d, teeth, tbls) == ec_mul(k, G, p, a), (name, teeth, tables, k)
            print(f"Verified {name}: teeth={teeth} tables={tables} d={d}: {len(scalars)} scalars PASS")
            lines.append(f"#if (uECC_COMB_TEETH == {teeth}) && (uECC_COMB_TABLES == {tables})")
            lines.append(f"#define uECC_COMB_D_{name} {d}")
            def emit(tb_list):
                lines.append(f"static const uECC_word_t comb_G_{name}[] uECC_COMB_PROGMEM = {{")
                allpts = [(t, m, pt) for t, tb in enumerate(tb_list) for m, pt in enumerate(tb)]
                for i, (t, m, (x, y)) in enumerate(allpts):
                    lines.append(f"    /* Table {t}, entry {m} */")
                    lines.append("    " + fmt_coord(x, nbytes) + ",")
                    lines.append("    " + fmt_coord(y, nbytes) + ("," if i + 1 < len(allpts) else ""))
                lines.append("};")
            if name == "secp256r1":
                R = 1 << 256
                mt = [[((x * R) % p, (y * R) % p) for (x, y) in tb] for tb in tbls]
                lines.append("#if uECC_USE_P256_MONT")
                emit(mt)
                lines.append("#else")
                emit(tbls)
                lines.append("#endif /* uECC_USE_P256_MONT */")
            elif name.startswith("brainpool"):
                R = 1 << (nbytes * 8)
                mt = [[((x * R) % p, (y * R) % p) for (x, y) in tb] for tb in tbls]
                lines.append("#if uECC_USE_BRAINPOOL_MONT")
                emit(mt)
                lines.append("#else")
                emit(tbls)
                lines.append("#endif /* uECC_USE_BRAINPOOL_MONT */")
            else:
                emit(tbls)
            lines.append(f"#endif /* teeth {teeth}, tables {tables} */")
        lines.append(f"#endif /* uECC_SUPPORTS_{name} */")
        lines.append("")
    lines.append("#endif /* uECC_FIXED_BASE_COMB */")
    open(out_path, "w").write("\n".join(lines) + "\n")
    print("Wrote", out_path)

if __name__ == "__main__":
    main()
