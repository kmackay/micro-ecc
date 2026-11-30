#!/usr/bin/env python3
"""Generates verify_tables.inc: precomputed affine odd multiples of G for uECC_verify()
with uECC_VERIFY_METHOD == 3 (interleaved left-to-right wMOF with a ROM table for G).

Usage: gen_verify_tables.py <output_file>

For each of the 8 Weierstrass curves, the table holds the affine points
    T[i] = (2*i + 1) * G      for i = 0 .. 2^(W-2) - 1,
for W = uECC_VERIFY_G_WINDOW in {4, 5, 6, 7, 8} (4, 8, 16, 32 or 64 points). The table for a
smaller W is a prefix of the table for a larger W, so a single array is emitted with
#if guards around the upper parts. secp256r1 is stored in Montgomery form (x*R, y*R mod p,
R = 2^256) when uECC_USE_P256_MONT is enabled, and brainpoolP256r1/brainpoolP384r1 in
Montgomery form when uECC_USE_BRAINPOOL_MONT is enabled.
"""
import sys

CURVES = [
    ("secp160r1", 20,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7FFFFFFF,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7FFFFFFC,
     0x1C97BEFC54BD7A8B65ACF89F81D4D4ADC565FA45,
     0x0100000000000000000001F4C8F927AED3CA752257,
     0x4A96B5688EF573284664698968C38BB913CBFC82,
     0x23A628553168947D59DCC912042351377AC5FB32),
    ("secp192r1", 24,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFF,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFC,
     0x64210519E59C80E70FA7E9AB72243049FEB8DEECC146B9B1,
     0xFFFFFFFFFFFFFFFFFFFFFFFF99DEF836146BC9B1B4D22831,
     0x188DA80EB03090F67CBF20EB43A18800F4FF0AFD82FF1012,
     0x07192B95FFC8DA78631011ED6B24CDD573F977A11E794811),
    ("secp224r1", 28,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF000000000000000000000001,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFE,
     0xB4050A850C04B3ABF54132565044B0B7D7BFD8BA270B39432355FFB4,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFF16A2E0B8F03E13DD29455C5C2A3D,
     0xB70E0CBD6BB4BF7F321390B94A03C1D356C21122343280D6115C1D21,
     0xBD376388B5F723FB4C22DFE6CD4375A05A07476444D5819985007E34),
    ("secp256r1", 32,
     0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
     0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
     0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
     0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
     0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5),
    ("secp256k1", 32,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
     0,
     7,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
     0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8),
    ("secp384r1", 48,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC,
     0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
     0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
     0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F),
    ("brainpoolP256r1", 32,
     0xA9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377,
     0x7D5A0975FC2C3057EEF67530417AFFE7FB8055C126DC5C6CE94A4B44F330B5D9,
     0x26DC5C6CE94A4B44F330B5D9BBD77CBF958416295CF7E1CE6BCCDC18FF8C07B6,
     0xA9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7,
     0x8BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262,
     0x547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997),
    ("brainpoolP384r1", 48,
     0x8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B412B1DA197FB71123ACD3A729901D1A71874700133107EC53,
     0x7BC382C63D8C150C3C72080ACE05AFA0C2BEA28E4FB22787139165EFBA91F90F8AA5814A503AD4EB04A8C7DD22CE2826,
     0x04A8C7DD22CE28268B39B55416F0447C2FB77DE107DCD2A62E880EA53EEB62D57CB4390295DBC9943AB78696FA504C11,
     0x8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B31F166E6CAC0425A7CF3AB6AF6B7FC3103B883202E9046565,
     0x1D1C64F068CF45FFA2A63A81B7C13F6B8847A3E77EF14FE3DB7FCAFE0CBD10E8E826E03436D646AAEF87B2E247D4AF1E,
     0x8ABE1D7520F9C2A45CB1EB8E95CFD55262B70B29FEEC5864E19C054FF99129280E4646217791811142820341263C5315),
]

MAX_W = 8
# (first entry index, last entry index + 1, guard) for each section of the table.
SECTIONS = [(0, 4, None), (4, 8, 5), (8, 16, 6), (16, 32, 7), (32, 64, 8)]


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


def fmt_coord(val, nbytes):
    # Little-endian bytes grouped in BYTES_TO_WORDS_8 / BYTES_TO_WORDS_4 (same as curve-specific.inc).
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
    return ",\n    ".join(parts)


def main():
    out_path = sys.argv[1]
    lines = [
        "/* Precomputed affine odd multiples T[i] = (2*i + 1) * G (i = 0 .. 2^(W-2) - 1, W =",
        "   uECC_VERIFY_G_WINDOW) for uECC_verify() with uECC_VERIFY_METHOD == 3.",
        "   Generated by scripts/gen_verify_tables.py - do not edit by hand. */",
        "",
        "#if uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3)",
        "",
    ]
    for name, nbytes, p, a, b, n, gx, gy in CURVES:
        G = (gx, gy)
        assert (gy * gy - (gx * gx * gx + a * gx + b)) % p == 0
        tbl = []
        P = G
        G2 = ec_add(G, G, p, a)
        for i in range(1 << (MAX_W - 2)):
            tbl.append(P)
            P = ec_add(P, G2, p, a)
        for i, (x, y) in enumerate(tbl):
            assert (y * y - (x * x * x + a * x + b)) % p == 0, f"{name} T[{i}] off curve"
            assert (x, y) == ec_mul(2 * i + 1, G, p, a), f"{name} T[{i}] mismatch"
        print(f"Verified {name}: {len(tbl)} odd multiples of G")

        def emit_tbl(t):
            lines.append(f"static const uECC_word_t verify_G_{name}[] uECC_COMB_PROGMEM = {{")
            for lo, hi, guard in SECTIONS:
                if guard is not None:
                    lines.append(f"#if (uECC_VERIFY_G_WINDOW >= {guard})")
                for i in range(lo, hi):
                    x, y = t[i]
                    lines.append(f"    /* {2 * i + 1} * G */")
                    lines.append("    " + fmt_coord(x, nbytes) + ",")
                    lines.append("    " + fmt_coord(y, nbytes) + ",")
                if guard is not None:
                    lines.append(f"#endif")
            lines.append("};")

        lines.append(f"#if uECC_SUPPORTS_{name}")
        if name == "secp256r1":
            R = 1 << 256
            mt = [((x * R) % p, (y * R) % p) for (x, y) in tbl]
            lines.append("#if uECC_USE_P256_MONT")
            emit_tbl(mt)
            lines.append("#else")
            emit_tbl(tbl)
            lines.append("#endif /* uECC_USE_P256_MONT */")
        elif name.startswith("brainpool"):
            R = 1 << (nbytes * 8)
            mt = [((x * R) % p, (y * R) % p) for (x, y) in tbl]
            lines.append("#if uECC_USE_BRAINPOOL_MONT")
            emit_tbl(mt)
            lines.append("#else")
            emit_tbl(tbl)
            lines.append("#endif /* uECC_USE_BRAINPOOL_MONT */")
        else:
            emit_tbl(tbl)
        lines.append(f"#endif /* uECC_SUPPORTS_{name} */")
        lines.append("")
    lines.append("#endif /* uECC_HAS_ECDSA && (uECC_VERIFY_METHOD == 3) */")
    open(out_path, "w").write("\n".join(lines) + "\n")
    print("Wrote", out_path)


if __name__ == "__main__":
    main()
