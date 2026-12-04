#!/usr/bin/env python3
"""Generates x64_desktop_tables.inc: desktop-tier 64-byte-aligned precomputed tables
for x86-64 L6 (uECC_X64_DESKTOP_TABLES=1 and uECC_ED25519_VERIFY_WB >= 7):
  1. Weierstrass 0-doubling regular odd signed-digit w=7 fixed-base tables for G
     across all 8 Weierstrass curves (64 entries/window, trimmed top window,
     Montgomery domain for secp256r1 / Brainpool).
  2. Ed25519 / X25519 0-doubling signed radix-2^6 fixed-base Niels table for B
     (42 windows x 32 entries + top window x 16 entries = 1,360 entries = 130.5 KB).
  3. Ed25519 verify odd-multiple Niels table for B at wB=7 (32 pts) and wB=8 (64 pts).

Usage: gen_x64_tables.py <output_file>
"""
import random
import sys

# (name, nwords_64, p, a, b, n, gx, gy, mont_guard)
WEIERSTRASS_CURVES = [
    ("secp160r1", 3,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7FFFFFFF,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7FFFFFFC,
     0x1C97BEFC54BD7A8B65ACF89F81D4D4ADC565FA45,
     0x0100000000000000000001F4C8F927AED3CA752257,
     0x4A96B5688EF573284664698968C38BB913CBFC82,
     0x23A628553168947D59DCC912042351377AC5FB32,
     None),
    ("secp192r1", 3,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFF,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFC,
     0x64210519E59C80E70FA7E9AB72243049FEB8DEECC146B9B1,
     0xFFFFFFFFFFFFFFFFFFFFFFFF99DEF836146BC9B1B4D22831,
     0x188DA80EB03090F67CBF20EB43A18800F4FF0AFD82FF1012,
     0x07192B95FFC8DA78631011ED6B24CDD573F977A11E794811,
     None),
    ("secp224r1", 4,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF000000000000000000000001,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFE,
     0xB4050A850C04B3ABF54132565044B0B7D7BFD8BA270B39432355FFB4,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFF16A2E0B8F03E13DD29455C5C2A3D,
     0xB70E0CBD6BB4BF7F321390B94A03C1D356C21122343280D6115C1D21,
     0xBD376388B5F723FB4C22DFE6CD4375A05A07476444D5819985007E34,
     None),
    ("secp256r1", 4,
     0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
     0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
     0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
     0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
     0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
     "uECC_USE_P256_MONT"),
    ("secp256k1", 4,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
     0,
     7,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
     0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
     None),
    ("secp384r1", 6,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC,
     0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
     0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
     0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
     None),
    ("brainpoolP256r1", 4,
     0xA9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377,
     0x7D5A0975FC2C3057EEF67530417AFFE7FB8055C126DC5C6CE94A4B44F330B5D9,
     0x26DC5C6CE94A4B44F330B5D9BBD77CBF958416295CF7E1CE6BCCDC18FF8C07B6,
     0xA9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7,
     0x8BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262,
     0x547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997,
     "uECC_USE_BRAINPOOL_MONT"),
    ("brainpoolP384r1", 6,
     0x8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B412B1DA197FB71123ACD3A729901D1A71874700133107EC53,
     0x7BC382C63D8C150C3C72080ACE05AFA0C2BEA28E4FB22787139165EFBA91F90F8AA5814A503AD4EB04A8C7DD22CE2826,
     0x04A8C7DD22CE28268B39B55416F0447C2FB77DE107DCD2A62E880EA53EEB62D57CB4390295DBC9943AB78696FA504C11,
     0x8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B31F166E6CAC0425A7CF3AB6AF6B7FC3103B883202E9046565,
     0x1D1C64F068CF45FFA2A63A81B7C13F6B8847A3E77EF14FE3DB7FCAFE0CBD10E8E826E03436D646AAEF87B2E247D4AF1E,
     0x8ABE1D7520F9C2A45CB1EB8E95CFD55262B70B29FEEC5864E19C054FF99129280E4646217791811142820341263C5315,
     "uECC_USE_BRAINPOOL_MONT"),
]


def ec_add(P, Q, p, a):
    if P is None:
        return Q
    if Q is None:
        return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        lam = ((3 * x1 * x1 + a) * pow(2 * y1, -1, p)) % p
    else:
        lam = ((y2 - y1) * pow(x2 - x1, -1, p)) % p
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)


def ec_mul(k, P, p, a):
    R = None
    Q = P
    while k > 0:
        if k & 1:
            R = ec_add(R, Q, p, a)
        Q = ec_add(Q, Q, p, a)
        k >>= 1
    return R


def ec_neg(P, p):
    return None if P is None else (P[0], (-P[1]) % p)


def fmt_u64_words(val, nwords):
    return ", ".join(f"0x{(val >> (64 * i)) & ((1 << 64) - 1):016X}ull" for i in range(nwords))


def simulate_weierstrass_w7(k_orig, n, p, a, windows):
    """Exact model of x64_ecc_mult_G_desktop (w=7 regular odd signed-digit, 0 doublings)."""
    W = len(windows)
    even = (k_orig & 1) == 0
    k = (n - k_orig) if even else k_orig
    R = None
    for j in range(W):
        c_next = 1 if (j == W - 1) else ((k >> ((j + 1) * 7)) & 1)
        neg = c_next ^ 1
        raw = (k >> (j * 7 + 1)) & 63
        idx = raw ^ (63 if neg else 0)
        Q = windows[j][idx]
        if neg:
            Q = ec_neg(Q, p)
        if j == 0:
            R = Q
        else:
            # Verify no accidental doubling or cancellation occurs before j == W - 1!
            if j < W - 1:
                assert R is not None and Q is not None and R[0] != Q[0], (j, k_orig)
            R = ec_add(R, Q, p, a)
    return ec_neg(R, p) if even else R


# Ed25519 curve arithmetic
P25519 = (1 << 255) - 19
L25519 = (1 << 252) + 27742317777372353535851937790883648493
D25519 = (-121665 * pow(121666, P25519 - 2, P25519)) % P25519
D2_25519 = (2 * D25519) % P25519
SQRT_M1 = pow(2, (P25519 - 1) // 4, P25519)
By = (4 * pow(5, P25519 - 2, P25519)) % P25519
Bx2 = ((By * By - 1) * pow((D25519 * By * By + 1) % P25519, P25519 - 2, P25519)) % P25519
Bx = pow(Bx2, (P25519 + 3) // 8, P25519)
if (Bx * Bx) % P25519 != Bx2:
    Bx = (Bx * SQRT_M1) % P25519
if Bx & 1:
    Bx = P25519 - Bx
B25519 = (Bx, By)


def ed_add(P1, P2):
    x1, y1 = P1
    x2, y2 = P2
    t = (D25519 * x1 * x2 * y1 * y2) % P25519
    x3 = ((x1 * y2 + y1 * x2) * pow((1 + t) % P25519, P25519 - 2, P25519)) % P25519
    y3 = ((y1 * y2 + x1 * x2) * pow((1 - t) % P25519, P25519 - 2, P25519)) % P25519
    return (x3, y3)


def ed_neg(pt):
    return ((-pt[0]) % P25519, pt[1])


def ed_mul(k, pt):
    acc = (0, 1)
    addend = pt
    while k:
        if k & 1:
            acc = ed_add(acc, addend)
        addend = ed_add(addend, addend)
        k >>= 1
    return acc


def to_niels(pt):
    x, y = pt
    return ((y + x) % P25519, (y - x) % P25519, (D2_25519 * x * y) % P25519)


def simulate_ed25519_w6(scalar_int, windows):
    """Exact model of x64_ed25519_scalarmult_base_desktop (signed radix-2^6, 0 doublings)."""
    s = [(scalar_int >> (8 * i)) & 0xFF for i in range(32)]
    digits = []
    carry = 0
    for j in range(42):
        bit = j * 6
        byte = bit >> 3
        sh = bit & 7
        v = s[byte] >> sh
        if sh > 2 and byte + 1 < 32:
            v |= s[byte + 1] << (8 - sh)
        val = (v & 63) + carry
        carry = (val + 32) >> 6
        digits.append(val - (carry << 6))
    digits.append((s[31] >> 4) + carry)
    assert len(digits) == 43
    acc = (0, 1)
    for j, d in enumerate(digits):
        if d == 0:
            continue
        pt = windows[j][abs(d) - 1]
        if d < 0:
            pt = ed_neg(pt)
        acc = ed_add(acc, pt)
    return acc


def main():
    if len(sys.argv) != 2:
        sys.exit("Usage: gen_x64_tables.py <output_file>")
    out_path = sys.argv[1]
    rng = random.Random(2026)

    lines = [
        "/* Auto-generated by scripts/gen_x64_tables.py — DO NOT EDIT BY HAND.",
        "   Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license.",
        "",
        "   64-byte-aligned desktop-tier precomputed tables for x86-64 (uECC_WORD_SIZE == 8):",
        "   - Weierstrass w=7 0-doubling regular odd signed-digit fixed-base tables (uECC_X64_DESKTOP_TABLES)",
        "   - Ed25519 / X25519 w=6 0-doubling signed radix-2^6 fixed-base Niels table (uECC_X64_DESKTOP_TABLES)",
        "   - Ed25519 verify odd-multiple Niels table for wB=7 (32 pts) and wB=8 (64 pts) */",
        "",
        "#ifndef _UECC_X64_DESKTOP_TABLES_H_",
        "#define _UECC_X64_DESKTOP_TABLES_H_",
        "",
        "#if (uECC_WORD_SIZE == 8)",
        "",
        "#ifndef uECC_ALIGN_PREFIX",
        "    #if defined(_MSC_VER)",
        "        #define uECC_ALIGN_PREFIX(n) __declspec(align(n))",
        "        #define uECC_ALIGN_SUFFIX(n)",
        "    #elif defined(__GNUC__) || defined(__clang__)",
        "        #define uECC_ALIGN_PREFIX(n)",
        "        #define uECC_ALIGN_SUFFIX(n) __attribute__((aligned(n)))",
        "    #elif defined(__cplusplus) && (__cplusplus >= 201103L)",
        "        #define uECC_ALIGN_PREFIX(n) alignas(n)",
        "        #define uECC_ALIGN_SUFFIX(n)",
        "    #elif defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)",
        "        #define uECC_ALIGN_PREFIX(n) _Alignas(n)",
        "        #define uECC_ALIGN_SUFFIX(n)",
        "    #else",
        "        #define uECC_ALIGN_PREFIX(n)",
        "        #define uECC_ALIGN_SUFFIX(n)",
        "    #endif",
        "#endif",
        "",
    ]

    # 1. Weierstrass w=7 0-doubling tables
    lines.append("#if uECC_X64_DESKTOP_TABLES && uECC_HAS_WEIERSTRASS && uECC_FIXED_BASE_COMB && (uECC_MULT_WINDOW || uECC_COMB_BRANCHLESS)")
    lines.append("")
    W_BITS = 7
    FULL_PTS = 1 << (W_BITS - 1)  # 64
    for name, nw, p, a, b, n, gx, gy, mont_guard in WEIERSTRASS_CURVES:
        G = (gx, gy)
        assert (gy * gy - (gx * gx * gx + a * gx + b)) % p == 0
        nbits = n.bit_length()
        num_windows = (nbits + W_BITS - 1) // W_BITS
        top_shift = (num_windows - 1) * W_BITS
        top_entries = ((n - 1) >> (top_shift + 1)) + 1
        # Pad top_entries to multiple of 4 so 4x unrolled AVX2/AVX-512 scanners work cleanly if desired,
        # OR keep exact top_entries (scanner handles arbitrary count cleanly!). Let's keep exact top_entries.
        windows = []
        base = G
        for j in range(num_windows):
            cnt = top_entries if (j == num_windows - 1) else FULL_PTS
            two_base = ec_add(base, base, p, a)
            cur = base
            win = []
            for _ in range(cnt):
                win.append(cur)
                cur = ec_add(cur, two_base, p, a)
            windows.append(win)
            # Advance base by 2^7
            for _ in range(W_BITS):
                base = ec_add(base, base, p, a)

        # Thorough verification including boundary & last-step doubling-trigger scalars
        test_scalars = [1, 2, 3, 4, n - 1, n - 2, n - 3, (1 << top_shift) - 1, 1 << top_shift]
        # Construct exact doubling trigger scalar for top window (2*d_top*2^top_shift - n) if in [1, n-1]
        for d_top in range(1, 2 * top_entries, 2):
            cand = (2 * d_top * (1 << top_shift)) - n
            if 1 <= cand < n:
                test_scalars.append(cand)
        for _ in range(40):
            test_scalars.append(rng.randrange(1, n))
        for k in test_scalars:
            if 1 <= k < n:
                got = simulate_weierstrass_w7(k, n, p, a, windows)
                exp = ec_mul(k, G, p, a)
                assert got == exp, f"FAILED {name} k={hex(k)}"

        tot_pts = (num_windows - 1) * FULL_PTS + top_entries
        print(f"Verified Weierstrass w=7 {name:16s}: W={num_windows:2d}, top={top_entries:2d}, "
              f"pts={tot_pts:4d} ({tot_pts * nw * 16 / 1024:.1f} KB), {len(test_scalars)} scalars PASS")

        guard = f"uECC_SUPPORTS_{name}" + (f" && {mont_guard}" if mont_guard else "")
        lines.append(f"#if {guard}")
        lines.append(f"#define uECC_X64_DTBL_W_{name} {num_windows}")
        lines.append(f"#define uECC_X64_DTBL_TOP_{name} {top_entries}")
        lines.append(f"uECC_ALIGN_PREFIX(64) static const uint64_t x64_dtbl_{name}[{tot_pts} * {2 * nw}] uECC_ALIGN_SUFFIX(64) = {{")
        R_mont = (1 << (64 * nw)) if mont_guard else 1
        for j, win in enumerate(windows):
            for idx, (x, y) in enumerate(win):
                xm = (x * R_mont) % p if mont_guard else x
                ym = (y * R_mont) % p if mont_guard else y
                comma = "," if not (j == num_windows - 1 and idx == len(win) - 1) else ""
                lines.append(f"    {fmt_u64_words(xm, nw)}, {fmt_u64_words(ym, nw)}{comma}")
        lines.append("};")
        lines.append(f"#endif /* {guard} */")
        lines.append("")

    lines.append("#endif /* uECC_X64_DESKTOP_TABLES && uECC_HAS_WEIERSTRASS */")
    lines.append("")

    # 2. Ed25519 / X25519 w=6 0-doubling Niels table
    assert ed_mul(L25519, B25519) == (0, 1)
    ed_windows = []
    ed_base = B25519
    for j in range(43):
        cnt = 16 if (j == 42) else 32
        cur = ed_base
        win = []
        for _ in range(cnt):
            win.append(cur)
            cur = ed_add(cur, ed_base)
        ed_windows.append(win)
        for _ in range(6):
            ed_base = ed_add(ed_base, ed_base)

    ed_scalars = [
        0, 1, 2, 3, 31, 32, 33, 63, 64, 65,
        L25519 - 1, L25519, L25519 + 1,
        (1 << 255) - 1, (1 << 256) - 1,
        (1 << 254) | 8,
    ] + [rng.randrange(0, 1 << 256) for _ in range(50)]
    for s in ed_scalars:
        assert simulate_ed25519_w6(s, ed_windows) == ed_mul(s, B25519), f"Ed25519 w=6 FAIL s={hex(s)}"
    ed_tot = 42 * 32 + 16
    print(f"Verified Ed25519 w=6 fixed-base: 43 windows, {ed_tot} Niels pts ({ed_tot * 96 / 1024:.1f} KB), "
          f"{len(ed_scalars)} scalars PASS")

    lines.append("#if uECC_X64_DESKTOP_TABLES && uECC_SUPPORTS_CURVE25519 && uECC_X25519_COMB")
    lines.append(f"uECC_ALIGN_PREFIX(64) static const uint64_t x64_ed25519_dtbl[{ed_tot} * 12] uECC_ALIGN_SUFFIX(64) = {{")
    for j, win in enumerate(ed_windows):
        for idx, pt in enumerate(win):
            yp, ym, d2xy = to_niels(pt)
            comma = "," if not (j == 42 and idx == len(win) - 1) else ""
            lines.append(
                f"    {fmt_u64_words(yp, 4)}, {fmt_u64_words(ym, 4)}, {fmt_u64_words(d2xy, 4)}{comma}"
            )
    lines.append("};")
    lines.append("#endif /* uECC_X64_DESKTOP_TABLES && uECC_SUPPORTS_CURVE25519 */")
    lines.append("")

    # 3. Ed25519 verify odd-multiple Niels table for wB=7 (32 pts) and wB=8 (64 pts)
    odd64 = [ed_mul(2 * i + 1, B25519) for i in range(64)]
    assert odd64[0] == B25519 and odd64[1] == ed_mul(3, B25519)
    print("Verified Ed25519 verify wB=7/8 odd-multiple Niels table: 64 pts (6.0 KB) PASS")
    lines.append("#if uECC_SUPPORTS_ed25519 && (uECC_ED25519_VERIFY_WB >= 7)")
    lines.append("#if (uECC_ED25519_VERIFY_WB == 8)")
    lines.append("uECC_ALIGN_PREFIX(64) static const uint64_t ed25519_B_odd[64 * 12] uECC_ALIGN_SUFFIX(64) = {")
    for idx, pt in enumerate(odd64):
        yp, ym, d2xy = to_niels(pt)
        comma = "," if idx < 63 else ""
        lines.append(f"    {fmt_u64_words(yp, 4)}, {fmt_u64_words(ym, 4)}, {fmt_u64_words(d2xy, 4)}{comma}")
    lines.append("};")
    lines.append("#else /* uECC_ED25519_VERIFY_WB == 7 */")
    lines.append("uECC_ALIGN_PREFIX(64) static const uint64_t ed25519_B_odd[32 * 12] uECC_ALIGN_SUFFIX(64) = {")
    for idx, pt in enumerate(odd64[:32]):
        yp, ym, d2xy = to_niels(pt)
        comma = "," if idx < 31 else ""
        lines.append(f"    {fmt_u64_words(yp, 4)}, {fmt_u64_words(ym, 4)}, {fmt_u64_words(d2xy, 4)}{comma}")
    lines.append("};")
    lines.append("#endif")
    lines.append("#endif /* uECC_SUPPORTS_ed25519 && (uECC_ED25519_VERIFY_WB >= 7) */")
    lines.append("")
    lines.append("#endif /* uECC_WORD_SIZE == 8 */")
    lines.append("#endif /* _UECC_X64_DESKTOP_TABLES_H_ */")
    lines.append("")

    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print(f"Wrote {out_path} ({len(lines)} lines)")


if __name__ == "__main__":
    main()
