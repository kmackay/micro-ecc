#!/usr/bin/env python3
"""Compile and preprocessor-diagnostic matrix verification for micro-ecc.

Automatically detects installed cross-compilers, host compilers, and Microchip DFPs,
testing all valid compile-time option combinations and expected #error/#warning
diagnostics across every available target while skipping unavailable ones.
"""
import argparse
import concurrent.futures
import fnmatch
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import toolchains as tc_mod
from toolchains import ALL5, ALL6, ALL8, REPO_ROOT, cdefs, print_target_status, select_targets

ALL_TARGETS = [
    "arm_m4", "arm_m3", "arm_m0", "arm32_umaal", "arm32_noumaal",
    "avr_m2560", "avr_m328p", "avr_attiny84",
    "msp430_mpy32", "msp430_mpy32_large", "msp430_mpy16", "msp430_sw",
    "pic18", "pic24", "dspic33ck", "dspic33a",
    "mips_mx", "mips_mm", "rv32", "rv64",
    "x64_gcc", "x64_clang", "x64_gxx", "gen_w1", "gen_w2", "gen_w4",
]

PRIMARY_TARGETS = [
    "arm_m4", "arm_m3", "arm_m0", "arm32_umaal", "arm32_noumaal",
    "avr_m2560", "msp430_mpy32", "msp430_mpy16", "msp430_sw",
    "pic18", "pic24", "dspic33a", "mips_mx", "rv32", "rv64", "x64_gcc", "gen_w1", "gen_w2", "gen_w4",
]


def compile_cmd(tc, arch, extra, obj):
    env = dict(os.environ)
    src = os.path.join(REPO_ROOT, "uECC.c")
    gcc_no_mu = [] if tc.gcc_is_clang else ["-Wno-maybe-uninitialized"]
    host_no_mu = [] if tc.host_cc_is_clang else ["-Wno-maybe-uninitialized"]

    if arch == "arm_m4":
        cmd = [tc.arm_gcc, "-c", "-mcpu=cortex-m4", "-mthumb", "-Os", "-Wall", "-I", REPO_ROOT, *extra, src, "-o", obj]
    elif arch == "arm_m3":
        cmd = [tc.arm_gcc, "-c", "-mcpu=cortex-m3", "-mthumb", "-Os", "-Wall", "-I", REPO_ROOT, *extra, src, "-o", obj]
    elif arch == "arm_m0":
        cmd = [tc.arm_gcc, "-c", "-mcpu=cortex-m0plus", "-mthumb", "-Os", "-Wall", "-I", REPO_ROOT, *extra, src, "-o", obj]
    elif arch == "arm32_umaal":
        cmd = [tc.arm_gcc, "-c", "-march=armv7-a", "-marm", "-Os", "-Wall", "-I", REPO_ROOT, *extra, src, "-o", obj]
    elif arch == "arm32_noumaal":
        cmd = [tc.arm_gcc, "-c", "-mcpu=arm926ej-s", "-marm", "-Os", "-Wall", "-Wa,--fatal-warnings", "-I", REPO_ROOT, *extra, src, "-o", obj]
    elif arch == "avr_m2560":
        env = tc.avr_env()
        cmd = [tc.avr_gcc, "-c", "-mmcu=atmega2560", "-Os", "-std=gnu99", "-Wall", "-I", REPO_ROOT, *extra, src, "-o", obj]
    elif arch == "avr_m328p":
        env = tc.avr_env()
        cmd = [tc.avr_gcc, "-c", "-mmcu=atmega328p", "-Os", "-std=gnu99", "-Wall", "-I", REPO_ROOT, *extra, src, "-o", obj]
    elif arch == "avr_attiny84":
        env = tc.avr_env()
        cmd = [tc.avr_gcc, "-c", "-mmcu=attiny84", "-Os", "-std=gnu99", "-Wall", "-I", REPO_ROOT, *extra, src, "-o", obj]
    elif arch == "msp430_mpy32":
        cmd = [tc.msp_gcc, "-c", "-mmcu=msp430f5529", "-mhwmult=f5series", "-I", tc.msp_inc, "-Os", "-std=gnu99", "-Wall", "-I", REPO_ROOT, *extra, src, "-o", obj]
    elif arch == "msp430_mpy32_large":
        cmd = [tc.msp_gcc, "-c", "-mmcu=msp430f5529", "-mlarge", "-mhwmult=f5series", "-I", tc.msp_inc, "-Os", "-std=gnu99", "-Wall", "-I", REPO_ROOT, *extra, src, "-o", obj]
    elif arch == "msp430_mpy16":
        cmd = [tc.msp_gcc, "-c", "-mmcu=msp430f2618", "-mhwmult=16bit", "-I", tc.msp_inc, "-Os", "-std=gnu99", "-Wall", "-I", REPO_ROOT, *extra, src, "-o", obj]
    elif arch == "msp430_sw":
        cmd = [tc.msp_gcc, "-c", "-mmcu=msp430f5529", "-mhwmult=none", "-DuECC_MSP430_HWMULT=0", "-I", tc.msp_inc, "-Os", "-std=gnu99", "-Wall", "-I", REPO_ROOT, *extra, src, "-o", obj]
    elif arch == "pic18":
        cmd = [tc.xc8, "-c", "-mcpu=PIC18F57Q84", f"-mdfp={tc.dfp_pic18}", "-O2", "-I", REPO_ROOT, *extra, src, "-o", obj]
    elif arch == "pic24":
        cmd = [tc.xc16, "-c", "-mcpu=24FJ1024GB610", *tc.pic24_dfp_flags(), "-O2", "-std=gnu99", "-Wall", "-I", REPO_ROOT, *extra, src, "-o", obj]
    elif arch == "dspic33ck":
        cmd = [tc.xcdsc, "-c", "-mcpu=33CK256MP508", f"-mdfp={tc.dfp_33ck}", "-O2", "-std=gnu99", "-Wall", "-I", REPO_ROOT, *extra, src, "-o", obj]
    elif arch == "dspic33a":
        cmd = [tc.xcdsc, "-c", "-mcpu=33AK128MC106", f"-mdfp={tc.dfp_33a}", "-O2", "-std=gnu99", "-Wall", "-I", REPO_ROOT, *extra, src, "-o", obj]
    elif arch == "mips_mx":
        cmd = [tc.xc32, "-c", "-mprocessor=32MX795F512L", f"-mdfp={tc.dfp_m32mx}", "-O2", "-std=gnu99", "-Wall", "-I", REPO_ROOT, *extra, src, "-o", obj]
    elif arch == "mips_mm":
        cmd = [tc.xc32, "-c", "-mprocessor=32MM0256GPM064", "-mmicromips", f"-mdfp={tc.dfp_m32mm}", "-O2", "-std=gnu99", "-Wall", "-I", REPO_ROOT, *extra, src, "-o", obj]
    elif arch == "rv32":
        cmd = [tc.riscv_gcc, "-c", "-march=rv32imac", "-mabi=ilp32", "-Os", "-std=gnu99", "-Wall", "-Wno-maybe-uninitialized", "-I", REPO_ROOT, *extra, src, "-o", obj]
    elif arch == "rv64":
        cmd = [tc.riscv_gcc, "-c", "-march=rv64imac", "-mabi=lp64", "-Os", "-std=gnu99", "-Wall", "-Wno-maybe-uninitialized", "-I", REPO_ROOT, *extra, src, "-o", obj]
    elif arch == "x64_gcc":
        cmd = [tc.gcc, "-c", "-O2", "-std=gnu99", "-Wall", "-Wextra", *gcc_no_mu, "-I", REPO_ROOT, *extra, src, "-o", obj]
    elif arch == "x64_clang":
        cmd = [tc.clang, "-c", "-O2", "-std=gnu99", "-Wall", "-Wextra", "-I", REPO_ROOT, *extra, src, "-o", obj]
    elif arch == "x64_gxx":
        cmd = [tc.cxx, "-c", "-x", "c++", "-O2", "-Wall", "-I", REPO_ROOT, *extra, src, "-o", obj]
    elif arch == "gen_w1":
        cmd = [tc.host_cc, "-c", "-O2", "-std=gnu99", "-Wall", *host_no_mu, "-DuECC_PLATFORM=0", "-DuECC_WORD_SIZE=1", "-I", REPO_ROOT, *extra, src, "-o", obj]
    elif arch == "gen_w2":
        cmd = [tc.host_cc, "-c", "-O2", "-std=gnu99", "-Wall", *host_no_mu, "-DuECC_PLATFORM=0", "-DuECC_WORD_SIZE=2", "-I", REPO_ROOT, *extra, src, "-o", obj]
    elif arch == "gen_w4":
        cmd = [tc.host_cc, "-c", "-O2", "-std=gnu99", "-Wall", *host_no_mu, "-DuECC_PLATFORM=0", "-DuECC_WORD_SIZE=4", "-I", REPO_ROOT, *extra, src, "-o", obj]
    else:
        raise ValueError(arch)
    return cmd, env


def filter_warnings(comb):
    lines = []
    for line in comb.splitlines():
        ll = line.lower()
        if "warning:" in ll or "warning (" in ll or "assembler messages:" in ll:
            if any(x in ll for x in ("license", "free mode", "advisory", "extended pointer", "eds memory", "extended data space", "using eds")):
                continue
            lines.append(line.strip())
    return lines


def nm_for_arch(tc, arch):
    if arch.startswith("arm"):
        return tc.arm_nm, None
    if arch.startswith("avr"):
        return tc.avr_nm, tc.avr_env()
    if arch.startswith("msp430"):
        return tc.msp_nm, None
    if arch.startswith("rv"):
        return tc.riscv_nm, None
    if arch.startswith("mips"):
        return tc.xc32_nm, None
    return shutil.which("nm"), None


def check_forbidden_syms(tc, arch, obj, forbid_syms):
    if not forbid_syms:
        return None
    nm_bin, env = nm_for_arch(tc, arch)
    if not (nm_bin and os.path.isfile(nm_bin)):
        return None
    r = subprocess.run([nm_bin, "-u", obj], capture_output=True, text=True, env=env)
    if r.returncode != 0:
        return f"NM FAIL (rc={r.returncode}): {r.stderr[:200]}"
    undef = [line.split()[-1] for line in r.stdout.splitlines() if line.strip()]
    bad = [sym for sym in undef if any(fnmatch.fnmatchcase(sym, pat) for pat in forbid_syms)]
    if bad:
        return f"FORBIDDEN UNDEFINED SYMBOLS: {', '.join(sorted(set(bad)))}"
    return None


def check_forbidden_insns(tc, arch, obj, forbid_insns):
    if not forbid_insns:
        return None
    if arch.startswith("avr"):
        od, env = tc.avr_objdump, tc.avr_env()
    elif arch.startswith("arm"):
        od, env = tc.arm_objdump, None
    else:
        return None
    if not (od and os.path.isfile(od)):
        return None
    r = subprocess.run([od, "-d", obj], capture_output=True, text=True, env=env)
    if r.returncode != 0:
        return f"OBJDUMP FAIL (rc={r.returncode}): {r.stderr[:200]}"
    found = []
    for line in r.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3:
            insn = " ".join(parts[2:]).strip()
            mnem = insn.split()[0]
            for pat in forbid_insns:
                if pat.startswith("re:"):
                    if re.search(pat[3:], insn):
                        found.append(insn)
                elif mnem == pat:
                    found.append(mnem)
    if found:
        return f"FORBIDDEN INSTRUCTIONS: {', '.join(sorted(set(found)))}"
    return None


def run_check(tc, tag, arch, extra, expect, td, forbid_syms=(), forbid_insns=()):
    obj = os.path.join(td, f"{tag}.o")
    cmd, env = compile_cmd(tc, arch, extra, obj)
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    comb = (r.stdout + "\n" + r.stderr).strip()
    if expect == "clean":
        if r.returncode != 0:
            return tag, f"COMPILE FAIL (rc={r.returncode}): {comb[:400]}"
        w = filter_warnings(comb)
        if w:
            return tag, f"WARNING: {' | '.join(w[:4])}"
        return tag, check_forbidden_syms(tc, arch, obj, forbid_syms) or check_forbidden_insns(tc, arch, obj, forbid_insns)
    if expect == "ok_any_warn":
        if r.returncode != 0:
            return tag, f"COMPILE FAIL (rc={r.returncode}): {comb[:400]}"
        # Allow intentional #warning diagnostics only (catch real C warnings).
        w = [l for l in filter_warnings(comb) if "#warning" not in l and "[-Wcpp]" not in l and "(162)" not in l]
        if w:
            return tag, f"C WARNING (non-#warning): {' | '.join(w[:4])}"
        return tag, check_forbidden_syms(tc, arch, obj, forbid_syms) or check_forbidden_insns(tc, arch, obj, forbid_insns)
    if expect == "error":
        if r.returncode == 0:
            return tag, f"EXPECTED #error BUT COMPILED OK! output={comb[:300]}"
        return tag, None
    if expect == "warning":
        if r.returncode != 0:
            return tag, f"EXPECTED #warning BUT FAILED (rc={r.returncode}): {comb[:400]}"
        if "warning" not in comb.lower():
            return tag, f"EXPECTED #warning BUT GOT NONE! output={comb[:300]}"
        return tag, None
    raise ValueError(expect)


def build_jobs(avail, quick=False):
    avail_set = set(avail)
    jobs = []

    def add(tag, arch, extra, expect="clean", forbid_syms=(), forbid_insns=()):
        if arch in avail_set:
            jobs.append((tag, arch, extra, expect, forbid_syms, forbid_insns))

    if quick:
        for a in avail:
            for L in (0, 2, 6):
                add(f"def_{a}_p256_L{L}", a, cdefs(("secp256r1",)) + [f"-DuECC_OPTIMIZATION_LEVEL={L}"])
                add(f"def_{a}_mc5_L{L}", a, cdefs(ALL5) + [f"-DuECC_OPTIMIZATION_LEVEL={L}"])
            add(f"def_{a}_k1_L6", a, cdefs(("secp256k1",)) + ["-DuECC_OPTIMIZATION_LEVEL=6"])
            for L in (0, 2, 6):
                add(f"def_{a}_p384_L{L}", a, cdefs(("secp384r1",)) + [f"-DuECC_OPTIMIZATION_LEVEL={L}"])
                add(f"def_{a}_bp256_L{L}", a, cdefs(("brainpoolP256r1",)) + [f"-DuECC_OPTIMIZATION_LEVEL={L}"])
                add(f"def_{a}_bp384_L{L}", a, cdefs(("brainpoolP384r1",)) + [f"-DuECC_OPTIMIZATION_LEVEL={L}"])
            add(f"def_{a}_mc6_L6", a, cdefs(ALL6) + ["-DuECC_OPTIMIZATION_LEVEL=6"])
            add(f"def_{a}_mc8_L6", a, cdefs(ALL8) + ["-DuECC_OPTIMIZATION_LEVEL=6"])
            add(f"ct1_{a}_p384_L6", a, cdefs(("secp384r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1"])
            add(f"ct1_{a}_bp256_L6", a, cdefs(("brainpoolP256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1"])
            add(f"ct1_{a}_bp384_L6", a, cdefs(("brainpoolP384r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1"])
            add(f"def_{a}_p256bp256_L6", a, cdefs(("secp256r1", "brainpoolP256r1")) + ["-DuECC_OPTIMIZATION_LEVEL=6"])
            add(f"rec_{a}_mc5_L6", a, cdefs(ALL5) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SUPPORT_RECOVER_PUBKEY=1", "-DuECC_SUPPORT_NORMALIZE_SIGNATURE=1"])
            add(f"reconly_{a}_p256_L2", a, cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORT_RECOVER_PUBKEY=1"])
            add(f"normonly_{a}_p256_L2", a, cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORT_NORMALIZE_SIGNATURE=1"])
            add(f"rec_comp0_{a}_p256_L2", a, cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORT_COMPRESSED_POINT=0", "-DuECC_SUPPORT_RECOVER_PUBKEY=1", "-DuECC_SUPPORT_NORMALIZE_SIGNATURE=1"])
            add(f"x25519_only_{a}_L2", a, cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_OPTIMIZATION_LEVEL=2"])
            add(f"x25519_only_{a}_L6", a, cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_OPTIMIZATION_LEVEL=6"])
            add(f"x25519_ct1_{a}_L6", a, cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1"])
            add(f"x25519_mc5_{a}_L6", a, cdefs(ALL5) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_OPTIMIZATION_LEVEL=6"])
            add(f"ed25519_only_{a}_L2", a, cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=2"])
            add(f"ed25519_only_{a}_L6", a, cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=6"])
            add(f"ed25519_ct1_{a}_L6", a, cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1"])
            add(f"ed25519_x25519_{a}_L6", a, cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_SUPPORTS_ed25519=1", "-DuECC_SUPPORT_ED25519_CONTEXT=1", "-DuECC_OPTIMIZATION_LEVEL=6"])
            add(f"ct1_{a}_mc5_L6", a, cdefs(ALL5) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1"])
            add(f"ecdsa0_{a}_p256_L2", a, cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORTS_ECDSA=0"])
            add(f"ecdsa0_{a}_mc5_L6", a, cdefs(ALL5) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SUPPORTS_ECDSA=0"])
            add(f"sha_vli_{a}_L2", a, cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORTS_SHA256=1", "-DuECC_SUPPORTS_SHA512=1", "-DuECC_SUPPORT_RECOVER_PUBKEY=1", "-DuECC_ENABLE_VLI_API=1"])
            add(f"sha_x25519_{a}_L2", a, cdefs(()) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORTS_x25519=1", "-DuECC_SUPPORTS_SHA256=1", "-DuECC_SUPPORTS_SHA512=1"])
            add(f"sink_{a}_L6", a, cdefs(ALL5) + [
                "-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1",
                "-DuECC_SUPPORT_COMPRESSED_POINT=0",
                "-DuECC_ENABLE_VLI_API=1", "-DuECC_SECP256K1_GLV=1",
                "-DuECC_SECP256K1_GLV_ECDH=1", "-DuECC_MULT_WINDOW=4",
                "-DuECC_VERIFY_METHOD=3", "-DuECC_RNG_MAX_TRIES=16",
            ])
    else:
        # 1. All available targets x L0..L6 x {p256, mc5} (warning-free)
        for a in avail:
            for L in range(7):
                add(f"def_{a}_p256_L{L}", a, cdefs(("secp256r1",)) + [f"-DuECC_OPTIMIZATION_LEVEL={L}"])
                add(f"def_{a}_mc5_L{L}", a, cdefs(ALL5) + [f"-DuECC_OPTIMIZATION_LEVEL={L}"])

        # 2. Single curves + tricky 2-curve subsets + secp384r1 across primary targets
        curve_sets = [
            ("p160", ("secp160r1",)),
            ("p192", ("secp192r1",)),
            ("p224", ("secp224r1",)),
            ("k1", ("secp256k1",)),
            ("p384", ("secp384r1",)),
            ("p256k1", ("secp256r1", "secp256k1")),
            ("p160p192", ("secp160r1", "secp192r1")),
            ("p192p256", ("secp192r1", "secp256r1")),
            ("p256p384", ("secp256r1", "secp384r1")),
            ("mc6", ALL6),
            ("bp256", ("brainpoolP256r1",)),
            ("bp384", ("brainpoolP384r1",)),
            ("p256bp256", ("secp256r1", "brainpoolP256r1")),
            ("bp256bp384", ("brainpoolP256r1", "brainpoolP384r1")),
            ("p384bp384", ("secp384r1", "brainpoolP384r1")),
            ("mc8", ALL8),
        ]
        for a in [t for t in PRIMARY_TARGETS if t in avail_set]:
            for cname, cs in curve_sets:
                for L in (0, 1, 2, 3, 4, 5, 6):
                    add(f"cs_{a}_{cname}_L{L}", a, cdefs(cs) + [f"-DuECC_OPTIMIZATION_LEVEL={L}"])

        # 3. Feature toggles across all available targets (warning-free)
        for a in avail:
            for L in range(1, 7):
                add(f"ct1_{a}_p256_L{L}", a, cdefs(("secp256r1",)) + [f"-DuECC_OPTIMIZATION_LEVEL={L}", "-DuECC_CONSTANT_TIME=1"])
            add(f"ct1_{a}_mc5_L6", a, cdefs(ALL5) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1"])
            add(f"ct1_{a}_p384_L2", a, cdefs(("secp384r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_CONSTANT_TIME=1"])
            add(f"ct1_{a}_p384_L6", a, cdefs(("secp384r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1"])
            add(f"ct1_{a}_mc6_L6", a, cdefs(ALL6) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1"])
            add(f"vli_{a}_p384_L6", a, cdefs(("secp384r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_ENABLE_VLI_API=1"])
            add(f"ct1_{a}_bp256_L2", a, cdefs(("brainpoolP256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_CONSTANT_TIME=1"])
            add(f"ct1_{a}_bp256_L6", a, cdefs(("brainpoolP256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1"])
            add(f"ct1_{a}_bp384_L2", a, cdefs(("brainpoolP384r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_CONSTANT_TIME=1"])
            add(f"ct1_{a}_bp384_L6", a, cdefs(("brainpoolP384r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1"])
            add(f"ct1_{a}_mc8_L6", a, cdefs(ALL8) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1"])
            add(f"vli_{a}_bp256_L6", a, cdefs(("brainpoolP256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_ENABLE_VLI_API=1"])
            add(f"vli_{a}_bp384_L6", a, cdefs(("brainpoolP384r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_ENABLE_VLI_API=1"])
            add(f"comp0_{a}_bp_L2", a, cdefs(("brainpoolP256r1", "brainpoolP384r1")) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORT_COMPRESSED_POINT=0"])
            add(f"rec_{a}_mc8_L2", a, cdefs(ALL8) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORT_RECOVER_PUBKEY=1", "-DuECC_SUPPORT_NORMALIZE_SIGNATURE=1"])
            add(f"rec_{a}_mc8_L6", a, cdefs(ALL8) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SUPPORT_RECOVER_PUBKEY=1", "-DuECC_SUPPORT_NORMALIZE_SIGNATURE=1"])
            add(f"rec_comp0_{a}_p256_L2", a, cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORT_COMPRESSED_POINT=0", "-DuECC_SUPPORT_RECOVER_PUBKEY=1", "-DuECC_SUPPORT_NORMALIZE_SIGNATURE=1"])
            add(f"rec_glv_{a}_k1_L6", a, cdefs(("secp256k1",)) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SECP256K1_GLV=1", "-DuECC_SUPPORT_RECOVER_PUBKEY=1", "-DuECC_SUPPORT_NORMALIZE_SIGNATURE=1"])
            add(f"reconly_{a}_mc5_L2", a, cdefs(ALL5) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORT_RECOVER_PUBKEY=1"])
            add(f"normonly_{a}_mc5_L2", a, cdefs(ALL5) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORT_NORMALIZE_SIGNATURE=1"])
            for L in (0, 1, 2, 4, 6):
                add(f"x25519_only_{a}_L{L}", a, cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", f"-DuECC_OPTIMIZATION_LEVEL={L}"])
            add(f"x25519_ct1_{a}_L2", a, cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_CONSTANT_TIME=1"])
            add(f"x25519_ct1_{a}_L6", a, cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1"])
            add(f"x25519_p160_{a}_L6", a, cdefs(("secp160r1",)) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_OPTIMIZATION_LEVEL=6"])
            add(f"x25519_mc8_{a}_L6", a, cdefs(ALL8) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_OPTIMIZATION_LEVEL=6"])
            add(f"x25519_vli_{a}_L6", a, cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_ENABLE_VLI_API=1"])
            for L in (0, 1, 2, 4, 5, 6):
                add(f"ed25519_only_{a}_L{L}", a, cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", f"-DuECC_OPTIMIZATION_LEVEL={L}"])
            add(f"ed25519_ct1_{a}_L2", a, cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_CONSTANT_TIME=1"])
            add(f"ed25519_ct1_{a}_L6", a, cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1"])
            add(f"ed25519_x25519_{a}_L4", a, cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=4"])
            add(f"ed25519_x25519_{a}_L6", a, cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_SUPPORTS_ed25519=1", "-DuECC_SUPPORT_ED25519_CONTEXT=1", "-DuECC_OPTIMIZATION_LEVEL=6"])
            add(f"ed25519_extsha_{a}_L4", a, cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_ED25519_BUILTIN_SHA512=0", "-DuECC_OPTIMIZATION_LEVEL=4"])
            add(f"ed25519_mc8_{a}_L6", a, cdefs(ALL8) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=6"])
            add(f"ed25519_vli_{a}_L6", a, cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_ENABLE_VLI_API=1"])
            for L in (0, 1, 2, 6):
                add(f"comp0_{a}_mc5_L{L}", a, cdefs(ALL5) + [f"-DuECC_OPTIMIZATION_LEVEL={L}", "-DuECC_SUPPORT_COMPRESSED_POINT=0"])
            for L in range(7):
                add(f"vli_{a}_mc5_L{L}", a, cdefs(ALL5) + [f"-DuECC_OPTIMIZATION_LEVEL={L}", "-DuECC_ENABLE_VLI_API=1"])
            add(f"vli_{a}_p160_L2", a, cdefs(("secp160r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_ENABLE_VLI_API=1"])
            add(f"vli_{a}_p256_L6", a, cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_ENABLE_VLI_API=1"])
            for L in (0, 1, 2, 6):
                add(f"ecdsa0_{a}_p256_L{L}", a, cdefs(("secp256r1",)) + [f"-DuECC_OPTIMIZATION_LEVEL={L}", "-DuECC_SUPPORTS_ECDSA=0"])
            add(f"ecdsa0_{a}_mc8_L6", a, cdefs(ALL8) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SUPPORTS_ECDSA=0"])
            add(f"ecdsa0_vli_{a}_mc5_L4", a, cdefs(ALL5) + ["-DuECC_OPTIMIZATION_LEVEL=4", "-DuECC_SUPPORTS_ECDSA=0", "-DuECC_ENABLE_VLI_API=1"])
            add(f"sha256_{a}_L2", a, cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORTS_SHA256=1"])
            add(f"sha256_{a}_L6", a, cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SUPPORTS_SHA256=1"])
            add(f"sha512_{a}_L2", a, cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORTS_SHA512=1"])
            add(f"sha_both_ed_{a}_L6", a, cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SUPPORTS_ed25519=1", "-DuECC_SUPPORTS_SHA256=1", "-DuECC_SUPPORTS_SHA512=1"])
            add(f"sha_ecdsa0_{a}_L2", a, cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORTS_ECDSA=0", "-DuECC_SUPPORTS_SHA256=1", "-DuECC_SUPPORTS_SHA512=1"])
            add(f"sha_rec_{a}_L2", a, cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORTS_SHA256=1", "-DuECC_SUPPORTS_SHA512=1", "-DuECC_SUPPORT_RECOVER_PUBKEY=1"])
            add(f"sha_x25519_{a}_L2", a, cdefs(()) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORTS_x25519=1", "-DuECC_SUPPORTS_SHA256=1", "-DuECC_SUPPORTS_SHA512=1"])
            add(f"glv_{a}_k1_vm3_L2", a, cdefs(("secp256k1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SECP256K1_GLV=1", "-DuECC_VERIFY_METHOD=3"])
            add(f"glv_{a}_mc5_vm3_L6", a, cdefs(ALL5) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SECP256K1_GLV=1", "-DuECC_VERIFY_METHOD=3"])
            add(f"glv_ct1_{a}_k1_L1", a, cdefs(("secp256k1",)) + ["-DuECC_OPTIMIZATION_LEVEL=1", "-DuECC_SECP256K1_GLV=1", "-DuECC_VERIFY_METHOD=3", "-DuECC_CONSTANT_TIME=1"])
            add(f"sink_{a}_L6", a, cdefs(ALL5) + [
                "-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1",
                "-DuECC_SUPPORT_COMPRESSED_POINT=0",
                "-DuECC_ENABLE_VLI_API=1", "-DuECC_SECP256K1_GLV=1", "-DuECC_VERIFY_METHOD=3",
                "-DuECC_RNG_MAX_TRIES=16",
            ])

        # 4. Manual overrides of every algorithmic knob across primary targets
        for a in [t for t in PRIMARY_TARGETS if t in avail_set]:
            no_gcd1 = a in ("avr_m2560", "pic18")
            for L in (0, 1, 2, 6):
                for m in (0, 1):
                    mont_exp = "error" if (m == 0 and L == 6) else "ok_any_warn"
                    add(f"ovr_mont{m}_{a}_L{L}", a, cdefs(("secp256r1",)) + [f"-DuECC_OPTIMIZATION_LEVEL={L}", f"-DuECC_P256_MONTGOMERY={m}"], mont_exp)
            for L in range(7):
                for sq in (0, 1):
                    add(f"ovr_sq{sq}_{a}_L{L}", a, cdefs(ALL5) + [f"-DuECC_OPTIMIZATION_LEVEL={L}", f"-DuECC_SQUARE_FUNC={sq}"], "ok_any_warn")
            for L in (0, 1, 2, 6):
                for g in (0, 2) if no_gcd1 else (0, 1, 2):
                    add(f"ovr_gcd{g}_{a}_L{L}", a, cdefs(("secp256r1",)) + [f"-DuECC_OPTIMIZATION_LEVEL={L}", f"-DuECC_SAFEGCD={g}"], "ok_any_warn")
                    ct_exp = "error" if (g == 0 or L == 0 or (g == 1 and a in ("arm_m0", "msp430_mpy32", "msp430_mpy32_large", "msp430_mpy16", "msp430_sw", "pic24"))) else "ok_any_warn"
                    add(f"ovr_gcd{g}_ct1_{a}_L{L}", a, cdefs(("secp256r1",)) + [f"-DuECC_OPTIMIZATION_LEVEL={L}", f"-DuECC_SAFEGCD={g}", "-DuECC_CONSTANT_TIME=1"], ct_exp)
            for c in (0, 1, 2, 3):
                for mw in (0, 4):
                    extra_mont = ["-DuECC_P256_MONTGOMERY=1"] if (c == 3 and a in ("arm_m0", "msp430_sw")) else []
                    add(f"ovr_c{c}_mw{mw}_{a}_L2", a, cdefs(ALL5) + ["-DuECC_OPTIMIZATION_LEVEL=2", f"-DuECC_FIXED_BASE_COMB={c}", f"-DuECC_MULT_WINDOW={mw}"] + extra_mont, "ok_any_warn")
            add(f"ovr_c2_mw4_L0_{a}", a, cdefs(ALL5) + ["-DuECC_OPTIMIZATION_LEVEL=0", "-DuECC_FIXED_BASE_COMB=2", "-DuECC_MULT_WINDOW=4", "-DuECC_VERIFY_METHOD=3", "-DuECC_VERIFY_COMB_REUSE=1"], "ok_any_warn")
            add(f"ovr_c1_mw4_mont0_{a}", a, cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_FIXED_BASE_COMB=1", "-DuECC_MULT_WINDOW=4", "-DuECC_P256_MONTGOMERY=0"], "ok_any_warn")
            add(f"ovr_c2_mw4_mont0_{a}", a, cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_FIXED_BASE_COMB=2", "-DuECC_MULT_WINDOW=4", "-DuECC_P256_MONTGOMERY=0"], "ok_any_warn")
            for vm in (0, 3):
                vm_mont0_exp = "error" if (vm == 3) else "ok_any_warn"
                add(f"ovr_vm{vm}_mont0_{a}_L2", a, cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", f"-DuECC_VERIFY_METHOD={vm}", "-DuECC_P256_MONTGOMERY=0"], vm_mont0_exp)
                add(f"ovr_vm{vm}_mont1_{a}_L2", a, cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", f"-DuECC_VERIFY_METHOD={vm}", "-DuECC_P256_MONTGOMERY=1"], "ok_any_warn")

        # 5. Platform-specific overrides
        for L in range(1, 7):
            add(f"plat_m4_noumaal_L{L}", "arm_m4", cdefs(ALL5) + [f"-DuECC_OPTIMIZATION_LEVEL={L}", "-DuECC_ARM_USE_UMAAL=0"])
            add(f"plat_a32_noumaal_L{L}", "arm32_umaal", cdefs(ALL5) + [f"-DuECC_OPTIMIZATION_LEVEL={L}", "-DuECC_ARM_USE_UMAAL=0"])
        for a in ("msp430_mpy32", "msp430_mpy16", "msp430_mpy32_large"):
            for L in (1, 2, 3, 6):
                add(f"plat_{a}_noint_L{L}", a, cdefs(ALL5) + [f"-DuECC_OPTIMIZATION_LEVEL={L}", "-DuECC_MSP430_DISABLE_INTERRUPTS=0"])
        add("plat_msp_f5529_hw16_L6", "msp430_mpy32", cdefs(ALL5) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_MSP430_HWMULT=16"])
        add("plat_pic18_loop2_0_L1", "pic18", cdefs(ALL5) + ["-DuECC_OPTIMIZATION_LEVEL=1", "-DuECC_PIC18_LOOP2=0"])
        add("plat_pic18_loop2_0_L2", "pic18", cdefs(ALL5) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_PIC18_LOOP2=0"])
        for a in ("x64_gcc", "x64_clang"):
            for L in (0, 2, 6):
                add(f"pedantic_{a}_L{L}", a, cdefs(ALL5) + ["-std=c99", "-Wpedantic", f"-DuECC_OPTIMIZATION_LEVEL={L}"])
            add(f"pedantic_{a}_noint128", a, cdefs(ALL5) + ["-std=c99", "-Wpedantic", "-DSUPPORTS_INT128=0", "-DuECC_OPTIMIZATION_LEVEL=6"])
            add(f"pedantic_{a}_p384_noint128", a, cdefs(ALL6) + ["-std=c99", "-Wpedantic", "-DSUPPORTS_INT128=0", "-DuECC_OPTIMIZATION_LEVEL=6"])
            add(f"pedantic_{a}_mc8_noint128", a, cdefs(ALL8) + ["-std=c99", "-Wpedantic", "-DSUPPORTS_INT128=0", "-DuECC_OPTIMIZATION_LEVEL=6"])
            add(f"strict_{a}_all", a, cdefs(ALL8) + [
                "-std=c99", "-Wall", "-Wextra", "-Wundef", "-Wconversion", "-Wsign-conversion",
                "-Wstrict-prototypes", "-Wshadow", "-Wpedantic",
                "-DuECC_SUPPORTS_x25519=1", "-DuECC_SUPPORTS_ed25519=1", "-DuECC_SUPPORT_ED25519_CONTEXT=1",
                "-DuECC_SUPPORTS_SHA256=1", "-DuECC_SUPPORTS_SHA512=1",
                "-DuECC_SUPPORT_RECOVER_PUBKEY=1", "-DuECC_SUPPORT_NORMALIZE_SIGNATURE=1",
                "-DuECC_ENABLE_VLI_API=1", "-DuECC_OPTIMIZATION_LEVEL=6",
            ])
            add(f"rfc6979_leg_{a}", a, cdefs(ALL5) + ["-DuECC_RFC6979_CONFORMANT=0"])
            add(f"rfc6979_leg_rec_{a}", a, cdefs(ALL5) + ["-DuECC_RFC6979_CONFORMANT=0", "-DuECC_SUPPORT_RECOVER_PUBKEY=1"])
        for a in ("arm_m4", "arm_m0"):
            for ccdef in ("-D__IAR_SYSTEMS_ICC__=1", "-D__CC_ARM=1"):
                add(f"nongnu_{a}_{ccdef.strip('-D=1')}", a, cdefs(ALL5) + [ccdef, "-DuECC_OPTIMIZATION_LEVEL=2"])

    # 6. Expected #error diagnostics
    host_err_target = "x64_gcc" if "x64_gcc" in avail_set else ("x64_clang" if "x64_clang" in avail_set else "gen_w4")
    add("err_plat_99", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_PLATFORM=99"], "error")
    add("err_plat_neg", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_PLATFORM=-1"], "error")
    add("err_ws3", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_WORD_SIZE=3"], "error")
    add("err_opt_neg", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=-1"], "error")
    add("err_opt_7", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=7"], "error")
    add("err_zero_curves", host_err_target, cdefs(()), "error")
    add("err_rng_0", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_RNG_MAX_TRIES=0"], "error")
    add("err_le1", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_VLI_NATIVE_LITTLE_ENDIAN=1"], "error")
    add("err_asm_mmod_3", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_ASM_MMOD=3"], "error")
    add("err_mmod_compact_ct", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_MMOD_COMPACT=1", "-DuECC_CONSTANT_TIME=1"], "error")
    add("err_ct1_L0_p256", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=0", "-DuECC_CONSTANT_TIME=1"], "error")
    add("err_ct1_L0_x25519", host_err_target, cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_OPTIMIZATION_LEVEL=0", "-DuECC_CONSTANT_TIME=1"], "error")
    add("err_ct1_L0_ed25519", host_err_target, cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=0", "-DuECC_CONSTANT_TIME=1"], "error")
    add("err_gcd_3", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_SAFEGCD=3"], "error")
    add("err_gcd_neg", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_SAFEGCD=-1"], "error")
    add("err_gcd0_ct", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SAFEGCD=0", "-DuECC_CONSTANT_TIME=1"], "error")
    add("err_avr_gcd1", "avr_m2560", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SAFEGCD=1"], "error")
    add("err_pic18_gcd1", "pic18", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SAFEGCD=1"], "error")
    add("err_comb_neg", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_FIXED_BASE_COMB=-1"], "error")
    add("err_comb_4", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_FIXED_BASE_COMB=4"], "error")
    add("err_teeth_3", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_COMB_TEETH=3"], "error")
    add("err_t4T4", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_FIXED_BASE_COMB=3", "-DuECC_COMB_TEETH=4"], "error")
    add("err_t5T1", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_FIXED_BASE_COMB=1", "-DuECC_COMB_TEETH=5"], "error")
    add("err_p256_t5_mont0", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_FIXED_BASE_COMB=2", "-DuECC_COMB_TEETH=5", "-DuECC_P256_MONTGOMERY=0"], "error")
    add("err_p256_vm3_mont0", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_VERIFY_METHOD=3", "-DuECC_P256_MONTGOMERY=0"], "error")
    add("err_combsel_1", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_COMB_SELECT_FAST=1"], "error")
    add("err_combsel_3", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_COMB_SELECT_FAST=3"], "error")
    add("err_mw2", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_MULT_WINDOW=2"], "error")
    add("err_mw3", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_MULT_WINDOW=3"], "error")
    add("err_vm_1", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_VERIFY_METHOD=1"], "error")
    add("err_vm_2", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_VERIFY_METHOD=2"], "error")
    add("err_vm_4", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_VERIFY_METHOD=4"], "error")
    add("err_vg_3", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_VERIFY_G_WINDOW=3"], "error")
    add("err_vq_6", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_VERIFY_Q_WINDOW=6"], "error")
    add("err_modn_1", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_MODN_MULT=1"], "error")
    add("err_modn_3", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_MODN_MULT=3"], "error")
    add("err_glv_vm0", host_err_target, cdefs(("secp256k1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SECP256K1_GLV=1", "-DuECC_VERIFY_METHOD=0"], "error")
    add("err_glv_ecdh_mw0", host_err_target, cdefs(("secp256k1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SECP256K1_GLV_ECDH=1", "-DuECC_MULT_WINDOW=0"], "error")
    add("err_xcomb_4", host_err_target, cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_X25519_COMB=4"], "error")
    add("err_xcomb_5", host_err_target, cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_X25519_COMB=5"], "error")
    add("err_xcomb_7", host_err_target, cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_X25519_COMB=7"], "error")
    add("err_xcomb_neg", host_err_target, cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_X25519_COMB=-1"], "error")
    add("err_ed_wb3", host_err_target, cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_ED25519_VERIFY_WB=3"], "error")
    add("err_ed_wb7", host_err_target, cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_ED25519_VERIFY_WB=7"], "error")
    add("err_ed_wa6", host_err_target, cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_ED25519_VERIFY_WA=6"], "error")
    add("err_sha_compact_4", host_err_target, cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_SHA_COMPACT=4"], "error")
    add("err_sha_compact_neg", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_SUPPORTS_SHA256=1", "-DuECC_SHA_COMPACT=-1"], "error")
    add("err_sha_ctx_0", host_err_target, cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_ED25519_BUILTIN_SHA512=0", "-DuECC_SHA512_CTX_SIZE=0"], "error")
    add("err_msp_sha0_ct", "msp430_mpy32", cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_CONSTANT_TIME=1", "-DuECC_SHA_COMPACT=0"], "error")
    add("err_msp_sha3_ct", "msp430_mpy32", cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_CONSTANT_TIME=1", "-DuECC_SHA_COMPACT=3"], "error")
    add("err_no_ecdsa_rec", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_SUPPORTS_ECDSA=0", "-DuECC_SUPPORT_RECOVER_PUBKEY=1"], "error")
    add("err_no_ecdsa_norm", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_SUPPORTS_ECDSA=0", "-DuECC_SUPPORT_NORMALIZE_SIGNATURE=1"], "error")
    add("err_msp_sha512_adapter_ct", "msp430_mpy32", cdefs(("secp256r1",)) + ["-DuECC_SUPPORTS_SHA512=1", "-DuECC_CONSTANT_TIME=1", "-DuECC_SHA_COMPACT=0"], "error")
    add("err_msp_sha512_adapter_3_ct", "msp430_mpy32", cdefs(("secp256r1",)) + ["-DuECC_SUPPORTS_SHA512=1", "-DuECC_CONSTANT_TIME=1", "-DuECC_SHA_COMPACT=3"], "error")
    add("err_msp_hwmult_8", "msp430_mpy32", cdefs(("secp256r1",)) + ["-DuECC_MSP430_HWMULT=8"], "error")
    add("err_x25519_sgcd_gcd0", host_err_target, cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_SAFEGCD=0", "-DuECC_X25519_USE_SAFEGCD=1"], "error")
    add("err_x25519_sgcd_vt", host_err_target, cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SAFEGCD_VT=1"], "error")
    add("clean_ed25519_sgcd_vt", host_err_target, cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SAFEGCD_VT=1"], "clean")
    add("clean_combo_ct0_L6", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=6"], "clean")
    add("err_x64_asm_on_arm", "arm_m4", cdefs(("secp256r1",)) + ["-DuECC_X64_ASM=1"], "error")
    add("err_x25519_x64_on_w4", "gen_w4", cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_X25519_X64_ASM=1"], "error")
    add("err_x64_adx_nobmi", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_X64_USE_ADX=1"], "error")
    add("err_x25519_adx_nobmi", host_err_target, cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_X25519_X64_ADX=1"], "error")
    add("err_umaal_m0", "arm_m0", cdefs(("secp256r1",)) + ["-DuECC_ARM_USE_UMAAL=1"], "error")
    add("err_umaal_m3", "arm_m3", cdefs(("secp256r1",)) + ["-DuECC_ARM_USE_UMAAL=1"], "error")
    add("err_umaal_arm9", "arm32_noumaal", cdefs(("secp256r1",)) + ["-DuECC_ARM_USE_UMAAL=1"], "error")
    add("err_pic18_384_mw4", "pic18", cdefs(("secp384r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_MULT_WINDOW=4"], "error")
    add("err_pic18_mw5", "pic18", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_MULT_WINDOW=5"], "error")
    add("err_pic18_384_vq4", "pic18", cdefs(("secp384r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_VERIFY_METHOD=3", "-DuECC_VERIFY_Q_WINDOW=4"], "error")
    add("err_pic18_p160_vq5", "pic18", cdefs(("secp160r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_VERIFY_METHOD=3", "-DuECC_VERIFY_Q_WINDOW=5"], "error")
    # Newly audited #error rules: CT=1 insecure overrides, boolean range checks, platform-only guards
    add("err_m0_gcd1_ct1", "arm_m0", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SAFEGCD=1", "-DuECC_CONSTANT_TIME=1"], "error")
    add("err_msp_gcd1_ct1", "msp430_mpy32", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SAFEGCD=1", "-DuECC_CONSTANT_TIME=1"], "error")
    add("err_pic24_gcd1_ct1", "pic24", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SAFEGCD=1", "-DuECC_CONSTANT_TIME=1"], "error")
    add("err_msp_p256mont_ct1", "msp430_mpy32", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_ASM_MMOD=0", "-DuECC_MCU_WEIER_FUSED=0", "-DuECC_P256_MONTGOMERY=1", "-DuECC_CONSTANT_TIME=1"], "error")
    add("err_x25519_vli_gcd0_ct1", host_err_target, cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_ENABLE_VLI_API=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SAFEGCD=0", "-DuECC_CONSTANT_TIME=1"], "error")
    add("err_cachesafe_ptrswap", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_CACHE_SAFE=1", "-DuECC_PTR_SWAP=1"], "error")
    add("err_cachesafe_xptrswap", host_err_target, cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_CACHE_SAFE=1", "-DuECC_X25519_PTR_SWAP=1"], "error")
    add("err_branchless_carry_ct1", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_BRANCHLESS_CARRY=0", "-DuECC_CONSTANT_TIME=1"], "error")
    add("err_rv32_nomul_ct1", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_PLATFORM=13", "-DuECC_WORD_SIZE=4", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_CONSTANT_TIME=1"], "error")
    add("err_rv64_nomul_ct1", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_PLATFORM=14", "-DuECC_WORD_SIZE=8", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_CONSTANT_TIME=1"], "error")
    add("err_use_mont_redc0", host_err_target, cdefs(("brainpoolP256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_USE_MONT_REDC=0"], "error")
    add("err_bool_range_ct", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_CONSTANT_TIME=2"], "error")
    add("err_bool_range_sq", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_SQUARE_FUNC=2"], "error")
    add("err_max_words_small", host_err_target, cdefs(("secp384r1",)) + ["-DuECC_MAX_WORDS=4"], "error")
    add("err_x64_sgcd62_on_arm", "arm_m4", cdefs(("secp256r1",)) + ["-DuECC_X64_SAFEGCD62=1"], "error")
    add("err_arm_neon_on_x64", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_ARM_NEON=1"], "error")
    add("err_rvv_on_x64", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_RVV=1"], "error")
    add("err_umaal_on_x64", host_err_target, cdefs(("secp256r1",)) + ["-DuECC_ARM_USE_UMAAL=1"], "error")
    add("err_msp_hwmult32_on_mpy16", "msp430_mpy16", cdefs(("secp256r1",)) + ["-DuECC_MSP430_HWMULT=32"], "error")
    add("err_msp_mpybase_odd", "msp430_mpy32", cdefs(("secp256r1",)) + ["-DuECC_MSP430_MPY_BASE=0x04C1"], "error")
    # Confirm ARM secp160r1 MW=4 is NOT warned
    add("clean_m4_mw4_p160", "arm_m4", cdefs(("secp160r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_MULT_WINDOW=4"], "clean")
    add("clean_m3_mw4_p160", "arm_m3", cdefs(("secp160r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=3", "-DuECC_MULT_WINDOW=4"], "clean")
    # Confirm standalone Curve25519 with CT=1 and SAFEGCD=0 is valid (uses CT Fermat chain)
    add("clean_x25519_ct1_gcd0", host_err_target, cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1", "-DuECC_SAFEGCD=0"], "clean")
    add("clean_msp_sha256_ct1_c0", "msp430_mpy32", cdefs(("secp256r1",)) + ["-DuECC_SUPPORTS_SHA256=1", "-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1", "-DuECC_SHA_COMPACT=0"], "clean")
    add("clean_p18_sha256_L6", "pic18", cdefs(("secp256r1",)) + ["-DuECC_SUPPORTS_SHA256=1", "-DuECC_OPTIMIZATION_LEVEL=6"], "clean")
    add("clean_m4_sha_c3", "arm_m4", cdefs(("secp256r1",)) + ["-DuECC_SUPPORTS_SHA256=1", "-DuECC_SUPPORTS_SHA512=1", "-DuECC_OPTIMIZATION_LEVEL=2"], "clean")
    add("clean_x64_sha256_c3", "x64_gcc", cdefs(("secp256r1",)) + ["-DuECC_SUPPORTS_SHA256=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SHA_COMPACT=3"], "clean")
    # Confirm uECC_CACHE_SAFE=0 / 1 and uECC_PTR_SWAP=0 / 1 overrides compile cleanly
    add("clean_m4_cachesafe1_p256", "arm_m4", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_CONSTANT_TIME=1", "-DuECC_CACHE_SAFE=1", "-DuECC_ENABLE_VLI_API=1"], "clean")
    add("clean_m4_cachesafe1_x25519", "arm_m4", cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_OPTIMIZATION_LEVEL=4", "-DuECC_CONSTANT_TIME=1", "-DuECC_CACHE_SAFE=1"], "clean")
    add("clean_rv32_cachesafe1_vli", "rv32", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_CONSTANT_TIME=1", "-DuECC_CACHE_SAFE=1", "-DuECC_ENABLE_VLI_API=1"], "clean")
    add("clean_x64_cachesafe0_p256", "x64_gcc", cdefs(ALL5) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_CONSTANT_TIME=1", "-DuECC_CACHE_SAFE=0", "-DuECC_ENABLE_VLI_API=1"], "clean")
    add("clean_x64_cachesafe0_x25519", "x64_gcc", cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_CONSTANT_TIME=1", "-DuECC_CACHE_SAFE=0"], "clean")
    add("clean_x64_clang_cachesafe1_vli", "x64_clang", cdefs(ALL5) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_CONSTANT_TIME=1", "-DuECC_CACHE_SAFE=1", "-DuECC_ENABLE_VLI_API=1"], "clean")
    add("clean_gen1_cachesafe1_all5", "gen_w1", cdefs(ALL5) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_CONSTANT_TIME=1", "-DuECC_CACHE_SAFE=1", "-DuECC_ENABLE_VLI_API=1"], "clean")

    # H6 regression: CT=1 must never emit variable-time compiler multiply helpers
    # on secret data paths (Cortex-M0+ __aeabi_lmul/__muldi3, MSP430 -mhwmult=none
    # __mspabi_mpy*, MUL-less ATtiny84 __mulqi3/__mulsi3 and x25519 __mul*).
    for L in (1, 2, 4):
        add(f"nosym_m0_x25519_ct1_L{L}", "arm_m0", cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", f"-DuECC_OPTIMIZATION_LEVEL={L}", "-DuECC_CONSTANT_TIME=1"], "clean", ("__aeabi_lmul", "__muldi3"))
    for L in (1, 2, 6):
        add(f"nosym_m0_ed25519_ct1_L{L}", "arm_m0", cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", f"-DuECC_OPTIMIZATION_LEVEL={L}", "-DuECC_CONSTANT_TIME=1"], "clean", ("__aeabi_lmul", "__muldi3"))
    add("nosym_m0_k1_ct1_L1", "arm_m0", cdefs(("secp256k1",)) + ["-DuECC_OPTIMIZATION_LEVEL=1", "-DuECC_CONSTANT_TIME=1", "-DuECC_ASM_MMOD=0"], "clean", ("__aeabi_lmul", "__muldi3"))
    for a in ("msp430_mpy32", "msp430_mpy16"):
        add(f"nosym_{a}_nohmult_x25519_ct1_L1", a, ["-mhwmult=none"] + cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_OPTIMIZATION_LEVEL=1", "-DuECC_CONSTANT_TIME=1"], "clean", ("__mspabi_mpy*", "__mul*"))
        add(f"nosym_{a}_nohmult_ed25519_ct1_L1", a, ["-mhwmult=none"] + cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=1", "-DuECC_CONSTANT_TIME=1"], "clean", ("__mspabi_mpy*", "__mul*"))
        add(f"nosym_{a}_nohmult_k1_ct1_L1", a, ["-mhwmult=none"] + cdefs(("secp256k1",)) + ["-DuECC_OPTIMIZATION_LEVEL=1", "-DuECC_CONSTANT_TIME=1", "-DuECC_ASM_MMOD=0"], "clean", ("__mspabi_mpyl*", "__mul*"))
    add("nosym_mspsw_x25519_ct1_L1", "msp430_sw", cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_OPTIMIZATION_LEVEL=1", "-DuECC_CONSTANT_TIME=1"], "clean", ("__mspabi_mpy*", "__mul*"))
    add("nosym_t84_x25519_ct1_L1", "avr_attiny84", cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_OPTIMIZATION_LEVEL=1", "-DuECC_CONSTANT_TIME=1"], "clean", ("__mul*",))
    add("nosym_t84_ed25519_ct1_L1", "avr_attiny84", cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=1", "-DuECC_CONSTANT_TIME=1"], "clean", ("__mulqi3", "__mulsi3", "__muldi3"))
    add("nosym_t84_p256_ct1_L1", "avr_attiny84", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=1", "-DuECC_CONSTANT_TIME=1"], "clean", ("__mulqi3", "__mulsi3", "__muldi3"))
    add("nosym_t84_k1_ct1_L1", "avr_attiny84", cdefs(("secp256k1",)) + ["-DuECC_OPTIMIZATION_LEVEL=1", "-DuECC_CONSTANT_TIME=1", "-DuECC_ASM_MMOD=0"], "clean", ("__mulqi3", "__mulsi3", "__muldi3"))

    # H8 regression: non-GNU compiler volatile CT barrier fallback (!uECC_HAVE_GNU_ASM)
    # and C++ compilation under CT=1 (catches alternative tokens like not_eq).
    nongnu_flags = cdefs(ALL8) + [
        "-D__IAR_SYSTEMS_ICC__=1", "-DuECC_PLATFORM=0",
        "-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1",
        "-DuECC_SUPPORTS_x25519=1", "-DuECC_SUPPORTS_ed25519=1", "-DuECC_ENABLE_VLI_API=1",
    ]
    for a in ("x64_gcc", "x64_clang", "x64_gxx", "gen_w1", "gen_w2", "gen_w4"):
        add(f"nongnu_ct1_{a}_all_L6", a, nongnu_flags, "clean")
    for a in ("arm_m4", "arm_m0"):
        add(f"nongnu_ct1_{a}_mc5_L6", a, cdefs(ALL5) + ["-D__IAR_SYSTEMS_ICC__=1", "-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1"], "clean")
    add("ct1_x64_gxx_all_L6", "x64_gxx", cdefs(ALL8) + [
        "-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1",
        "-DuECC_SUPPORTS_x25519=1", "-DuECC_SUPPORTS_ed25519=1", "-DuECC_ENABLE_VLI_API=1",
    ], "clean")

    # H9 regression: non-MUL AVR (ATtiny84) 384-bit Karatsuba at L4/L6 (uECC_MIN_WORDS == 24)
    for L in (4, 6):
        add(f"h9_t84_p384_L{L}", "avr_attiny84", cdefs(("secp384r1",)) + [f"-DuECC_OPTIMIZATION_LEVEL={L}", "-DuECC_SQUARE_FUNC=1"], "clean")
        add(f"h9_t84_p256p384_L{L}", "avr_attiny84", cdefs(("secp256r1", "secp384r1")) + [f"-DuECC_OPTIMIZATION_LEVEL={L}", "-DuECC_SQUARE_FUNC=1"], "clean")
    add("h9_t84_p384_ct1_L6", "avr_attiny84", cdefs(("secp384r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_CONSTANT_TIME=1"], "clean")

    # H10 regression: >128 KB flash AVR (__AVR_HAVE_EIJMP_EICALL__, e.g. ATmega2560)
    # must never emit eijmp in uECC_vli_clear/set/rshift1 at L6 when uECC_AVR_MISC_DYN=1.
    add("h10_m2560_all5_L6", "avr_m2560", cdefs(ALL5) + ["-DuECC_OPTIMIZATION_LEVEL=6"], "clean", (), ("eijmp",))
    add("h10_m2560_all5_vli_L6", "avr_m2560", cdefs(ALL5) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_ENABLE_VLI_API=1"], "clean", (), ("eijmp",))
    add("h10_m2560_all8_vli_L6", "avr_m2560", cdefs(ALL8) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_ENABLE_VLI_API=1"], "clean", (), ("eijmp",))
    add("h10_m2560_p160_L6", "avr_m2560", cdefs(("secp160r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=6"], "clean", (), ("eijmp",))
    add("h10_m2560_p256_vli_L6", "avr_m2560", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_ENABLE_VLI_API=1"], "clean", (), ("eijmp",))
    add("h10_m328p_all5_vli_L6", "avr_m328p", cdefs(ALL5) + ["-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_ENABLE_VLI_API=1"], "clean")

    # H13 regression: ARMv4T (arm7tdmi) & ARMv5TE (arm926ej-s) must assemble cleanly with
    # -Wa,--fatal-warnings (no UNPREDICTABLE UMULL RdLo/RdHi == Rm) and ARMv4T must never
    # emit pop {..., pc} / ldmfd sp!, {..., pc} (breaks Thumb interworking).
    arm4t_no_pop_pc = (r"re:(?:pop|ldm\w*\s+sp!).*\bpc\b",)
    for L in (1, 2, 6):
        add(f"h13_arm7tdmi_all8_L{L}", "arm32_noumaal",
            ["-mcpu=arm7tdmi"] + cdefs(ALL8) + [
                f"-DuECC_OPTIMIZATION_LEVEL={L}", "-DuECC_SQUARE_FUNC=1",
                "-DuECC_ENABLE_VLI_API=1", "-DuECC_SUPPORTS_x25519=1", "-DuECC_SUPPORTS_ed25519=1",
            ], "clean", (), arm4t_no_pop_pc)
    for cname, cs in (("p160", ("secp160r1",)), ("p192", ("secp192r1",)),
                      ("p224", ("secp224r1",)), ("p256", ("secp256r1",))):
        add(f"h13_arm7tdmi_{cname}_L6", "arm32_noumaal",
            ["-mcpu=arm7tdmi"] + cdefs(cs) + [
                "-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SQUARE_FUNC=1", "-DuECC_CONSTANT_TIME=1",
            ], "clean", (), arm4t_no_pop_pc)
    add("h13_arm7tdmi_x25519_fused", "arm32_noumaal",
        ["-mcpu=arm7tdmi"] + cdefs(()) + [
            "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SUPPORTS_x25519=1",
            "-DuECC_X25519_FUSED_MUL=0", "-DuECC_SQUARE_FUNC=1",
        ], "ok_any_warn", (), arm4t_no_pop_pc)
    add("h13_arm7tdmi_p256_x25519_L6", "arm32_noumaal",
        ["-mcpu=arm7tdmi"] + cdefs(("secp256r1",)) + [
            "-DuECC_OPTIMIZATION_LEVEL=6", "-DuECC_SUPPORTS_x25519=1",
            "-DuECC_SQUARE_FUNC=1", "-DuECC_CONSTANT_TIME=1",
        ], "clean", (), arm4t_no_pop_pc)

    # 7. Expected #warning diagnostics (strictly-lossy combinations)
    warn_cases = [
        ("warn_m4_gcd2", "arm_m4", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SAFEGCD=2"]),
        ("warn_d33a_gcd2", "dspic33a", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SAFEGCD=2"]),
        ("warn_mips_gcd2", "mips_mx", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SAFEGCD=2"]),
        ("warn_x64_gcd2", "x64_gcc", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SAFEGCD=2"]),
        ("warn_gen4_gcd2", "gen_w4", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SAFEGCD=2"]),
        ("warn_m0_gcd1", "arm_m0", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SAFEGCD=1"]),
        ("warn_msp_gcd1", "msp430_mpy32", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SAFEGCD=1"]),
        ("warn_pic24_gcd1", "pic24", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SAFEGCD=1"]),
        ("warn_m0_gcd2_ct0", "arm_m0", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SAFEGCD=2", "-DuECC_EMBEDDED_INV_OPT=0"]),
        ("warn_msp_gcd2_ct0", "msp430_mpy32", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SAFEGCD=2"]),
        ("warn_p18_gcd2_ct0", "pic18", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SAFEGCD=2"]),
        ("warn_avr_mont_l1", "avr_m2560", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=1", "-DuECC_P256_MONTGOMERY=1"]),
        ("warn_msp_mont_l1", "msp430_mpy16", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=1", "-DuECC_P256_MONTGOMERY=1"]),
        ("warn_p18_mont_l1", "pic18", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=1", "-DuECC_P256_MONTGOMERY=1"]),
        ("warn_p24_mont_l1", "pic24", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=1", "-DuECC_P256_MONTGOMERY=1"]),
        ("warn_m3_mont0_p256", "arm_m3", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_P256_MONTGOMERY=0"]),
        ("warn_d33a_mont0_p256", "dspic33a", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_P256_MONTGOMERY=0"]),
        ("warn_x64_mont0_p256", "x64_gcc", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_P256_MONTGOMERY=0"]),
        ("warn_avr_mcu_xcomb0", "avr_m2560", cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_OPTIMIZATION_LEVEL=3", "-DuECC_MCU_X25519_COMB_ASM=0"]),
        ("warn_pic24_mcu_sgcd0", "pic24", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SAFEGCD=2", "-DuECC_MCU_SAFEGCD_ASM=0"]),
        ("warn_d33a_mcu_sgcd0", "dspic33a", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SAFEGCD=1", "-DuECC_MCU_SAFEGCD_ASM=0"]),
        ("warn_m4_compact_tbl0", "arm_m4", cdefs(("secp256r1", "secp384r1")) + ["-DuECC_OPTIMIZATION_LEVEL=4", "-DuECC_COMPACT_TABLES=0"]),
        ("warn_x64_sc25519_fold0", "x64_gcc", cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SC25519_FOLD=0"]),
        ("warn_x64_c25519_odd0", "x64_gcc", cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_OPTIMIZATION_LEVEL=3", "-DuECC_C25519_COMB_ODD=0"]),
        ("warn_x64_ed_x64asm0", "x64_gcc", cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_X25519_X64_ASM=0"]),
        ("warn_m4_emb_sha0", "arm_m4", cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_EMBEDDED_SHA_ASM=0"]),
        ("warn_x64_asm0_p256", "x64_gcc", cdefs(("secp256r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_X64_ASM=0"]),
        ("warn_m4_sq1_p160", "arm_m4", cdefs(("secp160r1",)) + ["-DuECC_OPTIMIZATION_LEVEL=3", "-DuECC_SQUARE_FUNC=1"]),
        ("warn_m4_xfused0", "arm_m4", cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_X25519_FUSED_MUL=0"]),
        ("warn_p18_xasmfe0", "pic18", cdefs(()) + ["-DuECC_SUPPORTS_x25519=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_X25519_ASM_FE=0"]),
        ("warn_avr_sha0", "avr_m2560", cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SHA_COMPACT=0"]),
        ("warn_avr_sha3", "avr_m2560", cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SHA_COMPACT=3"]),
        ("warn_avr_sha256_0", "avr_m2560", cdefs(("secp256r1",)) + ["-DuECC_SUPPORTS_SHA256=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SHA_COMPACT=0"]),
        ("warn_avr_sha256_3", "avr_m2560", cdefs(("secp256r1",)) + ["-DuECC_SUPPORTS_SHA256=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SHA_COMPACT=3"]),
        ("warn_avr_sha512_adapter_0", "avr_m2560", cdefs(("secp256r1",)) + ["-DuECC_SUPPORTS_SHA512=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SHA_COMPACT=0"]),
        ("warn_avr_sha2", "avr_m2560", cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SHA_COMPACT=2"]),
        ("warn_p18_sha2", "pic18", cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SHA_COMPACT=2"]),
        ("warn_p18_sha256_0", "pic18", cdefs(("secp256r1",)) + ["-DuECC_SUPPORTS_SHA256=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SHA_COMPACT=0"]),
        ("warn_p18_sha256_3", "pic18", cdefs(("secp256r1",)) + ["-DuECC_SUPPORTS_SHA256=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SHA_COMPACT=3"]),
        ("warn_msp_sha1", "msp430_mpy32", cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SHA_COMPACT=1"]),
        ("warn_msp_sha512_3", "msp430_mpy32", cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SHA_COMPACT=3"]),
        ("warn_m4_sha1", "arm_m4", cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SHA_COMPACT=1"]),
        ("warn_m4_sha256_1", "arm_m4", cdefs(("secp256r1",)) + ["-DuECC_SUPPORTS_SHA256=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SHA_COMPACT=1"]),
        ("warn_m4_sha256_2", "arm_m4", cdefs(("secp256r1",)) + ["-DuECC_SUPPORTS_SHA256=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SHA_COMPACT=2"]),
        ("warn_x64_sha1", "x64_gcc", cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SHA_COMPACT=1"]),
        ("warn_x64_sha2", "x64_gcc", cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SHA_COMPACT=2"]),
        ("warn_rv64_sha3", "rv64", cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SHA_COMPACT=3"]),
        ("warn_x64_sha256_1", "x64_gcc", cdefs(("secp256r1",)) + ["-DuECC_SUPPORTS_SHA256=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SHA_COMPACT=1"]),
        ("warn_x64_sha256_2", "x64_gcc", cdefs(("secp256r1",)) + ["-DuECC_SUPPORTS_SHA256=1", "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_SHA_COMPACT=2"]),
        ("warn_avr_ed_wb2_wa3", "avr_m2560", cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=4", "-DuECC_ED25519_VERIFY_WB=2", "-DuECC_ED25519_VERIFY_WA=3"]),
        ("warn_x64_ed_wb2_wa3", "x64_gcc", cdefs(()) + ["-DuECC_SUPPORTS_ed25519=1", "-DuECC_OPTIMIZATION_LEVEL=4", "-DuECC_VERIFY_COMB_REUSE=0", "-DuECC_ED25519_HALFSIZE_VERIFY=0", "-DuECC_ED25519_VERIFY_WB=2", "-DuECC_ED25519_VERIFY_WA=3"]),
    ]
    for tag, a, extra in warn_cases:
        add(tag, a, extra, "warning")

    return jobs



def check_h12_earlyclobber():
    """H12 regression: verify inline-ASM early-clobber (&) invariants in MSP430 & RISC-V
    and live Clang -O2 codegen for aliasing call sites (a==b, left==right, idx==0)."""
    import re
    import shutil
    import subprocess
    errs = []

    # 1. Static inline-ASM operand & clobber audits across architectures.
    def _iter_asm_blocks(fname):
        raw = open(os.path.join(REPO_ROOT, fname), encoding="utf-8").read()
        src = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), raw, flags=re.S)
        for m in re.finditer(r"__asm__\s*(?:volatile\s*)?\(", src):
            start = m.end()
            depth, i, in_str = 1, start, False
            while i < len(src) and depth > 0:
                c = src[i]
                if c == '"' and (i == 0 or src[i - 1] != "\\"):
                    in_str = not in_str
                elif not in_str:
                    if c == "(":
                        depth += 1
                    elif c == ")":
                        depth -= 1
                i += 1
            body = src[start:i - 1]
            parts, cur, pdepth, in_str = [], [], 0, False
            for j, c in enumerate(body):
                if c == '"' and (j == 0 or body[j - 1] != "\\"):
                    in_str = not in_str
                elif not in_str:
                    if c == "(":
                        pdepth += 1
                    elif c == ")":
                        pdepth -= 1
                    elif c == ":" and pdepth == 0:
                        parts.append("".join(cur))
                        cur = []
                        continue
                cur.append(c)
            parts.append("".join(cur))
            lineno = src[:m.start()].count("\n") + 1
            yield lineno, parts

    # 1a. Early-clobber (&) audit on multi-instruction blocks with inputs.
    for fn in ("asm_msp430.inc", "asm_riscv32.inc", "asm_riscv64.inc",
               "asm_riscv_nomul.inc", "asm_riscv_rvv.inc", "asm_x64_desktop.inc",
               "asm_x25519_x64_desktop.inc", "asm_x25519_x64_ifma.inc",
               "asm_x64_simd.inc", "asm_x64_sha.inc", "asm_x64_safegcd.inc",
               "asm_mips_weier_fused.inc", "asm_pic24.inc", "asm_dspic33a.inc"):
        for lineno, parts in _iter_asm_blocks(fn):
            if len(parts) < 3:
                continue
            asm_tmpl, outs, ins = parts[0], parts[1].strip(), parts[2].strip()
            if not ins or not re.search(r'"\+[^"&]*"', outs):
                continue
            # Single-instruction asm blocks (e.g. vpmadd52luq) read all inputs before writing outputs.
            if "\\n" not in asm_tmpl and ";" not in asm_tmpl:
                continue
            # MSP430 register-pinned r12..r15 computed-jump blocks read [sk] on instruction 1
            # before modifying any output, and macro wrappers have empty inputs ("\\").
            if fn == "asm_msp430.inc":
                if ins.strip("\\ \t\r\n") == "":
                    continue
                if re.search(r'"mov %\[sk\], r(9|10)', asm_tmpl) and "r12" in outs:
                    continue
            errs.append((f"h12_static_{fn}_{lineno}",
                         f"{fn}:{lineno}: read-write operand missing early-clobber '&' with inputs ({outs})"))

    # 1b. x86-64 EVEX/vzeroupper clobber & constraint invariants.
    for fn in sorted(f for f in os.listdir(REPO_ROOT) if f.startswith("asm_") and "x64" in f and f.endswith(".inc")):
        for lineno, parts in _iter_asm_blocks(fn):
            asm_tmpl = parts[0]
            outs = parts[1] if len(parts) > 1 else ""
            ins = parts[2] if len(parts) > 2 else ""
            clob = parts[3] if len(parts) > 3 else ""
            if re.search(r"\bvmovdqa\b", asm_tmpl) and re.search(r'"[^"]*v[^"]*"', outs + ins):
                errs.append((f"x64_evex_vmovdqa_{fn}_{lineno}",
                             f"{fn}:{lineno}: VEX-only vmovdqa paired with EVEX 'v' constraint (use vmovdqa64/vmovdqa32)"))
            if "vzeroupper" in asm_tmpl:
                has_ymm = all(f'"ymm{k}"' in clob for k in range(16))
                has_zmm = all(f'"zmm{k}"' in clob for k in range(16))
                if not (has_ymm or has_zmm):
                    errs.append((f"x64_vzeroupper_clobber_{fn}_{lineno}",
                                 f"{fn}:{lineno}: vzeroupper missing ymm0..ymm15 or zmm0..zmm15 clobbers"))

    # 1c. MSP430 must never list frame pointer r4 in clobbers (save/restore inside asm).
    msp_x25519_text = open(os.path.join(REPO_ROOT, "asm_x25519_8_16.inc"), encoding="utf-8").read()
    msp_x25519_start = msp_x25519_text[:msp_x25519_text.index("uECC_msp430")].count("\n") + 1
    for fn, min_line in (("asm_msp430.inc", 1), ("asm_x25519_8_16.inc", msp_x25519_start)):
        for lineno, parts in _iter_asm_blocks(fn):
            if lineno >= min_line and len(parts) >= 4 and '"r4"' in parts[3]:
                errs.append((f"msp430_r4_clobber_{fn}_{lineno}",
                             f"{fn}:{lineno}: MSP430 asm lists frame pointer r4 in clobbers"))

    # 1d. RVV blocks executing vset*vl* must clobber vl and vtype.
    for lineno, parts in _iter_asm_blocks("asm_riscv_rvv.inc"):
        if len(parts) >= 4 and re.search(r"\bvset(?:i)?vl", parts[0]):
            clob = parts[3]
            if "uECC_RVV_CLOBBER_ALL_V" not in clob and not ('"vl"' in clob and '"vtype"' in clob):
                errs.append((f"rvv_vl_vtype_{lineno}",
                             f"asm_riscv_rvv.inc:{lineno}: vset*vl* missing vl/vtype clobbers"))

    # 2. Live Clang -O2 codegen checks (runs whenever clang supports the targets).
    clang = shutil.which("clang")
    if clang:
        # 2a. MSP430 uECC_msp430_mul16(a, a): lo and a must be distinct registers.
        src_msp = (
            "#define uECC_OPTIMIZATION_LEVEL 1\n"
            "#define uECC_MSP430_HWMULT 0\n"
            "#define uECC_SUPPORTS_secp256r1 1\n"
            "#define uECC_SUPPORTS_secp160r1 0\n"
            "#define uECC_SUPPORTS_secp192r1 0\n"
            "#define uECC_SUPPORTS_secp224r1 0\n"
            "#define uECC_SUPPORTS_secp256k1 0\n"
            '#include "uECC.c"\n'
            "uint32_t h12_sq16(uint16_t a) { return uECC_msp430_mul16(a, a); }\n"
        )
        p = subprocess.run([clang, "--target=msp430", "-O2", "-S", f"-I{REPO_ROOT}",
                            "-x", "c", "-o", "-", "-"],
                           input=src_msp, text=True, capture_output=True)
        if p.returncode == 0:
            fm = re.search(r"^h12_sq16:(.*?)^\.Lfunc_end", p.stdout, re.S | re.M)
            if not fm:
                errs.append(("h12_clang_msp430", "could not locate h12_sq16 in clang asm"))
            else:
                inv_m = re.search(r"\binv\s+(r\d+)", fm.group(1))
                and_m = re.search(r"\band\s+(r\d+),\s*(r\d+)", fm.group(1))
                if not (inv_m and and_m):
                    errs.append(("h12_clang_msp430", "could not parse mul16 asm"))
                elif inv_m.group(1) == and_m.group(1):
                    errs.append(("h12_clang_msp430",
                                 f"lo and a aliased in {inv_m.group(1)} for uECC_msp430_mul16(a, a)"))

        # 2b. RV32 & RV64 vli_mult_loop(r, a, a, n) and ct_select_comb_point(..., idx=0)
        for triple, march, mabi, stride in (
            ("riscv32", "rv32im", "ilp32", "4"),
            ("riscv64", "rv64im", "lp64", "8"),
        ):
            src_rv = (
                "#define uECC_OPTIMIZATION_LEVEL 6\n"
                "#define uECC_COMPACT_TABLES 0\n"
                "#define uECC_SUPPORTS_secp160r1 1\n"
                "#define uECC_SUPPORTS_secp192r1 0\n"
                "#define uECC_SUPPORTS_secp224r1 0\n"
                "#define uECC_SUPPORTS_secp256r1 1\n"
                "#define uECC_SUPPORTS_secp256k1 0\n"
                "#define noinline always_inline\n"
                '#include "uECC.c"\n'
                "#undef noinline\n"
                "void h12_mult_alias(uECC_word_t *r, const uECC_word_t *a, wordcount_t n) {\n"
                "    vli_mult_loop(r, a, a, n);\n"
                "}\n"
                "void h12_comb0_p256(uECC_word_t *out, const uECC_word_t *tbl) {\n"
                "    ct_select_comb_point(out, tbl, 0, 0, uECC_secp256r1());\n"
                "}\n"
                "void h12_comb0_p160(uECC_word_t *out, const uECC_word_t *tbl) {\n"
                "    ct_select_comb_point(out, tbl, 0, 0, uECC_secp160r1());\n"
                "}\n"
            )
            p = subprocess.run([clang, f"--target={triple}", f"-march={march}", f"-mabi={mabi}",
                                "-O2", "-S", f"-I{REPO_ROOT}", "-x", "c", "-o", "-", "-"],
                               input=src_rv, text=True, capture_output=True)
            if p.returncode != 0:
                continue
            m1 = re.search(r"^h12_mult_alias:(.*?)^\.Lfunc_end", p.stdout, re.S | re.M)
            if not m1:
                errs.append((f"h12_clang_{triple}_mult", "could not locate h12_mult_alias"))
            else:
                mm = re.search(r"addi\s+(\w+),\s*\1,\s*" + stride + r"\s*\n\s*mv\s+(\w+),\s*(\w+)",
                               m1.group(1))
                if not mm:
                    errs.append((f"h12_clang_{triple}_mult", "could not parse vli_mult_loop asm"))
                elif mm.group(1) == mm.group(3):
                    errs.append((f"h12_clang_{triple}_mult",
                                 f"[pa] and [rt] aliased in {mm.group(1)}"))
            for fname in ("h12_comb0_p256", "h12_comb0_p160"):
                m2 = re.search(rf"^{fname}:(.*?)^\.Lfunc_end", p.stdout, re.S | re.M)
                if not m2:
                    errs.append((f"h12_clang_{triple}_{fname}", f"could not locate {fname}"))
                    continue
                asm_blocks = re.findall(r"#APP(.*?)#NO_APP", m2.group(1), re.S)
                xors = []
                for blk in asm_blocks:
                    xors.extend(re.findall(r"\bxor\s+(\w+),\s*(\w+),\s*(\w+)", blk))
                if not xors:
                    errs.append((f"h12_clang_{triple}_{fname}", f"no inline-ASM xor found in {fname}"))
                for _, s1, s2 in xors:
                    if s1 == s2:
                        errs.append((f"h12_clang_{triple}_{fname}",
                                     f"[k] and [idx] aliased in {s1} inside {fname}"))
    return errs



def check_ct_codegen(tc, max_workers=8):
    """Verify Clang CT codegen & compilation across all common -O settings (-O1..-Oz).

    Covers:
    - AArch64 SafeGCD s30_normalize() branchless mask regression (no tbz/tbnz #31 in uECC_vli_modInv)
    - ARM Cortex-M0+ Thumb-1 branchless uECC_WORD_LT / ct_is_zero_mask / ct_eq_mask /
      ct_is_nonzero_bit / MMOD_FINISH codegen (zero conditional branches) and no __aeabi_lmul
    - ARM Cortex-M4 / M3 & RISC-V RV32 / RV64 Clang compilation with -Wall -Wextra (naked functions & asm)
    """
    if not tc.clang:
        return []
    clang = tc.clang
    opts = ("-O1", "-O2", "-O3", "-Os", "-Oz")
    all_curves = cdefs(ALL8) + [
        "-DuECC_SUPPORTS_x25519=1", "-DuECC_SUPPORTS_ed25519=1",
        "-DuECC_ENABLE_VLI_API=1", "-DuECC_CONSTANT_TIME=1",
    ]
    src_uecc = os.path.join(REPO_ROOT, "uECC.c")

    def target_supported(tflags):
        r = subprocess.run(
            [clang, *tflags, "-x", "c", "-S", "-o", "-", "-"],
            input="int uecc_probe(int x) { return x + 1; }\n",
            capture_output=True, text=True,
        )
        return r.returncode == 0

    tasks = []

    # 1. AArch64 Clang: no tbz/tbnz #31 in uECC_vli_modInv across -O1..-Oz (SafeGCD normalization).
    a64_flags = ["--target=aarch64-linux-gnu", "-ffreestanding",
                 "-U__linux__", "-Uunix", "-U__unix__", "-U__unix"]
    if target_supported(a64_flags):
        def _check_a64(opt):
            tag = f"ct_codegen_a64_{opt.lstrip('-')}"
            r = subprocess.run(
                [clang, *a64_flags, opt, "-Wall", "-Wextra", "-S",
                 "-I", REPO_ROOT, "-DuECC_OPTIMIZATION_LEVEL=6", *all_curves,
                 src_uecc, "-o", "-"],
                capture_output=True, text=True,
            )
            if r.returncode != 0:
                return tag, f"COMPILE FAIL: {(r.stderr or r.stdout)[:300]}"
            w = filter_warnings(r.stderr)
            if w:
                return tag, f"WARNING: {' | '.join(w[:4])}"
            m = re.search(r"^uECC_vli_modInv:(.*?)^\.Lfunc_end", r.stdout, re.S | re.M)
            if not m:
                return tag, "could not locate uECC_vli_modInv in AArch64 asm"
            bad = [ln.strip() for ln in m.group(1).splitlines()
                   if re.search(r"\btbn?z\b.*#31\b", ln)]
            if bad:
                return tag, f"secret-sign branch in uECC_vli_modInv: {bad[:3]}"
            return tag, None
        for opt in opts:
            tasks.append((_check_a64, (opt,)))

    # 2. ARM Cortex-M0+ Thumb-1 Clang: zero conditional branches in CT primitives & no __aeabi_lmul.
    m0_flags = ["--target=arm-none-eabi", "-mcpu=cortex-m0plus", "-mthumb", "-ffreestanding"]
    if target_supported(m0_flags):
        thumb_cond_br = re.compile(r"^\s+b(eq|ne|lo|hs|hi|ls|lt|ge|gt|le|cs|cc|mi|pl|vs|vc)\b")
        probe_src = (
            "#define uECC_CONSTANT_TIME 1\n"
            "#define uECC_OPTIMIZATION_LEVEL 6\n"
            "#define uECC_ASM_MMOD 0\n"
            "#define uECC_SUPPORTS_secp160r1 0\n"
            "#define uECC_SUPPORTS_secp192r1 0\n"
            "#define uECC_SUPPORTS_secp224r1 0\n"
            "#define uECC_SUPPORTS_secp256r1 0\n"
            "#define uECC_SUPPORTS_secp256k1 1\n"
            "#define uECC_SUPPORTS_secp384r1 0\n"
            "#define uECC_SUPPORTS_brainpoolP256r1 0\n"
            "#define uECC_SUPPORTS_brainpoolP384r1 0\n"
            "#define uECC_SUPPORTS_x25519 1\n"
            "#define uECC_SUPPORTS_ed25519 1\n"
            '#include "uECC.c"\n'
            "uECC_word_t ct_probe_word_lt(uECC_word_t a, uECC_word_t b) { return (uECC_word_t)uECC_WORD_LT(a, b); }\n"
            "uECC_word_t ct_probe_is_nonzero(uECC_word_t v) { return ct_is_nonzero_bit(v); }\n"
            "uECC_word_t ct_probe_is_zero_mask(uECC_word_t v) { return ct_is_zero_mask(v); }\n"
            "uECC_word_t ct_probe_eq_mask(uint8_t a, uint8_t b) { return ct_eq_mask(a, b); }\n"
            "int32_t ct_probe_mmod_u(int32_t t_) {\n"
            "    uint32_t tu_ = (uint32_t)t_;\n"
            "    uint32_t neg_ = (uint32_t)0 - tu_;\n"
            "    uECC_BARRIER_R(neg_);\n"
            "    int32_t u_ = (int32_t)(((tu_ | neg_) >> 31) - 1u);\n"
            "    uECC_BARRIER_G(u_);\n"
            "    return u_;\n"
            "}\n"
        )
        probe_fns = (
            "ct_probe_word_lt", "ct_probe_is_nonzero",
            "ct_probe_is_zero_mask", "ct_probe_eq_mask", "ct_probe_mmod_u",
        )
        def _check_m0(opt):
            tag = f"ct_codegen_m0_{opt.lstrip('-')}"
            # 2a. Branchless CT primitives check
            r = subprocess.run(
                [clang, *m0_flags, opt, "-Wall", "-Wextra", "-S",
                 "-I", REPO_ROOT, "-x", "c", "-o", "-", "-"],
                input=probe_src, capture_output=True, text=True,
            )
            if r.returncode != 0:
                return tag, f"PROBE COMPILE FAIL: {(r.stderr or r.stdout)[:300]}"
            w = filter_warnings(r.stderr)
            if w:
                return tag, f"PROBE WARNING: {' | '.join(w[:4])}"
            for fn in probe_fns:
                m = re.search(rf"^{fn}:(.*?)^\.Lfunc_end", r.stdout, re.S | re.M)
                if not m:
                    return tag, f"could not locate {fn} in Thumb-1 asm"
                br = [ln.strip() for ln in m.group(1).splitlines() if thumb_cond_br.match(ln)]
                if br:
                    return tag, f"branch emitted in {fn} at {opt}: {br[:3]}"
            # 2b. Full all-curve L2 & L6 compile + no __aeabi_lmul / __muldi3 + no blo/bhs in fe25519_mul9
            for L in (2, 6):
                r2 = subprocess.run(
                    [clang, *m0_flags, opt, "-Wall", "-Wextra", "-S",
                     "-I", REPO_ROOT, f"-DuECC_OPTIMIZATION_LEVEL={L}", *all_curves,
                     src_uecc, "-o", "-"],
                    capture_output=True, text=True,
                )
                if r2.returncode != 0:
                    return tag, f"L{L} COMPILE FAIL: {(r2.stderr or r2.stdout)[:300]}"
                w2 = filter_warnings(r2.stderr)
                if w2:
                    return tag, f"L{L} WARNING: {' | '.join(w2[:4])}"
                if "__aeabi_lmul" in r2.stdout or "__muldi3" in r2.stdout:
                    return tag, f"L{L} emitted forbidden 64-bit libgcc multiply helper at {opt}"
                m_mul9 = re.search(r"^fe25519_mul9:(.*?)^\.Lfunc_end", r2.stdout, re.S | re.M)
                if m_mul9:
                    bad_lt = [ln.strip() for ln in m_mul9.group(1).splitlines()
                              if re.match(r"^\s+b(lo|hs|hi|ls|cs|cc)\b", ln)]
                    if bad_lt:
                        return tag, f"L{L} fe25519_mul9 emitted carry branch at {opt}: {bad_lt[:3]}"
            return tag, None
        for opt in opts:
            tasks.append((_check_m0, (opt,)))

    # 2b. M-less RISC-V (RV32I/RV32EC/RV64I) uses CT software multiply (asm_riscv_nomul.inc):
    #     must compile cleanly with CT=1 and CT=0 across -O0/-Os/-O2/-Oz with zero runtime
    #     __mul* calls in any secret-data arithmetic function (while rejecting L0+CT=1).
    #     RV32EMC (16-reg with M) must compile cleanly with CT=1 and emit no runtime multiply calls.
    rv_nomul_targets = [
        ("rv32i",  ["--target=riscv32-unknown-elf", "-march=rv32i",  "-mabi=ilp32",  "-ffreestanding"]),
        ("rv32ec", ["--target=riscv32-unknown-elf", "-march=rv32ec", "-mabi=ilp32e", "-ffreestanding"]),
        ("rv64i",  ["--target=riscv64-unknown-elf", "-march=rv64i",  "-mabi=lp64",   "-ffreestanding"]),
    ]
    rv_nomul_secret_mul_prefixes = (
        "uECC_vli_mult", "vli_mult_schoolbook", "vli_square_schoolbook",
        "uECC_vli_square", "uECC_vli_mont_", "vli_mont_mac", "vli_mont_m0inv",
        "vli_mmod_fast_secp256k1", "mmod_fold_secp256k1",
        "fe25519_", "sc25519_", "s30_update_", "s30_setup", "s14_update_", "s14_setup",
        "uECC_rv32_mul", "uECC_rv64_mul", "uECC_rv_mul",
    )
    for name, tflags in rv_nomul_targets:
        if not target_supported(tflags):
            continue
        def _check_rv_nomul(name, tflags):
            tag = f"ct_clang_{name}_nomul"
            r_l0 = subprocess.run(
                [clang, *tflags, "-Os", "-c", "-I", REPO_ROOT,
                 "-DuECC_OPTIMIZATION_LEVEL=0", "-DuECC_CONSTANT_TIME=1",
                 *cdefs(("secp256r1",)), src_uecc, "-o", os.devnull],
                capture_output=True, text=True,
            )
            if r_l0.returncode == 0:
                return tag, "expected #error for L0+CT=1 on M-less RISC-V, but compiled"
            for L, opt in ((2, "-Os"), (6, "-O0"), (6, "-Os"), (6, "-O2"), (6, "-Oz")):
                r_ct = subprocess.run(
                    [clang, *tflags, opt, "-Wall", "-Wextra", "-S", "-I", REPO_ROOT,
                     f"-DuECC_OPTIMIZATION_LEVEL={L}", "-DuECC_CONSTANT_TIME=1",
                     "-DuECC_ENABLE_VLI_API=1", *all_curves, src_uecc, "-o", "-"],
                    capture_output=True, text=True,
                )
                if r_ct.returncode != 0:
                    return tag, f"CT=1 L{L} {opt} COMPILE FAIL: {(r_ct.stderr or r_ct.stdout)[:300]}"
                w = filter_warnings(r_ct.stderr)
                if w:
                    return tag, f"CT=1 L{L} {opt} WARNING: {' | '.join(w[:4])}"
                cur_fn = None
                for ln in r_ct.stdout.splitlines():
                    m = re.match(r"^([A-Za-z_.$][A-Za-z0-9_.$]*):", ln)
                    if m and not m.group(1).startswith(".L"):
                        cur_fn = m.group(1)
                    elif cur_fn and re.search(r"\b(call|tail|jal)\b.*\b__mul\w+", ln):
                        if any(cur_fn.startswith(p) for p in rv_nomul_secret_mul_prefixes):
                            return tag, f"CT=1 L{L} {opt} {cur_fn} emitted runtime multiply: {ln.strip()}"
            r_ok = subprocess.run(
                [clang, *tflags, "-Os", "-Wall", "-Wextra", "-c", "-I", REPO_ROOT,
                 "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_CONSTANT_TIME=0",
                 *cdefs(("secp256r1",)), src_uecc, "-o", os.devnull],
                capture_output=True, text=True,
            )
            if r_ok.returncode != 0:
                return tag, f"CT=0 COMPILE FAIL: {(r_ok.stderr or r_ok.stdout)[:300]}"
            w = filter_warnings(r_ok.stderr)
            if w:
                return tag, f"CT=0 WARNING: {' | '.join(w[:4])}"
            return tag, None
        tasks.append((_check_rv_nomul, (name, tflags)))

    rv32emc_flags = ["--target=riscv32-unknown-elf", "-march=rv32emc", "-mabi=ilp32e", "-ffreestanding"]
    if target_supported(rv32emc_flags):
        def _check_rv32emc(tflags):
            tag = "ct_clang_rv32emc_ct1"
            r = subprocess.run(
                [clang, *tflags, "-Os", "-Wall", "-Wextra", "-S", "-I", REPO_ROOT,
                 "-DuECC_OPTIMIZATION_LEVEL=2", "-DuECC_CONSTANT_TIME=1",
                 *all_curves, src_uecc, "-o", "-"],
                capture_output=True, text=True,
            )
            if r.returncode != 0:
                return tag, f"COMPILE FAIL: {(r.stderr or r.stdout)[:300]}"
            w = filter_warnings(r.stderr)
            if w:
                return tag, f"WARNING: {' | '.join(w[:4])}"
            if "__mulsi3" in r.stdout or "__muldi3" in r.stdout:
                return tag, "RV32EMC CT=1 emitted forbidden runtime multiply helper"
            return tag, None
        tasks.append((_check_rv32emc, (rv32emc_flags,)))

    # 3. ARM Cortex-M4 / M3 and RISC-V RV32 / RV64 Clang compile checks across -O1..-Oz.
    clang_targets = [
        ("m4", ["--target=arm-none-eabi", "-mcpu=cortex-m4", "-mthumb", "-ffreestanding"], (2, 6)),
        ("m3", ["--target=arm-none-eabi", "-mcpu=cortex-m3", "-mthumb", "-ffreestanding"], (2, 6)),
        ("rv32", ["--target=riscv32-unknown-elf", "-march=rv32imac", "-mabi=ilp32", "-ffreestanding"], (6,)),
        ("rv64", ["--target=riscv64-unknown-elf", "-march=rv64imac", "-mabi=lp64", "-ffreestanding"], (6,)),
    ]
    for name, tflags, levels in clang_targets:
        if not target_supported(tflags):
            continue
        def _check_compile(name, tflags, L, opt):
            tag = f"ct_clang_{name}_L{L}_{opt.lstrip('-')}"
            r = subprocess.run(
                [clang, *tflags, opt, "-Wall", "-Wextra", "-c",
                 "-I", REPO_ROOT, f"-DuECC_OPTIMIZATION_LEVEL={L}", *all_curves,
                 src_uecc, "-o", os.devnull],
                capture_output=True, text=True,
            )
            if r.returncode != 0:
                return tag, f"COMPILE FAIL: {(r.stderr or r.stdout)[:300]}"
            w = filter_warnings(r.stderr)
            if w:
                return tag, f"WARNING: {' | '.join(w[:4])}"
            return tag, None
        for L in levels:
            for opt in opts:
                tasks.append((_check_compile, (name, tflags, L, opt)))

    if not tasks:
        return []
    errs = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        futs = [ex.submit(fn, *fargs) for fn, fargs in tasks]
        for f in concurrent.futures.as_completed(futs):
            tag, err = f.result()
            if err:
                errs.append((tag, err))
    return errs


def check_version_consistency():
    """Verify uECC.h version macros are self-consistent and match library.properties."""
    errs = []
    hdr = open(os.path.join(REPO_ROOT, "uECC.h"), encoding="utf-8").read()
    m_maj = re.search(r"^#define\s+uECC_VERSION_MAJOR\s+(\d+)\b", hdr, re.M)
    m_min = re.search(r"^#define\s+uECC_VERSION_MINOR\s+(\d+)\b", hdr, re.M)
    m_pat = re.search(r"^#define\s+uECC_VERSION_PATCH\s+(\d+)\b", hdr, re.M)
    m_str = re.search(r'^#define\s+uECC_VERSION_STRING\s+"([^"]+)"', hdr, re.M)
    m_num = re.search(r"^#define\s+uECC_VERSION\s+\(", hdr, re.M)
    if not (m_maj and m_min and m_pat and m_str and m_num):
        return [("version_macros", "Missing uECC_VERSION_* macro(s) in uECC.h")]
    expected = f"{m_maj.group(1)}.{m_min.group(1)}.{m_pat.group(1)}"
    if m_str.group(1) != expected:
        errs.append(("version_string", f"uECC_VERSION_STRING={m_str.group(1)!r} != {expected!r}"))
    lp = open(os.path.join(REPO_ROOT, "library.properties"), encoding="utf-8").read()
    m_lp = re.search(r"^version=(.+)$", lp, re.M)
    if not m_lp or m_lp.group(1).strip() != expected:
        got = m_lp.group(1).strip() if m_lp else None
        errs.append(("library_properties_version", f"library.properties version={got!r} != {expected!r}"))
    return errs


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--list", action="store_true", help="List detected/skipped targets and exit")
    ap.add_argument("--arches", help=f"Comma-separated subset of targets ({','.join(ALL_TARGETS)})")
    ap.add_argument("--quick", action="store_true", help="Run a fast smoke subset per available target")
    ap.add_argument("-j", "--jobs", type=int, default=min(14, max(4, os.cpu_count() or 4)),
                    help="Max parallel compiler jobs")
    args = ap.parse_args()

    tc = tc_mod.Toolchains()
    req = [a.strip() for a in args.arches.split(",") if a.strip()] if args.arches else None
    avail, skipped = select_targets(ALL_TARGETS, req, tc.check_compile)
    print_target_status(avail, skipped)

    if args.list:
        return
    if not avail:
        raise SystemExit("No supported compilers found.")

    jobs = build_jobs(avail, quick=args.quick)
    print(f"Launching {len(jobs)} compile & diagnostic checks across {len(avail)} targets...")

    fails = []
    with tempfile.TemporaryDirectory(prefix="uecc_compile_") as td:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as ex:
            futs = [ex.submit(run_check, tc, tag, a, extra, exp, td, fs, fi) for tag, a, extra, exp, fs, fi in jobs]
            for f in concurrent.futures.as_completed(futs):
                tag, err = f.result()
                if err:
                    fails.append((tag, err))
                    print(f"FAIL {tag}: {err}")

    h12_errs = check_h12_earlyclobber()
    for tag, err in h12_errs:
        fails.append((tag, err))
        print(f"FAIL {tag}: {err}")

    ct_errs = check_ct_codegen(tc, max_workers=args.jobs)
    for tag, err in ct_errs:
        fails.append((tag, err))
        print(f"FAIL {tag}: {err}")

    ver_errs = check_version_consistency()
    for tag, err in ver_errs:
        fails.append((tag, err))
        print(f"FAIL {tag}: {err}")

    total = len(jobs) + 3
    print(f"\nSUMMARY: {total - len(fails)}/{total} passed, {len(fails)} failed.")
    if fails:
        sys.exit(1)


if __name__ == "__main__":
    main()
