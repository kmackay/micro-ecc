#!/usr/bin/env python3
"""Generates asm_arm_modaddsub.inc: fused uECC_vli_modAdd / uECC_vli_modSub for
Thumb-2 and ARM (5..8 words; constant-time when uECC_CONSTANT_TIME is nonzero,
early-branching otherwise). Used with uECC_ASM_MODADDSUB (default L2+; see
asm_arm.inc)."""
import sys

out = []
def emit(s=""):
    out.append(s)

def R(n):
    return [f"r{4 + i}" for i in range(n)]

def rl(regs):
    """Register list for ldm/stm (must be ascending)."""
    key = lambda r: 14 if r == "lr" else int(r[1:])
    return "{" + ", ".join(sorted(regs, key=key)) + "}"

def sortregs(regs):
    key = lambda r: 14 if r == "lr" else int(r[1:])
    return sorted(regs, key=key)

def pass1(n, op):
    """result regs = left op right, carry chain left in the flags.
    Returns lines. Uses r1 (left), r2 (right)."""
    Rg = R(n)
    lines = [f"/* result = left {'+' if op == 'add' else '-'} right, in r4..r{3 + n}. Low 4 words first. */",
             f"ldmia r1!, {rl(Rg[:4])}",
             f"ldmia r2!, {rl(['r8', 'r9', 'r10', 'r11'])}"]
    first, rest = ("adds", "adcs") if op == "add" else ("subs", "sbcs")
    for i, t in enumerate(["r8", "r9", "r10", "r11"]):
        lines.append(f"{first if i == 0 else rest} {Rg[i]}, {Rg[i]}, {t}")
    k = n - 4
    # Temps for the upper words of right: the unused high result regs, then
    # r12, lr, and finally r1 / r2 (both pointers are dead after these loads).
    lines.append("/* Upper words. Temps reuse registers that are no longer needed. */")
    pool = [f"r{4 + n + i}" for i in range(8 - n)] + ["r12", "lr", "r1", "r2"]
    temps = sortregs(pool[:k])
    if k == 1:
        lines += [f"ldr {Rg[4]}, [r1]", f"ldr {temps[0]}, [r2]"]
    else:
        lines += [f"ldmia r1, {rl(Rg[4:])}", f"ldmia r2, {rl(temps)}"]
    for i in range(k):
        lines.append(f"{rest} {Rg[4 + i]}, {Rg[4 + i]}, {temps[i]}")
    return lines

def mod_pass(n, op, temps, mask=None):
    """result regs op= (mod [& mask]), chaining from a fresh carry. Loads mod
    via r3 (advanced). Returns lines.
    mod is loaded in chunks of len(temps) words; ldm / ldr / and do not set the
    flags, so the carry chain runs across chunks."""
    Rg = R(n)
    lines = []
    first, rest = ("adds", "adcs") if op == "add" else ("subs", "sbcs")
    i = 0
    while i < n:
        k = min(len(temps), n - i)
        ts = sortregs(temps[:k])
        if k == 1:
            lines.append(f"ldr {ts[0]}, [r3], #4")
        else:
            lines.append(f"ldmia r3!, {rl(ts)}")
        if mask:
            lines += [f"and {t}, {t}, {mask}" for t in ts]
        for j, t in enumerate(ts):
            lines.append(f"{first if i + j == 0 else rest} {Rg[i + j]}, {Rg[i + j]}, {t}")
        i += k
    return lines

def free_after(n, exclude):
    pool = ["r1", "r2", "r12", "lr"] + [f"r{4 + n + i}" for i in range(8 - n)]
    return [r for r in pool if r not in exclude]

def modsub(n):
    m = "r12"
    lines = pass1(n, "sub")
    lines += [(f"sbc {m}, {m}, {m}", "m = -borrow."),
              "/* result += mod & m (ldm / and leave the carry intact). */"]
    lines += mod_pass(n, "add", free_after(n, [m]), m)
    lines.append(f"stmia r0, {rl(R(n))}")
    return lines

def modadd(n):
    c = "r12"
    lines = pass1(n, "add")
    lines += [(f"sbc {c}, {c}, {c}", "c = carry - 1 (0 if the add carried)."),
              "/* result -= mod. */"]
    temps = free_after(n, [c])
    lines += mod_pass(n, "sub", temps)
    b = "r1"
    lines += [(f"sbc {b}, {b}, {b}", "b = -borrow."),
              (f"and {b}, {b}, {c}", "Add mod back iff borrow and no carry."),
              (f"sub r3, r3, #{4 * n}", "Rewind r3 to mod."),
              "/* result += mod & b (ldm / and leave the carry intact). */"]
    lines += mod_pass(n, "add", [t for t in temps if t != b], b)
    lines.append(f"stmia r0, {rl(R(n))}")
    return lines



def modsub_vt(n):
    lines = pass1(n, "sub")
    lines += [("bcs 1f", "No borrow: skip adding mod."),
              "/* result += mod (ldm leaves carry intact). */"]
    lines += mod_pass(n, "add", free_after(n, []))
    lines += ["1:", f"stmia r0, {rl(R(n))}"]
    return lines

def modadd_vt(n):
    c = "r12"
    lines = pass1(n, "add")
    lines += [(f"sbc {c}, {c}, {c}", "c = carry - 1 (0 if the add carried)."),
              "/* result -= mod. */"]
    temps = free_after(n, [c])
    lines += mod_pass(n, "sub", temps)
    lines += [("bcs 1f", "No borrow (sum >= mod): done."),
              (f"cmp {c}, #0", "Did the add carry (sum >= 2^(32*n) > mod)?"),
              ("beq 1f", "Carried: result = sum - mod is already reduced."),
              (f"sub r3, r3, #{4 * n}", "Rewind r3 to mod."),
              "/* result += mod (ldm leaves carry intact). */"]
    lines += mod_pass(n, "add", free_after(n, []))
    lines += ["1:", f"stmia r0, {rl(R(n))}"]
    return lines

def asm_block(lines, indent="        "):
    res = [f'{indent}__asm__ volatile (', f'{indent}    ".syntax unified \\n\\t"']
    for l in lines:
        if isinstance(l, tuple):  # (instruction, trailing comment)
            res.append(f'{indent}    "{l[0]} \\n\\t"  /* {l[1]} */')
        elif l.startswith("/*"):
            res.append(f"{indent}    {l}")
        else:
            res.append(f'{indent}    "{l} \\n\\t"')
    res += [f"{indent}    RESUME_SYNTAX",
            f'{indent}    : "+r" (r0), "+r" (r1), "+r" (r2), "+r" (r3)',
            f"{indent}    :",
            f'{indent}    : "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r14", "cc", "memory"',
            f"{indent});"]
    return res

SIZES = [(8, "uECC_ARM_NEED_8"),
         (7, "uECC_ARM_NEED_7"),
         (6, "uECC_ARM_NEED_6"),
         (5, "uECC_ARM_NEED_5")]

def func(name, gen, comment):
    emit(comment)
    emit(f"uECC_VLI_API void uECC_vli_{name}(uECC_word_t *result,")
    emit(" " * (len("uECC_VLI_API void uECC_vli_(") + len(name)) + "const uECC_word_t *left,")
    emit(" " * (len("uECC_VLI_API void uECC_vli_(") + len(name)) + "const uECC_word_t *right,")
    emit(" " * (len("uECC_VLI_API void uECC_vli_(") + len(name)) + "const uECC_word_t *mod,")
    emit(" " * (len("uECC_VLI_API void uECC_vli_(") + len(name)) + "wordcount_t num_words) {")
    emit("    (void)num_words;")
    emit("#if uECC_ARM_NEED_12")
    emit("    if (num_words == 12) {")
    emit(f"        arm_vli_{name}_12(result, left, right, mod);")
    emit("        return;")
    emit("    }")
    emit("#endif")
    emit("    {")
    emit('        register uECC_word_t *r0 __asm__("r0") = result;')
    emit('        register const uECC_word_t *r1 __asm__("r1") = left;')
    emit('        register const uECC_word_t *r2 __asm__("r2") = right;')
    emit('        register const uECC_word_t *r3 __asm__("r3") = mod;')
    for n, cond in SIZES:
        emit(f"#if {cond}")
        emit(f"#if (uECC_MIN_WORDS < {n}) || uECC_ENABLE_VLI_API")
        emit(f"        if (num_words == {n})")
        emit("#endif")
        emit("        {")
        for l in asm_block(gen(n), indent="            "):
            emit(l)
        emit("            return;")
        emit("        }")
        emit("#endif")
    emit("    }")
    emit("#if uECC_ENABLE_VLI_API")
    emit(f"    arm_vli_{name}_generic(result, left, right, mod, num_words);")
    emit("#endif")
    emit("}")
    emit(f"#define asm_{name} 1")
    emit("")

emit("/* Copyright 2015, Kenneth MacKay. Licensed under the BSD 2-clause license. */")
emit("")
emit("/* Fused modular addition / subtraction for Thumb-2 and ARM (constant-time when")
emit("   uECC_CONSTANT_TIME is nonzero, early-branching otherwise).")
emit("   Generated by scripts/modaddsub_arm.py. The smallest supported size")
emit("   (uECC_MIN_WORDS) is handled unconditionally as the last case. */")
emit("")
emit("#ifndef _UECC_ASM_ARM_MODADDSUB_H_")
emit("#define _UECC_ASM_ARM_MODADDSUB_H_")
emit("")
emit("#if uECC_ARM_NEED_12")
emit("/* Constant-time 12-word modAdd/modSub fallback for secp384r1 when included alongside")
emit("   <= 256-bit curves (which use the fused register-resident asm below). */")
emit("static void arm_vli_modAdd_12(uECC_word_t *result,")
emit("                              const uECC_word_t *left,")
emit("                              const uECC_word_t *right,")
emit("                              const uECC_word_t *mod) {")
emit("    uECC_word_t tmp[12];")
emit("    uECC_word_t carry = uECC_vli_add(result, left, right, 12);")
emit("    uECC_word_t borrow = uECC_vli_sub(tmp, result, mod, 12);")
emit("    uECC_word_t mask = (uECC_word_t)0 - (uECC_word_t)(carry | (borrow ^ 1u));")
emit("    unsigned i;")
emit("    uECC_BARRIER_G(mask);")
emit("    for (i = 0; i < 12; ++i) {")
emit("        result[i] ^= (result[i] ^ tmp[i]) & mask;")
emit("    }")
emit("}")
emit("")
emit("static void arm_vli_modSub_12(uECC_word_t *result,")
emit("                              const uECC_word_t *left,")
emit("                              const uECC_word_t *right,")
emit("                              const uECC_word_t *mod) {")
emit("    uECC_word_t tmp[12];")
emit("    uECC_word_t borrow = uECC_vli_sub(result, left, right, 12);")
emit("    uECC_word_t mask = (uECC_word_t)0 - borrow;")
emit("    unsigned i;")
emit("    uECC_vli_add(tmp, result, mod, 12);")
emit("    uECC_BARRIER_G(mask);")
emit("    for (i = 0; i < 12; ++i) {")
emit("        result[i] ^= (result[i] ^ tmp[i]) & mask;")
emit("    }")
emit("}")
emit("#endif /* uECC_ARM_NEED_12 */")
emit("")
emit("#if uECC_ENABLE_VLI_API")
emit("static void arm_vli_modAdd_generic(uECC_word_t *result,")
emit("                                   const uECC_word_t *left,")
emit("                                   const uECC_word_t *right,")
emit("                                   const uECC_word_t *mod,")
emit("                                   wordcount_t num_words) {")
emit("    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {")
emit("        return;")
emit("    }")
emit("#if uECC_CONSTANT_TIME")
emit("    {")
emit("        uECC_word_t tmp[uECC_MAX_WORDS];")
emit("        uECC_word_t carry = uECC_vli_add(result, left, right, num_words);")
emit("        uECC_word_t borrow = uECC_vli_sub(tmp, result, mod, num_words);")
emit("        uECC_word_t mask = (uECC_word_t)0 - (uECC_word_t)(carry | (borrow ^ 1u));")
emit("        wordcount_t i;")
emit("        uECC_BARRIER_G(mask);")
emit("        for (i = 0; i < num_words; ++i) {")
emit("            result[i] ^= (result[i] ^ tmp[i]) & mask;")
emit("        }")
emit("    }")
emit("#else")
emit("    {")
emit("        uECC_word_t carry = uECC_vli_add(result, left, right, num_words);")
emit("        if (!carry) {")
emit("            wordcount_t i;")
emit("            for (i = (wordcount_t)(num_words - 1); i >= 0; --i) {")
emit("                if (result[i] < mod[i]) {")
emit("                    return;")
emit("                }")
emit("                if (result[i] > mod[i]) {")
emit("                    break;")
emit("                }")
emit("            }")
emit("        }")
emit("        uECC_vli_sub(result, result, mod, num_words);")
emit("    }")
emit("#endif")
emit("}")
emit("")
emit("static void arm_vli_modSub_generic(uECC_word_t *result,")
emit("                                   const uECC_word_t *left,")
emit("                                   const uECC_word_t *right,")
emit("                                   const uECC_word_t *mod,")
emit("                                   wordcount_t num_words) {")
emit("    if (num_words <= 0 || num_words > uECC_MAX_WORDS) {")
emit("        return;")
emit("    }")
emit("#if uECC_CONSTANT_TIME")
emit("    {")
emit("        uECC_word_t tmp[uECC_MAX_WORDS];")
emit("        uECC_word_t borrow = uECC_vli_sub(result, left, right, num_words);")
emit("        uECC_word_t mask = (uECC_word_t)0 - borrow;")
emit("        wordcount_t i;")
emit("        uECC_vli_add(tmp, result, mod, num_words);")
emit("        uECC_BARRIER_G(mask);")
emit("        for (i = 0; i < num_words; ++i) {")
emit("            result[i] ^= (result[i] ^ tmp[i]) & mask;")
emit("        }")
emit("    }")
emit("#else")
emit("    if (uECC_vli_sub(result, left, right, num_words)) {")
emit("        uECC_vli_add(result, result, mod, num_words);")
emit("    }")
emit("#endif")
emit("}")
emit("#endif /* uECC_ENABLE_VLI_API */")
emit("")
COMMENT_ADD = ("/* Computes result = (left + right) % mod in constant time: result = left +\n"
               "   right, then result -= mod, then mod is added back if the sum was < mod (the\n"
               "   subtraction borrowed and the addition did not carry).\n"
               "   Assumes that left < mod and right < mod, and that result does not overlap\n"
               "   mod. */")
COMMENT_SUB = ("/* Computes result = (left - right) % mod in constant time: result = left -\n"
               "   right, then (mod & -borrow) is added back.\n"
               "   Assumes that left < mod and right < mod, and that result does not overlap\n"
               "   mod. */")
emit("#if uECC_CONSTANT_TIME")
func("modAdd", modadd, COMMENT_ADD)
func("modSub", modsub, COMMENT_SUB)
emit("#else /* !uECC_CONSTANT_TIME */")
COMMENT_ADD_VT = ("/* Computes result = (left + right) % mod (variable-time, fused in registers):\n"
                  "   skips adding mod back when left + right >= mod. */")
COMMENT_SUB_VT = ("/* Computes result = (left - right) % mod (variable-time, fused in registers):\n"
                  "   skips adding mod when left >= right. */")
func("modAdd", modadd_vt, COMMENT_ADD_VT)
func("modSub", modsub_vt, COMMENT_SUB_VT)
emit("#endif /* uECC_CONSTANT_TIME */")
emit("#endif /* _UECC_ASM_ARM_MODADDSUB_H_ */")
open(sys.argv[1], "w").write("\n".join(out) + "\n")
