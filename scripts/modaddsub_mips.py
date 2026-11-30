#!/usr/bin/env python3
"""Generates asm_mips_modaddsub.inc: unrolled register-resident modAdd/modSub (constant-time when
uECC_CONSTANT_TIME is nonzero, early-branching otherwise) for 32-bit MIPS (uECC_mips), 5 to 8
words, as GCC inline assembly for MIPS32 and microMIPS (used with uECC_ASM_MODADDSUB, default L4+).
Usage: modaddsub_mips.py <output file>"""
import sys

out = []
def emit(s=""):
    out.append(s)

SIZES = [5, 6, 7, 8]

def emit_asm_block(lines, outs, ins):
    emit("    __asm__ volatile (")
    emit('        ".set push \\n\\t"')
    emit('        ".set noreorder \\n\\t"')
    for l in lines:
        if l.startswith("/*"):
            emit("        " + l)
        else:
            emit(f'        "{l} \\n\\t"')
    emit('        ".set pop \\n\\t"')
    if outs:
        emit("        : " + ", ".join(outs[:6]) + ("," if len(outs) > 6 else ""))
        rest = outs[6:]
        while rest:
            chunk, rest = rest[:6], rest[6:]
            emit("          " + ", ".join(chunk) + ("," if rest else ""))
    else:
        emit("        :")
    emit("        : " + ", ".join(ins))
    emit('        : "memory"')
    emit("    );")

def gen_modadd(n):
    """Fused register-resident CT modAdd for n words (zero callee-saved regs / 0 stack):
       Pass 1: R[0..n-1] = left + right, carry out in %[l] (left pointer reused).
       Pass 2: read-only borrow of R[0..n-1] - mod[0..n-1] -> %[c].
       Mask  : %[rt] = -(%[l] | (%[c] ^ 1)) (right pointer reused).
       Pass 3: R[0..n-1] -= mod[0..n-1] & %[rt], store to %[res]."""
    R = [f"r{i}" for i in range(n)]
    lines = []
    # Pass 1
    lines.append("/* Pass 1: R = left + right, carry in %[l]. */")
    for i in range(n):
        ri = f"%[{R[i]}]"
        lines.append(f"lw {ri}, {4 * i}(%[l])")
        lines.append(f"lw %[b], {4 * i}(%[rt])")
        if i == 0:
            lines.append(f"addu {ri}, {ri}, %[b]")
            lines.append(f"sltu %[c], {ri}, %[b]")
        else:
            lines.append(f"addu {ri}, {ri}, %[c]")
            lines.append(f"sltu %[c], {ri}, %[c]")
            lines.append(f"addu {ri}, {ri}, %[b]")
            lines.append(f"sltu %[t], {ri}, %[b]")
            if i == n - 1:
                lines.append("or %[l], %[c], %[t]")
            else:
                lines.append("or %[c], %[c], %[t]")
    # Pass 2
    lines.append("/* Pass 2: read-only borrow of R - mod -> %[c]. */")
    for i in range(n):
        ri = f"%[{R[i]}]"
        lines.append(f"lw %[b], {4 * i}(%[mod])")
        if i == 0:
            lines.append(f"sltu %[c], {ri}, %[b]")
        else:
            lines.append(f"sltu %[t], {ri}, %[b]")
            lines.append(f"subu %[a], {ri}, %[b]")
            lines.append("sltu %[a], %[a], %[c]")
            lines.append("or %[c], %[t], %[a]")
    # Mask
    lines += [
        "xori %[c], %[c], 1",
        "or %[c], %[c], %[l]",
        "subu %[rt], $0, %[c]",
    ]
    # Pass 3
    lines.append("/* Pass 3: R -= mod & mask, store to res. */")
    for i in range(n):
        ri = f"%[{R[i]}]"
        lines.append(f"lw %[b], {4 * i}(%[mod])")
        lines.append("and %[b], %[b], %[rt]")
        if i == 0:
            lines.append(f"sltu %[c], {ri}, %[b]")
            lines.append(f"subu {ri}, {ri}, %[b]")
        elif i < n - 1:
            lines.append(f"sltu %[t], {ri}, %[b]")
            lines.append(f"subu {ri}, {ri}, %[b]")
            lines.append(f"sltu %[a], {ri}, %[c]")
            lines.append(f"subu {ri}, {ri}, %[c]")
            lines.append("or %[c], %[t], %[a]")
        else:
            lines.append(f"subu {ri}, {ri}, %[b]")
            lines.append(f"subu {ri}, {ri}, %[c]")
        lines.append(f"sw {ri}, {4 * i}(%[res])")

    emit("__attribute__((noinline))")
    emit(f"static void vli_modAdd_{n}(uECC_word_t *result, const uECC_word_t *left,")
    emit(f"                         const uECC_word_t *right, const uECC_word_t *mod) {{")
    emit("    uECC_word_t " + ", ".join(R + ["a", "b", "c", "t"]) + ";")
    outs = [f'[{r}] "=&r" ({r})' for r in R + ["a", "b", "c", "t"]]
    outs += ['[l] "+&r" (left)', '[rt] "+&r" (right)']
    ins = ['[res] "r" (result)', '[mod] "r" (mod)']
    emit_asm_block(lines, outs, ins)
    emit("}")

def gen_modsub(n):
    """Fused register-resident CT modSub for n words (zero callee-saved regs / 0 stack):
       Pass 1: R[0..n-1] = left - right, borrow in %[c].
       Mask  : %[l] = -%[c] (left pointer reused).
       Pass 2: R[0..n-1] += mod[0..n-1] & %[l], store to %[res]."""
    R = [f"r{i}" for i in range(n)]
    lines = []
    lines.append("/* Pass 1: R = left - right, borrow in %[c]. */")
    for i in range(n):
        ri = f"%[{R[i]}]"
        lines.append(f"lw {ri}, {4 * i}(%[l])")
        lines.append(f"lw %[b], {4 * i}(%[rt])")
        if i == 0:
            lines.append(f"sltu %[c], {ri}, %[b]")
            lines.append(f"subu {ri}, {ri}, %[b]")
        else:
            lines.append(f"sltu %[t], {ri}, %[b]")
            lines.append(f"subu {ri}, {ri}, %[b]")
            lines.append(f"sltu %[a], {ri}, %[c]")
            lines.append(f"subu {ri}, {ri}, %[c]")
            lines.append("or %[c], %[t], %[a]")
    lines.append("subu %[l], $0, %[c]")
    lines.append("/* Pass 2: R += mod & mask, store to res. */")
    for i in range(n):
        ri = f"%[{R[i]}]"
        lines.append(f"lw %[b], {4 * i}(%[mod])")
        lines.append("and %[b], %[b], %[l]")
        if i == 0:
            lines.append(f"addu {ri}, {ri}, %[b]")
            lines.append(f"sltu %[c], {ri}, %[b]")
        elif i < n - 1:
            lines.append(f"addu {ri}, {ri}, %[c]")
            lines.append(f"sltu %[c], {ri}, %[c]")
            lines.append(f"addu {ri}, {ri}, %[b]")
            lines.append(f"sltu %[t], {ri}, %[b]")
            lines.append("or %[c], %[c], %[t]")
        else:
            lines.append(f"addu {ri}, {ri}, %[c]")
            lines.append(f"addu {ri}, {ri}, %[b]")
        lines.append(f"sw {ri}, {4 * i}(%[res])")

    emit("__attribute__((noinline))")
    emit(f"static void vli_modSub_{n}(uECC_word_t *result, const uECC_word_t *left,")
    emit(f"                         const uECC_word_t *right, const uECC_word_t *mod) {{")
    emit("    uECC_word_t " + ", ".join(R + ["a", "b", "c", "t"]) + ";")
    outs = [f'[{r}] "=&r" ({r})' for r in R + ["a", "b", "c", "t"]]
    outs += ['[l] "+&r" (left)']
    ins = ['[res] "r" (result)', '[rt] "r" (right)', '[mod] "r" (mod)']
    emit_asm_block(lines, outs, ins)
    emit("}")


def gen_modadd_vt(n):
    """Fused register-resident early-branching VT modAdd for n words (0 callee-saved regs):
       Pass 1: R[0..n-1] = left + right, carry out in %[l].
       If carry, jump to Pass 2 (subtract mod & store). Else MSB-down compare R vs mod:
       exit on first differing word to either Pass 2 or direct store."""
    R = [f"r{i}" for i in range(n)]
    lines = []
    lines.append("/* Pass 1: R = left + right, carry in %[l]. */")
    for i in range(n):
        ri = f"%[{R[i]}]"
        lines.append(f"lw {ri}, {4 * i}(%[l])")
        lines.append(f"lw %[b], {4 * i}(%[rt])")
        if i == 0:
            lines.append(f"addu {ri}, {ri}, %[b]")
            lines.append(f"sltu %[c], {ri}, %[b]")
        else:
            lines.append(f"addu {ri}, {ri}, %[c]")
            lines.append(f"sltu %[c], {ri}, %[c]")
            lines.append(f"addu {ri}, {ri}, %[b]")
            lines.append(f"sltu %[t], {ri}, %[b]")
            if i == n - 1:
                lines.append("or %[l], %[c], %[t]")
            else:
                lines.append("or %[c], %[c], %[t]")
    lines.append("/* Branch on carry or MSB-down compare R vs mod. */")
    lines.append("bnez %[l], 1f")
    lines.append(f"lw %[b], {4 * (n - 1)}(%[mod])")
    for i in range(n - 1, -1, -1):
        ri = f"%[{R[i]}]"
        lines.append(f"sltu %[t], {ri}, %[b]")
        lines.append("bnez %[t], 2f")
        lines.append("nop")
        if i > 0:
            lines.append(f"bne {ri}, %[b], 1f")
            lines.append(f"lw %[b], {4 * (i - 1)}(%[mod])")
    lines.append("1:")
    lines.append("/* Subtract mod and store to res. */")
    for i in range(n):
        ri = f"%[{R[i]}]"
        lines.append(f"lw %[b], {4 * i}(%[mod])")
        if i == 0:
            lines.append(f"sltu %[c], {ri}, %[b]")
            lines.append(f"subu {ri}, {ri}, %[b]")
            lines.append(f"sw {ri}, {4 * i}(%[res])")
        elif i < n - 1:
            lines.append(f"sltu %[t], {ri}, %[b]")
            lines.append(f"subu {ri}, {ri}, %[b]")
            lines.append(f"sltu %[a], {ri}, %[c]")
            lines.append(f"subu {ri}, {ri}, %[c]")
            lines.append("or %[c], %[t], %[a]")
            lines.append(f"sw {ri}, {4 * i}(%[res])")
        else:
            lines.append(f"subu {ri}, {ri}, %[b]")
            lines.append(f"subu {ri}, {ri}, %[c]")
            lines.append("b 3f")
            lines.append(f"sw {ri}, {4 * i}(%[res])")
    lines.append("2:")
    lines.append("/* Store R directly to res. */")
    for i in range(n):
        lines.append(f"sw %[{R[i]}], {4 * i}(%[res])")
    lines.append("3:")

    emit("__attribute__((noinline))")
    emit(f"static void vli_modAdd_{n}(uECC_word_t *result, const uECC_word_t *left,")
    emit(f"                         const uECC_word_t *right, const uECC_word_t *mod) {{")
    emit("    uECC_word_t " + ", ".join(R + ["a", "b", "c", "t"]) + ";")
    outs = [f'[{r}] "=&r" ({r})' for r in R + ["a", "b", "c", "t"]]
    outs += ['[l] "+&r" (left)']
    ins = ['[res] "r" (result)', '[rt] "r" (right)', '[mod] "r" (mod)']
    emit_asm_block(lines, outs, ins)
    emit("}")

def gen_modsub_vt(n):
    """Fused register-resident early-branching VT modSub for n words (0 callee-saved regs):
       Pass 1: R[0..n-1] = left - right, borrow in %[c].
       If no borrow, store R directly; else add mod and store."""
    R = [f"r{i}" for i in range(n)]
    lines = []
    lines.append("/* Pass 1: R = left - right, borrow in %[c]. */")
    for i in range(n):
        ri = f"%[{R[i]}]"
        lines.append(f"lw {ri}, {4 * i}(%[l])")
        lines.append(f"lw %[b], {4 * i}(%[rt])")
        if i == 0:
            lines.append(f"sltu %[c], {ri}, %[b]")
            lines.append(f"subu {ri}, {ri}, %[b]")
        else:
            lines.append(f"sltu %[t], {ri}, %[b]")
            lines.append(f"subu {ri}, {ri}, %[b]")
            lines.append(f"sltu %[a], {ri}, %[c]")
            lines.append(f"subu {ri}, {ri}, %[c]")
            lines.append("or %[c], %[t], %[a]")
    lines.append("beqz %[c], 1f")
    lines.append("lw %[b], 0(%[mod])")
    lines.append("/* Borrow: R += mod, store to res. */")
    for i in range(n):
        ri = f"%[{R[i]}]"
        if i > 0:
            lines.append(f"lw %[b], {4 * i}(%[mod])")
        if i == 0:
            lines.append(f"addu {ri}, {ri}, %[b]")
            lines.append(f"sltu %[c], {ri}, %[b]")
            lines.append(f"sw {ri}, {4 * i}(%[res])")
        elif i < n - 1:
            lines.append(f"addu {ri}, {ri}, %[c]")
            lines.append(f"sltu %[c], {ri}, %[c]")
            lines.append(f"addu {ri}, {ri}, %[b]")
            lines.append(f"sltu %[t], {ri}, %[b]")
            lines.append("or %[c], %[c], %[t]")
            lines.append(f"sw {ri}, {4 * i}(%[res])")
        else:
            lines.append(f"addu {ri}, {ri}, %[c]")
            lines.append(f"addu {ri}, {ri}, %[b]")
            lines.append("b 2f")
            lines.append(f"sw {ri}, {4 * i}(%[res])")
    lines.append("1:")
    lines.append("/* No borrow: store R directly to res. */")
    for i in range(n):
        lines.append(f"sw %[{R[i]}], {4 * i}(%[res])")
    lines.append("2:")

    emit("__attribute__((noinline))")
    emit(f"static void vli_modSub_{n}(uECC_word_t *result, const uECC_word_t *left,")
    emit(f"                         const uECC_word_t *right, const uECC_word_t *mod) {{")
    emit("    uECC_word_t " + ", ".join(R + ["a", "b", "c", "t"]) + ";")
    outs = [f'[{r}] "=&r" ({r})' for r in R + ["a", "b", "c", "t"]]
    ins = ['[res] "r" (result)', '[l] "r" (left)', '[rt] "r" (right)', '[mod] "r" (mod)']
    emit_asm_block(lines, outs, ins)
    emit("}")

def gen_add(n):
    lines = []
    for i in range(n):
        lines.append(f"lw %[a], {4 * i}(%[l])")
        lines.append(f"lw %[b], {4 * i}(%[rt])")
        if i == 0:
            lines.append("addu %[a], %[a], %[b]")
            lines.append("sltu %[c], %[a], %[b]")
        else:
            lines.append("addu %[a], %[a], %[c]")
            lines.append("sltu %[c], %[a], %[c]")
            lines.append("addu %[a], %[a], %[b]")
            lines.append("sltu %[t], %[a], %[b]")
            lines.append("or %[c], %[c], %[t]")
        lines.append(f"sw %[a], {4 * i}(%[res])")
    emit("__attribute__((noinline))")
    emit(f"static uECC_word_t vli_add_{n}(uECC_word_t *result, const uECC_word_t *left,")
    emit(f"                             const uECC_word_t *right) {{")
    emit("    uECC_word_t a, b, c, t;")
    outs = ['[a] "=&r" (a)', '[b] "=&r" (b)', '[c] "=&r" (c)', '[t] "=&r" (t)']
    ins = ['[res] "r" (result)', '[l] "r" (left)', '[rt] "r" (right)']
    emit_asm_block(lines, outs, ins)
    emit("    return c;")
    emit("}")

def gen_sub(n):
    lines = []
    for i in range(n):
        lines.append(f"lw %[a], {4 * i}(%[l])")
        lines.append(f"lw %[b], {4 * i}(%[rt])")
        if i == 0:
            lines.append("sltu %[c], %[a], %[b]")
            lines.append("subu %[a], %[a], %[b]")
        else:
            lines.append("sltu %[t], %[a], %[b]")
            lines.append("subu %[a], %[a], %[b]")
            lines.append("sltu %[b], %[a], %[c]")
            lines.append("subu %[a], %[a], %[c]")
            lines.append("or %[c], %[t], %[b]")
        lines.append(f"sw %[a], {4 * i}(%[res])")
    emit("__attribute__((noinline))")
    emit(f"static uECC_word_t vli_sub_{n}(uECC_word_t *result, const uECC_word_t *left,")
    emit(f"                             const uECC_word_t *right) {{")
    emit("    uECC_word_t a, b, c, t;")
    outs = ['[a] "=&r" (a)', '[b] "=&r" (b)', '[c] "=&r" (c)', '[t] "=&r" (t)']
    ins = ['[res] "r" (result)', '[l] "r" (left)', '[rt] "r" (right)']
    emit_asm_block(lines, outs, ins)
    emit("    return c;")
    emit("}")

def gen_rshift1(n):
    lines = []
    for i in range(n - 1, -1, -1):
        lines.append(f"lw %[a], {4 * i}(%[v])")
        lines.append("srl %[t], %[a], 1")
        if i < n - 1:
            lines.append("or %[t], %[t], %[c]")
        if i > 0:
            lines.append("sll %[c], %[a], 31")
        lines.append(f"sw %[t], {4 * i}(%[v])")
    emit("__attribute__((noinline))")
    emit(f"static void vli_rshift1_{n}(uECC_word_t *vli) {{")
    emit("    uECC_word_t a, c, t;")
    outs = ['[a] "=&r" (a)', '[c] "=&r" (c)', '[t] "=&r" (t)']
    ins = ['[v] "r" (vli)']
    emit_asm_block(lines, outs, ins)
    emit("}")

emit("/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */")
emit("")
emit("/* Unrolled register-resident modAdd/modSub (uECC_ASM_MODADDSUB, default L4+; constant-time")
emit("   when uECC_CONSTANT_TIME is nonzero, early-branching otherwise) for 32-bit MIPS (uECC_mips),")
emit("   5 to 8 words. Generated by scripts/modaddsub_mips.py. uECC_MIPS_UNROLL_L4(n) (asm_mips.inc)")
emit("   selects the sizes. MIPS32 and microMIPS. */")
emit("")
emit("#ifndef _UECC_ASM_MIPS_MODADDSUB_H_")
emit("#define _UECC_ASM_MIPS_MODADDSUB_H_")
for n in SIZES:
    emit("")
    emit(f"#if uECC_MIPS_UNROLL_L4({n})")
    emit("#if uECC_CONSTANT_TIME")
    gen_modadd(n)
    emit("")
    gen_modsub(n)
    emit("#else")
    gen_modadd_vt(n)
    emit("")
    gen_modsub_vt(n)
    emit("#endif")
    emit("")
    gen_add(n)
    emit("")
    gen_sub(n)
    emit("")
    gen_rshift1(n)
    emit(f"#define uECC_MIPS_L4_{n} 1")
    emit(f"#endif /* uECC_MIPS_UNROLL_L4({n}) */")
emit("")
emit("#endif /* _UECC_ASM_MIPS_MODADDSUB_H_ */")
open(sys.argv[1], "w").write("\n".join(out) + "\n")
