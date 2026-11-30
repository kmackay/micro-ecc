#!/usr/bin/env python3
"""Generates asm_pic24_modaddsub.inc: unrolled modAdd/modSub (constant-time when
uECC_CONSTANT_TIME, early-branching variable-time otherwise) and unrolled add/sub for the
16-bit PICs (PIC24, dsPIC30, dsPIC33), 10 to 16 words (used with uECC_ASM_ADDSUB_UNROLL:
default L4+ single-curve, L5+ multi-curve).
Usage: modaddsub_pic24.py <output file>"""
import sys

out = []
def emit(s=""):
    out.append(s)

SIZES = [10, 12, 14, 16]

def gen_modadd_ct(n):
    lines = ["mov w0, w5", "mov w3, w4"]
    for i in range(n):
        lines.append("mov [w1++], w7")
        lines.append(f"{'add' if i == 0 else 'addc'} w7, [w2++], [w0++]")
    lines += ["mov #0, w7", "addc w7, #0, w7", "mov w5, w0"]
    for i in range(n):
        lines.append("mov [w0++], w2")
        lines.append(f"{'sub' if i == 0 else 'subb'} w2, [w3++], w2")
    lines += ["mov #0, w2", "addc w2, #0, w2", "ior w2, w7, w2", "neg w2, w2",
              "mov w5, w0", "mov w4, w1"]
    for i in range(n):
        lines.append("mov [w1++], w7")
        lines.append("and w7, w2, w7")
        lines.append(f"{'subr' if i == 0 else 'subbr'} w7, [w0], [w0++]")
    emit("__attribute__((noinline))")
    emit(f"static void vli_modAdd_{n}(uECC_word_t *result, const uECC_word_t *left,")
    emit(f"                          const uECC_word_t *right, const uECC_word_t *mod) {{")
    emit('    register uECC_word_t *w0 __asm__("w0") = result;')
    emit('    register const uECC_word_t *w1 __asm__("w1") = left;')
    emit('    register const uECC_word_t *w2 __asm__("w2") = right;')
    emit('    register const uECC_word_t *w3 __asm__("w3") = mod;')
    emit("    __asm__ volatile (")
    for l in lines:
        emit(f'        "{l} \\n\\t"')
    emit('        : "+r" (w0), "+r" (w1), "+r" (w2), "+r" (w3)')
    emit("        :")
    emit('        : "w4", "w5", "w7", "cc", "memory"')
    emit("    );")
    emit("}")

def gen_modadd_vt(n):
    lines = ["mov w0, w5"]
    for i in range(n):
        lines.append("mov [w1++], w7")
        lines.append(f"{'add' if i == 0 else 'addc'} w7, [w2++], [w0++]")
    lines += [
        "bra c, 5f",
        f"mov #{2 * n}, w1",
        "add w3, w1, w1",
        "4:",
        "mov [--w0], w7",
        "cp w7, [--w1]",
        "bra nc, 9f",
        "bra nz, 5f",
        "cp w0, w5",
        "bra nz, 4b",
        "5:",
        "mov w5, w0",
    ]
    for i in range(n):
        lines.append("mov [w3++], w7")
        lines.append(f"{'subr' if i == 0 else 'subbr'} w7, [w0], [w0++]")
    lines.append("9:")
    emit("__attribute__((noinline))")
    emit(f"static void vli_modAdd_{n}(uECC_word_t *result, const uECC_word_t *left,")
    emit(f"                          const uECC_word_t *right, const uECC_word_t *mod) {{")
    emit('    register uECC_word_t *w0 __asm__("w0") = result;')
    emit('    register const uECC_word_t *w1 __asm__("w1") = left;')
    emit('    register const uECC_word_t *w2 __asm__("w2") = right;')
    emit('    register const uECC_word_t *w3 __asm__("w3") = mod;')
    emit("    __asm__ volatile (")
    for l in lines:
        emit(f'        "{l} \\n\\t"')
    emit('        : "+r" (w0), "+r" (w1), "+r" (w2), "+r" (w3)')
    emit("        :")
    emit('        : "w5", "w7", "cc", "memory"')
    emit("    );")
    emit("}")

def gen_modsub_ct(n):
    lines = ["mov w0, w5"]
    for i in range(n):
        lines.append("mov [w1++], w7")
        lines.append(f"{'sub' if i == 0 else 'subb'} w7, [w2++], [w0++]")
    lines += ["mov #0, w2", "subb w2, #0, w2", "mov w5, w0"]
    for i in range(n):
        lines.append("mov [w3++], w7")
        lines.append("and w7, w2, w7")
        lines.append(f"{'add' if i == 0 else 'addc'} w7, [w0], [w0++]")
    emit("__attribute__((noinline))")
    emit(f"static void vli_modSub_{n}(uECC_word_t *result, const uECC_word_t *left,")
    emit(f"                          const uECC_word_t *right, const uECC_word_t *mod) {{")
    emit('    register uECC_word_t *w0 __asm__("w0") = result;')
    emit('    register const uECC_word_t *w1 __asm__("w1") = left;')
    emit('    register const uECC_word_t *w2 __asm__("w2") = right;')
    emit('    register const uECC_word_t *w3 __asm__("w3") = mod;')
    emit("    __asm__ volatile (")
    for l in lines:
        emit(f'        "{l} \\n\\t"')
    emit('        : "+r" (w0), "+r" (w1), "+r" (w2), "+r" (w3)')
    emit("        :")
    emit('        : "w5", "w7", "cc", "memory"')
    emit("    );")
    emit("}")

def gen_modsub_vt(n):
    lines = ["mov w0, w5"]
    for i in range(n):
        lines.append("mov [w1++], w7")
        lines.append(f"{'sub' if i == 0 else 'subb'} w7, [w2++], [w0++]")
    lines += ["bra c, 9f", "mov w5, w0"]
    for i in range(n):
        lines.append("mov [w3++], w7")
        lines.append(f"{'add' if i == 0 else 'addc'} w7, [w0], [w0++]")
    lines.append("9:")
    emit("__attribute__((noinline))")
    emit(f"static void vli_modSub_{n}(uECC_word_t *result, const uECC_word_t *left,")
    emit(f"                          const uECC_word_t *right, const uECC_word_t *mod) {{")
    emit('    register uECC_word_t *w0 __asm__("w0") = result;')
    emit('    register const uECC_word_t *w1 __asm__("w1") = left;')
    emit('    register const uECC_word_t *w2 __asm__("w2") = right;')
    emit('    register const uECC_word_t *w3 __asm__("w3") = mod;')
    emit("    __asm__ volatile (")
    for l in lines:
        emit(f'        "{l} \\n\\t"')
    emit('        : "+r" (w0), "+r" (w1), "+r" (w2), "+r" (w3)')
    emit("        :")
    emit('        : "w5", "w7", "cc", "memory"')
    emit("    );")
    emit("}")

def gen_add(n):
    lines = []
    for i in range(n):
        lines.append("mov [w1++], w4")
        lines.append(f"{'add' if i == 0 else 'addc'} w4, [w2++], [w0++]")
    lines += ["mov #0, w0", "addc w0, #0, w0"]
    emit("__attribute__((noinline))")
    emit(f"static uECC_word_t vli_add_{n}(uECC_word_t *result, const uECC_word_t *left,")
    emit(f"                              const uECC_word_t *right) {{")
    emit('    register uECC_word_t *w0 __asm__("w0") = result;')
    emit('    register const uECC_word_t *w1 __asm__("w1") = left;')
    emit('    register const uECC_word_t *w2 __asm__("w2") = right;')
    emit("    __asm__ volatile (")
    for l in lines:
        emit(f'        "{l} \\n\\t"')
    emit('        : "+r" (w0), "+r" (w1), "+r" (w2)')
    emit("        :")
    emit('        : "w4", "cc", "memory"')
    emit("    );")
    emit("    return (uECC_word_t)(uintptr_t)w0;")
    emit("}")

def gen_sub(n):
    lines = []
    for i in range(n):
        lines.append("mov [w1++], w4")
        lines.append(f"{'sub' if i == 0 else 'subb'} w4, [w2++], [w0++]")
    lines += ["mov #0, w0", "addc w0, #0, w0", "xor w0, #1, w0"]
    emit("__attribute__((noinline))")
    emit(f"static uECC_word_t vli_sub_{n}(uECC_word_t *result, const uECC_word_t *left,")
    emit(f"                              const uECC_word_t *right) {{")
    emit('    register uECC_word_t *w0 __asm__("w0") = result;')
    emit('    register const uECC_word_t *w1 __asm__("w1") = left;')
    emit('    register const uECC_word_t *w2 __asm__("w2") = right;')
    emit("    __asm__ volatile (")
    for l in lines:
        emit(f'        "{l} \\n\\t"')
    emit('        : "+r" (w0), "+r" (w1), "+r" (w2)')
    emit("        :")
    emit('        : "w4", "cc", "memory"')
    emit("    );")
    emit("    return (uECC_word_t)(uintptr_t)w0;")
    emit("}")

emit("/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */")
emit("")
emit("/* Unrolled modAdd/modSub (uECC_ASM_ADDSUB_UNROLL; CT when uECC_CONSTANT_TIME, early-branching VT otherwise)")
emit("   and unrolled add/sub for the 16-bit PICs (PIC24, dsPIC30, dsPIC33), 10 to 16 words.")
emit("   Generated by scripts/modaddsub_pic24.py. uECC_PIC24_UNROLL_L4(n) selects the sizes. */")
emit("")
emit("#ifndef _UECC_ASM_PIC24_MODADDSUB_H_")
emit("#define _UECC_ASM_PIC24_MODADDSUB_H_")
for n in SIZES:
    emit("")
    emit(f"#if uECC_PIC24_UNROLL_L4({n})")
    emit("#if uECC_CONSTANT_TIME")
    gen_modadd_ct(n)
    emit("")
    gen_modsub_ct(n)
    emit("#else")
    gen_modadd_vt(n)
    emit("")
    gen_modsub_vt(n)
    emit("#endif")
    emit("")
    gen_add(n)
    emit("")
    gen_sub(n)
    emit(f"#define uECC_PIC24_L4_{n} 1")
    emit(f"#endif /* uECC_PIC24_UNROLL_L4({n}) */")
emit("")
emit("#endif /* _UECC_ASM_PIC24_MODADDSUB_H_ */")
open(sys.argv[1], "w").write("\n".join(out) + "\n")
