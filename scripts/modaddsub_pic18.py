#!/usr/bin/env python3
"""Generates asm_pic18_modaddsub.inc: PIC18 Level 4 unrolled constant-time
modAdd, modSub, add, sub, and rshift1 for enabled curve sizes (20, 24, 28, 32).
"""
import os, sys

SIZES = [
    (20, "uECC_SUPPORTS_secp160r1"),
    (24, "uECC_SUPPORTS_secp192r1"),
    (28, "uECC_SUPPORTS_secp224r1"),
    (32, "(uECC_SUPPORTS_secp256r1 || uECC_SUPPORTS_secp256k1)"),
]

def fmt_macro(name, blocks):
    """Emit a C preprocessor macro containing #if-guarded inline asm blocks?
    C preprocessor cannot nest #if inside #define, so emit a macro per size
    plus a top-level dispatch block inside asm_pic18_modaddsub.inc."""
    raise NotImplementedError

def gen_add_body(n):
    lines = ["bcf status,0,c"]
    for _ in range(n):
        lines += ["movf postinc0,w,c", "addwfc postinc1,w,c", "movwf postinc2,c"]
    lines += [
        'clrf " uECC_PIC18_RET ",b',
        'rlcf " uECC_PIC18_RET ",f,b',
        "goto uecc_pic18_add_exit",
    ]
    return lines

def gen_sub_body(n):
    lines = ["bsf status,0,c"]
    for _ in range(n):
        lines += ["movf postinc1,w,c", "subwfb postinc0,w,c", "movwf postinc2,c"]
    lines += [
        'clrf " uECC_PIC18_RET ",b',
        'rlcf " uECC_PIC18_RET ",f,b',
        "movlw 1",
        'xorwf " uECC_PIC18_RET ",f,b',
        "goto uecc_pic18_sub_exit",
    ]
    return lines

def gen_rshift1_body(n):
    lines = [
        f"movlw {n - 1}",
        'addwf " uECC_PIC18_LEFT ",w,b',
        "movwf fsr0l,c",
        "movlw 0",
        'addwfc " uECC_PIC18_LEFT1 ",w,b',
        "movwf fsr0h,c",
        "bcf status,0,c",
    ]
    for _ in range(n):
        lines.append("rrcf postdec0,f,c")
    lines.append("goto uecc_pic18_rshift1_exit")
    return lines

def gen_modadd_body(n):
    lines = ["bcf status,0,c"]
    for _ in range(n):
        lines += ["movf postinc0,w,c", "addwfc postinc1,w,c", "movwf postinc2,c"]
    lines += [
        'clrf " uECC_PIC18_CC ",b',
        'rlcf " uECC_PIC18_CC ",f,b',
        '__MOD_FSRS__',
        "bsf status,0,c",
    ]
    for _ in range(n):
        lines += ["movf postinc0,w,c", "subwfb postinc2,w,c"]
    lines += [
        'clrf " uECC_PIC18_M ",b',
        'rlcf " uECC_PIC18_M ",f,b',
        'movf " uECC_PIC18_CC ",w,b',
        'iorwf " uECC_PIC18_M ",f,b',
        'negf " uECC_PIC18_M ",b',
        '__MOD_FSRS__',
        "bsf status,0,c",
    ]
    for _ in range(n):
        lines += [
            "movf postinc0,w,c",
            'andwf " uECC_PIC18_M ",w,b',
            "subwfb postinc2,f,c",
        ]
    lines.append("goto uecc_pic18_modadd_exit")
    return lines

def gen_modsub_body(n):
    lines = ["bsf status,0,c"]
    for _ in range(n):
        lines += ["movf postinc1,w,c", "subwfb postinc0,w,c", "movwf postinc2,c"]
    lines += [
        'clrf " uECC_PIC18_M ",b',
        'rlcf " uECC_PIC18_M ",f,b',
        'decf " uECC_PIC18_M ",f,b',
        '__MOD_FSRS__',
        "bcf status,0,c",
    ]
    for _ in range(n):
        lines += [
            "movf postinc0,w,c",
            'andwf " uECC_PIC18_M ",w,b',
            "addwfc postinc2,f,c",
        ]
    lines.append("goto uecc_pic18_modsub_exit")
    return lines


def gen_modadd_vt_body(n):
    lines = ["bcf status,0,c"]
    for _ in range(n):
        lines += ["movf postinc0,w,c", "addwfc postinc1,w,c", "movwf postinc2,c"]
    lines += [
        "btfsc status,0,c",
        f"goto uecc_pic18_modadd_sub_{n}",
        f"movlw {n - 1}",
        'addwf " uECC_PIC18_RES ",w,b',
        "movwf fsr2l,c",
        "movlw 0",
        'addwfc " uECC_PIC18_RES1 ",w,b',
        "movwf fsr2h,c",
        f"movlw {n - 1}",
        'addwf " uECC_PIC18_MOD ",w,b',
        "movwf fsr0l,c",
        "movlw 0",
        'addwfc " uECC_PIC18_MOD1 ",w,b',
        "movwf fsr0h,c",
        f"movlw {n}",
        'movwf " uECC_PIC18_CNT ",b',
        f"uecc_pic18_modadd_cmp_{n}:",
        "movf postdec0,w,c",
        "subwf postdec2,w,c",
        "btfss status,0,c",
        "goto uecc_pic18_modadd_exit",
        "btfss status,2,c",
        f"goto uecc_pic18_modadd_sub_{n}",
        'decfsz " uECC_PIC18_CNT ",f,b',
        f"bra uecc_pic18_modadd_cmp_{n}",
        f"uecc_pic18_modadd_sub_{n}:",
        "__MOD_FSRS__",
        "bsf status,0,c",
    ]
    for _ in range(n):
        lines += ["movf postinc0,w,c", "subwfb postinc2,f,c"]
    lines.append("goto uecc_pic18_modadd_exit")
    return lines

def gen_modsub_vt_body(n):
    lines = ["bsf status,0,c"]
    for _ in range(n):
        lines += ["movf postinc1,w,c", "subwfb postinc0,w,c", "movwf postinc2,c"]
    lines += [
        "btfsc status,0,c",
        "goto uecc_pic18_modsub_exit",
        "__MOD_FSRS__",
        "bcf status,0,c",
    ]
    for _ in range(n):
        lines += ["movf postinc0,w,c", "addwfc postinc2,f,c"]
    lines.append("goto uecc_pic18_modsub_exit")
    return lines

def emit_op(out, opname, gen_fn):
    for n, cond in SIZES:
        out.append(f"#if {cond}")
        out.append(f"#define uECC_PIC18_UNROLLED_{opname.upper()}_{n} \\")
        out.append(f'    "uecc_pic18_{opname}_{n}: \\n" \\')
        lines = gen_fn(n)
        for i, l in enumerate(lines):
            cont = " \\" if i + 1 < len(lines) else ""
            if l == "__MOD_FSRS__":
                out.append(f"    uECC_PIC18_MOD_FSRS{cont}")
            else:
                out.append(f'    "{l} \\n"{cont}')
        out.append("#define uECC_PIC18_DISP_" + opname.upper() + f"_{n} \\")
        out.append('    "movf " uECC_PIC18_NUM ",w,b \\n" \\')
        out.append(f'    "xorlw {n} \\n" \\')
        out.append('    "btfsc status,2,c \\n" \\')
        out.append(f'    "goto uecc_pic18_{opname}_{n} \\n"')
        out.append("#else")
        out.append(f"#define uECC_PIC18_UNROLLED_{opname.upper()}_{n}")
        out.append(f"#define uECC_PIC18_DISP_{opname.upper()}_{n}")
        out.append("#endif")
    U = opname.upper()
    out.append(f"#define uECC_PIC18_L4_{U} \\")
    out.append(f"    uECC_PIC18_DISP_{U}_20 \\")
    out.append(f"    uECC_PIC18_DISP_{U}_24 \\")
    out.append(f"    uECC_PIC18_DISP_{U}_28 \\")
    out.append(f"    uECC_PIC18_DISP_{U}_32 \\")
    out.append(f'    "goto uecc_pic18_{opname}_loop_entry \\n" \\')
    out.append(f"    uECC_PIC18_UNROLLED_{U}_20 \\")
    out.append(f"    uECC_PIC18_UNROLLED_{U}_24 \\")
    out.append(f"    uECC_PIC18_UNROLLED_{U}_28 \\")
    out.append(f"    uECC_PIC18_UNROLLED_{U}_32 \\")
    out.append(f'    "uecc_pic18_{opname}_loop_entry: \\n"')
    out.append("")

def main():
    out = [
        "/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */",
        "/* Generated by scripts/modaddsub_pic18.py -- do not edit by hand. */",
        "",
        "#ifndef _UECC_ASM_PIC18_MODADDSUB_H_",
        "#define _UECC_ASM_PIC18_MODADDSUB_H_",
        "",
    ]
    emit_op(out, "add", gen_add_body)
    emit_op(out, "sub", gen_sub_body)
    emit_op(out, "rshift1", gen_rshift1_body)
    out.append("#if uECC_CONSTANT_TIME")
    emit_op(out, "modadd", gen_modadd_body)
    emit_op(out, "modsub", gen_modsub_body)
    out.append("#else /* !uECC_CONSTANT_TIME */")
    emit_op(out, "modadd", gen_modadd_vt_body)
    emit_op(out, "modsub", gen_modsub_vt_body)
    out.append("#endif /* uECC_CONSTANT_TIME */")
    out.append("#endif /* _UECC_ASM_PIC18_MODADDSUB_H_ */")
    dst = sys.argv[1]
    with open(dst, "w") as f:
        f.write("\n".join(out) + "\n")
    print(f"Wrote {dst} ({len(out)} lines)")

if __name__ == "__main__":
    main()
