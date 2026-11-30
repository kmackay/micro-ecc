/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

#ifndef _UECC_ASM_PIC18_H_
#define _UECC_ASM_PIC18_H_

/* PIC18 assembly for Microchip XC8, as in-line assembly (__asm statements).

   Calling convention: XC8 passes arguments through its compiled stack (or the software stack with
   -mstack=reentrant), whose layout in-line assembly can't name reliably. So each C function below
   stores its arguments into the static structure uECC_pic18_g (pointers as 16-bit data addresses,
   sizes as bytes), and the assembly reads them from there, works with its own scratch bytes in the
   same structure, and leaves any return value in it for the C code to return. XC8 links objects
   smaller than a bank within one bank, so after one banksel every field is reached with banked
   addressing. This is checked when linking (see uECC_PIC18_CHECK_BANK), and the field offsets
   used by the assembly are checked against the structure's size (XC8 doesn't pad structures).

   num_words must be at most uECC_MAX_WORDS, as for the C versions. num_words == 0 does nothing.

   Registers: XC8 doesn't scan in-line assembly for register use. It resets its bank tracking
   after in-line assembly, but callers still assume that BSR is preserved by these functions (see
   uECC_PIC18_ENTER), so BSR is saved on entry and restored before returning. The assembly
   changes W, STATUS and
   PRODH:PRODL; each function also uses them in C (uECC_PIC18_USES_REGS), so that XC8's register
   usage analysis (for callers and interrupt context saving) includes them. The assembly saves and restores every FSR it uses, since with -mstack=reentrant
   (or hybrid) FSR1 is the software stack pointer and FSR2 may be a frame pointer. (An interrupt
   in between is fine: XC8's interrupt code loads its own stack pointer and restores FSR1
   afterwards.) TBLPTR is only used by ct_select_comb_point (reading ROM comb tables, with a
   C read to inform XC8 of TBLPTR/TABLAT use); all other VLI pointers are RAM pointers (see
   load_curve() in uECC.c).

   Data addresses are loaded into the FSRs with movf/movwf through W, and the assembly doesn't use
   movff at all: movff has 12-bit addresses, which can't reach all of RAM or (for example on the
   K42) the SFRs on parts with 14-bit data addresses.

   Silicon errata: on parts with the FETCH erratum (_ERRATA_TYPES & ERRATA_FETCH), a word of
   0FFFFh follows every return (uECC_PIC18_RETURN), as XC8 does for its own code.

   Constant time: there are no branches or memory accesses that depend on the data, only on the
   (public) lengths. */

/* S14_MAC / S14_MUL_LO for the safegcd inversion (uECC_SAFEGCD == 2; see modinv.inc), at level 0
   (levels >= 1 use asm_pic18_safegcd.inc): XC8 (without speed optimizations) compiles the default 16x16 multiplies to a
   shift-and-add helper (__lmul / __wmul) whose time depends on the multiplier. These use only
   8x8 products, which XC8 compiles to the hardware multiplier (mulwf), so their time is fixed. */
#if (uECC_SAFEGCD == 2) && (uECC_OPTIMIZATION_LEVEL == 0) && !defined(S14_MAC)
static uint16_t uECC_pic18_mul8(uint8_t a, uint8_t b) {
    return (uint16_t)((uint16_t)a * b);
}

/* Signed 16x16 -> 32-bit product: the unsigned product, minus (b << 16) if a < 0 and minus
   (a << 16) if b < 0 (modulo 2^32), with masks instead of branches. */
static int32_t uECC_pic18_s14_mul(int16_t a, int16_t b) {
    uint16_t ua = (uint16_t)a, ub = (uint16_t)b;
    uint8_t a0 = (uint8_t)ua, a1 = (uint8_t)(ua >> 8), b0 = (uint8_t)ub, b1 = (uint8_t)(ub >> 8);
    uint16_t ma = (uint16_t)(0u - (ua >> 15)), mb = (uint16_t)(0u - (ub >> 15));
    uint32_t p = uECC_pic18_mul8(a0, b0);
    p += ((uint32_t)uECC_pic18_mul8(a1, b0) + uECC_pic18_mul8(a0, b1)) << 8;
    p += (uint32_t)uECC_pic18_mul8(a1, b1) << 16;
    p -= (uint32_t)(uint16_t)((ub & ma) + (ua & mb)) << 16;
    return (int32_t)p;
}

/* Low 16 bits of a 16x16-bit product. */
static uint16_t uECC_pic18_s14_mul_lo(uint16_t a, uint16_t b) {
    uint8_t a0 = (uint8_t)a, a1 = (uint8_t)(a >> 8), b0 = (uint8_t)b, b1 = (uint8_t)(b >> 8);
    uint8_t mid = (uint8_t)(uECC_pic18_mul8(a1, b0) + uECC_pic18_mul8(a0, b1));
    return (uint16_t)(uECC_pic18_mul8(a0, b0) + ((uint16_t)mid << 8));
}

#define S14_MAC(acc, a, b) ((acc) += uECC_pic18_s14_mul((int16_t)(a), (int16_t)(b)))
#define S14_MUL_LO(a, b) uECC_pic18_s14_mul_lo((uint16_t)(a), (uint16_t)(b))
#endif /* (uECC_SAFEGCD == 2) && (uECC_OPTIMIZATION_LEVEL == 0) && !defined(S14_MAC) */

/* (a < b) as 0 or 1 for the C code (Montgomery multiplication), without a branch: the borrow of
   a - b, taken from the high byte of the 16-bit difference. XC8 compiles the C comparison to
   skips and jumps whose paths don't take the same time. */
#define uECC_WORD_LT(a, b) \
    ((uECC_word_t)((uint8_t)((uint16_t)((uint16_t)(a) - (uint16_t)(b)) >> 8) & 1u))

#if (uECC_OPTIMIZATION_LEVEL >= 1)

#include <xc.h> /* PRODL */

static volatile struct {
    uint16_t result;  /* offset 0 */
    uint16_t left;    /* offset 2 */
    uint16_t right;   /* offset 4 */
    uint8_t num;      /* offset 6 */
    uint8_t ret;      /* offset 7 */
    uint8_t scratch[19];
#if uECC_ASM_MMOD
    uint8_t mm_r[37];             /* offset 27: fast reduction result (asm_pic18_mmod.inc) */
    uint8_t mm_h[uECC_MAX_WORDS]; /* offset 64: copy of the high half of the product */
#elif (uECC_SAFEGCD == 2)
    uint8_t s14_s[14];            /* offset 27..40: safegcd scratch (asm_pic18_safegcd.inc) */
#endif
} uECC_pic18_g;

#define uECC_PIC18_STR2(a) #a
#define uECC_PIC18_STR(a) uECC_PIC18_STR2(a)

/* The size of uECC_pic18_g, and a check that XC8 didn't pad it (the assembly uses the offsets
   below). */
#if uECC_ASM_MMOD
    #define uECC_PIC18_G_SIZE "64+" uECC_PIC18_STR(uECC_MAX_WORDS)
    typedef char uECC_pic18_g_check[(sizeof(uECC_pic18_g) == 64 + uECC_MAX_WORDS) ? 1 : -1];
#elif (uECC_SAFEGCD == 2)
    #define uECC_PIC18_G_SIZE "41"
    typedef char uECC_pic18_g_check[(sizeof(uECC_pic18_g) == 41) ? 1 : -1];
#else
    #define uECC_PIC18_G_SIZE "27"
    typedef char uECC_pic18_g_check[(sizeof(uECC_pic18_g) == 27) ? 1 : -1];
#endif

/* Fails the link ("fixup overflow") unless the size bytes from sym lie in one 256-byte bank: the
   literal is 0 if they do and at least 256 otherwise. (sym and size must be + and - expressions:
   the assembler evaluates operators from left to right.) It executes as movlw 0. */
#define uECC_PIC18_CHECK_BANK(sym, size) \
    "movlw (high(" sym "+" size "-1)-high(" sym "))*256 \n"

/* Makes XC8's register usage analysis for the calling function include W, STATUS and
   PRODH:PRODL, which the assembly changes (XC8 doesn't scan in-line assembly). It writes a
   scratch byte (CNT), between uECC_PIC18_ENTER and the main assembly statement. */
#define uECC_PIC18_USES_REGS() (uECC_pic18_g.scratch[12] = (uint8_t)(uECC_pic18_g.num * 3u))

/* return, followed by a word of 0FFFFh on parts with the FETCH erratum (ERRATA_FETCH in XC8's
   errata.h), as XC8 does after its own returns. */
#if defined(_ERRATA_TYPES) && (_ERRATA_TYPES & (1L << 14))
    #define uECC_PIC18_RETURN "return \n" "dw 0FFFFh \n"
#else
    #define uECC_PIC18_RETURN "return \n"
#endif

/* Operand for byte off of uECC_pic18_g, with banked addressing. */
/* (The offsets must be plain numbers: the assembler evaluates "a+b*c" as "(a+b)*c".) */
#define uECC_PIC18_G(off) "(_uECC_pic18_g+" #off ")&0ffh"
#define uECC_PIC18_RES   uECC_PIC18_G(0)
#define uECC_PIC18_RES1  uECC_PIC18_G(1)
#define uECC_PIC18_LEFT  uECC_PIC18_G(2)
#define uECC_PIC18_LEFT1 uECC_PIC18_G(3)
#define uECC_PIC18_RIGHT  uECC_PIC18_G(4)
#define uECC_PIC18_RIGHT1 uECC_PIC18_G(5)
#define uECC_PIC18_NUM   uECC_PIC18_G(6)
#define uECC_PIC18_RET   uECC_PIC18_G(7)
#define uECC_PIC18_SAVE0L uECC_PIC18_G(8)  /* saved FSRs */
#define uECC_PIC18_SAVE0H uECC_PIC18_G(9)
#define uECC_PIC18_SAVE1L uECC_PIC18_G(10)
#define uECC_PIC18_SAVE1H uECC_PIC18_G(11)
#define uECC_PIC18_SAVE2L uECC_PIC18_G(12)
#define uECC_PIC18_SAVE2H uECC_PIC18_G(13)
#define uECC_PIC18_C0    uECC_PIC18_G(14)  /* column accumulator */
#define uECC_PIC18_C1    uECC_PIC18_G(15)
#define uECC_PIC18_C2    uECC_PIC18_G(16)
#define uECC_PIC18_T0    uECC_PIC18_G(17)  /* square: sum of the column's cross products */
#define uECC_PIC18_T1    uECC_PIC18_G(18)
#define uECC_PIC18_T2    uECC_PIC18_G(19)
#define uECC_PIC18_CNT   uECC_PIC18_G(20)  /* inner loop count */
#define uECC_PIC18_KCNT  uECC_PIC18_G(21)  /* column loop count */
#define uECC_PIC18_LEN   uECC_PIC18_G(22)  /* products in the current column */
#define uECC_PIC18_DIAG  uECC_PIC18_G(23)  /* square: bit 0 set if the column has a square term */
#define uECC_PIC18_SAVEBSR uECC_PIC18_G(24)
#define uECC_PIC18_SAVEPCLATH uECC_PIC18_G(25)  /* reserved / unused */
#define uECC_PIC18_SAVEPCLATU uECC_PIC18_G(26)

/* uECC_PIC18_ENTER, the first statement of each function, saves BSR and selects the bank of
   uECC_pic18_g; uECC_PIC18_LEAVE, at the end of the last assembly statement, restores BSR. So
   BSR is the same when the function returns as when it was called, whatever the C code in
   between does: XC8 can assume that a call to these functions leaves BSR unchanged (it doesn't
   look into in-line assembly) and access banked variables right after the call without
   selecting the bank again. The main assembly statement starts with uECC_PIC18_BANKSEL. */
#define uECC_PIC18_BANKSEL "banksel _uECC_pic18_g \n"
#define uECC_PIC18_ENTER \
    uECC_PIC18_CHECK_BANK("_uECC_pic18_g", uECC_PIC18_G_SIZE) \
    "movf bsr,w,c \n" \
    "banksel _uECC_pic18_g \n" \
    "movwf " uECC_PIC18_SAVEBSR ",b \n"
#define uECC_PIC18_LEAVE \
    "movf " uECC_PIC18_SAVEBSR ",w,b \n" \
    "movwf bsr,c \n"

/* Save / restore FSRn, or load it from a 16-bit field. */
#define uECC_PIC18_SAVE_FSR(n) \
    "movf fsr" #n "l,w,c \n" \
    "movwf " uECC_PIC18_SAVE##n##L ",b \n" \
    "movf fsr" #n "h,w,c \n" \
    "movwf " uECC_PIC18_SAVE##n##H ",b \n"
#define uECC_PIC18_RESTORE_FSR(n) \
    "movf " uECC_PIC18_SAVE##n##L ",w,b \n" \
    "movwf fsr" #n "l,c \n" \
    "movf " uECC_PIC18_SAVE##n##H ",w,b \n" \
    "movwf fsr" #n "h,c \n"
#define uECC_PIC18_LOAD_FSR(n, lo, hi) \
    "movf " lo ",w,b \n" \
    "movwf fsr" #n "l,c \n" \
    "movf " hi ",w,b \n" \
    "movwf fsr" #n "h,c \n"

/* Computes result = left + right, returning carry. Can modify in place.
   6 cycles per byte (DECFSZ and BRA leave the carry alone). */
uECC_VLI_API uECC_word_t uECC_vli_add(uECC_word_t *result,
                                      const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words) {
    __asm(uECC_PIC18_ENTER);
    uECC_pic18_g.result = (uint16_t)result;
    uECC_pic18_g.left = (uint16_t)left;
    uECC_pic18_g.right = (uint16_t)right;
    uECC_pic18_g.num = (uint8_t)num_words;
    uECC_PIC18_USES_REGS();
    __asm(
        uECC_PIC18_BANKSEL
        uECC_PIC18_SAVE_FSR(0)
        uECC_PIC18_SAVE_FSR(1)
        uECC_PIC18_SAVE_FSR(2)
        uECC_PIC18_LOAD_FSR(0, uECC_PIC18_LEFT, uECC_PIC18_LEFT1)
        uECC_PIC18_LOAD_FSR(1, uECC_PIC18_RIGHT, uECC_PIC18_RIGHT1)
        uECC_PIC18_LOAD_FSR(2, uECC_PIC18_RES, uECC_PIC18_RES1)
        "clrf " uECC_PIC18_RET ",b \n"
        "movf " uECC_PIC18_NUM ",f,b \n"
        "bz uecc_pic18_add_exit \n"      /* num_words == 0: return 0 */
        "bcf status,0,c \n"
        "uecc_pic18_add_loop: \n"
        "movf postinc0,w,c \n"
        "addwfc postinc1,w,c \n"
        "movwf postinc2,c \n"
        "decfsz " uECC_PIC18_NUM ",f,b \n"
        "bra uecc_pic18_add_loop \n"
        "clrf " uECC_PIC18_RET ",b \n"
        "rlcf " uECC_PIC18_RET ",f,b \n"   /* ret = carry */
        "uecc_pic18_add_exit: \n"
        "movf " uECC_PIC18_RET ",w,b \n"  /* returned through PRODL (see below) */
        "movwf prodl,c \n"
        uECC_PIC18_RESTORE_FSR(0)
        uECC_PIC18_RESTORE_FSR(1)
        uECC_PIC18_RESTORE_FSR(2)
        uECC_PIC18_LEAVE
    );
    return PRODL; /* reading uECC_pic18_g here would select its bank after BSR was restored */
}
#define asm_add 1

/* Computes result = left - right, returning borrow. Can modify in place. */
uECC_VLI_API uECC_word_t uECC_vli_sub(uECC_word_t *result,
                                      const uECC_word_t *left,
                                      const uECC_word_t *right,
                                      wordcount_t num_words) {
    __asm(uECC_PIC18_ENTER);
    uECC_pic18_g.result = (uint16_t)result;
    uECC_pic18_g.left = (uint16_t)left;
    uECC_pic18_g.right = (uint16_t)right;
    uECC_pic18_g.num = (uint8_t)num_words;
    uECC_PIC18_USES_REGS();
    __asm(
        uECC_PIC18_BANKSEL
        uECC_PIC18_SAVE_FSR(0)
        uECC_PIC18_SAVE_FSR(1)
        uECC_PIC18_SAVE_FSR(2)
        uECC_PIC18_LOAD_FSR(0, uECC_PIC18_LEFT, uECC_PIC18_LEFT1)
        uECC_PIC18_LOAD_FSR(1, uECC_PIC18_RIGHT, uECC_PIC18_RIGHT1)
        uECC_PIC18_LOAD_FSR(2, uECC_PIC18_RES, uECC_PIC18_RES1)
        "clrf " uECC_PIC18_RET ",b \n"
        "movf " uECC_PIC18_NUM ",f,b \n"
        "bz uecc_pic18_sub_exit \n"      /* num_words == 0: return 0 */
        "bsf status,0,c \n"                /* C = 1: no borrow */
        "uecc_pic18_sub_loop: \n"
        "movf postinc1,w,c \n"
        "subwfb postinc0,w,c \n"           /* W = left - right - borrow */
        "movwf postinc2,c \n"
        "decfsz " uECC_PIC18_NUM ",f,b \n"
        "bra uecc_pic18_sub_loop \n"
        "clrf " uECC_PIC18_RET ",b \n"
        "rlcf " uECC_PIC18_RET ",f,b \n"   /* ret = C = !borrow */
        "movlw 1 \n"
        "xorwf " uECC_PIC18_RET ",f,b \n"
        "uecc_pic18_sub_exit: \n"
        "movf " uECC_PIC18_RET ",w,b \n"  /* returned through PRODL (see below) */
        "movwf prodl,c \n"
        uECC_PIC18_RESTORE_FSR(0)
        uECC_PIC18_RESTORE_FSR(1)
        uECC_PIC18_RESTORE_FSR(2)
        uECC_PIC18_LEAVE
    );
    return PRODL; /* reading uECC_pic18_g here would select its bank after BSR was restored */
}
#define asm_sub 1

/* Computes vli = vli >> 1, from the top byte down. 4 cycles per byte. */
uECC_VLI_MAYBE_UNUSED uECC_VLI_API void uECC_vli_rshift1(uECC_word_t *vli, wordcount_t num_words) {
    __asm(uECC_PIC18_ENTER);
    uECC_pic18_g.left = (uint16_t)vli;
    uECC_pic18_g.num = (uint8_t)num_words;
    uECC_PIC18_USES_REGS();
    __asm(
        uECC_PIC18_BANKSEL
        uECC_PIC18_SAVE_FSR(0)
        "movf " uECC_PIC18_NUM ",f,b \n"
        "bz uecc_pic18_rshift1_exit \n"
        "decf " uECC_PIC18_NUM ",w,b \n"   /* FSR0 = &vli[num_words - 1] */
        "addwf " uECC_PIC18_LEFT ",w,b \n"
        "movwf fsr0l,c \n"
        "movlw 0 \n"
        "addwfc " uECC_PIC18_LEFT1 ",w,b \n"
        "movwf fsr0h,c \n"
        "bcf status,0,c \n"
        "uecc_pic18_rshift1_loop: \n"
        "rrcf postdec0,f,c \n"
        "decfsz " uECC_PIC18_NUM ",f,b \n"
        "bra uecc_pic18_rshift1_loop \n"
        "uecc_pic18_rshift1_exit: \n"
        uECC_PIC18_RESTORE_FSR(0)
        uECC_PIC18_LEAVE
    );
}
#define asm_rshift1 1

#if uECC_PIC18_ASM_SET
/* Sets dest = src. 5 cycles per byte. */
uECC_VLI_API void uECC_vli_set(uECC_word_t *dest, const uECC_word_t *src, wordcount_t num_words) {
    __asm(uECC_PIC18_ENTER);
    uECC_pic18_g.result = (uint16_t)dest;
    uECC_pic18_g.left = (uint16_t)src;
    uECC_pic18_g.num = (uint8_t)num_words;
    uECC_PIC18_USES_REGS();
    __asm(
        uECC_PIC18_BANKSEL
        uECC_PIC18_SAVE_FSR(0)
        uECC_PIC18_SAVE_FSR(2)
        uECC_PIC18_LOAD_FSR(0, uECC_PIC18_LEFT, uECC_PIC18_LEFT1)
        uECC_PIC18_LOAD_FSR(2, uECC_PIC18_RES, uECC_PIC18_RES1)
        "movf " uECC_PIC18_NUM ",f,b \n"
        "bz uecc_pic18_set_exit \n"
        "uecc_pic18_set_loop: \n"
        "movf postinc0,w,c \n"             /* MOVFF cannot reach all SFRs on every PIC18 */
        "movwf postinc2,c \n"
        "decfsz " uECC_PIC18_NUM ",f,b \n"
        "bra uecc_pic18_set_loop \n"
        "uecc_pic18_set_exit: \n"
        uECC_PIC18_RESTORE_FSR(0)
        uECC_PIC18_RESTORE_FSR(2)
        uECC_PIC18_LEAVE
    );
}
#define asm_set 1
#endif /* uECC_PIC18_ASM_SET */

#if uECC_PIC18_ASM_CLEAR
/* Sets vli = 0. 4 cycles per byte. */
uECC_VLI_API void uECC_vli_clear(uECC_word_t *vli, wordcount_t num_words) {
    __asm(uECC_PIC18_ENTER);
    uECC_pic18_g.left = (uint16_t)vli;
    uECC_pic18_g.num = (uint8_t)num_words;
    uECC_PIC18_USES_REGS();
    __asm(
        uECC_PIC18_BANKSEL
        uECC_PIC18_SAVE_FSR(0)
        uECC_PIC18_LOAD_FSR(0, uECC_PIC18_LEFT, uECC_PIC18_LEFT1)
        "movf " uECC_PIC18_NUM ",f,b \n"
        "bz uecc_pic18_clear_exit \n"
        "uecc_pic18_clear_loop: \n"
        "clrf postinc0,c \n"
        "decfsz " uECC_PIC18_NUM ",f,b \n"
        "bra uecc_pic18_clear_loop \n"
        "uecc_pic18_clear_exit: \n"
        uECC_PIC18_RESTORE_FSR(0)
        uECC_PIC18_LEAVE
    );
}
#define asm_clear 1
#endif /* uECC_PIC18_ASM_CLEAR */

#if uECC_PIC18_ASM_ISZERO
/* Returns 1 if vli == 0, 0 otherwise (constant time). 5 cycles per byte. */
uECC_VLI_API uECC_word_t uECC_vli_isZero(const uECC_word_t *vli, wordcount_t num_words) {
    __asm(uECC_PIC18_ENTER);
    uECC_pic18_g.left = (uint16_t)vli;
    uECC_pic18_g.num = (uint8_t)num_words;
    uECC_PIC18_USES_REGS();
    __asm(
        uECC_PIC18_BANKSEL
        uECC_PIC18_SAVE_FSR(0)
        uECC_PIC18_LOAD_FSR(0, uECC_PIC18_LEFT, uECC_PIC18_LEFT1)
        "clrf " uECC_PIC18_RET ",b \n"
        "movf " uECC_PIC18_NUM ",f,b \n"
        "bz uecc_pic18_iszero_done \n"
        "uecc_pic18_iszero_loop: \n"
        "movf postinc0,w,c \n"
        "iorwf " uECC_PIC18_RET ",f,b \n"
        "decfsz " uECC_PIC18_NUM ",f,b \n"
        "bra uecc_pic18_iszero_loop \n"
        "uecc_pic18_iszero_done: \n"
        "movf " uECC_PIC18_RET ",w,b \n"
        "addlw 0FFh \n"                    /* C = (bits != 0) */
        "movlw 0 \n"
        "rlcf wreg,w,c \n"                 /* W = C */
        "xorlw 1 \n"                       /* W = (bits == 0) */
        "movwf prodl,c \n"
        uECC_PIC18_RESTORE_FSR(0)
        uECC_PIC18_LEAVE
    );
    return PRODL;
}
#define asm_isZero 1
#endif /* uECC_PIC18_ASM_ISZERO */

#if uECC_PIC18_ASM_CMP_UNSAFE
/* Returns sign of left - right (variable time: stops at the first differing byte from the top).
   6 cycles per equal byte. */
uECC_MAYBE_UNUSED static cmpresult_t uECC_vli_cmp_unsafe(const uECC_word_t *left,
                                                         const uECC_word_t *right,
                                                         wordcount_t num_words) {
    __asm(uECC_PIC18_ENTER);
    uECC_pic18_g.left = (uint16_t)left;
    uECC_pic18_g.right = (uint16_t)right;
    uECC_pic18_g.num = (uint8_t)num_words;
    uECC_PIC18_USES_REGS();
    __asm(
        uECC_PIC18_BANKSEL
        uECC_PIC18_SAVE_FSR(0)
        uECC_PIC18_SAVE_FSR(1)
        "clrf " uECC_PIC18_RET ",b \n"
        "movf " uECC_PIC18_NUM ",f,b \n"
        "bz uecc_pic18_cmp_exit \n"
        "decf " uECC_PIC18_NUM ",w,b \n"   /* FSR0 = &left[num_words - 1] */
        "addwf " uECC_PIC18_LEFT ",w,b \n"
        "movwf fsr0l,c \n"
        "movlw 0 \n"
        "addwfc " uECC_PIC18_LEFT1 ",w,b \n"
        "movwf fsr0h,c \n"
        "decf " uECC_PIC18_NUM ",w,b \n"   /* FSR1 = &right[num_words - 1] */
        "addwf " uECC_PIC18_RIGHT ",w,b \n"
        "movwf fsr1l,c \n"
        "movlw 0 \n"
        "addwfc " uECC_PIC18_RIGHT1 ",w,b \n"
        "movwf fsr1h,c \n"
        "uecc_pic18_cmp_loop: \n"
        "movf postdec1,w,c \n"
        "subwf postdec0,w,c \n"            /* W = left - right, C = !borrow */
        "bnz uecc_pic18_cmp_diff \n"
        "decfsz " uECC_PIC18_NUM ",f,b \n"
        "bra uecc_pic18_cmp_loop \n"
        "bra uecc_pic18_cmp_exit \n"
        "uecc_pic18_cmp_diff: \n"
        "movlw 1 \n"
        "btfss status,0,c \n"
        "movlw 0FFh \n"
        "movwf " uECC_PIC18_RET ",b \n"
        "uecc_pic18_cmp_exit: \n"
        "movf " uECC_PIC18_RET ",w,b \n"
        "movwf prodl,c \n"
        uECC_PIC18_RESTORE_FSR(0)
        uECC_PIC18_RESTORE_FSR(1)
        uECC_PIC18_LEAVE
    );
    return (cmpresult_t)PRODL;
}
#define asm_cmp_unsafe 1
#endif /* uECC_PIC18_ASM_CMP_UNSAFE */

/* ---- Modular addition and subtraction (constant time) ----
   mod is stored in scratch bytes 14-15 (MOD); CC holds the carry of the sum, M the mask, HALF
   and ODD num_words / 2 and num_words & 1. */
#define uECC_PIC18_MOD   uECC_PIC18_G(14)
#define uECC_PIC18_MOD1  uECC_PIC18_G(15)
#define uECC_PIC18_CC    uECC_PIC18_G(16)
#define uECC_PIC18_M     uECC_PIC18_G(17)
#define uECC_PIC18_HALF  uECC_PIC18_G(18)
#define uECC_PIC18_ODD   uECC_PIC18_G(19)

/* Stores the arguments of uECC_vli_modAdd / uECC_vli_modSub. */
#define uECC_PIC18_STORE_MODARGS() \
    uECC_pic18_g.result = (uint16_t)result; \
    uECC_pic18_g.left = (uint16_t)left; \
    uECC_pic18_g.right = (uint16_t)right; \
    uECC_pic18_g.scratch[6] = (uint8_t)(uint16_t)mod; \
    uECC_pic18_g.scratch[7] = (uint8_t)((uint16_t)mod >> 8); \
    uECC_pic18_g.num = (uint8_t)num_words

/* Start of the asm: returns for num_words == 0, sets HALF and ODD, and loads FSR0 = left,
   FSR1 = right, FSR2 = result. */
#define uECC_PIC18_MOD_START(exit) \
    uECC_PIC18_BANKSEL \
    uECC_PIC18_SAVE_FSR(0) \
    uECC_PIC18_SAVE_FSR(1) \
    uECC_PIC18_SAVE_FSR(2) \
    uECC_PIC18_LOAD_FSR(0, uECC_PIC18_LEFT, uECC_PIC18_LEFT1) \
    uECC_PIC18_LOAD_FSR(1, uECC_PIC18_RIGHT, uECC_PIC18_RIGHT1) \
    uECC_PIC18_LOAD_FSR(2, uECC_PIC18_RES, uECC_PIC18_RES1) \
    "movf " uECC_PIC18_NUM ",f,b \n" \
    "bz " exit " \n"                         /* num_words == 0: nothing to do */ \
    "clrf " uECC_PIC18_ODD ",b \n" \
    "bcf status,0,c \n" \
    "rrcf " uECC_PIC18_NUM ",w,b \n" \
    "movwf " uECC_PIC18_HALF ",b \n" \
    "rlcf " uECC_PIC18_ODD ",f,b \n"

/* FSR0 = mod, FSR2 = result, for a pass over result and mod (flags unchanged). */
#define uECC_PIC18_MOD_FSRS \
    uECC_PIC18_LOAD_FSR(0, uECC_PIC18_MOD, uECC_PIC18_MOD1) \
    uECC_PIC18_LOAD_FSR(2, uECC_PIC18_RES, uECC_PIC18_RES1)

/* body (which keeps the carry chain in C) num_words times: once if num_words is odd, then a
   loop of two. Nothing here changes C. */
#define uECC_PIC18_MOD_LOOP(label, body) \
    "movf " uECC_PIC18_HALF ",w,b \n" \
    "movwf " uECC_PIC18_CNT ",b \n" \
    "btfss " uECC_PIC18_ODD ",0,b \n" \
    "bra " label "_even \n" \
    body \
    label "_even: \n" \
    "movf " uECC_PIC18_CNT ",f,b \n" \
    "bz " label "_done \n" \
    label ": \n" \
    body \
    body \
    "decfsz " uECC_PIC18_CNT ",f,b \n" \
    "bra " label " \n" \
    label "_done: \n"

#define uECC_PIC18_MOD_RETURN(exit) \
    exit ": \n" \
    uECC_PIC18_RESTORE_FSR(0) \
    uECC_PIC18_RESTORE_FSR(1) \
    uECC_PIC18_RESTORE_FSR(2) \
    uECC_PIC18_LEAVE

/* Computes result = (left + right) % mod.
   Assumes that left < mod and right < mod, and that result does not overlap mod.
   Three passes: result = left + right (carry c); the borrow b of result - mod (read only);
   result -= mod & M, where M = 0xFF if c or !b. About 12.5 cycles per byte. */
uECC_VLI_API void uECC_vli_modAdd(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  const uECC_word_t *right,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
    __asm(uECC_PIC18_ENTER);
    uECC_PIC18_STORE_MODARGS();
    uECC_PIC18_USES_REGS();
#if uECC_CONSTANT_TIME
    __asm(
        uECC_PIC18_MOD_START("uecc_pic18_modadd_exit")
        "bcf status,0,c \n"
        uECC_PIC18_MOD_LOOP("uecc_pic18_modadd_l1",      /* result = left + right */
            "movf postinc0,w,c \n"
            "addwfc postinc1,w,c \n"
            "movwf postinc2,c \n")
        "clrf " uECC_PIC18_CC ",b \n"
        "rlcf " uECC_PIC18_CC ",f,b \n"    /* CC = carry */
        uECC_PIC18_MOD_FSRS
        "bsf status,0,c \n"
        uECC_PIC18_MOD_LOOP("uecc_pic18_modadd_l2",      /* C = !borrow of result - mod */
            "movf postinc0,w,c \n"
            "subwfb postinc2,w,c \n")
        "clrf " uECC_PIC18_M ",b \n"
        "rlcf " uECC_PIC18_M ",f,b \n"
        "movf " uECC_PIC18_CC ",w,b \n"
        "iorwf " uECC_PIC18_M ",f,b \n"
        "negf " uECC_PIC18_M ",b \n"        /* M = 0xFF if carry or result >= mod */
        uECC_PIC18_MOD_FSRS
        "bsf status,0,c \n"
        uECC_PIC18_MOD_LOOP("uecc_pic18_modadd_l3",      /* result -= mod & M */
            "movf postinc0,w,c \n"
            "andwf " uECC_PIC18_M ",w,b \n"
            "subwfb postinc2,f,c \n")
        uECC_PIC18_MOD_RETURN("uecc_pic18_modadd_exit")
    );
#else
    __asm(
        uECC_PIC18_MOD_START("uecc_pic18_modadd_exit")
        "bcf status,0,c \n"
        uECC_PIC18_MOD_LOOP("uecc_pic18_modadd_l1",      /* result = left + right */
            "movf postinc0,w,c \n"
            "addwfc postinc1,w,c \n"
            "movwf postinc2,c \n")
        "btfsc status,0,c \n"
        "goto uecc_pic18_modadd_sub \n"
        "decf " uECC_PIC18_NUM ",w,b \n"
        "addwf " uECC_PIC18_RES ",w,b \n"
        "movwf fsr2l,c \n"
        "movlw 0 \n"
        "addwfc " uECC_PIC18_RES1 ",w,b \n"
        "movwf fsr2h,c \n"
        "decf " uECC_PIC18_NUM ",w,b \n"
        "addwf " uECC_PIC18_MOD ",w,b \n"
        "movwf fsr0l,c \n"
        "movlw 0 \n"
        "addwfc " uECC_PIC18_MOD1 ",w,b \n"
        "movwf fsr0h,c \n"
        "movf " uECC_PIC18_NUM ",w,b \n"
        "movwf " uECC_PIC18_CNT ",b \n"
        "uecc_pic18_modadd_cmp: \n"
        "movf postdec0,w,c \n"
        "subwf postdec2,w,c \n"
        "btfss status,0,c \n"
        "goto uecc_pic18_modadd_exit \n"
        "btfss status,2,c \n"
        "goto uecc_pic18_modadd_sub \n"
        "decfsz " uECC_PIC18_CNT ",f,b \n"
        "bra uecc_pic18_modadd_cmp \n"
        "uecc_pic18_modadd_sub: \n"
        uECC_PIC18_MOD_FSRS
        "bsf status,0,c \n"
        uECC_PIC18_MOD_LOOP("uecc_pic18_modadd_l3",      /* result -= mod */
            "movf postinc0,w,c \n"
            "subwfb postinc2,f,c \n")
        uECC_PIC18_MOD_RETURN("uecc_pic18_modadd_exit")
    );
#endif
}
#define asm_modAdd 1

/* Computes result = (left - right) % mod.
   Assumes that left < mod and right < mod, and that result does not overlap mod.
   Two passes: result = left - right (borrow b); result += mod & M, where M = 0xFF if b.
   About 9 cycles per byte. */
uECC_VLI_API void uECC_vli_modSub(uECC_word_t *result,
                                  const uECC_word_t *left,
                                  const uECC_word_t *right,
                                  const uECC_word_t *mod,
                                  wordcount_t num_words) {
    __asm(uECC_PIC18_ENTER);
    uECC_PIC18_STORE_MODARGS();
    uECC_PIC18_USES_REGS();
#if uECC_CONSTANT_TIME
    __asm(
        uECC_PIC18_MOD_START("uecc_pic18_modsub_exit")
        "bsf status,0,c \n"
        uECC_PIC18_MOD_LOOP("uecc_pic18_modsub_l1",      /* result = left - right */
            "movf postinc1,w,c \n"
            "subwfb postinc0,w,c \n"
            "movwf postinc2,c \n")
        "clrf " uECC_PIC18_M ",b \n"
        "rlcf " uECC_PIC18_M ",f,b \n"
        "decf " uECC_PIC18_M ",f,b \n"      /* M = 0xFF if borrow */
        uECC_PIC18_MOD_FSRS
        "bcf status,0,c \n"
        uECC_PIC18_MOD_LOOP("uecc_pic18_modsub_l2",      /* result += mod & M */
            "movf postinc0,w,c \n"
            "andwf " uECC_PIC18_M ",w,b \n"
            "addwfc postinc2,f,c \n")
        uECC_PIC18_MOD_RETURN("uecc_pic18_modsub_exit")
    );
#else
    __asm(
        uECC_PIC18_MOD_START("uecc_pic18_modsub_exit")
        "bsf status,0,c \n"
        uECC_PIC18_MOD_LOOP("uecc_pic18_modsub_l1",      /* result = left - right */
            "movf postinc1,w,c \n"
            "subwfb postinc0,w,c \n"
            "movwf postinc2,c \n")
        "btfsc status,0,c \n"
        "goto uecc_pic18_modsub_exit \n"
        uECC_PIC18_MOD_FSRS
        "bcf status,0,c \n"
        uECC_PIC18_MOD_LOOP("uecc_pic18_modsub_l2",      /* result += mod */
            "movf postinc0,w,c \n"
            "addwfc postinc2,f,c \n")
        uECC_PIC18_MOD_RETURN("uecc_pic18_modsub_exit")
    );
#endif
}
#define asm_modSub 1

#include "asm_pic18_mult_square.inc"

#if uECC_ASM_MMOD
/* The generated reductions use the offsets of mm_r and mm_h (27 and 64; XC8 doesn't pad
   structures, and its offsetof isn't a constant expression, so this isn't checked here). */
    #include "asm_pic18_mmod.inc"
#endif

#if (uECC_SAFEGCD == 2)
    #include "asm_pic18_safegcd.inc"
#endif

#if uECC_FIXED_BASE_COMB
/* Constant-time comb table selection: read sequentially with TBLRD*+ (XC8 places const tables in
   __mediumconst with 16-bit pointers). out[0..2*nw-1] holds contiguous x then y. */
#define asm_ct_select_comb_point 1
#define uECC_COMB_SELECT_CONTIG 1
#define uECC_PIC18_SC_MASK  uECC_PIC18_G(14)
#define uECC_PIC18_SC_M     uECC_PIC18_G(15)
#define uECC_PIC18_SC_NEG   uECC_PIC18_G(16)
#define uECC_PIC18_SC_NMASK uECC_PIC18_G(17)
#define uECC_PIC18_SC_N4    uECC_PIC18_G(18)
#define uECC_PIC18_SC_IDX   uECC_PIC18_G(19)
#if (uECC_COMB_PTS == 16)
    #define uECC_PIC18_SC_PTS "16"
#else
    #define uECC_PIC18_SC_PTS "8"
#endif
#define uECC_PIC18_SC_BYTE \
    "tblrd*+ \n" \
    "movf tablat,w,c \n" \
    "andwf " uECC_PIC18_SC_MASK ",w,b \n" \
    "iorwf postinc0,f,c \n"
static void ct_select_comb_point(uECC_word_t *out,
                                 const uECC_word_t *tbl,
                                 uint8_t idx,
                                 uint8_t neg,
                                 uECC_Curve curve) {
    typedef char uECC_pic18_constptr_check[(sizeof(tbl) == 2) ? 1 : -1];
    (void)sizeof(uECC_pic18_constptr_check);
    __asm(uECC_PIC18_ENTER);
    uECC_pic18_g.result = (uint16_t)out;
    uECC_pic18_g.left = (uint16_t)tbl;
    uECC_pic18_g.right = (uint16_t)curve->p;
    uECC_pic18_g.num = (uint8_t)uECC_CURVE_NUM_WORDS(curve);
    uECC_pic18_g.scratch[8] = neg;
    uECC_pic18_g.scratch[11] = idx;
    uECC_pic18_g.scratch[13] = tbl[0]; /* inform XC8 of TBLPTR/TABLAT use */
    uECC_PIC18_USES_REGS();
    __asm(
        uECC_PIC18_BANKSEL
        uECC_PIC18_SAVE_FSR(0)
        uECC_PIC18_SAVE_FSR(1)
        "global __mediumconst \n"
        "movf " uECC_PIC18_LEFT ",w,b \n"
        "movwf tblptrl,c \n"
        "movf " uECC_PIC18_LEFT1 ",w,b \n"
        "movwf tblptrh,c \n"
        "movlw low highword(__mediumconst) \n"
        "movwf tblptru,c \n"
        "movf " uECC_PIC18_NUM ",w,b \n"        /* N4 = 2 * num / 4 = num / 2 */
        "movwf " uECC_PIC18_SC_N4 ",b \n"
        "bcf status,0,c \n"
        "rrcf " uECC_PIC18_SC_N4 ",f,b \n"
        uECC_PIC18_LOAD_FSR(0, uECC_PIC18_RES, uECC_PIC18_RES1)
        "movf " uECC_PIC18_NUM ",w,b \n"
        "addwf " uECC_PIC18_NUM ",w,b \n"
        "movwf " uECC_PIC18_CNT ",b \n"
        "uecc_pic18_sc_clr: \n"
        "clrf postinc0,c \n"
        "decfsz " uECC_PIC18_CNT ",f,b \n"
        "bra uecc_pic18_sc_clr \n"
        "clrf " uECC_PIC18_SC_M ",b \n"
        "uecc_pic18_sc_entry: \n"
        "movf " uECC_PIC18_SC_M ",w,b \n"       /* MASK = 0xFF if M == IDX else 0 */
        "xorwf " uECC_PIC18_SC_IDX ",w,b \n"
        "addlw 0FFh \n"                          /* C = (M != IDX) */
        "clrf " uECC_PIC18_SC_MASK ",b \n"
        "rlcf " uECC_PIC18_SC_MASK ",f,b \n"
        "decf " uECC_PIC18_SC_MASK ",f,b \n"
        uECC_PIC18_LOAD_FSR(0, uECC_PIC18_RES, uECC_PIC18_RES1)
        "movf " uECC_PIC18_SC_N4 ",w,b \n"
        "movwf " uECC_PIC18_CNT ",b \n"
        "uecc_pic18_sc_grp: \n"
        uECC_PIC18_SC_BYTE uECC_PIC18_SC_BYTE uECC_PIC18_SC_BYTE uECC_PIC18_SC_BYTE
        "decfsz " uECC_PIC18_CNT ",f,b \n"
        "bra uecc_pic18_sc_grp \n"
        "incf " uECC_PIC18_SC_M ",f,b \n"
        "movlw " uECC_PIC18_SC_PTS " \n"
        "cpfseq " uECC_PIC18_SC_M ",b \n"
        "bra uecc_pic18_sc_entry \n"
        /* y = (y ^ nmask) + (p & nmask) + neg */
        "movf " uECC_PIC18_NUM ",w,b \n"
        "addwf " uECC_PIC18_RES ",w,b \n"
        "movwf fsr0l,c \n"
        "movlw 0 \n"
        "addwfc " uECC_PIC18_RES1 ",w,b \n"
        "movwf fsr0h,c \n"
        uECC_PIC18_LOAD_FSR(1, uECC_PIC18_RIGHT, uECC_PIC18_RIGHT1)
        "movf " uECC_PIC18_SC_NEG ",w,b \n"
        "sublw 0 \n"
        "movwf " uECC_PIC18_SC_NMASK ",b \n"
        "movf " uECC_PIC18_NUM ",w,b \n"
        "movwf " uECC_PIC18_CNT ",b \n"
        "rrcf " uECC_PIC18_SC_NEG ",w,b \n"     /* C = neg */
        "uecc_pic18_sc_neg: \n"
        "movf " uECC_PIC18_SC_NMASK ",w,b \n"
        "xorwf indf0,f,c \n"
        "movf postinc1,w,c \n"
        "andwf " uECC_PIC18_SC_NMASK ",w,b \n"
        "addwfc postinc0,f,c \n"
        "decfsz " uECC_PIC18_CNT ",f,b \n"
        "bra uecc_pic18_sc_neg \n"
        uECC_PIC18_RESTORE_FSR(0)
        uECC_PIC18_RESTORE_FSR(1)
        uECC_PIC18_LEAVE
    );
}
#undef uECC_PIC18_SC_BYTE
#undef uECC_PIC18_SC_PTS
#undef uECC_PIC18_SC_MASK
#undef uECC_PIC18_SC_M
#undef uECC_PIC18_SC_NEG
#undef uECC_PIC18_SC_NMASK
#undef uECC_PIC18_SC_N4
#undef uECC_PIC18_SC_IDX
#endif /* uECC_FIXED_BASE_COMB */

#if uECC_USE_MONT_REDC
/* Constant-time 8-bit FIPS product-scanning Montgomery reduction for PIC18:
   result = product * R^-1 mod mod. Stores q[0..n-1] directly into product[0..n-1]
   using zero extra RAM buffers; result may alias product. */
uECC_MAYBE_UNUSED
static void uECC_vli_mont_redc(uECC_word_t *result,
                               uECC_word_t *product,
                               const uECC_word_t *mod,
                               uECC_mont_inv_t m0inv,
                               wordcount_t num_words) {
    uECC_word_t tmp[uECC_MAX_WORDS];
    uECC_word_t top_carry, borrow, mask;
    wordcount_t i;

    __asm(uECC_PIC18_ENTER);
    uECC_pic18_g.result = (uint16_t)result;
    uECC_pic18_g.left = (uint16_t)product;
    uECC_pic18_g.right = (uint16_t)mod;
    uECC_pic18_g.num = (uint8_t)num_words;
    uECC_pic18_g.scratch[9] = mod[0];                           /* T0 = mod[0] */
    uECC_pic18_g.scratch[10] = (uint8_t)m0inv;                  /* T1 = m0inv */
    uECC_PIC18_USES_REGS();
    __asm(
        uECC_PIC18_BANKSEL
        uECC_PIC18_SAVE_FSR(0)
        uECC_PIC18_SAVE_FSR(1)
        uECC_PIC18_SAVE_FSR(2)

        "clrf " uECC_PIC18_C0 ",b \n"
        "clrf " uECC_PIC18_C1 ",b \n"
        "clrf " uECC_PIC18_C2 ",b \n"
        "movf " uECC_PIC18_NUM ",w,b \n"
        "movwf " uECC_PIC18_KCNT ",b \n"
        "clrf " uECC_PIC18_LEN ",b \n"
        /* Phase 1 (k = 0 .. n-1): FSR2 walks &product[k], storing q[k] in place. */
        uECC_PIC18_LOAD_FSR(2, uECC_PIC18_LEFT, uECC_PIC18_LEFT1)
        "uecc_p18_mr_p1: \n"
        "movf " uECC_PIC18_LEN ",w,b \n"
        "bz uecc_p18_mr_p1_nomac \n"
        uECC_PIC18_LOAD_FSR(0, uECC_PIC18_LEFT, uECC_PIC18_LEFT1)
        uECC_PIC18_LOAD_FSR(1, uECC_PIC18_RIGHT, uECC_PIC18_RIGHT1)
        "movf " uECC_PIC18_LEN ",w,b \n"
        uECC_PIC18_MACS_LOOP("uecc_p18_mr_m1", uECC_PIC18_C0, uECC_PIC18_C1, uECC_PIC18_C2)
        "uecc_p18_mr_p1_nomac: \n"
        /* acc += product[k] (*FSR2). */
        "movf indf2,w,c \n"
        "addwf " uECC_PIC18_C0 ",f,b \n"
        "movlw 0 \n"
        "addwfc " uECC_PIC18_C1 ",f,b \n"
        "addwfc " uECC_PIC18_C2 ",f,b \n"
        /* q_k = (C0 * m0inv) & 0xFF; store to *FSR2++; acc += q_k * mod[0]. */
        "movf " uECC_PIC18_C0 ",w,b \n"
        "mulwf " uECC_PIC18_T1 ",b \n"
        "movf prodl,w,c \n"
        "movwf postinc2,c \n"
        "mulwf " uECC_PIC18_T0 ",b \n"
        "movf prodl,w,c \n"
        "addwf " uECC_PIC18_C0 ",f,b \n"
        "movf prodh,w,c \n"
        "addwfc " uECC_PIC18_C1 ",f,b \n"
        "movlw 0 \n"
        "addwfc " uECC_PIC18_C2 ",f,b \n"
        /* Shift accumulator down 1 byte (C0 was 0). */
        "movf " uECC_PIC18_C1 ",w,b \n"
        "movwf " uECC_PIC18_C0 ",b \n"
        "movf " uECC_PIC18_C2 ",w,b \n"
        "movwf " uECC_PIC18_C1 ",b \n"
        "clrf " uECC_PIC18_C2 ",b \n"
        uECC_PIC18_INC16(uECC_PIC18_RIGHT, uECC_PIC18_RIGHT1)
        "incf " uECC_PIC18_LEN ",f,b \n"
        "decfsz " uECC_PIC18_KCNT ",f,b \n"
        "bra uecc_p18_mr_p1 \n"

        /* Transition to Phase 2 (k = n .. 2n-1): save &product[n] in T2:DIAG,
           RIGHT = &mod[n-1], LEFT = &product[1], LEN = n-1, FSR2 = result. */
        "movf fsr2l,w,c \n"
        "movwf " uECC_PIC18_T2 ",b \n"
        "movf fsr2h,w,c \n"
        "movwf " uECC_PIC18_DIAG ",b \n"
        uECC_PIC18_DEC16(uECC_PIC18_RIGHT, uECC_PIC18_RIGHT1)
        uECC_PIC18_INC16(uECC_PIC18_LEFT, uECC_PIC18_LEFT1)
        "decf " uECC_PIC18_LEN ",f,b \n"
        "movf " uECC_PIC18_NUM ",w,b \n"
        "movwf " uECC_PIC18_KCNT ",b \n"
        uECC_PIC18_LOAD_FSR(2, uECC_PIC18_RES, uECC_PIC18_RES1)

        "uecc_p18_mr_p2: \n"
        /* acc += product[k] (via T2:DIAG), advancing T2:DIAG. */
        uECC_PIC18_LOAD_FSR(0, uECC_PIC18_T2, uECC_PIC18_DIAG)
        "movf postinc0,w,c \n"
        "addwf " uECC_PIC18_C0 ",f,b \n"
        "movlw 0 \n"
        "addwfc " uECC_PIC18_C1 ",f,b \n"
        "addwfc " uECC_PIC18_C2 ",f,b \n"
        "movf fsr0l,w,c \n"
        "movwf " uECC_PIC18_T2 ",b \n"
        "movf fsr0h,w,c \n"
        "movwf " uECC_PIC18_DIAG ",b \n"
        "movf " uECC_PIC18_LEN ",w,b \n"
        "bz uecc_p18_mr_p2_nomac \n"
        uECC_PIC18_LOAD_FSR(0, uECC_PIC18_LEFT, uECC_PIC18_LEFT1)
        uECC_PIC18_LOAD_FSR(1, uECC_PIC18_RIGHT, uECC_PIC18_RIGHT1)
        "movf " uECC_PIC18_LEN ",w,b \n"
        uECC_PIC18_MACS_LOOP("uecc_p18_mr_m2", uECC_PIC18_C0, uECC_PIC18_C1, uECC_PIC18_C2)
        "uecc_p18_mr_p2_nomac: \n"
        uECC_PIC18_COLUMN_END
        uECC_PIC18_INC16(uECC_PIC18_LEFT, uECC_PIC18_LEFT1)
        "decf " uECC_PIC18_LEN ",f,b \n"
        "decfsz " uECC_PIC18_KCNT ",f,b \n"
        "bra uecc_p18_mr_p2 \n"

        /* Return top carry (C0) through PRODL. */
        "movf " uECC_PIC18_C0 ",w,b \n"
        "movwf prodl,c \n"
        uECC_PIC18_RESTORE_FSR(0)
        uECC_PIC18_RESTORE_FSR(1)
        uECC_PIC18_RESTORE_FSR(2)
        uECC_PIC18_LEAVE
    );
    top_carry = PRODL;

    borrow = uECC_vli_sub(tmp, result, mod, num_words);
    mask = (uECC_word_t)0 - (uECC_word_t)(borrow & (top_carry ^ 1u));
    uECC_BARRIER_R(mask);
    for (i = 0; i < num_words; ++i) {
        result[i] = (uECC_word_t)((result[i] & mask) |
                                  (tmp[i] & (uECC_word_t)~mask));
    }
}
#define asm_mont_redc 1
#endif /* uECC_USE_MONT_REDC */

#endif /* (uECC_OPTIMIZATION_LEVEL >= 1) */

#endif /* _UECC_ASM_PIC18_H_ */
